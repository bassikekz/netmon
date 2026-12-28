//! netmon-svc — служба netmon на Rust: одна программа без Python, bpftrace и сторонних утилит.
//!
//!   netmon-svc run [--data DIR] [--profile FILE] [--user ИМЯ] [--port 8787]
//!   netmon-svc install [--user ИМЯ]   установить службу (нужны права администратора)
//!   netmon-svc uninstall               убрать службу (вернуть прежнюю, если была)
//!   netmon-svc status
//!   netmon-svc learn [--hours H] | monitor | show | selftest
//!   netmon-svc server on|off|code|newcode [--port N] | join КОД|off
//!   netmon-svc update [--check]        обновить с GitHub (только подписанные релизы)
#![recursion_limit = "256"]

#[macro_use]
mod l10n;
mod api;
mod cli;
mod engine;
mod execcheck;
mod explain;
mod features;
mod profile;
mod standard;
mod store;
mod sys;

use std::path::PathBuf;
use std::sync::{mpsc, Arc};

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

/// Распределитель glibc: без настройки на каждый поток заводится своя арена, а порог mmap
/// подстраивается под самый большой освобождённый блок — освобождённое потом не отдаётся системе.
/// Две арены, фиксированный порог и периодический malloc_trim держат RSS почти вдвое ниже.
fn tune_malloc() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 2);
        libc::mallopt(libc::M_MMAP_THRESHOLD, 128 << 10);
        libc::mallopt(libc::M_TRIM_THRESHOLD, 128 << 10);
    }
}

fn trim_loop() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    let _ = std::thread::Builder::new().name("trim".into()).spawn(|| loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
        unsafe {
            libc::malloc_trim(0);
        }
    });
}

fn main() {
    tune_malloc();
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("help");
    let code = match cmd {
        "run" => run(&args),
        "install" => report(sys::service::install(arg(&args, "--user"))),
        "uninstall" => report(sys::service::uninstall()),
        "status" => {
            println!("{}", sys::service::status());
            0
        }
        "learn" => cli::mode(&args, "learn"),
        "monitor" => cli::mode(&args, "monitor"),
        "show" => cli::show(&args),
        "selftest" => cli::selftest(),
        "server" => cli::server(&args),
        "join" => cli::join(&args),
        "update" => cli::update(&args),
        "version" | "--version" => {
            println!("netmon-svc {} ({})", features::update::version(), sys::OS);
            0
        }
        _ => {
            println!("netmon-svc run | install | uninstall | status | learn | monitor | show | selftest | server | join | update | version");
            if cmd == "help" || cmd == "--help" { 0 } else { 2 }
        }
    };
    std::process::exit(code);
}

fn report(r: Result<String, String>) -> i32 {
    match r {
        Ok(m) => {
            println!("✓ {m}");
            0
        }
        Err(e) => {
            eprintln!("✗ {e}");
            1
        }
    }
}

fn run(args: &[String]) -> i32 {
    let data = PathBuf::from(arg(args, "--data").unwrap_or_else(sys::service::default_data_dir));
    let profile = PathBuf::from(arg(args, "--profile").unwrap_or_else(sys::service::default_profile));
    let port: u16 = arg(args, "--port").and_then(|p| p.parse().ok()).unwrap_or(8787);
    let user = arg(args, "--user");
    features::update::boot_guard(&data);
    trim_loop();
    let engine = match engine::Engine::new(data, profile, user.clone()) {
        Ok(e) => Arc::new(e),
        Err(e) => {
            eprintln!("✗ {e}");
            return 1;
        }
    };
    if let Some(h) = arg(args, "--learn").and_then(|h| h.parse::<f64>().ok()) {
        let mut st = engine.lock();
        engine.set_mode(&mut st, "learn", Some(h));
    }
    let token = api::new_token();
    if let Err(e) = api::serve(engine.clone(), port, token.clone()) {
        eprintln!("✗ API: {e}");
        return 1;
    }
    let tp = api::write_token(&token, user.as_deref());
    let (tx, rx) = mpsc::channel();
    let sources = sys::start(tx);
    for s in &sources {
        match &s.error {
            None => println!("netmon: источник «{}» работает", s.name),
            Some(e) => println!("! {e}"),
        }
    }
    if !sys::is_root() {
        println!("! служба запущена без прав администратора — запуски и DNS не видны");
    }
    let feats = features::all();
    let _ = engine.features.set(feats.clone());
    let mut sources = sources;
    for f in &feats {
        for s in f.start(engine.clone()) {
            match &s.error {
                None => println!("netmon: модуль «{}» работает", s.name),
                Some(e) => println!("! {}: {e}", s.name),
            }
            sources.push(s);
        }
    }
    *engine.sources.lock().unwrap_or_else(|e| e.into_inner()) = sources;
    {
        let mut st = engine.lock();
        println!("netmon: режим {}, программ в профиле {}, API 127.0.0.1:{port}, токен {}", engine.mode(&mut st),
            st.profile.len(), tp.display());
    }
    let e2 = engine.clone();
    std::thread::Builder::new().name("maint".into()).spawn(move || e2.maintenance_loop()).ok();
    for ev in rx {
        engine.handle(ev);
    }
    0
}
