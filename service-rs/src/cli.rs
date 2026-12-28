//! Команды терминала, которые говорят с уже работающей службой (как окно), и самопроверка.
//!
//!   netmon-svc learn [--hours H]   перейти в обучение (на H часов)
//!   netmon-svc monitor             перейти в наблюдение
//!   netmon-svc show [--profile F]  показать профиль программ
//!   netmon-svc selftest            проверить, что источники событий работают
//!   netmon-svc server on|off|code|newcode [--port N]
//!   netmon-svc join КОД|off

use crate::sys;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

fn local_api(path: &str, body: Option<Value>) -> Result<Value, String> {
    let tok = [std::env::var("NETMON_TOKEN_FILE").ok(), Some(sys::token_path().to_string_lossy().into_owned())]
        .into_iter()
        .flatten()
        .find_map(|f| std::fs::read_to_string(f).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
        .ok_or("нет токена службы: служба не запущена или нужны права администратора (sudo)")?;
    let url = std::env::var("NETMON_URL").unwrap_or_else(|_| "http://127.0.0.1:8787".into()) + path;
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(20)).build();
    let r = match body {
        Some(b) => agent.post(&url).set("X-Netmon-Token", &tok).send_json(b),
        None => agent.get(&url).set("X-Netmon-Token", &tok).call(),
    };
    match r {
        Ok(resp) => resp.into_json().map_err(|e| e.to_string()),
        Err(ureq::Error::Status(_, resp)) => {
            Err(resp.into_json::<Value>().ok().and_then(|v| v["error"].as_str().map(String::from)).unwrap_or("ошибка".into()))
        }
        Err(e) => Err(format!("служба netmon не отвечает: {e}")),
    }
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn done(r: Result<(), String>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("! {e}");
            1
        }
    }
}

pub fn mode(args: &[String], mode: &str) -> i32 {
    done((|| {
        let mut body = json!({"mode": mode});
        if let Some(h) = arg(args, "--hours").and_then(|h| h.parse::<f64>().ok()) {
            body["hours"] = json!(h);
        }
        local_api("/api/mode", Some(body))?;
        println!("{}", if mode == "learn" { "Режим: обучение." } else { "Режим: наблюдение." });
        Ok(())
    })())
}

pub fn show(args: &[String]) -> i32 {
    let path = arg(args, "--profile").unwrap_or_else(sys::service::default_profile);
    let prof = crate::profile::Profile::load(path.into());
    let mut names: Vec<&String> = prof.progs.keys().collect();
    names.sort();
    let join = |v: &Value| {
        let s: Vec<&str> = v.as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
        if s.is_empty() { "-".to_string() } else { s.join(", ") }
    };
    for exe in names {
        let p = &prof.progs[exe];
        let hosts = if p["hosts"] == "any" { "any".to_string() } else { format!("{} шт.", p["hosts"].as_array().map_or(0, |a| a.len())) };
        println!("{exe}\n  listen: {}\n  ports:  {}\n  hosts:  {hosts}   max_conns: {}   max_per_min: {}", join(&p["listen"]),
            join(&p["remote_ports"]), p["max_conns"], p["max_per_min"]);
    }
    0
}

pub fn join(args: &[String]) -> i32 {
    done((|| {
        let code = args.get(2).ok_or("укажите код: netmon-svc join КОД (или join off)")?;
        let code = if ["off", "stop", "-"].contains(&code.as_str()) { "" } else { code.as_str() };
        let st = local_api("/api/join", Some(json!({"code": code})))?;
        if code.is_empty() {
            println!("Отправка на сервер выключена.");
            return Ok(());
        }
        let up = &st["uplink"];
        println!("Сервер: {}:{}. Проверяю связь…", up["server"].as_str().unwrap_or("?"), up["port"]);
        let mut last = up.clone();
        for _ in 0..15 {
            std::thread::sleep(Duration::from_secs(1));
            last = local_api("/api/hosts", None)?["uplink"].clone();
            if last["last_ok"].as_f64().is_some_and(|t| t > 0.0) || last["last_ok"] == true {
                let name = last["server_name"].as_str().map(|n| format!(" ({n})")).unwrap_or_default();
                println!("✓ Подключено: данные этого компьютера уходят на сервер{name}.");
                return Ok(());
            }
            if last["error"].is_string() {
                break;
            }
        }
        println!("! Пока не получилось: {}\n  Проверьте, что на сервере включён приём, а порт открыт в его файрволе \
            (sudo ufw allow 8788/tcp). Попытки продолжатся сами.", last["error"].as_str().unwrap_or("нет ответа"));
        Ok(())
    })())
}

pub fn server(args: &[String]) -> i32 {
    done((|| {
        let action = args.get(2).map(String::as_str).filter(|a| !a.starts_with("--")).unwrap_or("code");
        if !["on", "off", "code", "newcode"].contains(&action) {
            return Err("server on | off | code | newcode [--port N]".into());
        }
        let mut body = serde_json::Map::new();
        if action == "on" || action == "off" {
            body.insert("on".into(), json!(action == "on"));
        }
        if let Some(p) = arg(args, "--port").and_then(|p| p.parse::<u16>().ok()) {
            body.insert("port".into(), json!(p));
        }
        if action == "newcode" {
            body.insert("regen".into(), json!(true));
        }
        let st = if body.is_empty() { local_api("/api/hosts", None)? } else { local_api("/api/server", Some(Value::Object(body)))? };
        let srv = &st["server"];
        if srv["on"] != true {
            println!("Приём данных с других компьютеров выключен. Включить: netmon-svc server on");
            return Ok(());
        }
        if let Some(e) = srv["error"].as_str() {
            println!("! Ошибка: {e}");
        }
        let addrs: Vec<&str> = srv["addrs"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
        println!("Принимаю данные на порту {} (адреса: {}).", srv["port"], if addrs.is_empty() { "?".into() } else { addrs.join(", ") });
        if srv["ufw"] == true {
            println!("Файрвол ufw включён — откройте порт: sudo ufw allow {}/tcp", srv["port"]);
        }
        println!("\nКод подключения (на клиенте: sudo netmon-svc join КОД):\n{}\n", srv["code"].as_str().unwrap_or("?"));
        for h in st["hosts"].as_array().into_iter().flatten() {
            println!("  {} {} ({}) — новых тревог: {}", if h["online"] == true { "●" } else { "○" }, h["name"].as_str().unwrap_or("?"),
                h["addr"].as_str().unwrap_or("?"), h["alerts_new"]);
        }
        Ok(())
    })())
}

/// Самопроверка: запускаем источники ОС в этом процессе, сами создаём событие каждого вида
/// и смотрим, дошло ли оно. Потом — состояние модулей работающей службы.
pub fn selftest() -> i32 {
    use crate::sys::RawEvent;
    if !sys::is_root() {
        println!("! Без прав администратора часть проверок не пройдёт (DNS, запуски чужих программ). Запустите: sudo netmon-svc selftest");
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let sources = sys::start(tx);
    for s in &sources {
        println!("  {} источник «{}»{}", if s.ok { "OK  " } else { "FAIL" }, s.name,
            s.error.as_ref().map(|e| format!(": {e}")).unwrap_or_default());
    }
    std::thread::sleep(Duration::from_millis(700));
    // запуск программы
    let marker = if cfg!(windows) { "cmd.exe" } else { "/bin/true" };
    let mut cmd = std::process::Command::new(marker);
    if cfg!(windows) {
        cmd.args(["/c", "exit"]);
    }
    let child_pid = cmd.spawn().ok().map(|mut c| {
        let id = c.id();
        let _ = c.wait();
        id
    });
    // соединение: слушаем порт и подключаемся к нему
    let listener = std::net::TcpListener::bind("127.0.0.1:0").ok();
    let lport = listener.as_ref().and_then(|l| l.local_addr().ok()).map(|a| a.port()).unwrap_or(0);
    let _conn = std::net::TcpStream::connect(("127.0.0.1", lport)).ok();
    // DNS: обычный запрос имени через системный резолвер
    let _ = std::net::ToSocketAddrs::to_socket_addrs(&("example.com", 443));
    let (mut exec_ok, mut conn_ok, mut dns_ok) = (false, false, false);
    let end = Instant::now() + Duration::from_secs(4);
    while Instant::now() < end && !(exec_ok && conn_ok && dns_ok) {
        let Ok(ev) = rx.recv_timeout(Duration::from_millis(200)) else { continue };
        match ev {
            RawEvent::Exec { pid, filename, .. } => exec_ok |= Some(pid) == child_pid || filename.ends_with(marker),
            RawEvent::Conn { kind, lport: lp, .. } => conn_ok |= kind == "listen" && lp == lport,
            RawEvent::Dns { .. } => dns_ok = true,
        }
    }
    let line = |ok: bool, name: &str, hint: &str| {
        println!("  {} {name}{}", if ok { "OK  " } else { "FAIL" }, if ok { String::new() } else { format!(" — {hint}") });
    };
    line(exec_ok, "запуск программы виден", "нет событий о запуске");
    line(conn_ok, "слушающий порт виден", "нет событий о соединениях");
    line(dns_ok, "ответ DNS виден", "нет ответов DNS (нужен root; или ответ пришёл из кэша)");
    match local_api("/api/summary", None) {
        Ok(s) => {
            println!("Работающая служба ({}):", s["source"].as_str().unwrap_or("?"));
            for (name, st) in s["bpf_groups"].as_object().into_iter().flatten() {
                println!("  {} {name}{}", if st["ok"] == true { "OK  " } else { "FAIL" },
                    st["error"].as_str().map(|e| format!(": {e}")).unwrap_or_default());
            }
        }
        Err(e) => println!("Работающая служба: {e}"),
    }
    if exec_ok && conn_ok { 0 } else { 1 }
}

/// `update [--check]`: проверить и поставить обновление через работающую службу.
pub fn update(args: &[String]) -> i32 {
    let check = args.iter().any(|a| a == "--check");
    match local_api("/api/update_check", Some(serde_json::json!({"install": !check}))) {
        Ok(v) if v["ok"] == true => {
            println!("✓ {}", v["message"].as_str().unwrap_or(""));
            0
        }
        Ok(v) => {
            eprintln!("✗ {}", v["error"].as_str().unwrap_or("ошибка"));
            1
        }
        Err(e) => {
            eprintln!("✗ {e}");
            1
        }
    }
}
