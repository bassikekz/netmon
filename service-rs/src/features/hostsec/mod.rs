//! Защита компьютера изнутри: кто читает секреты (fanotify), приманки, закрепление в
//! автозапуске, ядро и права, самозащита netmon, обратная оболочка и LD_PRELOAD,
//! микрофон и запись экрана (PipeWire).
//!
//! Перенос netmonlib/{filemon,honey,persist,kernel,guard,revshell,pwwatch}.py.
//!
//! Переменная окружения NETMON_ROOT (только для проверки): все системные пути закрепления
//! берутся внутри этой папки, домашние папки — $NETMON_ROOT/home/*, приманки создаются там же
//! и без прав root. В обычной работе её нет.
use crate::l10n::tl;

mod filemon;
mod guard;
mod honey;
mod kernel;
pub mod netconf;
mod persist;
#[cfg(target_os = "linux")]
mod pwwatch;
#[cfg(target_os = "linux")]
mod revshell;
mod util;
#[cfg(windows)]
mod winreg;

use super::{ApiResult, ConnCtx, Feature, Qs};
use crate::engine::Engine;
use crate::explain::short;
use crate::store::{now, p, Row};
use crate::sys::SourceStatus;
use serde_json::{json, Map, Value};
use std::sync::{Arc, OnceLock};

#[allow(unused_imports)]
pub use honey::find_in as honey_find_in;

pub struct HostSec {
    files: OnceLock<Arc<filemon::FileMon>>,
    persist: OnceLock<Arc<persist::Persist>>,
    kernel: OnceLock<Arc<kernel::Kernel>>,
    guard: OnceLock<Arc<guard::Guard>>,
    honey: Arc<honey::Honey>,
    #[cfg(target_os = "linux")]
    rev: OnceLock<Arc<revshell::RevShell>>,
    #[cfg(target_os = "linux")]
    pw: OnceLock<Arc<pwwatch::PwWatch>>,
}

impl HostSec {
    pub fn new() -> Self {
        HostSec {
            files: OnceLock::new(),
            persist: OnceLock::new(),
            kernel: OnceLock::new(),
            guard: OnceLock::new(),
            honey: Arc::new(honey::Honey::default()),
            #[cfg(target_os = "linux")]
            rev: OnceLock::new(),
            #[cfg(target_os = "linux")]
            pw: OnceLock::new(),
        }
    }

    fn pw_status(&self) -> Value {
        #[cfg(target_os = "linux")]
        if let Some(pw) = self.pw.get() {
            return pw.status();
        }
        json!({"error": tl("в Windows пока нет"), "running": false, "active": []})
    }

    fn pw_error(&self) -> Value {
        self.pw_status()["error"].clone()
    }

    fn files_status(&self, e: &Engine) -> Value {
        let st = self.files.get().map(|f| f.status()).unwrap_or(json!({}));
        json!({"status": st, "honey": self.honey.status(e), "honey_on": e.get_setting("honey") != false,
            "pipewire": self.pw_status()})
    }

    fn api_files(&self, e: &Engine, qs: &Qs) -> Value {
        let mut w = Vec::new();
        let mut a = Vec::new();
        if qs.get("bad").is_some_and(|v| v == "1") {
            w.push("allowed=0");
        }
        if let Some(c) = qs.get("cat").filter(|c| !c.is_empty()) {
            w.push("category=?");
            a.push(p(c.as_str()));
        }
        let sql = format!("SELECT * FROM file_access{} ORDER BY id DESC LIMIT 300",
            if w.is_empty() { String::new() } else { format!(" WHERE {}", w.join(" AND ")) });
        let mut rows = e.store.q(&sql, &a);
        for r in &mut rows {
            let nm = short(r["exe"].as_str().unwrap_or(""));
            let cat = filemon::cat_name(r["category"].as_str().unwrap_or(""));
            r.insert("name".into(), json!(nm));
            r.insert("cat_name".into(), json!(tl(cat)));
        }
        let mut out = self.files_status(e);
        out["rows"] = json!(rows);
        out
    }

    fn api_persist(&self, e: &Engine) -> Value {
        let (counts, last) = self.persist.get().map(|p| p.live()).unwrap_or_default();
        let mut changes = e.store.q("SELECT * FROM persist_changes ORDER BY id DESC LIMIT 200", &[]);
        // категория в базе — русский ключ, переводится при выдаче
        for r in &mut changes {
            let c = tl(r.get("category").and_then(|v| v.as_str()).unwrap_or("")).to_string();
            r.insert("category".into(), json!(c));
        }
        let cats: Vec<Value> = persist::categories()
            .iter()
            .map(|c| {
                let files: Vec<Value> = e.store.q("SELECT path FROM persist WHERE category=? ORDER BY path", &[p(c.name)])
                    .into_iter().map(|r| r["path"].clone()).collect();
                json!({"name": tl(c.name), "level": c.level, "desc": tl(c.desc),
                    "count": counts.get(c.name).copied().unwrap_or(0), "files": files})
            })
            .collect();
        json!({"categories": cats, "changes": changes, "last_scan": last})
    }

    fn api_kernel(&self, e: &Engine) -> Value {
        let mut rows = e.store.q("SELECT * FROM kernel_events ORDER BY id DESC LIMIT 300", &[]);
        for r in &mut rows {
            let x = r["exe"].as_str().filter(|s| !s.is_empty()).or(r["comm"].as_str()).unwrap_or("?").to_string();
            r.insert("name".into(), json!(short(&x)));
        }
        json!(rows)
    }
}

impl Feature for HostSec {
    fn name(&self) -> &'static str {
        "hostsec"
    }

    fn start(&self, e: Arc<Engine>) -> Vec<SourceStatus> {
        let mut out = Vec::new();
        let base = e.st.lock().unwrap().profile.path.clone();
        let stem = base.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or("profile".into());

        // самозащита — первой: смотрит, как завершилась прошлая работа
        let g = Arc::new(guard::Guard::new());
        out.push(g.start(&e));
        let _ = self.guard.set(g);

        let fm = Arc::new(filemon::FileMon::new(base.with_file_name(format!("{stem}_files.yaml"))));
        out.push(fm.start(&e));
        let _ = self.files.set(fm.clone());

        if e.get_setting("honey") != false {
            let (h, e2, fm2) = (self.honey.clone(), e.clone(), fm.clone());
            std::thread::Builder::new().name("honey".into()).spawn(move || h.ensure(&e2, &fm2)).ok();
        }

        let ps = Arc::new(persist::Persist::new(&e));
        out.push(ps.start(&e));
        let _ = self.persist.set(ps);

        let k = Arc::new(kernel::Kernel::new(base.with_file_name(format!("{stem}_kernel.yaml"))));
        out.push(k.start(&e));
        let _ = self.kernel.set(k);

        #[cfg(target_os = "linux")]
        {
            let r = Arc::new(revshell::RevShell::new());
            out.push(r.start(&e));
            let _ = self.rev.set(r);
            let pw = Arc::new(pwwatch::PwWatch::new());
            out.push(pw.start(&e, fm.clone()));
            let _ = self.pw.set(pw);
        }
        #[cfg(windows)]
        {
            out.push(SourceStatus { name: "revshell", ok: false,
                error: Some(tl("обратная оболочка и подгрузка библиотек: в Windows пока нет").into()) });
            out.push(SourceStatus { name: "pipewire", ok: false,
                error: Some(tl("микрофон и запись экрана: в Windows пока нет").into()) });
        }
        out
    }

    fn get(&self, e: &Arc<Engine>, path: &str, qs: &Qs) -> Option<ApiResult> {
        if qs.get("host").is_some_and(|h| !h.is_empty() && h != "local") {
            return None;
        }
        Some(Ok(match path {
            "/api/files" => self.api_files(e, qs),
            "/api/persist" => self.api_persist(e),
            "/api/kernel" => self.api_kernel(e),
            _ => return None,
        }))
    }

    fn resolve(&self, _e: &Arc<Engine>, act: &Value, alert: &Row) -> Option<Result<String, String>> {
        let t = act["type"].as_str().unwrap_or("");
        let exe = alert["exe"].as_str().unwrap_or("");
        if t == "file_allow" {
            let fm = self.files.get()?;
            fm.allow(act["category"].as_str().unwrap_or(""), exe);
            return Some(Ok("allowed".into()));
        }
        if t.starts_with("kernel_") {
            let k = self.kernel.get()?;
            return Some(k.allow(act, exe).map(|_| "allowed".to_string()));
        }
        None
    }

    fn summary(&self, e: &Engine, out: &mut Map<String, Value>) {
        let (active, error) = self.files.get().map(|f| f.active_error()).unwrap_or((false, Some(tl("не запущен").into())));
        out.insert("files_active".into(), json!(active));
        out.insert("files_error".into(), json!(error));
        out.insert("files_bad_24h".into(),
            json!(e.store.n("SELECT COUNT(*) FROM file_access WHERE allowed=0 AND ts > ?", &[p(now() - 86400.0)]) as i64));
        out.insert("guard".into(), self.guard.get().map(|g| g.status(e)).unwrap_or(json!({})));
        out.insert("pw_error".into(), self.pw_error());
        let n: usize = self.persist.get().map(|p| p.live().0.values().sum()).unwrap_or(0);
        out.insert("persist_files".into(), json!(n));
    }

    #[allow(unused_variables)]
    fn on_conn(&self, e: &Arc<Engine>, c: &ConnCtx) {
        #[cfg(target_os = "linux")]
        if c.kind == "out" && !c.local {
            if let Some(r) = self.rev.get() {
                r.on_connect(c.info.pid, &c.info.comm);
            }
        }
    }

    fn on_exec(&self, e: &Arc<Engine>, row: &Row) {
        let pid = row["pid"].as_u64().unwrap_or(0) as u32;
        if pid == 0 {
            return;
        }
        #[cfg(target_os = "linux")]
        if let Some(r) = self.rev.get() {
            let comm = crate::sys::basename(row["real"].as_str().or(row["path"].as_str()).unwrap_or("")).to_string();
            r.on_exec(pid, &comm);
        }
        if let Some(k) = self.kernel.get() {
            k.on_exec(e, pid);
        }
    }

    fn on_settings(&self, e: &Arc<Engine>, kw: &Map<String, Value>) {
        let Some(on) = kw.get("honey") else { return };
        let on = on.as_bool().unwrap_or(on.as_i64().unwrap_or(0) != 0);
        let (h, e2) = (self.honey.clone(), e.clone());
        let fm = self.files.get().cloned();
        std::thread::Builder::new().name("honey".into()).spawn(move || {
            if on {
                if let Some(fm) = fm {
                    h.ensure(&e2, &fm);
                }
            } else {
                let n = h.remove_all(&e2, fm.as_deref());
                println!("netmon: убрано приманок: {n}");
            }
        }).ok();
    }

    fn tick(&self, e: &Arc<Engine>) {
        if let Some(f) = self.files.get() {
            f.tick(e);
        }
        if let Some(k) = self.kernel.get() {
            k.tick();
        }
        if let Some(g) = self.guard.get() {
            g.tick(e);
        }
    }
}
