//! Устройства и система: USB (BadUSB, защита usb_guard), входы и права (SSH, sudo, su,
//! pkexec, пользователи и группы), локальная сеть (подмена шлюза, DHCP, устройства,
//! сканирование портов), расширения браузеров и проверка настроек безопасности.
//!
//! Эндпоинты: GET /api/devices, GET /api/audit, POST /api/audit_run; действия тревог
//! usb_allow / usb_block; поля сводки usb_new, audit_counts.

mod audit;
mod auth;
mod ext;
mod lan;
#[cfg(target_os = "linux")]
pub mod risk;
mod usb;

use super::{ApiResult, Feature, Qs};
use crate::engine::Engine;
use crate::store::Row;
use crate::sys::SourceStatus;
use serde_json::{json, Map, Value};
use std::path::PathBuf;
use std::sync::Arc;

pub struct Devices {
    usb: Arc<usb::Usb>,
    auth: Arc<auth::Auth>,
    lan: Arc<lan::Lan>,
    ext: Arc<ext::Ext>,
    audit: Arc<audit::Audit>,
}

impl Devices {
    pub fn new() -> Self {
        Devices {
            usb: Arc::new(usb::Usb::default()),
            auth: Arc::new(auth::Auth::default()),
            lan: Arc::new(lan::Lan::default()),
            ext: Arc::new(ext::Ext::default()),
            audit: Arc::new(audit::Audit::default()),
        }
    }

    fn devices(&self, e: &Arc<Engine>) -> Value {
        let vt_on = e.get_setting("vt_key").as_str().is_some_and(|s| !s.is_empty());
        json!({
            "usb": self.usb.status(e),
            "usb_log": e.store.q("SELECT * FROM usb_events ORDER BY id DESC LIMIT 60", &[]),
            "auth": e.store.q("SELECT * FROM auth_events ORDER BY id DESC LIMIT 300", &[]),
            "lan": self.lan.status(e),
            "ext": self.ext.status(e),
            "auth_status": self.auth.status(),
            // VirusTotal — другой модуль; здесь только для совместимости формы ответа
            "vt": {"enabled": vt_on, "error": null, "queue": 0, "today": 0},
            "root": crate::sys::is_root(),
        })
    }
}

impl Feature for Devices {
    fn name(&self) -> &'static str {
        "devices"
    }

    fn start(&self, e: Arc<Engine>) -> Vec<SourceStatus> {
        let mut v = vec![self.usb.clone().start(e.clone())];
        v.push(self.auth.clone().start(e.clone()));
        v.extend(self.lan.clone().start(e.clone()));
        v.push(self.ext.clone().start(e.clone()));
        v.push(self.audit.clone().start(e));
        v
    }

    fn get(&self, e: &Arc<Engine>, path: &str, qs: &Qs) -> Option<ApiResult> {
        if qs.get("host").is_some_and(|h| !h.is_empty() && h != "local") {
            return None; // другие компьютеры — не здесь
        }
        match path {
            "/api/devices" => Some(Ok(self.devices(e))),
            "/api/audit" => Some(Ok(self.audit.status())),
            _ => None,
        }
    }

    fn post(&self, e: &Arc<Engine>, path: &str, _data: &Value, qs: &Qs) -> Option<ApiResult> {
        if qs.get("host").is_some_and(|h| !h.is_empty()) {
            return None;
        }
        match path {
            "/api/audit_run" => {
                self.audit.clone().run_async(e.clone());
                Some(Ok(json!({"ok": true})))
            }
            _ => None,
        }
    }

    fn resolve(&self, e: &Arc<Engine>, act: &Value, _alert: &Row) -> Option<Result<String, String>> {
        match act["type"].as_str()? {
            "usb_allow" => Some(self.usb.allow(e, act).map(|_| "allowed".to_string())),
            "usb_block" => Some(self.usb.block(act).map(|_| "blocked".to_string())),
            _ => None,
        }
    }

    fn amend_get(&self, _e: &Arc<Engine>, path: &str, qs: &Qs, out: &mut Value) {
        if path != "/api/program" || qs.get("host").is_some_and(|h| !h.is_empty() && h != "local") || !out.is_object() {
            return;
        }
        let exe = out["exe"].as_str().unwrap_or("").to_string();
        #[cfg(target_os = "linux")]
        {
            out["risks"] = Value::from(risk::program_risks(&exe));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = exe;
    }

    fn summary(&self, e: &Engine, out: &mut Map<String, Value>) {
        out.insert("audit_counts".into(), self.audit.status()["counts"].clone());
        out.insert("usb_new".into(), json!(self.usb.new_count(e)));
    }
}

// ------------------------------------------------------------------ общее

/// Записать событие в таблицу (auth_events, usb_events).
pub(crate) fn add_row(e: &Engine, table: &str, v: Value) -> i64 {
    let row = v.as_object().cloned().unwrap_or_default();
    e.store.insert(table, &row)
}

/// Прочитать файл как текст (пустая строка — нет файла / нет прав).
pub(crate) fn read(path: impl AsRef<std::path::Path>) -> Option<String> {
    std::fs::read(path).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Содержимое каталога (полные пути), по алфавиту.
pub(crate) fn ls(dir: impl AsRef<std::path::Path>) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir).map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    v.sort();
    v
}

pub(crate) fn fname(p: &std::path::Path) -> String {
    p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Обычный пользователь компьютера.
#[derive(Clone, Debug)]
pub(crate) struct HumanUser {
    pub name: String,
    pub home: PathBuf,
    /// Есть оболочка входа (не nologin/false).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub shell_ok: bool,
    #[allow(dead_code)]
    pub uid: u32,
    #[allow(dead_code)]
    pub gid: u32,
}

/// Пользователи с uid 1000..65000. NETMON_TEST_HOME=каталог — вместо них один «пользователь»
/// с этим домашним каталогом (для проверок без чтения настоящей домашней папки).
pub(crate) fn human_users() -> Vec<HumanUser> {
    if let Some(h) = std::env::var_os("NETMON_TEST_HOME") {
        return vec![HumanUser { name: "test".into(), home: h.into(), shell_ok: true, uid: u32::MAX, gid: u32::MAX }];
    }
    users_os()
}

#[cfg(unix)]
fn users_os() -> Vec<HumanUser> {
    read("/etc/passwd").unwrap_or_default().lines().filter_map(parse_passwd).collect()
}

#[cfg(unix)]
fn parse_passwd(l: &str) -> Option<HumanUser> {
    let f: Vec<&str> = l.split(':').collect();
    if f.len() < 7 {
        return None;
    }
    let uid: u32 = f[2].parse().ok()?;
    if !(1000..65000).contains(&uid) {
        return None;
    }
    Some(HumanUser {
        name: f[0].into(),
        home: f[5].into(),
        shell_ok: !(f[6].ends_with("nologin") || f[6].ends_with("false")),
        uid,
        gid: f[3].parse().unwrap_or(uid),
    })
}

/// Windows: каталоги профилей в C:\Users.
#[cfg(windows)]
fn users_os() -> Vec<HumanUser> {
    let root = std::env::var_os("SystemDrive").map(|d| PathBuf::from(format!("{}\\Users", d.to_string_lossy())))
        .unwrap_or_else(|| PathBuf::from("C:\\Users"));
    ls(root)
        .into_iter()
        .filter(|p| p.is_dir())
        .filter(|p| !["Public", "Default", "Default User", "All Users", "defaultuser0"].contains(&fname(p).as_str()))
        .map(|p| HumanUser { name: fname(&p), home: p, shell_ok: true, uid: 0, gid: 0 })
        .collect()
}

/// Состояние (state.json): прочитать ключ.
pub(crate) fn state_get(e: &Engine, k: &str) -> Value {
    e.st.lock().unwrap().state.get(k).cloned().unwrap_or(Value::Null)
}

/// Состояние: изменить ключ и сохранить state.json.
pub(crate) fn state_update<R>(e: &Engine, k: &str, f: impl FnOnce(&mut Value) -> R) -> R {
    let mut st = e.st.lock().unwrap();
    let v = st.state.entry(k.to_string()).or_insert_with(|| json!({}));
    if !v.is_object() {
        *v = json!({});
    }
    let r = f(v);
    e.save_state(&st);
    r
}

/// Внешняя программа (только встроенные в ОС) с ограничением времени.
/// Возвращает (код, stdout, stderr); -1 — не запустилась или не уложилась.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn run_cmd(cmd: &mut std::process::Command, timeout: std::time::Duration) -> (i32, String, String) {
    use std::io::Read;
    use std::process::Stdio;
    let mut child = match cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
        Ok(c) => c,
        Err(e) => return (-1, String::new(), e.to_string()),
    };
    let mut so = child.stdout.take();
    let mut se = child.stderr.take();
    let t1 = std::thread::spawn(move || {
        let mut s = Vec::new();
        if let Some(o) = so.as_mut() {
            let _ = o.read_to_end(&mut s);
        }
        s
    });
    let t2 = std::thread::spawn(move || {
        let mut s = Vec::new();
        if let Some(o) = se.as_mut() {
            let _ = o.read_to_end(&mut s);
        }
        s
    });
    let start = std::time::Instant::now();
    let code = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code().unwrap_or(-1),
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                break -1;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
            Err(_) => break -1,
        }
    };
    let out = String::from_utf8_lossy(&t1.join().unwrap_or_default()).into_owned();
    let err = String::from_utf8_lossy(&t2.join().unwrap_or_default()).into_owned();
    (code, out, err)
}

#[cfg(test)]
mod tests {
    #[allow(unused_imports)]
    use super::*;

    #[cfg(unix)]
    #[test]
    fn passwd_parse() {
        let u = parse_passwd("ivan:x:1000:1000:Ivan,,,:/home/ivan:/bin/bash").unwrap();
        assert_eq!(u.name, "ivan");
        assert!(u.shell_ok);
        assert!(parse_passwd("daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin").is_none());
        let s = parse_passwd("svc:x:1001:1001::/home/svc:/usr/sbin/nologin").unwrap();
        assert!(!s.shell_ok);
    }

    #[test]
    fn run_cmd_timeout() {
        #[cfg(unix)]
        {
            let (c, o, _) = run_cmd(std::process::Command::new("/bin/echo").arg("hi"), std::time::Duration::from_secs(5));
            assert_eq!(c, 0);
            assert_eq!(o.trim(), "hi");
            let (c, _, _) = run_cmd(std::process::Command::new("/bin/sleep").arg("5"), std::time::Duration::from_millis(200));
            assert_eq!(c, -1);
        }
    }
}
