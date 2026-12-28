//! Самозащита: вредоносная программа с root первым делом выключит мониторинг.
//!
//!   - перерыв в работе: при запуске видно, что netmon не останавливали штатно (убит / выключено питание);
//!   - изменение файла программы netmon-svc и файла службы;
//!   - «пульс» на внешний сервис (healthchecks.io и т.п.): если пульс пропал, сервис сам
//!     сообщит вам — даже если компьютер выключен или netmon убит через kill -9;
//!   - штатная остановка (SIGTERM/SIGINT, Linux): отметка в state.json и /fail на пульс
//!     (кроме выключения компьютера).
//!
//! Не перенесено: проверка проб bpftrace (их больше нет), восстановление таблицы nftables
//! (это делает модуль блокировки), сообщение на телефон при остановке (модуль уведомлений).
//! Windows: служба останавливается через schtasks /End без сигнала — штатную остановку не
//! отличить от убийства, поэтому тревога «Мониторинг был прерван» в Windows не поднимается.
use crate::l10n::tl;

use super::util;
use crate::engine::Engine;
use crate::store::now;
use crate::sys::SourceStatus;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

const UA: &str = "netmon (local network monitor)";

#[derive(Default)]
struct G {
    /// файл -> (размер, mtime, sha)
    hashes: BTreeMap<String, Option<(u64, f64, String)>>,
    last_ping: f64,
    ping_error: Option<String>,
    pinging: bool,
    events: Vec<Value>,
    n: u64,
}

#[derive(Default)]
pub struct Guard {
    g: Mutex<G>,
}

fn boot_time() -> f64 {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/stat").ok()
            .and_then(|s| s.lines().find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok()))
            .unwrap_or(0.0)
    }
    #[cfg(windows)]
    {
        let ms = unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() };
        now() - ms as f64 / 1000.0
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        0.0
    }
}

fn code_files() -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(p) = std::env::current_exe() {
        v.push(p.to_string_lossy().trim_end_matches(" (deleted)").to_string());
    }
    #[cfg(target_os = "linux")]
    {
        let unit = util::sys_path("/etc/systemd/system/netmon.service");
        if std::path::Path::new(&unit).exists() {
            v.push(unit);
        }
    }
    v
}

/// Отпечаток файла; хеш пересчитывается, только если изменились размер или время.
fn file_sig(path: &str, old: Option<&(u64, f64, String)>) -> Option<(u64, f64, String)> {
    let m = std::fs::metadata(path).ok()?;
    let mt = m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    if let Some(o) = old {
        if o.0 == m.len() && o.1 == mt {
            return Some(o.clone());
        }
    }
    Some((m.len(), mt, util::sha_file(path)?))
}

/// Что делать при запуске по прошлому состоянию: None — всё хорошо.
pub fn startup_verdict(prev_alive: Option<f64>, clean: bool, boot: f64, t: f64, windows: bool) -> Option<&'static str> {
    let prev = prev_alive?;
    if clean {
        return None;
    }
    if prev < boot {
        Some("crash")
    } else if t - prev > 90.0 && !windows {
        Some("killed")
    } else {
        None
    }
}

/// Местное время (часовой пояс знает SQLite).
fn local_time(e: &Engine, t: f64) -> String {
    e.store.q("SELECT datetime(?, 'unixepoch', 'localtime') d", &[crate::store::p(t)]).first()
        .and_then(|r| r["d"].as_str().map(String::from)).unwrap_or_else(|| format!("{t:.0}"))
}

impl Guard {
    pub fn new() -> Self {
        Guard::default()
    }

    fn alert(&self, e: &Engine, sev: &str, key: &str, title: &str, detail: &str, reasons: Vec<(&'static str, String)>) {
        {
            let mut g = self.g.lock().unwrap();
            g.events.push(json!({"ts": now(), "title": title, "detail": detail}));
            let n = g.events.len();
            if n > 50 {
                g.events.drain(..n - 50);
            }
        }
        e.raise(sev, "guard", "netmon", key, title, detail, reasons, vec![], None, None);
    }

    pub fn start(self: &Arc<Self>, e: &Arc<Engine>) -> SourceStatus {
        let t = now();
        let (prev, clean) = {
            let st = e.st.lock().unwrap();
            (st.state.get("alive").and_then(|v| v.as_f64()), st.state.get("clean_stop").and_then(|v| v.as_bool()).unwrap_or(true))
        };
        match startup_verdict(prev, clean, boot_time(), t, cfg!(windows)) {
            Some("crash") => self.alert(e, "warning", "guard:crash", tl("Компьютер выключился аварийно"),
                &tr!("последний признак жизни netmon: {}", local_time(e, prev.unwrap_or(0.0))),
                vec![("warning", tl("Компьютер был выключен без штатного завершения (питание, зависание, kill -9 перед \
                    перезагрузкой).").into()),
                    ("info", tl("Если вы не выключали его кнопкой и не было сбоя — проверьте «Сводку» за то время.").into())]),
            Some(_) => {
                let gap = t - prev.unwrap_or(t);
                self.alert(e, "critical", "guard:killed", tl("Мониторинг был прерван"),
                    &tr!("netmon не работал {} мин с {}", (gap / 60.0) as i64, local_time(e, prev.unwrap_or(0.0))),
                    vec![("critical", tl("netmon был завершён не штатно, пока компьютер работал (kill -9 или сбой). Так \
                        делают вредоносные программы, чтобы их не заметили.").into()),
                        ("info", tl("Если вы сами перезапускали или обновляли netmon — это вы.").into())]);
            }
            None => {}
        }
        {
            let mut st = e.st.lock().unwrap();
            st.state.insert("clean_stop".into(), json!(false));
            st.state.insert("alive".into(), json!(t));
            st.state.insert("started".into(), json!(t));
            e.save_state(&st);
        }
        {
            let mut g = self.g.lock().unwrap();
            for f in code_files() {
                let s = file_sig(&f, None);
                g.hashes.insert(f, s);
            }
        }
        #[cfg(target_os = "linux")]
        let err = sig::install(self.clone(), e.clone()).err();
        #[cfg(not(target_os = "linux"))]
        let err: Option<String> = None;
        SourceStatus { name: "guard", ok: true, error: err.map(|x| tr!("самозащита: {}", x)) }
    }

    /// Раз в 30 с: признак жизни, файлы, пульс.
    pub fn tick(self: &Arc<Self>, e: &Arc<Engine>) {
        let n = {
            let mut g = self.g.lock().unwrap();
            g.n += 1;
            g.n
        };
        {
            let mut st = e.st.lock().unwrap();
            st.state.insert("alive".into(), json!(now()));
            if n % 2 == 0 {
                e.save_state(&st);
            }
        }
        self.check_files(e);
        self.ping(e);
    }

    fn check_files(&self, e: &Engine) {
        for f in code_files() {
            let (old, new) = {
                let mut g = self.g.lock().unwrap();
                let Some(old) = g.hashes.get(&f).cloned() else {
                    let s = file_sig(&f, None);
                    g.hashes.insert(f, s);
                    continue;
                };
                let new = file_sig(&f, old.as_ref());
                g.hashes.insert(f.clone(), new.clone());
                (old, new)
            };
            let (oh, nh) = (old.map(|o| o.2), new.map(|n| n.2));
            if oh != nh {
                self.alert(e, "critical", &format!("guard:file:{f}:{}", nh.as_deref().unwrap_or("None")),
                    tl("Изменены файлы netmon"), &format!("{f} {}", if nh.is_none() { tl("удалён") } else { tl("изменён") }),
                    vec![("critical", tr!("Файл {} изменился, пока netmon работал. Так отключают или подменяют \
                        мониторинг.", f)),
                        ("info", tl("Если вы обновляли netmon — перезапустите службу, тревога больше не повторится.").into())]);
            }
        }
    }

    fn ping(self: &Arc<Self>, e: &Engine) {
        let url = e.get_setting("heartbeat_url").as_str().unwrap_or("").to_string();
        {
            let mut g = self.g.lock().unwrap();
            if url.is_empty() || g.pinging || now() - g.last_ping < 300.0 {
                return;
            }
            g.last_ping = now();
            g.pinging = true;
        }
        let me = self.clone();
        std::thread::Builder::new().name("heartbeat".into()).spawn(move || {
            let r = http_get(&url, 10);
            let mut g = me.g.lock().unwrap();
            g.ping_error = r.err().map(|x| util::cut(&x, 200));
            g.pinging = false;
        }).ok();
    }

    /// Штатная остановка: отметить и, если это не выключение компьютера, сообщить на пульс.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn on_stop(&self, e: &Engine) {
        {
            let mut st = e.st.lock().unwrap();
            st.state.insert("clean_stop".into(), json!(true));
            st.state.insert("alive".into(), json!(now()));
            e.save_state(&st);
        }
        if shutting_down() {
            return;
        }
        let url = e.get_setting("heartbeat_url").as_str().unwrap_or("").to_string();
        // healthchecks.io: /fail сразу сообщает о проблеме
        if url.contains("hc-ping") {
            let _ = http_get(&format!("{}/fail", url.trim_end_matches('/')), 5);
        }
    }

    pub fn status(&self, e: &Engine) -> Value {
        let g = self.g.lock().unwrap();
        let (hb, started) = {
            let st = e.st.lock().unwrap();
            (Engine::setting(&st, "heartbeat_url").as_str().is_some_and(|s| !s.is_empty()),
                st.state.get("started").cloned().unwrap_or(Value::Null))
        };
        let k = g.events.len().saturating_sub(10);
        json!({"heartbeat": hb, "last_ping": if g.last_ping > 0.0 { json!(g.last_ping) } else { Value::Null },
            "ping_error": g.ping_error, "files": g.hashes.len(), "events": &g.events[k..], "started": started})
    }
}

pub fn http_get(url: &str, timeout: u64) -> Result<(), String> {
    let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(timeout)).user_agent(UA).build();
    let r = agent.get(url).call().map_err(|e| e.to_string())?;
    let mut buf = [0u8; 100];
    use std::io::Read;
    let _ = r.into_reader().read(&mut buf);
    Ok(())
}

fn shutting_down() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("systemctl").arg("is-system-running").output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "stopping").unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
mod sig {
    //! SIGTERM/SIGINT: обработчик только пишет байт в канал; поток отмечает штатную остановку
    //! и завершает программу (код 0), как и раньше завершал сигнал.
    use super::*;
    use std::sync::atomic::{AtomicI32, Ordering};

    static PIPE_W: AtomicI32 = AtomicI32::new(-1);

    extern "C" fn on_signal(_: libc::c_int) {
        let fd = PIPE_W.load(Ordering::Relaxed);
        if fd >= 0 {
            let b = 1u8;
            unsafe { libc::write(fd, &b as *const u8 as *const libc::c_void, 1) };
        }
    }

    pub fn install(g: Arc<Guard>, e: Arc<Engine>) -> Result<(), String> {
        let mut fds = [0i32; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        PIPE_W.store(fds[1], Ordering::Relaxed);
        let r = fds[0];
        std::thread::Builder::new().name("guard-stop".into()).spawn(move || {
            let mut b = [0u8; 1];
            loop {
                let n = unsafe { libc::read(r, b.as_mut_ptr() as *mut libc::c_void, 1) };
                if n == 1 {
                    break;
                }
                if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return;
            }
            println!("netmon: остановка по сигналу");
            g.on_stop(&e);
            std::process::exit(0);
        }).map_err(|x| x.to_string())?;
        for s in [libc::SIGTERM, libc::SIGINT] {
            unsafe {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = on_signal as *const () as usize;
                sa.sa_flags = libc::SA_RESTART;
                libc::sigemptyset(&mut sa.sa_mask);
                if libc::sigaction(s, &sa, std::ptr::null_mut()) != 0 {
                    return Err(std::io::Error::last_os_error().to_string());
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts() {
        assert_eq!(startup_verdict(None, false, 100.0, 1000.0, false), None);
        assert_eq!(startup_verdict(Some(900.0), true, 100.0, 1000.0, false), None);
        assert_eq!(startup_verdict(Some(50.0), false, 100.0, 1000.0, false), Some("crash"));
        assert_eq!(startup_verdict(Some(800.0), false, 100.0, 1000.0, false), Some("killed"));
        assert_eq!(startup_verdict(Some(800.0), false, 100.0, 1000.0, true), None);
        assert_eq!(startup_verdict(Some(950.0), false, 100.0, 1000.0, false), None);
    }

    #[test]
    fn heartbeat_to_local_stub() {
        let srv = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let port = srv.server_addr().to_ip().unwrap().port();
        let h = std::thread::spawn(move || {
            let rq = srv.recv().unwrap();
            let ua = rq.headers().iter().find(|h| h.field.equiv("User-Agent")).map(|h| h.value.to_string());
            let url = rq.url().to_string();
            rq.respond(tiny_http::Response::from_string("OK")).unwrap();
            (url, ua)
        });
        http_get(&format!("http://127.0.0.1:{port}/ping/abc"), 5).unwrap();
        let (url, ua) = h.join().unwrap();
        assert_eq!(url, "/ping/abc");
        assert_eq!(ua.as_deref(), Some(UA));
        assert!(http_get("http://127.0.0.1:1/x", 2).is_err());
    }

    #[test]
    fn signature_cache() {
        let f = std::env::temp_dir().join(format!("hostsec-g-{}", std::process::id()));
        std::fs::write(&f, b"one").unwrap();
        let p = f.to_str().unwrap();
        let a = file_sig(p, None).unwrap();
        assert_eq!(a.2, util::sha_hex(b"one"));
        std::fs::write(&f, b"two!").unwrap();
        let b = file_sig(p, Some(&a)).unwrap();
        assert_ne!(a.2, b.2);
        std::fs::remove_file(&f).unwrap();
        assert!(file_sig(p, Some(&b)).is_none());
    }
}
