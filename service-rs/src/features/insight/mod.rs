//! «Разбор и содержимое»: ИИ-разбор (отчёт → Claude → ответ, задания), содержимое отправляемых
//! данных (разбор HTTP, поиск секретов, скрытие паролей; источник — незашифрованный TCP через
//! AF_PACKET) и лента вокруг тревоги. Перенос netmonlib/ai.py, ai_worker.py, payload.py и
//! Api.timeline/payloads из web.py.
use crate::l10n::tl;

mod ai;
mod capture;
mod claude;
mod payload;
mod timeline;

use super::{ApiResult, ConnCtx, Feature, Qs};
use crate::engine::Engine;
use crate::explain::{dest_info, is_loopback, short, Flag};
use crate::store::{now, p, Row};
use crate::sys::{ProcInfo, SourceStatus};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const MAX_PAYLOADS: i64 = 50_000;
const PAYLOAD_NOTE: &str = "Видно содержимое только того, что идёт по TCP без шифрования (HTTP на 80/8080 и т.п.). \
    Содержимое HTTPS/TLS служба на Rust не видит: для этого нужны пробы eBPF на SSL_write (до шифрования), \
    а их без компилятора eBPF не собрать.";

#[derive(Default)]
pub struct Insight {
    /// адрес -> (имя из DNS, когда)
    dns: Mutex<HashMap<String, (String, f64)>>,
    /// (адрес, порт) -> (pid, когда): запасной способ узнать программу отправки
    conns: Mutex<HashMap<(String, u16), (u32, f64)>>,
    /// соединения HTTP/2 без шифрования (h2c)
    h2: Mutex<HashSet<(IpAddr, u16, IpAddr, u16)>>,
    capture: AtomicBool,
}

fn qbool(qs: &Qs, k: &str) -> bool {
    qs.get(k).is_some_and(|v| v == "1")
}

fn qint(qs: &Qs, k: &str, d: i64) -> Result<i64, (u16, String)> {
    match qs.get(k).filter(|v| !v.is_empty()) {
        None => Ok(d),
        Some(v) => v.parse().map_err(|_| (400, tr!("{}: нужно число", k))),
    }
}

impl Insight {
    fn payloads(&self, e: &Engine, exe: Option<&str>, flagged: bool, q: &str, limit: i64) -> Value {
        let (mut w, mut a): (Vec<&str>, Vec<Value>) = (Vec::new(), Vec::new());
        if let Some(x) = exe.filter(|x| !x.is_empty()) {
            w.push("exe = ?");
            a.push(p(x));
        }
        if flagged {
            w.push("(flags != '[]' OR lib = 'tcp')");
        }
        if !q.is_empty() {
            w.push("(text LIKE ? OR domain LIKE ? OR exe LIKE ? OR target LIKE ?)");
            for _ in 0..4 {
                a.push(p(format!("%{q}%")));
            }
        }
        a.push(p(limit));
        let sql = format!("SELECT * FROM payloads{} ORDER BY id DESC LIMIT ?",
            if w.is_empty() { String::new() } else { format!(" WHERE {}", w.join(" AND ")) });
        let mut rows = e.store.q(&sql, &a);
        for r in &mut rows {
            let fl: Value = serde_json::from_str(r.get("flags").and_then(|v| v.as_str()).unwrap_or("[]")).unwrap_or(json!([]));
            r.insert("flags".into(), fl);
            let nm = short(r.get("exe").and_then(|v| v.as_str()).unwrap_or(""));
            r.insert("name".into(), json!(nm));
            if let Some(ra) = r.get("raddr").and_then(|v| v.as_str()).filter(|x| !x.is_empty()).map(str::to_string) {
                let d = dest_info(&ra, r.get("domain").and_then(|v| v.as_str()), None);
                r.insert("org".into(), d["org"].clone());
                r.insert("scope".into(), d["scope"].clone());
                r.insert("geo".into(), d.get("geo").cloned().unwrap_or(Value::Null));
            }
        }
        json!(rows)
    }

    fn domain_of(&self, ip: &str) -> Option<String> {
        self.dns.lock().unwrap().get(ip).map(|x| x.0.clone())
    }

    fn honey_hit(e: &Engine, data: &[u8]) -> Option<String> {
        // метки приманок (state.json → honey: путь -> метка), их создаёт модуль приманок
        let files = e.st.lock().unwrap().state.get("honey").and_then(|h| h.as_object()).cloned()?;
        let text: String = data.iter().map(|&c| c as char).collect();
        files.iter().find(|(_, t)| t.as_str().is_some_and(|t| !t.is_empty() && text.contains(t))).map(|(p, _)| p.clone())
    }

    /// Захваченная отправка: разбор, флаги, скрытие, сохранение, тревога (handle_payload).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn handle(&self, e: &Arc<Engine>, seg: &capture::Seg, pid: u32) {
        if e.get_setting("store_payloads") == false {
            return;
        }
        let data = &seg.data[..seg.data.len().min(capture::MAX_DATA)];
        if data.is_empty() || payload::is_tls_record(data) {
            return;
        }
        let raddr = seg.dst.to_string();
        if is_loopback(&raddr) {
            return;
        }
        let pid = if pid != 0 {
            pid
        } else {
            self.conns.lock().unwrap().get(&(raddr.clone(), seg.dport)).map(|x| x.0).unwrap_or(0)
        };
        if pid != 0 && pid == crate::sys::my_pid() {
            return;
        }
        let info = if pid != 0 {
            crate::sys::proc_info(pid)
        } else {
            ProcInfo { exe: crate::sys::UNKNOWN.into(), comm: "?".into(), ..Default::default() }
        };
        let ck = (seg.src, seg.sport, seg.dst, seg.dport);
        if data.starts_with(payload::H2_PREFACE) {
            let mut h = self.h2.lock().unwrap();
            if h.len() > 5000 {
                h.clear();
            }
            h.insert(ck);
        }
        let h2 = self.h2.lock().unwrap().contains(&ck);
        let http = payload::parse_http(data, h2);
        let shown: Vec<u8> = match &http {
            Some(h) if h.proto == "HTTP/2" => payload::h2_frames_text(data).unwrap_or_else(|| data.to_vec()),
            _ => data.to_vec(),
        };
        let mut flags = payload::analyze(data, "tcp");
        if let Some(hp) = Self::honey_hit(e, data) {
            flags.push(("critical", "honey", tr!("Отправляется содержимое приманки {} — кто-то украл фальшивый \
                секрет и уносит его.", hp)));
        }
        let (mut text, binary) = payload::to_text(&shown);
        let redact_on = e.get_setting("redact") != false;
        let redacted = redact_on && !binary;
        if redacted {
            text = payload::redact(&text);
        }
        let mut target: String = http.as_ref().and_then(|h| h.target.clone()).unwrap_or_default().chars().take(500).collect();
        if redacted || (binary && redact_on) {
            target = payload::redact(&target);
        }
        let domain = http
            .as_ref()
            .and_then(|h| h.host.as_deref())
            .map(|h| h.split(':').next().unwrap_or("").to_string())
            .filter(|h| !h.is_empty())
            .or_else(|| self.domain_of(&raddr));
        let fl_json: Vec<Value> = flags.iter().map(|(l, i, t)| json!({"level": l, "id": i, "text": t})).collect();
        let row: Row = json!({
            "ts": now(), "exe": info.exe, "pid": pid, "comm": info.comm, "lib": "tcp", "raddr": raddr,
            "rport": seg.dport, "domain": domain, "proto": http.as_ref().map(|h| h.proto),
            "method": http.as_ref().and_then(|h| h.method.clone()), "target": target, "size": seg.size,
            "captured": data.len(), "binary": binary as i64, "text": text,
            "flags": Value::Array(fl_json).to_string(), "redacted": redacted as i64,
        })
        .as_object()
        .cloned()
        .unwrap_or_default();
        let id = e.store.insert("payloads", &row);
        if id > 0 && id % 500 == 0 {
            e.store.x("DELETE FROM payloads WHERE id <= ?", &[p(id - MAX_PAYLOADS)]);
        }
        let bad: Vec<&payload::PFlag> = flags.iter().filter(|f| matches!(f.0, "critical" | "serious")).collect();
        if bad.is_empty() || e.learning() {
            return;
        }
        let where_ = format!("{}:{}", domain.as_deref().unwrap_or(&raddr), seg.dport);
        let req = match &http {
            Some(h) if h.method.is_some() => format!("{} {target}", h.method.as_deref().unwrap_or("")),
            _ => payload::lib_label("tcp").to_string(),
        };
        let mut ids: Vec<&str> = bad.iter().map(|f| f.1).collect();
        ids.sort();
        let mut reasons: Vec<Flag> = bad.iter().map(|f| (f.0, f.2.clone())).collect();
        reasons.push(("info", tr!("Куда: {}; как: {}; размер отправки {} байт.", where_, payload::lib_label("tcp"), seg.size)));
        reasons.push(("info", tl("Содержимое — во вкладке «Данные».").into()));
        let sev = if bad.iter().any(|f| f.0 == "critical") { "critical" } else { "warning" };
        e.raise(sev, "secret", &info.exe, &format!("secret:{}|{}|{where_}", info.exe, ids.join(",")),
            tl("Отправка чувствительных данных"), &format!("{} → {where_}: {req}", short(&info.exe)), reasons, vec![], None, None);
    }

    #[cfg(target_os = "linux")]
    fn start_capture(self: &Arc<Self>, e: Arc<Engine>) -> SourceStatus {
        let fd = match capture::os::open() {
            Ok(fd) => fd,
            Err(err) => {
                return SourceStatus { name: "payload", ok: false,
                    error: Some(tr!("содержимое запросов (TCP без шифрования): {}", err)) }
            }
        };
        let me = self.clone();
        let spawned = std::thread::Builder::new().name("payload".into()).spawn(move || {
            let mut buf = vec![0u8; 2048];
            let mut owners = capture::os::Owners::new();
            let mut per = capture::os::PerConn::default();
            let mut cleared = now();
            loop {
                let n = capture::os::recv(fd, &mut buf);
                if n == 0 {
                    continue;
                }
                if now() - cleared > 60.0 {
                    per.clear();
                    owners.clear();
                    cleared = now();
                }
                let Some(seg) = capture::parse(&buf[..n]) else { continue };
                if is_loopback(&seg.dst.to_string()) || !per.take(&seg) {
                    continue;
                }
                let (pid, server) = owners.lookup(&seg).unwrap_or((0, false));
                if server {
                    continue; // ответ сервера своему клиенту — не исходящий запрос
                }
                me.handle(&e, &seg, pid);
            }
        });
        match spawned {
            Ok(_) => {
                self.capture.store(true, Ordering::Relaxed);
                SourceStatus { name: "payload", ok: true, error: None }
            }
            Err(err) => SourceStatus { name: "payload", ok: false, error: Some(tr!("содержимое запросов: {}", err)) },
        }
    }
}

/// Обёртка: Feature реализуется для Arc, чтобы поток захвата держал ссылку на модуль.
pub struct InsightFeature(Arc<Insight>);

pub fn new() -> Arc<dyn Feature> {
    Arc::new(InsightFeature(Arc::new(Insight::default())))
}

impl Feature for InsightFeature {
    fn name(&self) -> &'static str {
        "insight"
    }

    fn start(&self, e: Arc<Engine>) -> Vec<SourceStatus> {
        ai::fail_stale(&e);
        #[cfg(target_os = "linux")]
        {
            vec![self.0.start_capture(e)]
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = e;
            vec![SourceStatus { name: "payload", ok: false,
                error: Some(tl("содержимое запросов: в Windows пока нет").into()) }]
        }
    }

    fn get(&self, e: &Arc<Engine>, path: &str, qs: &Qs) -> Option<ApiResult> {
        if !matches!(path, "/api/ai/report" | "/api/ai/jobs" | "/api/ai/job" | "/api/payloads" | "/api/timeline") {
            return None;
        }
        if qs.get("host").is_some_and(|h| !h.is_empty() && h != "local") {
            return None; // другие компьютеры — не здесь
        }
        Some((|| -> ApiResult {
            Ok(match path {
                "/api/ai/report" => {
                    let hours = qint(qs, "hours", 24)?.clamp(1, 720);
                    let alert = match qs.get("alert").filter(|v| !v.is_empty()) {
                        Some(a) => Some(a.parse::<i64>().map_err(|_| (400, tl("alert: нужно число").to_string()))?),
                        None => None,
                    };
                    let redact = qs.get("redact").map(|v| v != "0").unwrap_or(true);
                    ai::build(e, hours, alert, redact).map_err(|m| (400, m))?
                }
                "/api/ai/jobs" => json!({"status": ai::status(e), "jobs": ai::jobs(e, 30)}),
                "/api/ai/job" => {
                    let id = qs.get("id").and_then(|v| v.parse::<i64>().ok()).ok_or((400, "id".to_string()))?;
                    let r = e.store.q("SELECT * FROM ai_reports WHERE id=?", &[p(id)]);
                    Value::Object(r.into_iter().next().ok_or((400, tl("нет такого разбора").to_string()))?)
                }
                "/api/payloads" => self.0.payloads(e, qs.get("exe").map(|s| s.as_str()), qbool(qs, "flagged"),
                    qs.get("q").map(|s| s.as_str()).unwrap_or(""), 200),
                _ => {
                    let alert = match qs.get("alert").filter(|v| !v.is_empty()) {
                        Some(a) => Some(a.parse::<i64>().map_err(|_| (400, tl("alert: нужно число").to_string()))?),
                        None => None,
                    };
                    let ts = qs.get("ts").and_then(|v| v.parse::<f64>().ok());
                    let before = qint(qs, "before", 300)?.min(86400) as f64;
                    let after = qint(qs, "after", 120)?.min(86400) as f64;
                    timeline::timeline(e, alert, qs.get("exe").cloned(), ts, before, after).map_err(|m| (400, m))?
                }
            })
        })())
    }

    fn post(&self, e: &Arc<Engine>, path: &str, data: &Value, qs: &Qs) -> Option<ApiResult> {
        if path != "/api/ai/run" || qs.get("host").is_some_and(|h| !h.is_empty()) {
            return None;
        }
        let st = |k: &str| match &data[k] {
            Value::String(s) => s.clone(),
            Value::Null => String::new(),
            v => v.to_string(),
        };
        let scope: String = st("scope").chars().take(100).collect();
        Some(ai::run(e, &st("text"), &scope, &st("question")).map(|id| json!({"id": id})).map_err(|m| (400, m)))
    }

    fn summary(&self, e: &Engine, out: &mut Map<String, Value>) {
        let on = self.0.capture.load(Ordering::Relaxed);
        // capture_payload=true окно понимает как «видно и HTTPS (OpenSSL/GnuTLS)» — это неправда,
        // поэтому false; что видно на самом деле — в payload_tcp/payload_note.
        out.insert("capture_payload".into(), json!(false));
        out.insert("payload_libs".into(), json!([]));
        out.insert("payload_tcp".into(), json!(on));
        out.insert("payload_note".into(), json!(tl(PAYLOAD_NOTE)));
        out.insert("payloads_1h".into(), json!(e.store.n("SELECT COUNT(*) n FROM payloads WHERE ts > ?", &[p(now() - 3600.0)]) as i64));
    }

    fn on_conn(&self, _e: &Arc<Engine>, c: &ConnCtx) {
        if c.kind != "out" || c.proto != "tcp" || c.local || c.info.pid == 0 {
            return;
        }
        let t = now();
        let mut m = self.0.conns.lock().unwrap();
        if m.len() > 20000 {
            m.retain(|_, v| t - v.1 < 600.0);
        }
        m.insert((c.raddr.to_string(), c.rport), (c.info.pid, t));
    }

    fn on_dns(&self, _e: &Arc<Engine>, ip: &str, name: &str) {
        let t = now();
        let mut m = self.0.dns.lock().unwrap();
        if m.len() > 50000 {
            m.retain(|_, v| t - v.1 < 3600.0);
        }
        m.insert(ip.to_string(), (name.to_string(), t));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(tag: &str) -> Arc<Engine> {
        let d = std::env::temp_dir().join(format!("netmon-insight-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("state.json"), r#"{"mode":"monitor","settings":{"notify":"off","remote":"off"}}"#).unwrap();
        Arc::new(Engine::new(d.clone(), d.join("profile.yaml"), None).unwrap())
    }

    #[cfg(unix)]
    fn v4(payload: &[u8]) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut p = vec![0x45, 0, (total >> 8) as u8, total as u8, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 2, 93, 184, 216, 34];
        p.extend_from_slice(&[0xc3, 0x50, 0, 80, 0, 0, 0, 7, 0, 0, 0, 0, 0x50, 0x18, 0, 0, 0, 0, 0, 0]);
        p.extend_from_slice(payload);
        p
    }

    #[cfg(unix)]
    #[test]
    fn payload_saved_redacted_and_alerted() {
        let e = engine("pl");
        let f = Insight::default();
        f.dns.lock().unwrap().insert("93.184.216.34".into(), ("example.org".into(), now()));
        let pkt = v4(b"POST /login?token=SECRET1 HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic Zm9vOmJhcg==\r\n\r\npassword=hunter2");
        let seg = capture::parse(&pkt).unwrap();
        // владелец — родительский процесс теста (свой pid служба пропускает)
        let owner = std::os::unix::process::parent_id();
        f.handle(&e, &seg, owner);
        let rows = f.payloads(&e, None, true, "", 10);
        let r = &rows[0];
        assert_eq!(r["method"], "POST");
        assert_eq!(r["domain"], "example.com");
        assert_eq!(r["lib"], "tcp");
        assert_eq!(r["redacted"], 1);
        let t = r["text"].as_str().unwrap();
        assert!(!t.contains("hunter2") && !t.contains("SECRET1") && !t.contains("Zm9v"), "{t}");
        assert!(!r["target"].as_str().unwrap().contains("SECRET1"));
        assert!(r["flags"].as_array().unwrap().iter().any(|x| x["id"] == "plain_password"));
        let a = e.store.q("SELECT * FROM alerts WHERE kind='secret'", &[]);
        assert_eq!(a.len(), 1, "тревога об отправке пароля");
        assert!(a[0]["detail"].as_str().unwrap().contains("example.com:80: POST /login?token=•••скрыто•••"), "{:?}", a[0]["detail"]);
        assert_eq!(r["pid"], owner);
        // TLS-запись и отключённое сохранение — не сохраняются
        f.handle(&e, &capture::parse(&v4(&[0x16, 3, 1, 0, 5, 1, 2, 3])).unwrap(), 0);
        e.set_settings(json!({"store_payloads": false}).as_object().unwrap()).unwrap();
        f.handle(&e, &seg, 0);
        assert_eq!(f.payloads(&e, None, false, "", 10).as_array().unwrap().len(), 1);
        // лента вокруг тревоги видит отправку и саму тревогу
        let aid = a[0]["id"].as_i64().unwrap();
        let tl = timeline::timeline(&e, Some(aid), None, None, 300.0, 120.0).unwrap();
        let types: Vec<&str> = tl["items"].as_array().unwrap().iter().map(|i| i["type"].as_str().unwrap()).collect();
        assert!(types.contains(&"data") && types.contains(&"alert"), "{types:?}");
        assert!(tl["alert"]["reasons"].is_array());
        assert!(timeline::timeline(&e, Some(99999), None, None, 1.0, 1.0).is_err());
        // отчёт для ИИ: тревога есть, содержимое отправки — нет
        let rep = ai::build(&e, 24, None, true).unwrap();
        let text = rep["text"].as_str().unwrap();
        assert!(text.contains("## Тревоги (1;") && text.contains("Отправка чувствительных данных"), "{text}");
        assert!(text.contains("## Система"));
        assert!(!text.contains("hunter2"));
        let one = ai::build(&e, 24, Some(aid), true).unwrap();
        assert!(one["text"].as_str().unwrap().contains("разбор одной тревоги"));
        assert!(one["text"].as_str().unwrap().contains("## Тревоги (0;"), "сама тревога не повторяется в фоне");
        let _ = std::fs::remove_dir_all(&e.data_dir);
    }

    #[test]
    fn ai_run_without_key() {
        let e = engine("ai");
        if std::env::var("ANTHROPIC_API_KEY").is_ok_and(|k| !k.is_empty()) {
            let _ = std::fs::remove_dir_all(&e.data_dir);
            return; // ключ в окружении — проверка «без ключа» не имеет смысла
        }
        let st = ai::status(&e);
        assert_eq!(st["ready"], false);
        let err = ai::run(&e, "отчёт", "за сутки", "").unwrap_err();
        assert!(err.contains("ключ") || err.contains("не встроен"), "{err}");
        assert!(ai::jobs(&e, 30).is_empty(), "задание без ключа не создаётся (как в Python)");
        let _ = std::fs::remove_dir_all(&e.data_dir);
    }
}
