//! Блокировка адресов/доменов/программ, режим «спрашивать», списки вредоносных адресов,
//! офлайн-база стран/AS и проверка файлов по VirusTotal.
//! Перенос netmonlib/block.py, askk.py, intel.py, geo.py, vt.py.
use crate::l10n::tl;

mod askk;
mod blocker;
mod geo;
pub(crate) mod intel;
mod rules;
#[cfg(target_os = "linux")]
mod sockkill;
mod vt;

use super::{AlertDraft, ApiResult, ConnCtx, Feature, Qs};
use crate::engine::Engine;
use crate::explain::{dest_info, dest_text, short};
use crate::store::{now, p, Row};
use crate::sys::{self, SourceStatus};
use blocker::Blocker;
use serde_json::{json, Map, Value};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Адрес из интернета (не локальный, не служебный) — как ipaddress.is_global в Python.
pub fn is_global(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_broadcast() || a.is_unspecified()
                || a.is_documentation() || a.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64/10
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0/24
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18/15
                || o[0] >= 240)
        }
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return is_global(&IpAddr::V4(v4));
            }
            let s = a.segments();
            !(a.is_loopback() || a.is_unspecified() || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // ULA
                || (s[0] & 0xffc0) == 0xfe80 // link-local
                || (s[0] == 0x2001 && s[1] == 0x0db8)) // документация
        }
    }
}

/// Предел «уже сообщали» для списков вредоносных: старше часа не нужны.
fn trim_seen(seen: &mut HashMap<(String, String), f64>) {
    if seen.len() > 10000 {
        let t = crate::store::now();
        seen.retain(|_, v| t - *v < 3600.0);
        if seen.len() > 10000 {
            seen.clear();
        }
        seen.shrink_to_fit();
    }
}

/// Контекст текущей проверки соединения (как _tl.ctx в Python): кнопки блокировки в тревоге.
#[derive(Clone)]
struct Ctx {
    exe: String,
    kind: String,
    proto: String,
    ip: Option<String>,
    rport: u16,
    pid: u32,
    real: Option<String>,
    t: Instant,
}

thread_local! {
    static CTX: RefCell<Option<Ctx>> = const { RefCell::new(None) };
}

fn ctx_for(exe: &str) -> Option<Ctx> {
    CTX.with(|c| c.borrow().clone()).filter(|c| c.exe == exe && c.t.elapsed() < Duration::from_secs(5))
}

/// Путь к программе (не «<unknown>», не «(DNS)»).
fn is_path(exe: &str) -> bool {
    exe.starts_with('/') || exe.get(1..3) == Some(":\\")
}

static GEO: OnceLock<Arc<geo::Geo>> = OnceLock::new();

fn geo_lookup(ip: &str) -> Value {
    GEO.get().map(|g| g.lookup(ip)).unwrap_or(Value::Null)
}

fn bool_setting(e: &Engine, k: &str) -> bool {
    e.get_setting(k) != false
}

#[derive(Default)]
pub struct Block {
    b: OnceLock<Arc<Blocker>>,
    intel: OnceLock<Arc<intel::Intel>>,
    vt: Arc<vt::Vt>,
    engine: OnceLock<Arc<Engine>>,
    /// адрес -> имя из ответов DNS (для блокировки домена)
    names: Mutex<HashMap<String, String>>,
    intel_seen: Mutex<HashMap<(String, String), f64>>,
    vt_seen: Mutex<HashSet<String>>,
}

impl Block {
    pub fn new() -> Self {
        Self::default()
    }

    fn bl(&self) -> Option<&Blocker> {
        self.b.get().map(|b| b.as_ref())
    }

    /// Сохранить список в state.json (ключ blocks, как у прежней службы).
    fn save(&self, e: &Engine) {
        if let Some(b) = self.bl() {
            save_blocks(e, b);
        }
    }

    /// То же, но из-под блокировки движка: в отдельном потоке.
    fn save_later(&self) {
        let (Some(e), Some(b)) = (self.engine.get().cloned(), self.b.get().cloned()) else { return };
        std::thread::spawn(move || save_blocks(&e, &b));
    }

    /// Все известные адреса домена и его поддоменов.
    fn known_ips(&self, e: &Engine, domain: &str) -> Vec<String> {
        let d = domain.trim().trim_matches('.').to_lowercase();
        let suffix = format!(".{d}");
        let mut v: Vec<String> = self.names.lock().unwrap().iter()
            .filter(|(_, n)| **n == d || n.ends_with(&suffix)).map(|(ip, _)| ip.clone()).collect();
        for r in e.store.q("SELECT DISTINCT raddr FROM flows WHERE domain = ? OR domain LIKE ?", &[p(d.clone()), p(format!("%{suffix}"))]) {
            if let Some(ip) = r["raddr"].as_str() {
                v.push(ip.to_string());
            }
        }
        v.sort();
        v.dedup();
        v
    }

    fn after_change(&self, e: &Engine) -> Result<(), String> {
        let b = self.bl().ok_or(tl("модуль блокировки не запущен"))?;
        self.save(e);
        b.apply(e);
        match b.error.lock().unwrap().clone() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn do_block(&self, e: &Engine, kind: &str, value: &str, note: &str) -> Result<(), String> {
        let b = self.bl().ok_or(tl("модуль блокировки не запущен"))?;
        match kind {
            "ip" => b.block_ip(value, note)?,
            "domain" => {
                let known = self.known_ips(e, value);
                b.block_domain(value, note, known)?;
            }
            "exe" => b.block_exe(value, note)?,
            _ => return Err("kind".into()),
        }
        self.after_change(e)
    }

    fn do_unblock(&self, e: &Engine, kind: &str, key: &str) -> Result<(), String> {
        let b = self.bl().ok_or(tl("модуль блокировки не запущен"))?;
        b.unblock(kind, key)?;
        self.save(e);
        b.apply(e);
        if kind == "exe" {
            b.release_exe(key);
        }
        Ok(())
    }

    /// Доверять программе: изучить её по истории (как действие «program» движка).
    fn learn_from_history(&self, e: &Engine, exe: &str) {
        let flows = e.store.q("SELECT * FROM flows WHERE exe=?", &[p(exe)]);
        let mut st = e.st.lock().unwrap();
        let pr = st.profile.entry(exe);
        for f in flows {
            let s = |k: &str| f[k].as_str().unwrap_or("").to_string();
            if s("kind") == "listen" {
                crate::profile::add_to(pr, "listen", &format!("{}/{}/{}", s("proto"), s("lport"), s("raddr")));
            } else if s("kind") == "out" && !crate::explain::is_loopback(&s("raddr")) {
                let dom = (s("domain_src") == "dns").then(|| s("domain")).filter(|d| !d.is_empty());
                crate::profile::learn(pr, "out", &s("proto"), f["rport"].as_u64().unwrap_or(0) as u16, None, &s("raddr"),
                    dom.as_deref(), dom.is_some());
            }
        }
        st.profile.save();
    }

    // ------------------------------------------------------------ угрозы
    fn intel_conn(&self, e: &Arc<Engine>, c: &ConnCtx) {
        let Some(intel) = self.intel.get() else { return };
        if c.local || c.kind == "listen" || !bool_setting(e, "intel") {
            return;
        }
        let (src, level, what) = if let Some((s, l)) = intel.check_ip(c.raddr) {
            (s, l, c.raddr.to_string())
        } else if let Some((s, l, d)) = c.domain.and_then(|d| intel.check_domain(d)) {
            (s, l, d)
        } else {
            return;
        };
        let exe = c.info.exe.as_str();
        {
            let mut seen = self.intel_seen.lock().unwrap();
            let k = (exe.to_string(), what.clone());
            if now() - seen.get(&k).copied().unwrap_or(0.0) < 3600.0 {
                return;
            }
            trim_seen(&mut seen);
            seen.insert(k, now());
        }
        let dest = dest_info(c.raddr, c.domain, None);
        let dir = if c.kind == "in" { tl("от") } else { tl("к") };
        let port = if c.rport != 0 { c.rport.to_string() } else { c.lport.to_string() };
        let pid = (c.info.pid != 0).then_some(c.info.pid);
        let mut allows = Vec::new();
        if c.raddr.parse::<IpAddr>().is_ok_and(|a| is_global(&a)) {
            allows.push(json!({"label": tr!("⛔ Заблокировать {}", c.raddr), "type": "block_ip", "ip": c.raddr}));
        }
        if what != c.raddr {
            allows.push(json!({"label": tr!("⛔ Заблокировать домен {}", what), "type": "block_domain", "domain": what}));
        }
        e.raise(if level == "critical" { "critical" } else { "warning" }, "intel", exe, &format!("intel:{exe}|{what}"),
            tl("Адрес из списка вредоносных"),
            &format!("{} (pid {}) {dir} {}:{port}", short(exe), pid.map(|p| p.to_string()).unwrap_or("?".into()), dest_text(&dest)),
            vec![("critical", tr!("{} есть в списке: {}.", what, intel::source_name(&src))),
                ("info", tl("Списки обновляются раз в сутки и иногда ошибаются (особенно IPsum на общих хостингах). Но \
                    соединение программы с таким адресом — повод проверить её прямо сейчас.").into()),
                ("info", tl("Если это ваш сканер или исследование — «Отметить просмотренным».").into())],
            allows, pid, None);
    }

    fn intel_dns(&self, e: &Arc<Engine>, name: &str) {
        let Some(intel) = self.intel.get() else { return };
        if !bool_setting(e, "intel") {
            return;
        }
        let Some((src, level, d)) = intel.check_domain(name) else { return };
        {
            let mut seen = self.intel_seen.lock().unwrap();
            let k = ("(DNS)".to_string(), d.clone());
            if now() - seen.get(&k).copied().unwrap_or(0.0) < 3600.0 {
                return;
            }
            trim_seen(&mut seen);
            seen.insert(k, now());
        }
        let sname = intel::source_name(&src);
        e.raise(if level == "critical" { "critical" } else { "warning" }, "intel", "(DNS)", &format!("intel:dns|{d}"),
            tl("DNS-запрос к вредоносному домену"), &tr!("{} — в списке {}", name, sname),
            vec![("critical", tr!("Кто-то на компьютере спросил адрес {}; домен {} есть в списке: {}.", name, d, sname)),
                ("info", tl("Какая программа — видно, если она затем подключится: смотрите «Ленту». Браузер мог открыть \
                    ссылку из письма или рекламы.").into())],
            vec![json!({"label": tr!("⛔ Заблокировать домен {}", d), "type": "block_domain", "domain": d})], None, None);
    }

    fn vt_conn(&self, e: &Arc<Engine>, exe: &str) {
        if e.get_setting("vt_key").as_str().unwrap_or("").is_empty() {
            return;
        }
        {
            let mut seen = self.vt_seen.lock().unwrap();
            if !seen.insert(exe.to_string()) {
                return;
            }
            if seen.len() > 20000 {
                seen.clear();
            }
        }
        let Some(r) = e.store.q("SELECT real, package, sha256 FROM procs WHERE exe=?", &[p(exe)]).into_iter().next() else { return };
        if r["package"].as_str().is_some_and(|s| !s.is_empty()) {
            return;
        }
        if let Some(sha) = r["sha256"].as_str() {
            self.vt.submit(e, exe, r["real"].as_str().unwrap_or(""), sha);
        }
    }

    /// Режим «спрашивать»: новой программе сразу отключить сеть. None — не применялся.
    fn ask_block(&self, e: &Engine, exe: &str, mode: &str) -> Option<&'static str> {
        let b = self.bl()?;
        let c = ctx_for(exe)?;
        if c.kind == "listen" || !is_path(exe) || exe == sys::UNKNOWN {
            return None;
        }
        if b.is_blocked_exe(exe) {
            return Some("already");
        }
        if mode == "unpackaged" {
            let real = c.real.clone().unwrap_or_else(|| exe.split(' ').next().unwrap_or(exe).to_string());
            if sys::package_of(&real).is_some() {
                return None;
            }
        }
        if let Err(ex) = b.block_exe(exe, tl("режим «спрашивать»: новая программа")) {
            println!("! спрашивать: {ex}");
            return None;
        }
        self.save_later();
        b.apply(e);
        b.move_pid(c.pid);
        if c.kind == "out" && c.proto == "tcp" {
            if let Some(ip) = &c.ip {
                if b.cut_conn(c.pid, ip, c.rport) {
                    return Some("cut");
                }
            }
        }
        Some("blocked")
    }
}

impl Feature for Block {
    fn name(&self) -> &'static str {
        "block"
    }

    fn start(&self, e: Arc<Engine>) -> Vec<SourceStatus> {
        let _ = self.engine.set(e.clone());
        let state = e.st.lock().unwrap().state.get("blocks").cloned();
        let b = Arc::new(Blocker::new(state.as_ref()));
        let _ = self.b.set(b.clone());
        let it = Arc::new(intel::Intel::new(&e.data_dir));
        let _ = self.intel.set(it.clone());
        let g = Arc::new(geo::Geo::new(&e.data_dir));
        let _ = GEO.set(g.clone());
        let _ = crate::explain::GEO.set(geo_lookup);
        // правила — заново по сохранённому списку
        let (e1, b1) = (e.clone(), b.clone());
        std::thread::Builder::new().name("block".into()).spawn(move || b1.apply(&e1)).ok();
        let e2 = e.clone();
        std::thread::Builder::new().name("intel".into()).spawn(move || {
            std::thread::sleep(Duration::from_secs(15));
            loop {
                if bool_setting(&e2, "intel") && it.stale() {
                    it.update();
                }
                std::thread::sleep(Duration::from_secs(3600));
            }
        }).ok();
        let e3 = e.clone();
        std::thread::Builder::new().name("geo".into()).spawn(move || {
            std::thread::sleep(Duration::from_secs(20));
            loop {
                if bool_setting(&e3, "geo") && g.stale() {
                    let r = g.update();
                    *g.error.lock().unwrap() = r.err().map(|s| s.chars().take(200).collect());
                }
                std::thread::sleep(Duration::from_secs(3600));
            }
        }).ok();
        let v = self.vt.clone();
        let e4 = e.clone();
        std::thread::Builder::new().name("vt".into()).spawn(move || v.run(e4)).ok();
        vec![SourceStatus { name: "block", ok: b.available,
            error: (!b.available).then(|| tr!("блокировка недоступна: {}", if cfg!(windows) {
                tl("нужны права администратора (netsh advfirewall)") } else { tl("нужны root и nftables (nft)") })) }]
    }

    fn get(&self, e: &Arc<Engine>, path: &str, _qs: &Qs) -> Option<ApiResult> {
        if path != "/api/blocks" {
            return None;
        }
        let b = self.bl()?;
        let mut v = b.status();
        v["intel"] = self.intel.get().map(|i| i.status(bool_setting(e, "intel"))).unwrap_or(Value::Null);
        v["geo"] = GEO.get().map(|g| g.status(bool_setting(e, "geo"))).unwrap_or(Value::Null);
        Some(Ok(v))
    }

    fn post(&self, e: &Arc<Engine>, path: &str, data: &Value, qs: &Qs) -> Option<ApiResult> {
        if !matches!(path, "/api/block" | "/api/unblock" | "/api/intel_update") {
            return None;
        }
        if qs.get("host").is_some_and(|h| !h.is_empty() && h != "local") {
            return Some(Err((400, tl("это действие выполняется на самом компьютере").into())));
        }
        let bad = |s: String| (400u16, s);
        Some(match path {
            "/api/block" => {
                let kind = data["kind"].as_str().unwrap_or("");
                let val = match &data["value"] {
                    Value::String(s) => s.trim().to_string(),
                    Value::Null => String::new(),
                    other => other.to_string(),
                };
                let note = data["note"].as_str().unwrap_or(tl("вручную"));
                self.do_block(e, kind, &val, note).map(|_| json!({"ok": true})).map_err(bad)
            }
            "/api/unblock" => {
                let (Some(kind), Some(key)) = (data["kind"].as_str(), data["key"].as_str()) else {
                    return Some(Err((400, "kind/key".into())));
                };
                self.do_unblock(e, kind, key).map(|_| json!({"ok": true})).map_err(bad)
            }
            "/api/intel_update" => {
                if let Some(i) = self.intel.get().cloned() {
                    std::thread::spawn(move || i.update());
                }
                if let Some(g) = GEO.get().cloned() {
                    std::thread::spawn(move || {
                        let r = g.update();
                        *g.error.lock().unwrap() = r.err().map(|s| s.chars().take(200).collect());
                    });
                }
                Ok(json!({"ok": true}))
            }
            _ => Ok(json!({"ok": true})),
        })
    }

    fn resolve(&self, e: &Arc<Engine>, act: &Value, alert: &Row) -> Option<Result<String, String>> {
        let t = act["type"].as_str()?;
        let exe = alert["exe"].as_str().unwrap_or("");
        let note: String = format!("{}: {}", alert["title"].as_str().unwrap_or(""), alert["detail"].as_str().unwrap_or(""))
            .chars().take(200).collect();
        Some(match t {
            "block_ip" => self.do_block(e, "ip", act["ip"].as_str().unwrap_or(""), &note).map(|_| "blocked".into()),
            "block_domain" => self.do_block(e, "domain", act["domain"].as_str().unwrap_or(""), &note).map(|_| "blocked".into()),
            "block_exe" => self.do_block(e, "exe", exe, &note).map(|_| "blocked".into()),
            "ask_keep" => Ok("blocked".into()),
            "ask_allow" => {
                if self.bl().is_some_and(|b| b.is_blocked_exe(exe)) {
                    if let Err(ex) = self.do_unblock(e, "exe", exe) {
                        return Some(Err(ex));
                    }
                }
                self.learn_from_history(e, exe);
                Ok("allowed".into())
            }
            _ => return None,
        })
    }

    fn summary(&self, _e: &Engine, out: &mut Map<String, Value>) {
        out.insert("blocks".into(), json!(self.bl().map(|b| b.snapshot().len()).unwrap_or(0)));
        out.insert("ask_kernel".into(), askk::status());
    }

    fn on_conn(&self, e: &Arc<Engine>, c: &ConnCtx) {
        CTX.with(|x| {
            *x.borrow_mut() = Some(Ctx {
                exe: c.info.exe.clone(),
                kind: c.kind.to_string(),
                proto: c.proto.to_string(),
                ip: (c.kind != "listen").then(|| c.raddr.to_string()),
                rport: c.rport,
                pid: c.info.pid,
                real: c.info.real.clone(),
                t: Instant::now(),
            })
        });
        if c.info.pid != 0 && !c.local && c.kind != "listen" {
            self.vt_conn(e, &c.info.exe);
        }
        self.intel_conn(e, c);
    }

    fn on_exec(&self, _e: &Arc<Engine>, row: &Row) {
        let Some(b) = self.bl() else { return };
        let exe = row["exe"].as_str().unwrap_or("");
        if b.is_blocked_exe(exe) {
            b.move_pid(row["pid"].as_u64().unwrap_or(0) as u32);
        }
    }

    fn on_dns(&self, e: &Arc<Engine>, ip: &str, name: &str) {
        {
            let mut n = self.names.lock().unwrap();
            if n.len() > 10000 {
                n.clear();
                n.shrink_to_fit();
            }
            n.insert(ip.to_string(), name.trim_end_matches('.').to_lowercase());
        }
        if let Some(b) = self.bl() {
            if b.on_dns(ip, name) {
                self.save(e);
                b.apply(e);
            }
        }
        self.intel_dns(e, name);
    }

    fn on_settings(&self, e: &Arc<Engine>, kw: &Map<String, Value>) {
        if let Some(m) = kw.get("ask_new").and_then(|v| v.as_str()).filter(|m| askk::MODES.contains(m)) {
            let mut st = e.st.lock().unwrap();
            if let Some(s) = st.state.get_mut("settings").and_then(|s| s.as_object_mut()) {
                s.insert("ask_new".into(), json!(m));
            }
            e.save_state(&st);
        }
    }

    fn amend_alert(&self, e: &Engine, d: &mut AlertDraft, settings: &Map<String, Value>) {
        // режим «спрашивать»
        let mode = settings.get("ask_new").and_then(|v| v.as_str()).unwrap_or("off");
        if mode != "off" && d.kind == "new_program" && d.key == format!("new:{}", d.exe) {
            match self.ask_block(e, d.exe, mode) {
                Some("already") => {
                    d.keep = false; // уже без сети — ждёт решения в прежней тревоге
                    return;
                }
                Some(asked) => {
                    d.reasons.insert(0, ("serious", tr!("Режим «спрашивать»: сеть программе отключена до вашего решения.{}", if asked == "cut" { tl(" Первое соединение оборвано.") } else { "" })));
                    d.title += tl(" — сеть отключена");
                    d.allows = vec![json!({"label": tl("✅ Разрешить сеть и начать изучать"), "type": "ask_allow"}),
                        json!({"label": tl("Оставить без сети"), "type": "ask_keep"})];
                }
                None => {}
            }
        }
        // кнопки блокировки (как _block_actions в Python)
        let has = |t: &str, a: &[Value]| a.iter().any(|x| x["type"] == t);
        let mut add = Vec::new();
        if let Some(c) = ctx_for(d.exe) {
            if let Some(ip) = c.ip.as_deref().filter(|ip| ip.parse::<IpAddr>().is_ok_and(|a| is_global(&a))) {
                if !has("block_ip", &d.allows) {
                    add.push(json!({"label": tr!("⛔ Заблокировать {}", ip), "type": "block_ip", "ip": ip}));
                }
            }
        }
        let base = d.exe.split(' ').next().unwrap_or("").rsplit(['/', '\\']).next().unwrap_or("");
        if is_path(d.exe) && !matches!(base, "netmon.py" | "netmon-svc" | "netmon-svc.exe") && !has("block_exe", &d.allows)
            && !has("ask_allow", &d.allows) {
            add.push(json!({"label": tl("⛔ Отключить программе сеть"), "type": "block_exe"}));
        }
        d.allows.extend(add);
    }

    fn amend_get(&self, e: &Arc<Engine>, path: &str, qs: &Qs, out: &mut Value) {
        if qs.get("host").is_some_and(|h| !h.is_empty() && h != "local") || !out.is_object() {
            return;
        }
        match path {
            "/api/program" => {
                let sha = out["proc"]["sha256"].as_str().unwrap_or("").to_string();
                out["vt"] = self.vt.result(e, &sha);
                out["vt_on"] = json!(!e.get_setting("vt_key").as_str().unwrap_or("").is_empty());
                let exe = out["exe"].as_str().unwrap_or("").to_string();
                out["blocked"] = json!(self.bl().is_some_and(|b| b.is_blocked_exe(&exe)));
            }
            "/api/timeline" => {
                if let Some(sha) = out["proc"]["sha256"].as_str().map(String::from) {
                    out["vt"] = self.vt.result(e, &sha);
                }
            }
            "/api/devices" => out["vt"] = self.vt.status(e),
            "/api/sysinfo" => out["ask_new"] = e.get_setting("ask_new"),
            "/api/traffic" => {
                out["geo"] = GEO.get().map(|g| g.status(bool_setting(e, "geo"))).unwrap_or(Value::Null);
                if out["countries"].as_array().is_none_or(|a| a.is_empty()) {
                    let hours = qs.get("hours").and_then(|h| h.parse::<f64>().ok()).unwrap_or(24.0);
                    out["countries"] = countries(e, now() - hours * 3600.0);
                }
            }
            _ => {}
        }
    }
}

fn save_blocks(e: &Engine, b: &Blocker) {
    let v = b.snapshot().to_value();
    let mut st = e.st.lock().unwrap();
    st.state.insert("blocks".into(), v);
    e.save_state(&st);
}

/// Страны, куда ходили программы за период (вкладка «Трафик»).
fn countries(e: &Engine, since: f64) -> Value {
    let mut m: HashMap<String, Value> = HashMap::new();
    for f in e.store.q("SELECT raddr, SUM(count) c FROM flows WHERE last_seen > ? AND kind != 'listen' \
        AND raddr NOT LIKE '127.%' AND raddr != '::1' GROUP BY raddr ORDER BY c DESC LIMIT 400", &[p(since)]) {
        let ip = f["raddr"].as_str().unwrap_or("");
        let g = dest_info(ip, None, None)["geo"].clone();
        let Some(cc) = g["cc"].as_str() else { continue };
        let x = m.entry(cc.to_string()).or_insert_with(|| json!({"cc": cc, "country": g["country"], "flag": g["flag"],
            "count": 0, "ips": 0}));
        x["count"] = json!(x["count"].as_i64().unwrap_or(0) + f["c"].as_i64().unwrap_or(0));
        x["ips"] = json!(x["ips"].as_i64().unwrap_or(0) + 1);
    }
    let mut v: Vec<Value> = m.into_values().collect();
    v.sort_by_key(|x| -x["count"].as_i64().unwrap_or(0));
    v.truncate(20);
    json!(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn global() {
        for a in ["8.8.8.8", "2a00:1450::1", "45.10.20.1"] {
            assert!(is_global(&a.parse().unwrap()), "{a}");
        }
        for a in ["10.0.0.1", "192.168.1.1", "100.64.0.1", "127.0.0.1", "203.0.113.5", "fe80::1", "fd00::1", "::1",
            "::ffff:10.0.0.1", "224.0.0.1"] {
            assert!(!is_global(&a.parse().unwrap()), "{a}");
        }
    }
}
