//! Движок: события ОС -> история, профиль, тревоги. Логика та же, что у прежней службы.
use crate::l10n::tl;

use crate::execcheck::{self, ExecProfile};
use crate::explain::{self, dest_info, dest_text, flow_flags, port_info, program_flags, short, Flag};
use crate::profile::{self, add_to, host_known, list, Profile};
use crate::store::{now, p, Row, Store};
use crate::sys::{self, ProcInfo, RawEvent, SourceStatus};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use crate::features::{ConnCtx, Feature};

pub const SECRET_SETTINGS: &[&str] = &["tg_token", "ntfy_token", "vt_key", "ai_key", "server_key", "join_code"];
pub const BOOL_SETTINGS: &[&str] = &["auto_update", "redact", "store_payloads", "quiet_tty", "intel", "geo", "daily_report", "honey",
    "usb_guard", "show_standard", "upstream_control", "ai_watch", "vulns", "vulns_osv"];
const RETENTION: &[i64] = &[7, 14, 30, 90, 180, 365];
const COOLDOWN: f64 = 600.0;
/// Предел кэша «адрес → имя из DNS».
const DNS_MAX: usize = 10000;

/// Тот же процесс, что в тревоге: время запуска совпадает с сохранённым (если сохранено),
/// иначе процесс запущен не позже тревоги. Время запуска неизвестно — решает sys::kill.
fn same_process(cur: Option<f64>, saved: Option<f64>, alert_ts: Option<f64>) -> bool {
    match (cur, saved, alert_ts) {
        // допуск 5 с: время загрузки (btime) после перезапуска службы может сдвинуться (сон, NTP)
        (Some(c), Some(s), _) => (c - s).abs() < 5.0,
        (Some(c), None, Some(t)) => c <= t + 1.0,
        _ => true,
    }
}

/// Больше — не хешируем (и не зависаем на подменённом «файле»).
const HASH_MAX: u64 = 2 << 30;

/// SHA-256 файла потоком (буфер 64 КБ), hex. Только обычный файл: путь программы может
/// подменить её владелец (FIFO повесил бы главный цикл, /dev/zero — хеш без конца).
fn sha256_file(path: &str) -> Option<String> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let f = o.open(path).ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() || m.len() > HASH_MAX {
        return None;
    }
    let mut r = std::io::Read::take(std::io::BufReader::with_capacity(64 << 10, f), m.len());
    let mut h = Sha256::new();
    std::io::copy(&mut r, &mut h).ok()?;
    Some(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

pub fn default_settings() -> Map<String, Value> {
    json!({"notify": "all", "redact": true, "store_payloads": true, "quiet_tty": true, "muted": [], "intel": true,
        "geo": true, "remote": "critical", "tg_token": "", "tg_chat": "", "ntfy_url": "", "ntfy_token": "",
        "daily_report": true, "honey": true, "heartbeat_url": "", "ask_new": "off", "vt_key": "", "usb_guard": false,
        "retention_days": 30, "show_standard": false, "server_on": false, "server_port": 8788, "join_code": "",
        "upstream_control": false, "ai_watch": true, "vulns": true, "vulns_osv": false})
    .as_object()
    .cloned()
    .unwrap()
}

pub struct State {
    pub profile: Profile,
    pub execp: ExecProfile,
    /// state.json: mode, until, settings, …
    pub state: Map<String, Value>,
    last_alert: HashMap<String, f64>,
    dns: HashMap<String, (String, f64)>,
    known_pids: HashMap<u32, String>,
    hashes: HashMap<(String, u64, u64), Option<String>>,
    pub tray: VecDeque<Value>,
    pub tray_seq: u64,
    pub tray_seen: f64,
    rate: HashMap<String, u64>,
}

pub struct Engine {
    pub store: Store,
    pub st: Mutex<State>,
    pub data_dir: PathBuf,
    pub user: Option<String>,
    pub started: f64,
    pub sources: Mutex<Vec<SourceStatus>>,
    eph: (u16, u16),
    /// Дополнительные модули (features/), заполняются при запуске.
    pub features: OnceLock<Vec<Arc<dyn Feature>>>,
}

fn sev_order(l: &str) -> u8 {
    match l {
        "critical" => 0,
        "serious" => 1,
        "warning" => 2,
        _ => 3,
    }
}

impl Engine {
    pub fn new(data_dir: PathBuf, profile_path: PathBuf, user: Option<String>) -> Result<Self, String> {
        std::fs::create_dir_all(&data_dir).map_err(|e| format!("{}: {e}", data_dir.display()))?;
        sys::secure_dir(&data_dir);
        let store = Store::open(&data_dir.join("netmon.db").to_string_lossy()).map_err(|e| tr!("база: {}", e))?;
        let profile = Profile::load(profile_path.clone());
        let stem = profile_path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or("profile".into());
        let execp = ExecProfile::load(profile_path.with_file_name(format!("{stem}_exec.yaml")));
        let sp = data_dir.join("state.json");
        let mut state: Map<String, Value> = std::fs::read_to_string(&sp)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_else(|| {
                json!({"mode": if profile.len() == 0 { "learn" } else { "monitor" }, "until": null})
                    .as_object().cloned().unwrap()
            });
        let mut settings = default_settings();
        if let Some(s) = state.get("settings").and_then(|s| s.as_object()) {
            for (k, v) in s {
                settings.insert(k.clone(), v.clone());
            }
        }
        crate::l10n::apply(settings.get("lang").and_then(|v| v.as_str()).unwrap_or("auto"), user.as_deref());
        state.insert("settings".into(), Value::Object(settings));
        Ok(Engine {
            store,
            st: Mutex::new(State {
                profile,
                execp,
                state,
                last_alert: HashMap::new(),
                dns: HashMap::new(),
                known_pids: HashMap::new(),
                hashes: HashMap::new(),
                tray: VecDeque::new(),
                tray_seq: 0,
                tray_seen: 0.0,
                rate: HashMap::new(),
            }),
            data_dir,
            user,
            started: now(),
            sources: Mutex::new(Vec::new()),
            eph: sys::eph_range(),
            features: OnceLock::new(),
        })
    }

    pub fn save_state(&self, st: &State) {
        let p = self.data_dir.join("state.json");
        let tmp = p.with_extension("tmp");
        if std::fs::write(&tmp, Value::Object(st.state.clone()).to_string()).is_ok() {
            sys::secure_token_file(&tmp, None);
            let _ = std::fs::rename(&tmp, &p);
        }
    }

    pub fn setting(st: &State, k: &str) -> Value {
        st.state.get("settings").unwrap_or(&Value::Null).get(k).cloned().unwrap_or(Value::Null)
    }

    /// Режим (обучение по таймеру заканчивается само).
    pub fn mode(&self, st: &mut State) -> String {
        let m = st.state.get("mode").unwrap_or(&Value::Null).as_str().unwrap_or("monitor").to_string();
        if m == "learn" {
            if let Some(u) = st.state.get("until").unwrap_or(&Value::Null).as_f64() {
                if now() > u {
                    self.set_mode(st, "monitor", None);
                    return "monitor".into();
                }
            }
        }
        m
    }

    pub fn set_mode(&self, st: &mut State, mode: &str, hours: Option<f64>) {
        st.state.insert("mode".into(), json!(mode));
        st.state.insert("until".into(), match (mode, hours) {
            ("learn", Some(h)) => json!(now() + h * 3600.0),
            _ => Value::Null,
        });
        self.save_state(st);
        if mode == "monitor" {
            if st.profile.dirty {
                st.profile.save();
            }
            if st.execp.dirty {
                st.execp.save();
            }
        }
    }

    pub fn set_settings(self: &Arc<Self>, kw: &Map<String, Value>) -> Result<(), String> {
        self.set_settings_inner(kw)?;
        for f in self.feats() {
            f.on_settings(self, kw);
        }
        Ok(())
    }

    fn set_settings_inner(&self, kw: &Map<String, Value>) -> Result<(), String> {
        let mut st = self.lock();
        let s = st.state.get_mut("settings").and_then(|s| s.as_object_mut()).unwrap();
        if let Some(n) = kw.get("notify").and_then(|v| v.as_str()) {
            if ["all", "critical", "off"].contains(&n) {
                s.insert("notify".into(), json!(n));
            }
        }
        for k in BOOL_SETTINGS {
            if let Some(v) = kw.get(*k) {
                s.insert(k.to_string(), json!(v.as_bool().unwrap_or(v.as_i64().unwrap_or(0) != 0)));
            }
        }
        for k in ["tg_token", "tg_chat", "ntfy_url", "ntfy_token", "heartbeat_url", "vt_key", "ai_key"] {
            if let Some(v) = kw.get(k).and_then(|v| v.as_str()) {
                s.insert(k.into(), json!(v.trim().chars().take(300).collect::<String>()));
            }
        }
        if let Some(d) = kw.get("retention_days").and_then(|v| v.as_i64()) {
            if RETENTION.contains(&d) {
                s.insert("retention_days".into(), json!(d));
            }
        }
        if let Some(l) = kw.get("lang").and_then(|v| v.as_str()) {
            const LANGS: &[&str] = &["auto", "ru", "en", "kk", "zh", "es", "pt", "fr", "de", "tr", "ja", "ar"];
            if LANGS.contains(&l) {
                s.insert("lang".into(), json!(l));
                crate::l10n::apply(l, self.user.as_deref());
            }
        }
        if let Some(r) = kw.get("remote").and_then(|v| v.as_str()) {
            if ["all", "critical", "off"].contains(&r) {
                s.insert("remote".into(), json!(r));
            }
        }
        let mut muted: Vec<String> = s["muted"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        if let Some(m) = kw.get("mute").and_then(|v| v.as_str()) {
            muted.push(m.into());
        }
        if let Some(m) = kw.get("unmute").and_then(|v| v.as_str()) {
            muted.retain(|x| x != m);
        }
        muted.sort();
        muted.dedup();
        s.insert("muted".into(), json!(muted));
        self.save_state(&st);
        Ok(())
    }

    pub fn public_settings(st: &State) -> Value {
        let mut out = Map::new();
        if let Some(s) = st.state.get("settings").unwrap_or(&Value::Null).as_object() {
            for (k, v) in s {
                if SECRET_SETTINGS.contains(&k.as_str()) {
                    out.insert(format!("{k}_set"), json!(v.as_str().is_some_and(|x| !x.is_empty())));
                } else {
                    out.insert(k.clone(), v.clone());
                }
            }
        }
        Value::Object(out)
    }

    /// Блокировка состояния; паника в одном потоке не должна останавливать всю службу.
    pub fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn feats(&self) -> &[Arc<dyn Feature>] {
        self.features.get().map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// Значение настройки (без внешней блокировки).
    pub fn get_setting(&self, k: &str) -> Value {
        Self::setting(&self.lock(), k)
    }

    /// Поднять тревогу из модуля (блокировка движка берётся здесь).
    #[allow(clippy::too_many_arguments)]
    pub fn raise(&self, severity: &str, kind: &str, exe: &str, key: &str, title: &str, detail: &str, reasons: Vec<Flag>,
        allows: Vec<Value>, pid: Option<u32>, std: Option<String>) -> Option<i64> {
        let mut st = self.lock();
        self.alert(&mut st, severity, kind, exe, key, title, detail, reasons, allows, pid, std)
    }

    /// Обучение сейчас?
    pub fn learning(&self) -> bool {
        let mut st = self.lock();
        self.mode(&mut st) == "learn"
    }

    pub fn hide_std(&self) -> bool {
        Self::setting(&self.lock(), "show_standard") != true
    }

    // ------------------------------------------------------------------ события
    pub fn handle(self: &Arc<Self>, ev: RawEvent) {
        match ev {
            RawEvent::Dns { ip, name } => {
                let mut st = self.lock();
                // жёсткий предел: при переполнении убрать старую половину (в среднем O(1) на ответ)
                if st.dns.len() >= DNS_MAX && !st.dns.contains_key(&ip) {
                    let mut ts: Vec<f64> = st.dns.values().map(|v| v.1).collect();
                    let mid = ts.len() / 2;
                    let cut = *ts.select_nth_unstable_by(mid, |a, b| a.total_cmp(b)).1;
                    st.dns.retain(|_, v| v.1 > cut);
                    if st.dns.len() >= DNS_MAX {
                        st.dns.clear(); // все с одним временем — не держим лишнее
                    }
                    st.dns.shrink_to_fit();
                }
                st.dns.insert(ip.clone(), (name.clone(), now()));
                drop(st);
                self.store.set_domain(&ip, &name);
                for f in self.feats() {
                    f.on_dns(self, &ip, &name);
                }
            }
            RawEvent::Exec { pid, ppid, uid, filename, .. } => self.on_exec(pid, ppid, uid, &filename),
            RawEvent::Conn { kind, proto, pid, addr, rport, lport } => self.on_conn(kind, proto, pid, &addr, rport, lport),
        }
    }

    fn on_exec(self: &Arc<Self>, pid: u32, ppid: u32, uid: u32, filename: &str) {
        let mut st = self.lock();
        let learning = self.mode(&mut st) == "learn";
        let Some(c) = execcheck::check(&mut st.execp, learning, pid, ppid, uid, filename) else { return };
        if st.execp.dirty && !learning {
            st.execp.save();
        }
        let mut row = c.row;
        let std = row["std"].as_str().unwrap_or("").to_string();
        if let Some((sev, key, detail, reasons, allows)) = c.alert {
            let exe = row["exe"].as_str().unwrap_or("").to_string();
            let aid = self.alert(&mut st, &sev, "exec", &exe, &key, tl("Подозрительный запуск программы"), &detail, reasons,
                allows, Some(pid), Some(std));
            row.insert("alert_id".into(), json!(aid));
        }
        drop(st);
        let id = self.store.insert("execs", &row);
        row.insert("id".into(), json!(id));
        for f in self.feats() {
            f.on_exec(self, &row);
        }
    }

    fn listen_spec(&self, proto: &str, port: u16, host: &str) -> String {
        let scope = if explain::is_loopback(host) { "local" } else { "any" };
        let eph = port >= self.eph.0 && port <= self.eph.1;
        format!("{proto}/{}/{scope}", if eph { "eph".to_string() } else { port.to_string() })
    }

    /// SHA-256 файла программы: кэш по (путь, mtime, размер); файл читается потоком и вне
    /// блокировки движка (бывают файлы в сотни МБ).
    fn exe_hash(&self, real: &str) -> Option<String> {
        let (m, s) = sys::exe_mtime_size(real)?;
        let key = (real.to_string(), m, s);
        if let Some(h) = self.lock().hashes.get(&key) {
            return h.clone();
        }
        let h = sha256_file(real);
        let mut st = self.lock();
        if st.hashes.len() > 5000 {
            st.hashes.clear();
            st.hashes.shrink_to_fit();
        }
        st.hashes.insert(key, h.clone());
        h
    }

    fn seen_proc(&self, st: &mut State, info: &ProcInfo, sha: Option<String>) {
        if info.pid != 0 && st.known_pids.get(&info.pid) == Some(&info.exe) {
            return;
        }
        if info.pid != 0 {
            if st.known_pids.len() > 20000 {
                st.known_pids.clear();
            }
            st.known_pids.insert(info.pid, info.exe.clone());
        }
        let real = info.real.as_deref();
        let package = real.and_then(sys::package_of);
        let sha = real.and(sha);
        self.store.upsert_proc(&info.exe, real, &info.comm, package.as_deref(), &info.user, &info.cmdline, &info.parent,
            sha.as_deref());
        let learning = self.mode(st) == "learn";
        let exe = info.exe.clone();
        let Some(p) = st.profile.progs.get_mut(&exe) else { return };
        let (Some(real), Some(sha)) = (real, sha) else { return };
        if learning {
            p["exe"] = json!(real);
            p["sha256"] = json!(sha);
            st.profile.dirty = true;
            return;
        }
        let known = p["sha256"].as_str().map(str::to_string);
        if p["exe"].as_str() != Some(real) || known.is_none() || known.as_deref() == Some(sha.as_str()) {
            return;
        }
        if sys::package_verified(real) {
            p["sha256"] = json!(sha); // файл совпадает с пакетом — это обновление
            st.profile.save();
            return;
        }
        let mut reasons: Vec<Flag> = vec![
            ("critical", tr!("Файл {} отличается от того, что был при обучении.", real)),
            ("info", tl("Если программа только что обновилась — это нормально, разрешите. Если обновлений не было — файл \
                могли подменить.").into()),
        ];
        reasons.extend(program_flags(Some(real), info.deleted, package.as_deref()));
        self.alert(st, "critical", "hash", &exe, &format!("hash:{exe}:{sha}"), tl("Исполняемый файл изменён"),
            &tr!("{}: sha256 не совпадает с профилем", real), reasons,
            vec![json!({"label": tl("Принять новую версию"), "type": "hash", "sha256": sha, "real": real})], Some(info.pid), None);
    }

    fn describe(kind: &str, proto: &str, raddr: &str, lport: &str, rport: u16, dest: Option<&Value>, port: &Value) -> String {
        let name = port["name"].as_str().unwrap_or("?");
        let pn = if name == "?" || port["num"] == "eph" { tl("нестандартный") } else { name };
        if kind == "listen" {
            let w = if raddr == "any" { tl("все интерфейсы") } else { tl("только этот компьютер") };
            return tr!("{} порт {} ({}), доступен: {}", proto.to_uppercase(), lport, pn, w);
        }
        let d = dest.map(dest_text).unwrap_or_else(|| "?".into());
        if kind == "in" {
            tr!("входящее подключение от {}, порт {}/{} ({})", d, proto, lport, pn)
        } else {
            tr!("подключение к {}, порт {}/{} ({})", d, proto, rport, pn)
        }
    }

    fn on_conn(self: &Arc<Self>, kind: &'static str, proto: &'static str, pid: u32, addr: &str, rport: u16, lport: u16) {
        let info = if pid != 0 {
            sys::proc_info(pid)
        } else {
            ProcInfo { exe: sys::UNKNOWN.into(), comm: "?".into(), user: "?".into(), ..Default::default() }
        };
        if pid != 0 && pid == sys::my_pid() {
            return; // сам netmon (локальный API)
        }
        let exe = info.exe.clone();
        let (raddr, lport_s, rport, spec) = match kind {
            "listen" => {
                let spec = self.listen_spec(proto, lport, addr);
                let parts: Vec<&str> = spec.split('/').collect();
                (parts[2].to_string(), parts[1].to_string(), 0u16, Some(spec))
            }
            "in" => (addr.to_string(), lport.to_string(), 0, None),
            _ => (addr.to_string(), "0".to_string(), rport, None),
        };
        let local = kind != "listen" && explain::is_loopback(&raddr);
        let dns_name = if local || kind == "listen" { None } else { self.lock().dns.get(&raddr).map(|d| d.0.clone()) };
        // нет имени из DNS: спросить модули (имя сайта из TLS/QUIC — SNI), вне блокировки
        let other = if kind == "out" && !local && dns_name.is_none() {
            self.feats().iter().find_map(|f| f.conn_domain(proto, lport, &raddr, rport))
        } else {
            None
        };
        // хеш файла — до блокировки движка (и только для нового процесса)
        let fresh = info.pid == 0 || self.lock().known_pids.get(&info.pid) != Some(&info.exe);
        let sha = if fresh { info.real.as_deref().and_then(|r| self.exe_hash(r)) } else { None };
        let mut st = self.lock();
        st.profile.reload_if_changed();
        let (domain, dsrc) = match (dns_name, other) {
            (Some(d), _) => (Some(d), Some("dns")),
            (None, Some(d)) => (Some(d), Some("sni")),
            _ => (None, None),
        };
        self.seen_proc(&mut st, &info, sha);
        self.store.add_flow(kind, proto, &exe, pid, &info.comm, &raddr, rport, &lport_s, domain.as_deref(), dsrc);
        if !self.feats().is_empty() {
            let learning = self.mode(&mut st) == "learn";
            drop(st);
            let c = ConnCtx { kind, proto, info: &info, raddr: &raddr, rport, lport: &lport_s,
                sport: if kind == "listen" { 0 } else { lport }, domain: domain.as_deref(), local, learning };
            for f in self.feats() {
                f.on_conn(self, &c);
            }
            st = self.lock();
        }
        if local {
            return;
        }
        if pid == 0 {
            return; // владельца не нашли (сокет уже закрыт или чужое пространство имён) — только в историю
        }
        *st.rate.entry(exe.clone()).or_default() += 1;
        if self.mode(&mut st) == "learn" {
            let p = st.profile.entry(&exe);
            if profile::learn(p, kind, proto, rport, spec.as_deref(), &raddr, domain.as_deref(), dsrc == Some("dns")) {
                st.profile.dirty = true;
            }
            if st.profile.dirty && now() as u64 % 30 == 0 {
                st.profile.save();
            }
            return;
        }
        self.check(&mut st, &info, kind, proto, &raddr, rport, &lport_s, spec.as_deref(), domain.as_deref(), dsrc);
    }

    #[allow(clippy::too_many_arguments)]
    fn check(&self, st: &mut State, info: &ProcInfo, kind: &str, proto: &str, raddr: &str, rport: u16, lport: &str,
        spec: Option<&str>, domain: Option<&str>, dsrc: Option<&str>) {
        let exe = info.exe.as_str();
        let package = info.real.as_deref().and_then(sys::package_of);
        let mut pflags = program_flags(info.real.as_deref(), info.deleted, package.as_deref());
        if info.other_net {
            pflags.push(("info", tr!("Программа {} (отдельная сеть Docker/Podman).", tl(crate::standard::CONTAINER_MARK))));
        }
        let dest = (kind != "listen").then(|| dest_info(raddr, domain, dsrc));
        let port_num: Option<u16> = if kind == "out" { Some(rport) } else { lport.parse().ok() };
        let port = port_info(proto, port_num);
        let where_ = Self::describe(kind, proto, raddr, lport, rport, dest.as_ref(), &port);
        let who = format!("{} (pid {})", short(exe), if info.pid != 0 { info.pid.to_string() } else { "?".into() });
        if dest.as_ref().is_some_and(|d| d["scope"] == "multicast") {
            return; // DHCPv6, mDNS, SSDP — служебные рассылки
        }
        // интерпретатор был в профиле до того, как скрипты стали различаться
        if st.profile.get(exe).is_none() && info.script.is_some() {
            if let Some((interp, _)) = exe.split_once(' ') {
                if st.profile.get(interp).is_some() {
                    let p = st.profile.entry(exe);
                    profile::learn(p, kind, proto, rport, spec, raddr, domain, dsrc == Some("dns"));
                    st.profile.save();
                    return;
                }
            }
        }
        if info.tty && Self::setting(st, "quiet_tty") != false {
            // запущено вручную из терминала: дообучаемся молча
            let p = st.profile.entry(exe);
            if profile::learn(p, kind, proto, rport, spec, raddr, domain, dsrc == Some("dns")) {
                st.profile.save();
            }
            return;
        }
        let pid = (info.pid != 0).then_some(info.pid);
        let Some(p) = st.profile.get(exe).cloned() else {
            let mut reasons: Vec<Flag> = vec![
                ("serious", tl("Этой программы не было среди тех, что выходили в сеть во время обучения.").into()),
                ("info", tr!("Первое действие: {}.", where_)),
            ];
            if let Some(d) = &dest {
                reasons.extend(flow_flags(d, &port, kind));
            } else if let Some(s) = port["suspicious"].as_str() {
                reasons.push(("serious", tr!("Порт {}: {}.", port["num"], s)));
            }
            reasons.extend(pflags);
            self.alert(st, "critical", "new_program", exe, &format!("new:{exe}"), tl("Новая программа в сети"),
                &format!("{who}: {where_}"), reasons,
                vec![json!({"label": tl("Доверять программе (начать изучать)"), "type": "program"})], pid, None);
            return;
        };
        if kind == "listen" {
            let spec = spec.unwrap_or("");
            if spec.starts_with("udp/eph/") || list(&p, "listen").iter().any(|s| s == spec) {
                return;
            }
            let any = spec.ends_with("/any");
            let sev = if any { "critical" } else { "warning" };
            let known = list(&p, "listen").join(", ");
            let mut reasons: Vec<Flag> = vec![
                (if any { "serious" } else { "warning" }, tr!("Программа открыла порт для входящих подключений: {}.", where_)),
                ("info", tr!("При обучении она слушала: {}.", if known.is_empty() { tl("ни одного") } else { &known })),
            ];
            if any {
                reasons.push(("warning", tl("Порт доступен с других компьютеров сети — так работают серверы, но и бэкдоры тоже.").into()));
            }
            if let Some(s) = port["suspicious"].as_str() {
                reasons.push(("serious", tr!("Порт {}: {}.", port["num"], s)));
            }
            reasons.extend(pflags);
            self.alert(st, sev, "new_listen", exe, &format!("listen:{exe}|{spec}"), tl("Новый слушающий порт"),
                &tr!("{} слушает {}", who, spec), reasons,
                vec![json!({"label": tr!("Разрешить порт {}", spec), "type": "listen", "spec": spec})], pid, None);
            return;
        }
        let dest = dest.unwrap();
        if kind == "in" {
            if dest["scope"] == "internet" && p["inbound_internet"] != true {
                let mut reasons: Vec<Flag> = vec![
                    ("warning", tr!("К программе подключились извне: {}.", where_)),
                    ("info", tl("Для домашнего компьютера это необычно, если вы не держите на нём сервер.").into()),
                ];
                reasons.extend(pflags);
                self.alert(st, "warning", "inbound", exe, &format!("in:{exe}|{raddr}"), tl("Входящее подключение из интернета"),
                    &format!("{who}: {where_}"), reasons,
                    vec![json!({"label": tl("Разрешить входящие из интернета"), "type": "inbound_internet"})], pid, None);
            }
            return;
        }
        let pport = format!("{proto}/{rport}");
        let name = short(exe);
        let lan_ok = profile::is_browser(&name) && dest["scope"] == "lan";
        let ports = list(&p, "remote_ports");
        let has_port = ports.contains(&pport);
        if !has_port && profile::any_hosts(&name) {
            add_to(st.profile.entry(exe), "remote_ports", &pport);
            st.profile.save();
        } else if !has_port && !lan_ok {
            let usual = if ports.is_empty() { tl("никакие").to_string() } else { ports.join(", ") };
            let pdesc = if port["name"] == "?" {
                port["text"].as_str().unwrap_or("").to_string()
            } else {
                format!("{} — {}", port["name"].as_str().unwrap_or(""), port["text"].as_str().unwrap_or(""))
            };
            let mut reasons: Vec<Flag> = vec![
                ("serious", tr!("Программа раньше никогда не подключалась к порту {} ({}).", pport, pdesc)),
                ("info", tr!("При обучении она использовала порты: {}.", usual)),
                ("info", tr!("Куда: {}.", dest_text(&dest))),
            ];
            reasons.extend(flow_flags(&dest, &port, "out"));
            reasons.extend(pflags);
            self.alert(st, "critical", "new_port", exe, &format!("port:{exe}|{pport}"), tl("Необычный порт"),
                &format!("{who} → {}:{rport}", dest_text(&dest)), reasons,
                vec![json!({"label": tr!("Разрешить порт {}", pport), "type": "port", "port": pport})], pid, None);
        } else if !profile::any_hosts(&name) && !exe.starts_with("/usr/lib/apt/methods/") && !lan_ok
            && !host_known(&p, raddr, domain)
        {
            let hosts = list(&p, "hosts");
            let mut sample = hosts.iter().take(6).cloned().collect::<Vec<_>>().join(", ");
            if hosts.len() > 6 {
                sample += " …";
            }
            let mut reasons: Vec<Flag> = vec![
                ("warning", tr!("Порт обычный ({}), но такого адреса у программы раньше не было: {}.", port["name"].as_str().unwrap_or("?"), dest_text(&dest))),
                ("info", tr!("Известные адреса программы: {}.", if sample.is_empty() { tl("нет") } else { &sample })),
            ];
            reasons.extend(flow_flags(&dest, &port, "out"));
            reasons.extend(pflags);
            let allow_host = if dsrc == Some("dns") { domain.unwrap_or(raddr) } else { raddr };
            let mut allows = vec![json!({"label": tr!("Разрешить {}", allow_host), "type": "host", "host": allow_host})];
            if let Some(d) = domain.filter(|d| d.contains('.')) {
                let parts: Vec<&str> = d.split('.').collect();
                let base = parts[parts.len() - 2..].join(".");
                allows.push(json!({"label": tr!("Разрешить *.{}", base), "type": "host", "host": format!("*.{base}")}));
            }
            allows.push(json!({"label": tl("Разрешить любые адреса"), "type": "hosts_any"}));
            self.alert(st, "warning", "new_host", exe, &format!("host:{exe}|{raddr}"), tl("Новый адрес"),
                &format!("{who} → {}:{rport}", dest_text(&dest)), reasons, allows, pid, None);
        }
    }

    // ------------------------------------------------------------------ тревоги
    #[allow(clippy::too_many_arguments)]
    pub fn alert(&self, st: &mut State, severity: &str, kind: &str, exe: &str, key: &str, title: &str, detail: &str,
        mut reasons: Vec<Flag>, allows: Vec<Value>, pid: Option<u32>, std: Option<String>) -> Option<i64> {
        let t = now();
        if !self.store.q("SELECT 1 FROM alerts WHERE key=? AND status='new' LIMIT 1", &[p(key)]).is_empty() {
            return None;
        }
        if t - st.last_alert.get(key).copied().unwrap_or(0.0) < COOLDOWN {
            return None;
        }
        let mut allows = allows;
        let (mut title_s, mut detail_s) = (title.to_string(), detail.to_string());
        if !self.feats().is_empty() {
            let settings = st.state.get("settings").unwrap_or(&Value::Null).as_object().cloned().unwrap_or_default();
            let mut d = crate::features::AlertDraft { severity, kind, exe, key, title: title_s, detail: detail_s,
                reasons, allows, pid, keep: true };
            for f in self.feats() {
                f.amend_alert(self, &mut d, &settings);
            }
            if !d.keep {
                return None;
            }
            (title_s, detail_s, reasons, allows) = (d.title, d.detail, d.reasons, d.allows);
        }
        let (title, detail) = (title_s.as_str(), detail_s.as_str());
        if st.last_alert.len() >= 5000 {
            // старше COOLDOWN уже ничего не значат
            st.last_alert.retain(|_, v| t - *v < COOLDOWN);
            if st.last_alert.len() >= 5000 {
                st.last_alert.clear();
            }
            st.last_alert.shrink_to_fit();
        }
        st.last_alert.insert(key.to_string(), t);
        reasons.sort_by_key(|r| sev_order(r.0));
        let mut full = allows;
        if let Some(pid) = pid {
            // время запуска — чтобы потом не завершить чужой процесс с тем же (переиспользованным) pid
            let start = sys::proc_usage(pid).and_then(|u| u.start);
            full.push(json!({"label": tr!("Завершить процесс {}", pid), "type": "kill", "pid": pid, "start": start}));
        }
        full.push(json!({"label": tl("Отметить просмотренным"), "type": "ack"}));
        full.push(json!({"label": tl("Не присылать уведомления об этой программе"), "type": "mute"}));
        let rs: Vec<Value> = reasons.iter().map(|(l, t)| json!({"level": l, "text": t})).collect();
        let rs_json = Value::Array(rs.clone());
        let std = std.unwrap_or_else(|| crate::standard::alert_reason(kind, detail, &rs));
        let (_, aid) = self.store.x(
            "INSERT INTO alerts(ts, severity, kind, exe, key, title, detail, reasons, allow, std) VALUES(?,?,?,?,?,?,?,?,?,?)",
            &[p(t), p(severity), p(kind), p(exe), p(key), p(title), p(detail), p(Value::Array(rs).to_string()),
                p(Value::Array(full.clone()).to_string()), p(std.clone())]);
        println!("{}: {title} — {detail}", severity.to_uppercase());
        let _ = std::fs::OpenOptions::new().create(true).append(true).open(self.data_dir.join("alerts.log")).and_then(|mut f| {
            use std::io::Write;
            writeln!(f, "{}", json!({"time": t, "severity": severity, "title": title, "detail": detail, "exe": exe}))
        });
        if !self.feats().is_empty() {
            let row: Row = json!({"id": aid, "ts": t, "severity": severity, "kind": kind, "exe": exe, "key": key,
                "title": title, "detail": detail, "reasons": rs_json, "allow": full, "std": std, "status": "new"})
                .as_object().cloned().unwrap_or_default();
            let settings = st.state.get("settings").unwrap_or(&Value::Null).as_object().cloned().unwrap_or_default();
            for f in self.feats() {
                f.on_alert(self, &row, &settings);
            }
        }
        let muted = Self::setting(st, "muted").as_array().is_some_and(|a| a.iter().any(|x| x == exe));
        if !std.is_empty() && Self::setting(st, "show_standard") != true {
            return Some(aid); // стандартное поведение: в историю, без уведомлений
        }
        let level = if muted { "off".to_string() } else { Self::setting(st, "notify").as_str().unwrap_or("all").to_string() };
        if level == "all" || (level == "critical" && severity == "critical") {
            if t - st.tray_seen < 20.0 {
                st.tray_seq += 1;
                let item = json!({"seq": st.tray_seq, "ts": t, "id": aid, "title": title, "detail": detail,
                    "urgency": if severity == "critical" { "critical" } else { "normal" }, "severity": severity, "exe": exe,
                    "actions": full.iter().map(|a| json!({"label": a["label"], "type": a["type"]})).collect::<Vec<_>>(),
                    "frag": null});
                st.tray.push_back(item);
                if st.tray.len() > 50 {
                    st.tray.pop_front();
                }
            } else {
                sys::notify(self.user.as_deref(), title, detail, severity == "critical");
            }
        }
        Some(aid)
    }

    pub fn ack_all(&self, kind: Option<&str>, exe: Option<&str>) -> usize {
        let mut sql = "UPDATE alerts SET status='ack' WHERE status='new'".to_string();
        let mut args = Vec::new();
        if let Some(k) = kind {
            sql += " AND kind=?";
            args.push(p(k));
        }
        if let Some(e) = exe {
            sql += " AND exe=?";
            args.push(p(e));
        }
        self.store.x(&sql, &args).0
    }

    pub fn resolve(self: &Arc<Self>, aid: i64, idx: usize) -> Result<String, String> {
        let rows = self.store.q("SELECT * FROM alerts WHERE id=?", &[p(aid)]);
        let a = rows.first().ok_or(tl("нет такой тревоги"))?;
        let allows: Vec<Value> = serde_json::from_str(a["allow"].as_str().unwrap_or("[]")).unwrap_or_default();
        let mut act = allows.get(idx).cloned().ok_or(tl("нет такого действия"))?;
        let exe = a["exe"].as_str().unwrap_or("").to_string();
        let set = |s: &str| {
            self.store.x("UPDATE alerts SET status=? WHERE id=?", &[p(s), p(aid)]);
            Ok(s.to_string())
        };
        let t = act["type"].as_str().unwrap_or("").to_string();
        match t.as_str() {
            "mute" => {
                let mut kw = Map::new();
                kw.insert("mute".into(), json!(exe));
                self.set_settings(&kw)?;
                return set("ack");
            }
            "ack" => return set("ack"),
            "kill" => {
                let pid = act["pid"].as_u64().ok_or(tl("нет pid"))? as u32;
                let cur = sys::proc_usage(pid).and_then(|u| u.start);
                if !same_process(cur, act["start"].as_f64(), a["ts"].as_f64()) {
                    return Err(tr!("pid {} занят другим процессом, запущенным после тревоги", pid));
                }
                sys::kill(pid, &exe)?;
                return set("blocked");
            }
            _ => {}
        }
        for f in self.feats() {
            if let Some(r) = f.resolve(self, &act, a) {
                let status = r?;
                return set(&status);
            }
        }
        if ["block_ip", "block_domain", "block_exe", "ask_allow", "ask_keep", "usb_allow", "usb_block", "file_allow"]
            .contains(&t.as_str()) {
            return Err(tl("это действие сейчас недоступно (модуль не запущен)").into());
        }
        let mut st = self.lock();
        if t.starts_with("exec_") {
            st.execp.allow(&act);
            drop(st);
            return set("allowed");
        }
        if t == "program" {
            self.learn_from_history(&mut st, &exe);
        } else {
            let pr = st.profile.entry(&exe);
            match t.as_str() {
                "listen" => {
                    add_to(pr, "listen", act["spec"].as_str().unwrap_or(""));
                }
                "port" => {
                    add_to(pr, "remote_ports", act["port"].as_str().unwrap_or(""));
                }
                "host" => {
                    if pr["hosts"] != "any" {
                        add_to(pr, "hosts", act["host"].as_str().unwrap_or(""));
                    }
                }
                "hosts_any" => pr["hosts"] = json!("any"),
                "inbound_internet" => pr["inbound_internet"] = json!(true),
                "limit" => {
                    let f = act["field"].as_str().unwrap_or("max_conns").to_string();
                    let v = act["value"].as_i64().unwrap_or(0).max(pr[&f].as_i64().unwrap_or(0));
                    pr[f] = json!(v);
                }
                "hash" => {
                    pr["exe"] = act["real"].take();
                    pr["sha256"] = act["sha256"].take();
                }
                other => return Err(tr!("неизвестное действие {}", other)),
            }
        }
        st.profile.save();
        self.recheck_open(&st, &exe);
        drop(st);
        set("allowed")
    }

    fn learn_from_history(&self, st: &mut State, exe: &str) {
        let flows = self.store.q("SELECT * FROM flows WHERE exe=?", &[p(exe)]);
        let pr = st.profile.entry(exe);
        for f in flows {
            let s = |k: &str| f[k].as_str().unwrap_or("").to_string();
            if s("kind") == "listen" {
                add_to(pr, "listen", &format!("{}/{}/{}", s("proto"), s("lport"), s("raddr")));
            } else if s("kind") == "out" && !explain::is_loopback(&s("raddr")) {
                let dom = (s("domain_src") == "dns").then(|| s("domain")).filter(|d| !d.is_empty());
                profile::learn(pr, "out", &s("proto"), f["rport"].as_u64().unwrap_or(0) as u16, None, &s("raddr"),
                    dom.as_deref(), dom.is_some());
            }
        }
    }

    /// Другие открытые тревоги программы, которые профиль теперь покрывает.
    fn recheck_open(&self, st: &State, exe: &str) {
        let Some(pr) = st.profile.get(exe) else { return };
        for a in self.store.q("SELECT id, key FROM alerts WHERE exe=? AND status='new'", &[p(exe)]) {
            let key = a["key"].as_str().unwrap_or("");
            let covered = if key == format!("new:{exe}") {
                true
            } else if let Some(port) = key.strip_prefix(&format!("port:{exe}|")) {
                list(pr, "remote_ports").iter().any(|x| x == port)
            } else if let Some(ip) = key.strip_prefix(&format!("host:{exe}|")) {
                host_known(pr, ip, None)
            } else if let Some(spec) = key.strip_prefix(&format!("listen:{exe}|")) {
                list(pr, "listen").iter().any(|x| x == spec)
            } else {
                false
            };
            if covered {
                self.store.x("UPDATE alerts SET status='allowed' WHERE id=?", &[a["id"].clone()]);
            }
        }
    }

    /// Раз в час: срок хранения; раз в минуту: сохранить профиль при обучении.
    pub fn maintenance_loop(self: &Arc<Self>) {
        let mut last_prune = 0.0;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(30));
            let days = {
                let mut st = self.lock();
                if st.profile.dirty {
                    st.profile.save();
                }
                if st.execp.dirty {
                    st.execp.save();
                }
                let _ = self.mode(&mut st);
                st.rate.clear();
                Self::setting(&st, "retention_days").as_i64().unwrap_or(30)
            };
            for f in self.feats() {
                f.tick(self);
            }
            if now() - last_prune > 3600.0 {
                last_prune = now();
                self.store.prune(days);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kill_checks_start_time() {
        assert!(same_process(Some(100.0), Some(100.3), Some(50.0)));
        assert!(!same_process(Some(200.0), Some(100.0), Some(300.0))); // pid переиспользован
        assert!(same_process(Some(100.0), None, Some(150.0)));
        assert!(!same_process(Some(160.0), None, Some(150.0))); // запущен после тревоги
        assert!(same_process(None, Some(1.0), Some(1.0)));
    }

    #[test]
    fn streaming_sha256() {
        let d = std::env::temp_dir().join(format!("netmon-sha-{}", std::process::id()));
        std::fs::write(&d, vec![b'a'; 200_000]).unwrap();
        let want: String = Sha256::digest(vec![b'a'; 200_000]).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(sha256_file(d.to_str().unwrap()), Some(want));
        let _ = std::fs::remove_file(&d);
        assert_eq!(sha256_file("/nonexistent/x"), None);
    }
}
