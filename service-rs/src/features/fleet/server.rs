//! Сервер: принимает данные компьютеров-клиентов по TLS (порт 8788 на всех интерфейсах) и хранит
//! их отдельно: data/hosts/<hid>/netmon.db + snapshot.json, список — data/hosts/hosts.json
//! (те же файлы, что у прежней службы).
use crate::l10n::tl;

use super::code::{self, sha256_hex, token_urlsafe};
use super::http::{self, MAX_BODY, MAX_HELLO, MAX_RAW};
use super::remote::{self, Remote};
use super::tls;
use crate::engine::Engine;
use crate::store::{now, p, Row};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// таблицы с автоинкрементным id: новые строки отправляются по курсору id
pub const SYNC_ID: &[&str] = &["alerts", "events", "execs", "payloads", "file_access", "kernel_events", "auth_events",
    "usb_events", "persist_changes"];
/// таблицы, где строки обновляются на месте: отправляются по времени изменения
pub const SYNC_TS: &[(&str, &str)] = &[("flows", "last_seen"), ("procs", "last_seen"), ("dnsq", "last_seen"),
    ("dest_hour", "ts"), ("traffic", "ts")];
const ONLINE_SEC: f64 = 90.0;
const MAX_CONNS: usize = 64;
/// Одновременных соединений с одного адреса.
const MAX_PER_IP: usize = 4;
/// Общий срок на TLS-рукопожатие и заголовок, на тело запроса.
#[cfg_attr(not(feature = "tls"), allow(dead_code))]
const HEAD_SECS: u64 = 10;
#[cfg_attr(not(feature = "tls"), allow(dead_code))]
const BODY_SECS: u64 = 60;
/// Компьютеров на сервере.
pub const MAX_HOSTS: usize = 200;
/// Отправок с компьютера в минуту (клиент догоняет историю без пауз — запас нужен).
const PUSH_PER_MIN: usize = 120;
/// Уведомлений о тревогах компьютера в минуту.
const NOTIFY_PER_MIN: usize = 5;
/// Занятое место в базе компьютера на сервере.
pub const MAX_HOST_DB: u64 = 1 << 30;
/// Сколько секунд держать посчитанные тревоги для бокового меню.
const COUNTS_TTL: f64 = 10.0;
pub const DEFAULT_PORT: u16 = 8788;

pub fn hid_ok(h: &str) -> bool {
    (16..=64).contains(&h.len()) && h.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn trunc(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Ошибка обработки: (HTTP-код, текст).
type Res<T> = Result<T, (u16, String)>;

// ===================================================================== компьютер
/// Один компьютер-клиент на сервере: своя база (через движок-тень) и последний снимок.
pub struct Host {
    pub hid: String,
    pub dir: PathBuf,
    pub meta: Mutex<Map<String, Value>>,
    pub snap: Mutex<Map<String, Value>>,
    cmds: Mutex<Vec<Value>>,
    eng: Mutex<Option<Arc<Engine>>>,
    cols: Mutex<HashMap<String, Vec<String>>>,
    ingest_lock: Mutex<()>,
    /// времена недавних отправок и уведомлений (ограничение частоты)
    pushes: Mutex<VecDeque<f64>>,
    notes: Mutex<VecDeque<f64>>,
    /// (когда, скрывать стандартное, (новых, критичных))
    counts_cache: Mutex<Option<(f64, bool, (i64, i64))>>,
}

/// Окно «не больше n за минуту»: true — можно (и время записано).
fn rate_ok(q: &Mutex<VecDeque<f64>>, n: usize, t: f64) -> bool {
    let mut q = q.lock().unwrap_or_else(|p| p.into_inner());
    while q.front().is_some_and(|x| t - *x > 60.0 || *x > t) {
        q.pop_front();
    }
    if q.len() >= n {
        return false;
    }
    q.push_back(t);
    true
}

/// Столбцы времени: значения из будущего или пустые заменяются временем приёма.
const TS_COLS: &[&str] = &["ts", "first_seen", "last_seen"];

impl Host {
    fn new(root: &std::path::Path, hid: &str, meta: Map<String, Value>) -> Self {
        let dir = root.join(hid);
        let _ = std::fs::create_dir_all(&dir);
        crate::sys::secure_dir(&dir);
        let snap = std::fs::read_to_string(dir.join("snapshot.json")).ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        Host { hid: hid.into(), dir, meta: Mutex::new(meta), snap: Mutex::new(snap), cmds: Mutex::new(Vec::new()),
            eng: Mutex::new(None), cols: Mutex::new(HashMap::new()), ingest_lock: Mutex::new(()),
            pushes: Mutex::new(VecDeque::new()), notes: Mutex::new(VecDeque::new()), counts_cache: Mutex::new(None) }
    }

    pub fn has_db(&self) -> bool {
        self.eng.lock().unwrap().is_some() || self.dir.join("netmon.db").exists()
    }

    /// Движок-тень: база компьютера, профиль из его снимка, настройки — как у сервера.
    /// Через него обычные ответы окну (api::Api и модули) читают базу клиента.
    pub fn engine(&self, main: &Arc<Engine>) -> Res<Arc<Engine>> {
        let mut g = self.eng.lock().unwrap();
        if let Some(e) = g.as_ref() {
            return Ok(e.clone());
        }
        let e = Engine::new(self.dir.clone(), self.dir.join("profile.yaml"), None).map_err(|e| (500, e))?;
        let _ = e.features.set(main.feats().to_vec());
        let e = Arc::new(e);
        *g = Some(e.clone());
        drop(g);
        self.sync(main, &e);
        Ok(e)
    }

    /// Перед запросом: настройки сервера и профиль из снимка.
    pub fn sync(&self, main: &Engine, shadow: &Engine) {
        let settings = main.lock().state["settings"].clone();
        let (prof, mode) = {
            let s = self.snap.lock().unwrap();
            (s.get("profile").and_then(|v| v.as_object()).cloned(),
                s.get("summary").and_then(|v| v["mode"].as_str()).unwrap_or("monitor").to_string())
        };
        let mut st = shadow.lock();
        st.state.insert("settings".into(), settings);
        st.state.insert("mode".into(), json!(mode));
        st.state.insert("until".into(), Value::Null);
        if let Some(pr) = prof {
            st.profile.progs = pr;
            st.profile.dirty = false;
        }
    }

    pub fn online(&self) -> bool {
        now() - self.meta.lock().unwrap().get("last_seen").and_then(|v| v.as_f64()).unwrap_or(0.0) < ONLINE_SEC
    }

    pub fn name(&self) -> String {
        self.meta.lock().unwrap().get("name").and_then(|v| v.as_str()).unwrap_or("?").to_string()
    }

    fn columns(&self, e: &Engine, table: &str) -> Vec<String> {
        let mut c = self.cols.lock().unwrap();
        c.entry(table.into())
            .or_insert_with(|| {
                e.store.q(&format!("PRAGMA table_info({table})"), &[]).iter()
                    .filter_map(|r| r["name"].as_str().map(String::from)).collect()
            })
            .clone()
    }

    /// Записать строки клиента. Возвращает id новых тревог.
    pub fn ingest(&self, e: &Engine, tables: &Value) -> Vec<i64> {
        let Some(tables) = tables.as_object() else { return Vec::new() };
        let _g = self.ingest_lock.lock().unwrap();
        let mut new_alerts = Vec::new();
        let st = &e.store;
        let t = now();
        st.x("BEGIN", &[]);
        for (table, rows) in tables {
            let known = SYNC_ID.contains(&table.as_str()) || SYNC_TS.iter().any(|(t, _)| t == table);
            let Some(rows) = rows.as_array().filter(|_| known) else { continue };
            let cols = self.columns(e, table);
            for r in rows {
                let Some(r) = r.as_object() else { continue };
                let mut row: Vec<(&str, Value)> = cols.iter().filter_map(|c| r.get(c).map(|v| (c.as_str(), v.clone()))).collect();
                if row.is_empty() {
                    continue;
                }
                // время из будущего или пустое не даёт строке устареть и очиститься — ставим время приёма
                for c in TS_COLS.iter().filter(|c| cols.iter().any(|x| x == *c)) {
                    match row.iter_mut().find(|(n, _)| n == c) {
                        Some(x) => {
                            if !x.1.as_f64().is_some_and(|v| v.is_finite() && v <= t) {
                                x.1 = json!(t);
                            }
                        }
                        None => row.push((c, json!(t))),
                    }
                }
                if table == "alerts" || table == "execs" {
                    match row.iter_mut().find(|(c, _)| *c == "std") {
                        Some(x) => x.1 = Value::Null, // сервер разбирает сам
                        None => row.push(("std", Value::Null)),
                    }
                }
                if table == "alerts" && !row.iter().any(|(c, _)| *c == "status") {
                    row.push(("status", json!("new")));
                }
                let verb = if table == "alerts" { "INSERT OR IGNORE" } else { "INSERT OR REPLACE" };
                let names: Vec<&str> = row.iter().map(|x| x.0).collect();
                let marks = vec!["?"; row.len()].join(",");
                let id = row.iter().find(|x| x.0 == "id").and_then(|x| x.1.as_i64());
                let vals: Vec<Value> = row.into_iter().map(|x| x.1).collect();
                let (n, _) = st.x(&format!("{verb} INTO {table}({}) VALUES({marks})", names.join(",")), &vals);
                if table == "alerts" && n == 1 {
                    if let Some(id) = id {
                        new_alerts.push(id);
                    }
                }
            }
        }
        st.x("COMMIT", &[]);
        if tables.get("alerts").is_some_and(|v| v.as_array().is_some_and(|a| !a.is_empty()))
            || tables.get("execs").is_some_and(|v| v.as_array().is_some_and(|a| !a.is_empty()))
        {
            super::stdmark::backfill(st, 5000);
        }
        new_alerts
    }

    /// Клиент сам разобрал тревоги у себя — отражаем это на сервере.
    fn apply_status(&self, e: &Engine, pairs: &Value) {
        for it in pairs.as_array().into_iter().flatten() {
            let (Some(aid), Some(status)) = (it[0].as_i64(), it[1].as_str()) else { continue };
            if ["ack", "allowed", "blocked"].contains(&status) {
                e.store.x("UPDATE alerts SET status=? WHERE id=? AND status='new'", &[p(status), p(aid)]);
            }
        }
    }

    fn save_snap(&self, mut snap: Map<String, Value>) {
        let mut cur = self.snap.lock().unwrap();
        if !snap.contains_key("profile") {
            if let Some(pr) = cur.get("profile") {
                snap.insert("profile".into(), pr.clone());
            }
        }
        let tmp = self.dir.join("snapshot.tmp");
        if std::fs::write(&tmp, Value::Object(snap.clone()).to_string()).is_ok() {
            let _ = std::fs::rename(&tmp, self.dir.join("snapshot.json"));
        }
        *cur = snap;
    }

    pub fn queue(&self, cmd: Value) {
        let mut c = self.cmds.lock().unwrap();
        c.push(cmd);
        let n = c.len();
        if n > 500 {
            c.drain(..n - 500);
        }
    }

    fn take_cmds(&self) -> Vec<Value> {
        std::mem::take(&mut *self.cmds.lock().unwrap())
    }

    /// (новых тревог, из них критичных)
    pub fn counts(&self, main: &Arc<Engine>, hide_std: bool) -> (i64, i64) {
        let t = now();
        if let Some((ct, h, v)) = *self.counts_cache.lock().unwrap() {
            if h == hide_std && (0.0..COUNTS_TTL).contains(&(t - ct)) {
                return v;
            }
        }
        let v = self.count_alerts(main, hide_std);
        *self.counts_cache.lock().unwrap() = Some((t, hide_std, v));
        v
    }

    /// Сбросить посчитанные тревоги (новые данные или действие окна).
    pub fn invalidate(&self) {
        *self.counts_cache.lock().unwrap() = None;
    }

    /// Размер файлов базы, не открывая её.
    pub fn db_size(&self) -> u64 {
        ["netmon.db", "netmon.db-wal", "netmon.db-shm"].iter()
            .filter_map(|n| std::fs::metadata(self.dir.join(n)).ok()).map(|m| m.len()).sum()
    }

    fn count_alerts(&self, main: &Arc<Engine>, hide_std: bool) -> (i64, i64) {
        if !self.has_db() {
            return (0, 0);
        }
        let Ok(e) = self.engine(main) else { return (0, 0) };
        let f = if hide_std { " AND (std IS NULL OR std = '')" } else { "" };
        let mut total = 0;
        let mut crit = 0;
        for r in e.store.q(&format!("SELECT severity, COUNT(*) n FROM alerts WHERE status='new'{f} GROUP BY severity"), &[]) {
            let n = r["n"].as_i64().unwrap_or(0);
            total += n;
            if r["severity"] == "critical" {
                crit += n;
            }
        }
        (total, crit)
    }
}

// ===================================================================== сервер
struct Listener {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

pub struct Server {
    pub e: Arc<Engine>,
    dir: PathBuf,
    srv_dir: PathBuf,
    pub hosts: Mutex<BTreeMap<String, Arc<Host>>>,
    listener: Mutex<Option<Listener>>,
    pub error: Mutex<Option<String>>,
    pub fp: Mutex<Option<String>>,
    meta_saved: Mutex<f64>,
    ufw: Mutex<(f64, Option<bool>)>,
    remote: Arc<Remote>,
    conns: Arc<AtomicUsize>,
    /// соединений с каждого адреса
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

/// Занятое место в базе (без свободных страниц).
fn db_used(e: &Engine) -> u64 {
    let v = |q: &str| e.store.q(q, &[]).first().and_then(|r| r.values().next().and_then(|v| v.as_u64())).unwrap_or(0);
    v("PRAGMA page_count").saturating_sub(v("PRAGMA freelist_count")) * v("PRAGMA page_size")
}

/// Снимает отметку соединения с адреса при выходе.
struct IpSlot(Arc<Mutex<HashMap<IpAddr, usize>>>, IpAddr);

impl IpSlot {
    fn take(m: &Arc<Mutex<HashMap<IpAddr, usize>>>, ip: IpAddr) -> Option<Self> {
        let mut g = m.lock().unwrap_or_else(|p| p.into_inner());
        let n = g.entry(ip).or_default();
        if *n >= MAX_PER_IP {
            return None;
        }
        *n += 1;
        Some(IpSlot(m.clone(), ip))
    }
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut g = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = g.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                g.remove(&self.1);
            }
        }
    }
}

/// Что разрешено после проверки заголовка: предел тела и компьютер (для /v1/push).
pub struct Pre {
    max_body: usize,
    max_raw: usize,
    host: Option<Arc<Host>>,
}

pub fn setting_str(e: &Engine, k: &str) -> String {
    e.get_setting(k).as_str().unwrap_or("").to_string()
}

/// Записать настройку в state.json (то, что не меняется через /api/settings).
pub fn put_setting(e: &Engine, k: &str, v: Value) {
    let mut st = e.lock();
    if let Some(s) = st.state.get_mut("settings").and_then(|s| s.as_object_mut()) {
        s.insert(k.into(), v);
    }
    e.save_state(&st);
}

impl Server {
    pub fn new(e: Arc<Engine>, remote: Arc<Remote>) -> Self {
        let dir = e.data_dir.join("hosts");
        let srv_dir = e.data_dir.join("server");
        let mut hosts = BTreeMap::new();
        let meta: Map<String, Value> = std::fs::read_to_string(dir.join("hosts.json")).ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        for (hid, m) in meta {
            if hid_ok(&hid) {
                let h = Host::new(&dir, &hid, m.as_object().cloned().unwrap_or_default());
                hosts.insert(hid, Arc::new(h));
            }
        }
        Server { e, dir, srv_dir, hosts: Mutex::new(hosts), listener: Mutex::new(None), error: Mutex::new(None),
            fp: Mutex::new(None), meta_saved: Mutex::new(0.0), ufw: Mutex::new((0.0, None)), remote,
            conns: Arc::new(AtomicUsize::new(0)), per_ip: Arc::new(Mutex::new(HashMap::new())) }
    }

    pub fn port(&self) -> u16 {
        self.e.get_setting("server_port").as_u64().filter(|p| *p > 0 && *p < 65536).map(|p| p as u16).unwrap_or(DEFAULT_PORT)
    }

    pub fn running(&self) -> bool {
        self.listener.lock().unwrap().is_some()
    }

    /// Разметить «стандартное» в базах всех компьютеров (после обновления службы).
    pub fn backfill_all(&self) {
        let hosts: Vec<Arc<Host>> = self.hosts.lock().unwrap().values().cloned().collect();
        for h in hosts {
            if h.has_db() {
                if let Ok(e) = h.engine(&self.e) {
                    super::stdmark::backfill(&e.store, 20000);
                }
            }
        }
    }

    pub fn prune(&self) -> usize {
        let days = self.e.get_setting("retention_days").as_i64().unwrap_or(30);
        let hosts: Vec<Arc<Host>> = self.hosts.lock().unwrap().values().cloned().collect();
        hosts.iter().filter(|h| h.has_db()).filter_map(|h| h.engine(&self.e).ok()).map(|e| e.store.prune_all(days)).sum()
    }

    pub fn save_meta(&self, force: bool) {
        {
            let mut t = self.meta_saved.lock().unwrap();
            if !force && now() - *t < 30.0 {
                return;
            }
            *t = now();
        }
        let data: Map<String, Value> = self.hosts.lock().unwrap().iter()
            .map(|(k, h)| (k.clone(), Value::Object(h.meta.lock().unwrap().clone()))).collect();
        let _ = std::fs::create_dir_all(&self.dir);
        crate::sys::secure_dir(&self.dir);
        let tmp = self.dir.join("hosts.tmp");
        if std::fs::write(&tmp, Value::Object(data).to_string()).is_ok() {
            crate::sys::secure_token_file(&tmp, None);
            let _ = std::fs::rename(&tmp, self.dir.join("hosts.json"));
        }
    }

    // -- сертификат и код -------------------------------------------------------
    pub fn server_key(&self) -> String {
        let k = setting_str(&self.e, "server_key");
        if !k.is_empty() {
            return k;
        }
        let k = token_urlsafe(18);
        put_setting(&self.e, "server_key", json!(k));
        k
    }

    pub fn code(&self) -> Option<String> {
        let fp = self.fp.lock().unwrap().clone();
        let fp = match fp {
            Some(f) => f,
            None => match tls::fingerprint(&self.srv_dir) {
                Ok(f) => {
                    *self.fp.lock().unwrap() = Some(f.clone());
                    f
                }
                Err(err) => {
                    *self.error.lock().unwrap() = Some(err);
                    return None;
                }
            },
        };
        Some(code::encode_code(&code::local_addrs(), self.port(), &self.server_key(), &fp))
    }

    // -- приёмник ---------------------------------------------------------------
    pub fn stop(&self) {
        let l = self.listener.lock().unwrap().take();
        if let Some(mut l) = l {
            l.stop.store(true, Ordering::SeqCst);
            // дождаться, пока поток закроет порт (иначе повторный запуск на том же порту не получится)
            if let Some(t) = l.thread.take() {
                let _ = t.join();
            }
        }
    }

    pub fn start_server(self: &Arc<Self>) {
        self.stop();
        let port = self.port();
        match self.listen(port) {
            Ok(l) => {
                *self.listener.lock().unwrap() = Some(l);
                *self.error.lock().unwrap() = None;
                println!("netmon: приём данных с других компьютеров на порту {port} (TLS)");
            }
            Err(err) => {
                *self.error.lock().unwrap() = Some(err.clone());
                println!("! сервер netmon: {err}");
            }
        }
    }

    fn listen(self: &Arc<Self>, port: u16) -> Result<Listener, String> {
        let (cert, key, fp) = tls::ensure_cert(&self.srv_dir)?;
        *self.fp.lock().unwrap() = Some(fp);
        self.server_key();
        let cfg = tls::server_config(&cert, &key)?;
        let sock = TcpListener::bind(("0.0.0.0", port)).map_err(|e| tr!("порт {}: {}", port, e))?;
        sock.set_nonblocking(true).map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let (me, stop2) = (self.clone(), stop.clone());
        let thread = std::thread::Builder::new().name("fleet-srv".into()).spawn(move || {
            while !stop2.load(Ordering::SeqCst) {
                match sock.accept() {
                    Ok((s, addr)) => {
                        if me.conns.load(Ordering::SeqCst) >= MAX_CONNS {
                            continue; // слишком много соединений — закрываем
                        }
                        // не больше MAX_PER_IP с одного адреса: один клиент не займёт все слоты
                        let Some(slot) = IpSlot::take(&me.per_ip, addr.ip()) else { continue };
                        me.conns.fetch_add(1, Ordering::SeqCst);
                        let (me2, cfg2) = (me.clone(), cfg.clone());
                        let r = std::thread::Builder::new().name("fleet-conn".into()).spawn(move || {
                            let _slot = slot;
                            me2.serve_conn(s, addr.ip().to_string(), cfg2);
                            me2.conns.fetch_sub(1, Ordering::SeqCst);
                        });
                        if r.is_err() {
                            me.conns.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(200)),
                    Err(_) => std::thread::sleep(Duration::from_millis(500)),
                }
            }
        }).map_err(|e| e.to_string())?;
        Ok(Listener { stop, thread: Some(thread) })
    }

    #[cfg(feature = "tls")]
    fn serve_conn(&self, s: TcpStream, addr: String, cfg: Arc<rustls::ServerConfig>) {
        let _ = s.set_nonblocking(false);
        let _ = s.set_write_timeout(Some(Duration::from_secs(60)));
        let Ok(conn) = rustls::ServerConnection::new(cfg) else { return };
        // общий срок: рукопожатие и заголовок — HEAD_SECS, тело — BODY_SECS
        let s = http::DeadlineStream { s, until: std::time::Instant::now() + Duration::from_secs(HEAD_SECS) };
        let mut tls = rustls::StreamOwned::new(conn, s);
        let res = http::read_head_req(&mut tls).and_then(|mut req| {
            if req.method != "POST" {
                return Ok((req, None));
            }
            // путь, компьютер и токен — до чтения и распаковки тела
            let pre = self.precheck(&req)?;
            tls.sock.until = std::time::Instant::now() + Duration::from_secs(BODY_SECS);
            http::read_body(&mut tls, &mut req, pre.max_body)?;
            Ok((req, Some(pre)))
        });
        let (code, body) = match res {
            Ok((req, pre)) => self.handle(&req, &addr, pre),
            Err((c, m)) => (c, json!({"error": m})),
        };
        let _ = http::write_response(&mut tls, code, &body);
        tls.conn.send_close_notify();
        let _ = tls.conn.complete_io(&mut tls.sock);
    }

    #[cfg(not(feature = "tls"))]
    fn serve_conn(&self, _s: TcpStream, _addr: String, _cfg: Arc<tls::ServerConfig>) {}

    /// Проверка по заголовку (до тела): путь; для /v1/push — компьютер, токен и частота.
    #[cfg_attr(not(feature = "tls"), allow(dead_code))]
    pub fn precheck(&self, req: &http::Req) -> Res<Pre> {
        match req.path.as_str() {
            "/v1/hello" => Ok(Pre { max_body: MAX_HELLO, max_raw: MAX_HELLO, host: None }),
            "/v1/push" => {
                let h = self.auth(req.header("X-Netmon-Host").unwrap_or(""), req.header("X-Netmon-Token").unwrap_or(""))?;
                if !rate_ok(&h.pushes, PUSH_PER_MIN, now()) {
                    return Err((429, tl("слишком частые отправки").into()));
                }
                Ok(Pre { max_body: MAX_BODY, max_raw: MAX_RAW, host: Some(h) })
            }
            _ => Err((404, "not found".into())),
        }
    }

    /// Запрос клиента целиком (тело уже прочитано) → (код, ответ). Для проверок.
    #[cfg(test)]
    pub fn route(&self, req: &http::Req, addr: &str) -> (u16, Value) {
        if req.method != "POST" {
            return self.handle(req, addr, None);
        }
        match self.precheck(req) {
            Ok(pre) => self.handle(req, addr, Some(pre)),
            Err((c, m)) => (c, json!({"error": m})),
        }
    }

    /// После precheck: распаковка (не больше pre.max_raw, считается потоково), разбор, обработка.
    #[cfg_attr(not(feature = "tls"), allow(dead_code))]
    fn handle(&self, req: &http::Req, addr: &str, pre: Option<Pre>) -> (u16, Value) {
        let Some(pre) = pre else { return (200, json!({"netmon": "server"})) };
        let res = (|| -> Res<Value> {
            let too_big = || (413u16, tl("слишком большой запрос").to_string());
            if req.body.len() > pre.max_body {
                return Err(too_big());
            }
            let gz = req.header("Content-Encoding").is_some_and(|v| v.eq_ignore_ascii_case("gzip"));
            let data = http::decode_json(&req.body, gz, pre.max_raw)?;
            match &pre.host {
                None => self.hello(&data, addr),
                Some(h) => self.push(h, data, addr),
            }
        })();
        match res {
            Ok(v) => (200, v),
            Err((c, m)) => {
                if c >= 500 {
                    println!("! приём данных: {m}");
                }
                (c, json!({"error": m}))
            }
        }
    }

    pub fn hello(&self, data: &Value, addr: &str) -> Res<Value> {
        if !code::same(data["key"].as_str().unwrap_or(""), &self.server_key()) {
            std::thread::sleep(Duration::from_secs(1));
            return Err((401, tl("неверный ключ: возьмите новый код подключения на сервере").into()));
        }
        let hid = data["hid"].as_str().unwrap_or("");
        if !hid_ok(hid) {
            return Err((400, "hid".into()));
        }
        let token = token_urlsafe(24);
        let sv = |k: &str, n: usize| trunc(data[k].as_str().unwrap_or(""), n);
        let name = {
            let n = sv("name", 80);
            if n.is_empty() { "?".to_string() } else { n }
        };
        {
            let mut hosts = self.hosts.lock().unwrap();
            let old = hosts.get(hid).map(|h| h.meta.lock().unwrap().clone()).unwrap_or_default();
            // уже зарегистрированный компьютер перерегистрируется только со своим прежним токеном:
            // иначе знающий чужой hid и ключ кода подключения присвоил бы себе чужой компьютер
            if let Some(want) = old.get("token_sha").and_then(|v| v.as_str()).filter(|w| !w.is_empty()) {
                let given = data["token"].as_str().unwrap_or("");
                if given.is_empty() || !code::same(&sha256_hex(given.as_bytes()), want) {
                    return Err((409, tl("компьютер с таким идентификатором уже подключён — удалите его на сервере").into()));
                }
            }
            let mut meta = old.clone();
            meta.insert("name".into(), json!(name));
            meta.insert("os".into(), json!(sv("os", 120)));
            meta.insert("version".into(), json!(sv("version", 40)));
            meta.insert("token_sha".into(), json!(sha256_hex(token.as_bytes())));
            meta.insert("addr".into(), json!(addr));
            meta.insert("added".into(), old.get("added").filter(|v| v.is_number()).cloned().unwrap_or(json!(now())));
            meta.insert("last_seen".into(), json!(now()));
            match hosts.get(hid) {
                Some(h) => *h.meta.lock().unwrap() = meta,
                None => {
                    if hosts.len() >= MAX_HOSTS {
                        return Err((503, tr!("на сервере уже {} компьютеров — удалите ненужные", MAX_HOSTS)));
                    }
                    hosts.insert(hid.to_string(), Arc::new(Host::new(&self.dir, hid, meta)));
                }
            }
        }
        self.save_meta(true);
        println!("netmon: подключился компьютер {name} ({addr})");
        Ok(json!({"token": token, "server": code::hostname()}))
    }

    pub fn auth(&self, hid: &str, token: &str) -> Res<Arc<Host>> {
        let h = self.hosts.lock().unwrap().get(hid).cloned();
        let bad = || (401u16, tl("компьютер не зарегистрирован на сервере").to_string());
        let h = h.ok_or_else(bad)?;
        let want = h.meta.lock().unwrap().get("token_sha").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if token.is_empty() || want.is_empty() || !code::same(&sha256_hex(token.as_bytes()), &want) {
            return Err(bad());
        }
        Ok(h)
    }

    pub fn push(&self, h: &Arc<Host>, mut data: Value, addr: &str) -> Res<Value> {
        {
            let mut m = h.meta.lock().unwrap();
            m.insert("last_seen".into(), json!(now()));
            m.insert("addr".into(), json!(addr));
        }
        let e = h.engine(&self.e)?;
        // база компьютера переполнена: сначала старое, потом — не принимать новые строки
        let mut full = db_used(&e) > MAX_HOST_DB;
        if full {
            let days = self.e.get_setting("retention_days").as_i64().unwrap_or(30);
            for d in [days / 2, 7, 1] {
                e.store.prune_all(d.max(1));
                full = db_used(&e) > MAX_HOST_DB;
                if !full {
                    break;
                }
            }
            if full {
                println!("! приём данных: база компьютера {} больше {} МБ — новые строки не записываются", h.name(),
                    MAX_HOST_DB >> 20);
            }
        }
        let new = if full { Vec::new() } else { h.ingest(&e, &data["tables"]) };
        h.invalidate();
        if let Some(mut snap) = data.get_mut("snapshot").and_then(|v| v.as_object_mut()).map(std::mem::take) {
            if let Some(st) = snap.remove("statuses") {
                h.apply_status(&e, &st);
            }
            let changed = {
                let mut m = h.meta.lock().unwrap();
                let name = snap.get("name").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(String::from)
                    .unwrap_or_else(|| m.get("name").and_then(|v| v.as_str()).unwrap_or("?").to_string());
                let (name, control) = (json!(trunc(&name, 80)), json!(snap.get("control").is_some_and(|v| v == true)));
                let changed = m.get("name") != Some(&name) || m.get("control") != Some(&control);
                m.insert("name".into(), name);
                m.insert("control".into(), control);
                changed
            };
            h.save_snap(snap);
            h.sync(&self.e, &e);
            if changed {
                self.save_meta(true); // имя и разрешение — сразу в hosts.json
            }
        }
        if !new.is_empty() {
            self.notify(h, &e, &new);
        }
        self.save_meta(false);
        Ok(json!({"ok": true, "commands": h.take_cmds(), "dropped": full}))
    }

    /// Уведомления «<компьютер>: <тревога>» о новых тревогах клиента.
    fn notify(&self, h: &Host, e: &Engine, ids: &[i64]) {
        let marks = vec!["?"; ids.len()].join(",");
        let rows = e.store.q(&format!("SELECT * FROM alerts WHERE id IN ({marks}) AND status='new'"),
            &ids.iter().map(|i| p(*i)).collect::<Vec<_>>());
        let name = h.name();
        let settings = self.e.lock().state["settings"].as_object().cloned().unwrap_or_default();
        let show_std = settings.get("show_standard") == Some(&Value::Bool(true));
        let level = settings.get("notify").and_then(|v| v.as_str()).unwrap_or("all").to_string();
        let start = rows.len().saturating_sub(10);
        for a in &rows[start..] {
            let s = |k: &str| a.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
            if !s("std").is_empty() && !show_std {
                continue;
            }
            let (sev, detail) = (s("severity"), s("detail"));
            let local = level == "all" || (level == "critical" && sev == "critical");
            let far = remote::wants(&settings, &sev, "", "");
            // не больше NOTIFY_PER_MIN уведомлений о компьютере в минуту
            if !(local || far) || !rate_ok(&h.notes, NOTIFY_PER_MIN, now()) {
                continue;
            }
            let title = format!("{name}: {}", s("title"));
            if local {
                self.tray_or_notify(a, &title, &detail, &sev, &h.hid);
            }
            if far {
                self.remote.queue(&sev, &title, &detail);
            }
        }
    }

    fn tray_or_notify(&self, a: &Row, title: &str, detail: &str, sev: &str, hid: &str) {
        let t = now();
        let mut st = self.e.lock();
        if t - st.tray_seen < 20.0 {
            st.tray_seq += 1;
            let item = json!({"seq": st.tray_seq, "ts": t, "id": null, "title": title, "detail": detail,
                "urgency": if sev == "critical" { "critical" } else { "normal" }, "severity": sev, "exe": a["exe"],
                "actions": [], "frag": format!("host={hid}&alert-{}", a["id"])});
            st.tray.push_back(item);
            if st.tray.len() > 50 {
                st.tray.pop_front();
            }
        } else {
            drop(st);
            crate::sys::notify(self.e.user.as_deref(), title, detail, sev == "critical");
        }
    }

    pub fn forget(&self, hid: &str) -> Res<()> {
        let h = self.hosts.lock().unwrap().remove(hid).ok_or((400, tl("нет такого компьютера").to_string()))?;
        h.eng.lock().unwrap().take();
        let _ = std::fs::remove_dir_all(&h.dir);
        self.save_meta(true);
        Ok(())
    }

    pub fn host(&self, hid: &str) -> Res<Arc<Host>> {
        self.hosts.lock().unwrap().get(hid).cloned().ok_or((404, tl("нет такого компьютера (возможно, его удалили)").into()))
    }

    pub fn set_server(self: &Arc<Self>, on: Option<bool>, port: Option<i64>, regen: bool) -> Res<()> {
        if let Some(pn) = port {
            if !(1024..65536).contains(&pn) {
                return Err((400, tl("порт от 1024 до 65535").into()));
            }
            put_setting(&self.e, "server_port", json!(pn));
        }
        if regen {
            put_setting(&self.e, "server_key", json!(token_urlsafe(18)));
        }
        if let Some(o) = on {
            put_setting(&self.e, "server_on", json!(o));
        }
        if self.e.get_setting("server_on") == true {
            if on.is_some() || port.is_some() || !self.running() {
                self.start_server();
            }
        } else {
            self.stop();
        }
        Ok(())
    }

    // -- для окна ---------------------------------------------------------------
    /// Короткий список для бокового меню (идёт в каждую сводку).
    pub fn brief(&self) -> Value {
        let hide = self.e.hide_std();
        let hosts: Vec<Arc<Host>> = self.hosts.lock().unwrap().values().cloned().collect();
        let mut out: Vec<Value> = hosts.iter().map(|h| {
            let (n, crit) = h.counts(&self.e, hide);
            json!({"hid": h.hid, "name": h.meta.lock().unwrap().get("name"), "online": h.online(), "alerts_new": n,
                "critical": crit})
        }).collect();
        out.sort_by(|a, b| a["name"].as_str().unwrap_or("").cmp(b["name"].as_str().unwrap_or("")));
        json!(out)
    }

    pub fn status(&self, uplink: Value) -> Value {
        let t = now();
        let ufw = {
            let mut u = self.ufw.lock().unwrap();
            if t - u.0 > 60.0 {
                *u = (t, code::ufw_active());
            }
            u.1
        };
        let hide = self.e.hide_std();
        let hosts: Vec<Arc<Host>> = self.hosts.lock().unwrap().values().cloned().collect();
        let mut list: Vec<Value> = hosts.iter().map(|h| {
            let (n, crit) = h.counts(&self.e, hide);
            let db = h.db_size();
            let m = h.meta.lock().unwrap().clone();
            let snap = h.snap.lock().unwrap();
            let os = m.get("os").filter(|v| v.as_str().is_some_and(|s| !s.is_empty())).cloned()
                .unwrap_or_else(|| snap.get("os").cloned().unwrap_or(Value::Null));
            json!({"hid": h.hid, "name": m.get("name"), "addr": m.get("addr"), "os": os, "version": m.get("version"),
                "added": m.get("added"), "last_seen": m.get("last_seen"), "online": h.online(), "alerts_new": n,
                "critical": crit, "control": m.get("control").cloned().unwrap_or(json!(false)),
                "mode": snap.get("summary").map(|s| s["mode"].clone()).unwrap_or(Value::Null), "db_size": db})
        }).collect();
        list.sort_by_key(|x| (x["online"] != true, x["name"].as_str().unwrap_or("").to_string()));
        let on = self.e.get_setting("server_on") == true;
        let code = if on { self.code() } else { None };
        json!({"server": {"on": on, "running": self.running(), "port": self.port(),
                "error": self.error.lock().unwrap().clone(), "code": code, "addrs": code::local_addrs(),
                "fp": self.fp.lock().unwrap().clone(), "ufw": ufw},
            "hosts": list, "uplink": uplink})
    }
}
