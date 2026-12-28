//! Клиент: раз в несколько секунд отправляет на сервер netmon новые строки своей базы и снимок
//! состояния. Свою работу клиент не меняет. Состояние — state.json → "uplink" (hid, token, fp, cursors).
use crate::l10n::tl;

use super::code::{self, parse_code, JoinCode};
use super::http::{self, gzip};
use super::server::{put_setting, setting_str, SYNC_ID, SYNC_TS};
use super::tls;
use crate::api::Api;
use crate::engine::Engine;
use crate::store::{now, p};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// строк за одну отправку
const BATCH: i64 = 4000;

enum UpErr {
    /// сервер не принял токен (забыл компьютер)
    Auth(String),
    Other(String),
}

impl From<String> for UpErr {
    fn from(s: String) -> Self {
        UpErr::Other(s)
    }
}

impl UpErr {
    fn text(&self) -> &str {
        match self {
            UpErr::Auth(s) | UpErr::Other(s) => s,
        }
    }
}

pub struct Uplink {
    e: Arc<Engine>,
    last_ok: Mutex<Option<f64>>,
    error: Mutex<Option<String>>,
    backlog: AtomicBool,
    sent: AtomicU64,
    addr: Mutex<Option<String>>,
    server_name: Mutex<Option<String>>,
    last_ts_push: Mutex<f64>,
    last_snap: Mutex<f64>,
    last_profile: Mutex<f64>,
    wake: (Mutex<bool>, Condvar),
}

impl Uplink {
    pub fn new(e: Arc<Engine>) -> Self {
        Uplink { e, last_ok: Mutex::new(None), error: Mutex::new(None), backlog: AtomicBool::new(false),
            sent: AtomicU64::new(0), addr: Mutex::new(None), server_name: Mutex::new(None), last_ts_push: Mutex::new(0.0),
            last_snap: Mutex::new(0.0), last_profile: Mutex::new(0.0), wake: (Mutex::new(false), Condvar::new()) }
    }

    fn cfg(&self) -> Option<JoinCode> {
        let c = setting_str(&self.e, "join_code");
        if c.is_empty() {
            return None;
        }
        match parse_code(&c) {
            Ok(c) => Some(c),
            Err(err) => {
                *self.error.lock().unwrap() = Some(err);
                None
            }
        }
    }

    /// state.json → uplink
    fn st_get(&self, k: &str) -> Value {
        self.e.lock().state.get("uplink").and_then(|u| u.get(k)).cloned().unwrap_or(Value::Null)
    }

    fn st_update(&self, f: impl FnOnce(&mut Map<String, Value>), save: bool) {
        let mut st = self.e.lock();
        let u = st.state.entry("uplink").or_insert_with(|| json!({}));
        if !u.is_object() {
            *u = json!({});
        }
        f(u.as_object_mut().unwrap());
        if save {
            self.e.save_state(&st);
        }
    }

    fn wake(&self) {
        *self.wake.0.lock().unwrap() = true;
        self.wake.1.notify_all();
    }

    fn wait(&self, secs: u64) {
        let g = self.wake.0.lock().unwrap();
        let (mut g, _) = self.wake.1.wait_timeout_while(g, Duration::from_secs(secs), |w| !*w).unwrap();
        *g = false;
    }

    pub fn start(self: &Arc<Self>) {
        let me = self.clone();
        std::thread::Builder::new().name("uplink".into()).spawn(move || me.run()).ok();
    }

    pub fn set_code(&self, code: &str) -> Result<(), String> {
        let code = code.trim();
        {
            let mut st = self.e.lock();
            if code.is_empty() {
                st.state.remove("uplink");
            } else {
                let c = parse_code(code)?;
                let same = st.state.get("uplink").and_then(|u| u["fp"].as_str()) == Some(c.fp.as_str());
                if !same {
                    // другой сервер — начинаем заново
                    st.state.insert("uplink".into(), json!({"fp": c.fp}));
                }
            }
        }
        put_setting(&self.e, "join_code", json!(code));
        *self.error.lock().unwrap() = None;
        *self.last_ok.lock().unwrap() = None;
        // новый сервер получает всё сразу: снимок, профиль, «обновляемые» таблицы
        for t in [&self.last_ts_push, &self.last_snap, &self.last_profile] {
            *t.lock().unwrap() = 0.0;
        }
        self.wake();
        Ok(())
    }

    pub fn status(&self) -> Value {
        let c = self.cfg();
        let addr = self.addr.lock().unwrap().clone();
        json!({"configured": c.is_some(), "server": addr.or_else(|| c.as_ref().map(|c| c.addrs[0].clone())),
            "server_name": self.server_name.lock().unwrap().clone(), "port": c.as_ref().map(|c| c.port),
            "last_ok": *self.last_ok.lock().unwrap(), "error": self.error.lock().unwrap().clone(),
            "backlog": self.backlog.load(Ordering::SeqCst), "sent": self.sent.load(Ordering::SeqCst),
            "registered": self.st_get("token").as_str().is_some_and(|t| !t.is_empty()),
            "control": self.e.get_setting("upstream_control") == true})
    }

    // -- связь ----------------------------------------------------------------
    fn request(&self, c: &JoinCode, path: &str, obj: &Value, headers: &[(&str, &str)]) -> Result<Value, UpErr> {
        let body = gzip(obj.to_string().as_bytes());
        let cur = self.addr.lock().unwrap().clone();
        let mut addrs: Vec<String> = cur.iter().filter(|a| c.addrs.contains(a)).cloned().collect();
        addrs.extend(c.addrs.iter().filter(|a| Some(*a) != cur.as_ref()).cloned());
        let mut errors = Vec::new();
        for addr in addrs {
            let r = tls::connect(&addr, c.port, &c.fp).and_then(|mut s| {
                http::post(&mut s, &format!("{addr}:{}", c.port), path, &body, headers).map_err(|e| e.to_string())
            });
            let (code, data) = match r {
                Ok(x) => x,
                Err(err) => {
                    errors.push(format!("{addr}: {err}"));
                    continue;
                }
            };
            let data: Value = serde_json::from_slice(if data.is_empty() { b"{}" } else { &data }).unwrap_or(json!({}));
            *self.addr.lock().unwrap() = Some(addr);
            if code == 401 {
                return Err(UpErr::Auth(data["error"].as_str().unwrap_or(tl("сервер не принял токен")).into()));
            }
            if code >= 400 || code == 0 {
                return Err(UpErr::Other(data["error"].as_str().map(String::from).unwrap_or(format!("HTTP {code}"))));
            }
            return Ok(data);
        }
        Err(UpErr::Other(if errors.is_empty() { tl("нет адреса сервера").into() } else { errors.join("; ") }))
    }

    fn hello(&self, c: &JoinCode) -> Result<(), UpErr> {
        let mut hid = self.st_get("hid").as_str().unwrap_or("").to_string();
        if hid.is_empty() {
            hid = code::token_hex(16);
            let h = hid.clone();
            self.st_update(|u| {
                u.insert("hid".into(), json!(h));
            }, false);
        }
        // прежний токен (если есть) — сервер перерегистрирует компьютер только с ним
        let old_token = self.st_get("token").as_str().unwrap_or("").to_string();
        let r = self.request(c, "/v1/hello", &json!({"key": c.key, "hid": hid, "name": code::hostname(),
            "os": code::osname(), "version": "netmon", "token": old_token}), &[])?;
        let token = r["token"].as_str().filter(|t| !t.is_empty()).ok_or(tl("сервер не выдал токен").to_string())?.to_string();
        *self.server_name.lock().unwrap() = r["server"].as_str().map(String::from);
        let fp = c.fp.clone();
        self.st_update(|u| {
            u.insert("token".into(), json!(token));
            u.insert("fp".into(), json!(fp));
        }, true);
        Ok(())
    }

    // -- что отправлять ---------------------------------------------------------
    /// (таблицы, новые курсоры, есть ещё); не больше `lim` строк.
    fn collect(&self, lim: i64) -> (Map<String, Value>, Map<String, Value>, bool) {
        let q = |sql: &str, a: &[Value]| self.e.store.q(sql, a);
        let cur = self.st_get("cursors");
        let mut tables = Map::new();
        let mut newcur = Map::new();
        let mut budget = lim;
        let mut full = false;
        for t in SYNC_ID {
            let mut c = cur[*t].as_i64().unwrap_or(0);
            let mx = q(&format!("SELECT MAX(id) m FROM {t}"), &[]).first().and_then(|r| r["m"].as_i64()).unwrap_or(0);
            if mx < c {
                c = 0; // базу на клиенте пересоздали
            }
            if budget <= 0 {
                full = true;
                break;
            }
            let rows = q(&format!("SELECT * FROM {t} WHERE id > ? ORDER BY id LIMIT ?"), &[p(c), p(budget)]);
            if let Some(last) = rows.last() {
                let lid = last["id"].as_i64().unwrap_or(0);
                newcur.insert(t.to_string(), json!(lid));
                budget -= rows.len() as i64;
                if lid < mx {
                    full = true;
                }
                tables.insert(t.to_string(), json!(rows));
            }
        }
        let t = now();
        if t - *self.last_ts_push.lock().unwrap() > 30.0 && budget > 0 {
            for (tb, col) in SYNC_TS {
                let c = cur[*tb].as_f64().unwrap_or(0.0);
                let rows = q(&format!("SELECT * FROM {tb} WHERE {col} >= ? ORDER BY {col} LIMIT ?"), &[p(c), p(budget)]);
                if let Some(last) = rows.last() {
                    newcur.insert(tb.to_string(), last[*col].clone());
                    budget -= rows.len() as i64;
                    if rows.len() as i64 >= (lim / 2).max(1) {
                        full = true;
                    }
                    tables.insert(tb.to_string(), json!(rows));
                }
            }
            newcur.insert("_ts".into(), json!(t));
        }
        (tables, newcur, full)
    }

    /// Ответ окну этого компьютера (те же данные, что видит окно).
    fn local(&self, path: &str, args: &[(&str, &str)]) -> Value {
        let qs: HashMap<String, String> = args.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        Api { e: self.e.clone() }.get(path, &qs).unwrap_or(Value::Null)
    }

    fn snapshot(&self) -> Value {
        let e = &self.e;
        let mut summ = self.local("/api/summary", &[]);
        if let Some(o) = summ.as_object_mut() {
            o.remove("settings");
            o.remove("fleet");
        }
        let (profile, profile_n, ask_new, control) = {
            let st = e.lock();
            (st.profile.progs.clone(), st.profile.len(), Engine::setting(&st, "ask_new"), Engine::setting(&st, "upstream_control"))
        };
        let sysinfo = json!({"os": code::osname(), "kernel": code::kernel(), "mode": summ["mode"], "source": summ["source"],
            "bpf_groups": summ["bpf_groups"], "profile_n": profile_n, "ask_new": if ask_new.is_null() { json!("off") } else { ask_new }});
        let mut files = self.local("/api/files", &[]);
        if let Some(o) = files.as_object_mut() {
            o.remove("rows");
        }
        let files_status = json!({"status": files.get("status").cloned().unwrap_or(json!({})),
            "honey": files.get("honey").cloned().unwrap_or(json!({})),
            "honey_on": files.get("honey_on").cloned().unwrap_or(json!(false)),
            "pipewire": files.get("pipewire").cloned().unwrap_or(json!({}))});
        let tr = self.local("/api/traffic", &[("hours", "1")]);
        let traffic_live = json!({"beacons": tr.get("beacons").cloned().unwrap_or(json!([])),
            "since": tr.get("since").cloned().unwrap_or(Value::Null),
            "active": tr.get("active").cloned().unwrap_or(json!(false)), "geo": tr.get("geo").cloned().unwrap_or(json!({}))});
        let blocks = self.local("/api/blocks", &[]);
        let blocked_exes: Vec<Value> = blocks["exes"].as_array().into_iter().flatten()
            .filter_map(|x| match x {
                Value::String(s) => Some(json!(s)),
                Value::Object(o) => ["exe", "key", "value"].iter().find_map(|k| o.get(*k).and_then(|v| v.as_str())).map(|s| json!(s)),
                _ => None,
            })
            .collect();
        let pers = self.local("/api/persist", &[]);
        let counts: Map<String, Value> = pers["categories"].as_array().into_iter().flatten()
            .filter_map(|c| c["name"].as_str().map(|n| (n.to_string(), c["count"].clone()))).collect();
        let persist_live = json!({"counts": counts, "last_scan": pers.get("last_scan").cloned().unwrap_or(Value::Null)});
        let audit = self.local("/api/audit", &[]);
        let open: Vec<Value> = self.local("/api/dests", &[("hours", "1")])["open"].as_array().cloned().unwrap_or_default()
            .into_iter().take(300).collect();
        let statuses: Vec<Value> = e.store.q("SELECT id, status FROM alerts WHERE status != 'new' ORDER BY id DESC LIMIT 1000", &[])
            .into_iter().map(|r| json!([r["id"], r["status"]])).collect();
        let mut snap = json!({"name": code::hostname(), "os": code::osname(), "ts": now(), "summary": summ,
            "sysinfo": sysinfo, "devices": self.local("/api/devices", &[]), "files_status": files_status,
            "traffic_live": traffic_live.clone(), "blocks": blocks, "persist_live": persist_live, "audit": audit,
            "open": open, "beacons": traffic_live["beacons"], "blocked_exes": blocked_exes, "control": control == true,
            "statuses": statuses});
        if now() - *self.last_profile.lock().unwrap() > 600.0 {
            snap["profile"] = Value::Object(profile);
        }
        snap
    }

    fn cycle(&self, c: &JoinCode) -> Result<bool, UpErr> {
        let token = self.st_get("token").as_str().unwrap_or("").to_string();
        if token.is_empty() || self.st_get("fp").as_str() != Some(c.fp.as_str()) {
            self.hello(c)?;
        }
        let mut lim = BATCH;
        let (mut tables, mut newcur, mut full) = self.collect(lim);
        // сервер принимает не больше http::MAX_RAW распакованных — крупные строки шлём пачками меньше
        while lim > 1 && serde_json::to_vec(&tables).map(|v| v.len()).unwrap_or(0) > http::MAX_RAW / 2 {
            lim = (lim / 4).max(1);
            (tables, newcur, _) = self.collect(lim);
            full = true;
        }
        let n_rows: usize = tables.values().filter_map(|v| v.as_array()).map(|a| a.len()).sum();
        let has_tables = !tables.is_empty();
        let mut payload = json!({"tables": tables});
        let t = now();
        let with_snap = t - *self.last_snap.lock().unwrap() > 30.0;
        if with_snap {
            payload["snapshot"] = self.snapshot();
        }
        let hid = self.st_get("hid").as_str().unwrap_or("").to_string();
        let token = self.st_get("token").as_str().unwrap_or("").to_string();
        let r = match self.request(c, "/v1/push", &payload, &[("X-Netmon-Host", &hid), ("X-Netmon-Token", &token)]) {
            Ok(r) => r,
            Err(UpErr::Auth(m)) => {
                // сервер забыл компьютер — зарегистрируемся снова и отправим историю заново
                self.st_update(|u| {
                    u.remove("token");
                    u.remove("cursors");
                }, true);
                *self.last_ts_push.lock().unwrap() = 0.0;
                *self.last_snap.lock().unwrap() = 0.0;
                *self.last_profile.lock().unwrap() = 0.0;
                return Err(UpErr::Auth(m));
            }
            Err(err) => return Err(err),
        };
        let ts = newcur.remove("_ts");
        self.st_update(|u| {
            let cur = u.entry("cursors").or_insert_with(|| json!({}));
            if !cur.is_object() {
                *cur = json!({});
            }
            for (k, v) in newcur {
                cur[k] = v;
            }
        }, has_tables);
        if let Some(ts) = ts.and_then(|v| v.as_f64()) {
            *self.last_ts_push.lock().unwrap() = ts;
        }
        if with_snap {
            *self.last_snap.lock().unwrap() = t;
            if payload["snapshot"].get("profile").is_some() {
                *self.last_profile.lock().unwrap() = t;
            }
        }
        self.sent.fetch_add(n_rows as u64, Ordering::SeqCst);
        *self.last_ok.lock().unwrap() = Some(now());
        *self.error.lock().unwrap() = None;
        self.backlog.store(full, Ordering::SeqCst);
        self.commands(r["commands"].as_array().cloned().unwrap_or_default());
        Ok(full)
    }

    /// Команды с сервера — только если разрешено (upstream_control), включая «просмотрено».
    fn commands(&self, cmds: Vec<Value>) {
        let e = &self.e;
        if e.get_setting("upstream_control") != true {
            return;
        }
        for c in cmds.into_iter().take(200) {
            let id = c["id"].as_i64();
            match c["type"].as_str().unwrap_or("") {
                "ack" => {
                    if let Some(id) = id {
                        e.store.x("UPDATE alerts SET status='ack' WHERE id=? AND status='new'", &[p(id)]);
                    }
                }
                "ack_all" => {
                    e.ack_all(c["kind"].as_str().filter(|s| !s.is_empty()), c["exe"].as_str().filter(|s| !s.is_empty()));
                }
                "resolve" => {
                    if let (Some(id), Some(act)) = (id, c["action"].as_u64()) {
                        if let Err(err) = e.resolve(id, act as usize) {
                            println!("! команда сервера {c}: {err}");
                        }
                    }
                }
                _ => {}
            }
        }
    }

    #[cfg(test)]
    pub fn commands_for_test(&self, cmds: Vec<Value>) {
        self.commands(cmds)
    }

    #[cfg(test)]
    pub fn cycle_for_test(&self, c: &JoinCode) -> Result<bool, String> {
        self.cycle(c).map_err(|e| e.text().to_string())
    }

    fn run(&self) {
        let mut delay = 5u64;
        loop {
            let Some(c) = self.cfg() else {
                self.wait(5);
                continue;
            };
            match self.cycle(&c) {
                Ok(more) => {
                    delay = 5;
                    if more {
                        continue; // догоняем историю без пауз
                    }
                }
                Err(err) => {
                    let t = super::remote::local_time(&self.e, "%H:%M:%S");
                    *self.error.lock().unwrap() = Some(format!("{t}: {}", err.text()).chars().take(400).collect());
                    delay = (delay * 2).min(120);
                }
            }
            self.wait(delay);
        }
    }
}
