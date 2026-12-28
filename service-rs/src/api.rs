//! Локальный API для окна: 127.0.0.1:8787, каждый запрос с токеном X-Netmon-Token.
//! Адреса и ответы те же, что у прежней службы, — окно работает с обеими.
use crate::l10n::tl;

use crate::engine::Engine;
use crate::explain::{dest_info, port_info, short};
use crate::profile::{host_known, list};
use crate::store::{now, p, Row};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io::Read;
use std::sync::Arc;
use tiny_http::{Header, Method, Request, Response, Server};

const EXT: &str = "kind != 'listen' AND raddr NOT LIKE '127.%' AND raddr != '::1'";
const NOSTD: &str = "(std IS NULL OR std = '')";

pub fn new_token() -> String {
    let mut b = [0u8; 24];
    getrandom::getrandom(&mut b).expect("нет источника случайных чисел");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn write_token(token: &str, user: Option<&str>) -> std::path::PathBuf {
    let path = crate::sys::token_path();
    if let Some(d) = path.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let tmp = path.with_extension("tmp");
    #[cfg(unix)]
    {
        // Файл с самого создания 0600 и сразу отдан владельцу окна: при fs::write (0644 по
        // umask) и chmod/chown потом пользователь успел бы открыть token.tmp и держать дескриптор.
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let _ = std::fs::remove_file(&tmp);
        let made = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&tmp)
            .and_then(|mut f| {
                if let Some(uid) = user.and_then(crate::sys::uid_of) {
                    std::os::unix::fs::fchown(&f, Some(uid), Some(uid))?;
                }
                f.write_all(token.as_bytes())?;
                f.sync_all()
            });
        if made.is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        } else {
            let _ = std::fs::remove_file(&tmp);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = std::fs::write(&tmp, token);
        crate::sys::secure_token_file(&tmp, user);
        let _ = std::fs::rename(&tmp, &path);
    }
    path
}

fn parse_json_field(r: &mut Row, k: &str) {
    if let Some(s) = r.get(k).and_then(|v| v.as_str()) {
        let v: Value = serde_json::from_str(s).unwrap_or(json!([]));
        r.insert(k.into(), v);
    }
}

fn verdict(prof: Option<&Value>, kind: &str, proto: &str, raddr: &str, rport: i64, lport: &str, domain: Option<&str>) -> &'static str {
    if kind != "listen" && crate::explain::is_loopback(raddr) {
        return "local";
    }
    let Some(p) = prof else { return "new" };
    if kind == "listen" {
        let spec = format!("{proto}/{lport}/{raddr}");
        return if spec.starts_with("udp/eph/") || list(p, "listen").contains(&spec) { "ok" } else { "new" };
    }
    if kind == "in" {
        let scope = crate::explain::scope_of(raddr).0;
        return if scope != "internet" || p["inbound_internet"] == true { "ok" } else { "new" };
    }
    let port_ok = list(p, "remote_ports").contains(&format!("{proto}/{rport}"));
    if port_ok && host_known(p, raddr, domain) { "ok" } else { "new" }
}

pub struct Api {
    pub e: Arc<Engine>,
}

impl Api {
    fn q(&self, sql: &str, args: &[Value]) -> Vec<Row> {
        self.e.store.q(sql, args)
    }

    fn std_f(&self) -> String {
        if self.e.hide_std() { format!(" AND {NOSTD}") } else { String::new() }
    }

    fn summary(&self) -> Value {
        let t = now();
        let minute = (t / 60.0) as i64;
        let per: HashMap<i64, i64> = self
            .q(&format!("SELECT CAST(ts/60 AS INT) m, COUNT(*) n FROM events WHERE ts > ? AND {EXT} GROUP BY m"), &[p(t - 3600.0)])
            .iter()
            .map(|r| (r["m"].as_i64().unwrap_or(0), r["n"].as_i64().unwrap_or(0)))
            .collect();
        let activity: Vec<Value> = (0..60)
            .map(|i| {
                let m = minute - 59 + i;
                json!({"t": m * 60, "n": per.get(&m).copied().unwrap_or(0)})
            })
            .collect();
        let mut sev = Map::new();
        for r in self.q(&format!("SELECT severity, COUNT(*) n FROM alerts WHERE status='new'{} GROUP BY severity", self.std_f()), &[]) {
            sev.insert(r["severity"].as_str().unwrap_or("?").into(), r["n"].clone());
        }
        let alerts_new: i64 = sev.values().filter_map(|v| v.as_i64()).sum();
        let (mode, until, settings, profile_n) = {
            let mut st = self.e.lock();
            let m = self.e.mode(&mut st);
            (m, st.state.get("until").unwrap_or(&Value::Null).clone(), Engine::public_settings(&st), st.profile.len())
        };
        let sources = self.e.sources.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let src_ok = |n: &str| sources.iter().any(|s| s.name == n && s.ok);
        let n = |sql: &str, a: &[Value]| self.e.store.n(sql, a);
        let mut out = json!({
            "alerts_std_new": n("SELECT COUNT(*) FROM alerts WHERE status='new' AND std != ''", &[]),
            "execs_std_24h": n("SELECT COUNT(*) FROM execs WHERE ts > ? AND std != ''", &[p(t - 86400.0)]),
            "show_standard": !self.e.hide_std(),
            "fleet": [], "host": null,
            "mode": mode, "until": until,
            "source": format!("rust ({})", crate::sys::OS),
            "bpf_error": Value::Null, // ошибки источников — в bpf_groups
            "root": crate::sys::is_root(), "dns": [tl("пакеты DNS")],
            "uptime": t - self.e.started, "profile_programs": profile_n,
            "programs_24h": n("SELECT COUNT(DISTINCT exe) FROM flows WHERE last_seen > ?", &[p(t - 86400.0)]),
            "connections_1h": activity.iter().map(|a| a["n"].as_i64().unwrap_or(0)).sum::<i64>(),
            "destinations_1h": n(&format!("SELECT COUNT(DISTINCT raddr) FROM events WHERE ts > ? AND {EXT}"), &[p(t - 3600.0)]),
            "alerts_new": alerts_new, "alerts_by_severity": sev, "activity": activity, "settings": settings,
            "bpf_groups": sources.iter().map(|s| (s.name.to_string(), json!({"ok": s.ok, "error": s.error})))
                .collect::<Map<String, Value>>(),
            "files_active": false, "files_error": tl("в службе на Rust ещё нет"), "files_bad_24h": 0,
            "traffic_active": false, "tx_1h": 0, "rx_1h": 0, "beacons_unknown": 0, "blocks": 0,
            "remote_configured": false, "remote_error": null, "guard": {}, "pw_error": null,
            "payload_libs": [], "capture_payload": false,
            "exec_active": src_ok("exec"), "exec_dropped": 0,
            "execs_1h": n("SELECT COUNT(*) FROM execs WHERE ts > ?", &[p(t - 3600.0)]),
            "payloads_1h": 0, "persist_files": 0, "sni": {}, "dns_per_program": false, "dests_active": false,
            "db_size": self.e.store.size(),
            "history_from": self.q("SELECT MIN(ts) t FROM events", &[]).first().map(|r| r["t"].clone()).unwrap_or(Value::Null),
            "retention_days": settings["retention_days"],
            "long_conns": 0, "audit_counts": {}, "ask_kernel": {}, "usb_new": 0,
            "service": "rust",
        });
        if let Some(m) = out.as_object_mut() {
            m.insert("modules".into(), json!(self.e.feats().iter().map(|f| f.name()).collect::<Vec<_>>()));
            for f in self.e.feats() {
                f.summary(&self.e, m);
            }
        }
        out
    }

    fn alerts(&self, status: &str, limit: i64, std: Option<bool>) -> Value {
        let hide = match std {
            Some(s) => !s,
            None => self.e.hide_std(),
        };
        let f = if hide { format!(" AND {NOSTD}") } else { String::new() };
        let mut rows = if status == "all" {
            self.q(&format!("SELECT * FROM alerts WHERE 1{f} ORDER BY id DESC LIMIT ?"), &[p(limit)])
        } else {
            self.q(&format!("SELECT * FROM alerts WHERE status=?{f} ORDER BY id DESC LIMIT ?"), &[p(status), p(limit)])
        };
        for r in &mut rows {
            parse_json_field(r, "reasons");
            parse_json_field(r, "allow");
            let nm = short(r["exe"].as_str().unwrap_or(""));
            r.insert("name".into(), json!(nm));
        }
        json!(rows)
    }

    fn programs(&self) -> Value {
        let prof: Map<String, Value> = self.e.lock().profile.progs.clone();
        let rows = self.q(&format!("SELECT exe, SUM(count) total, MAX(last_seen) last, MIN(first_seen) first, \
            COUNT(DISTINCT CASE WHEN {EXT} THEN raddr END) dests FROM flows GROUP BY exe ORDER BY last DESC"), &[]);
        let procs: HashMap<String, Row> = self.q("SELECT * FROM procs", &[]).into_iter()
            .map(|r| (r["exe"].as_str().unwrap_or("").to_string(), r)).collect();
        let alerts: HashMap<String, i64> = self
            .q(&format!("SELECT exe, COUNT(*) n FROM alerts WHERE status='new'{} GROUP BY exe", self.std_f()), &[])
            .into_iter().map(|r| (r["exe"].as_str().unwrap_or("").to_string(), r["n"].as_i64().unwrap_or(0))).collect();
        let mut top: HashMap<String, Vec<Value>> = HashMap::new();
        for r in self.q(&format!("SELECT exe, COALESCE(domain, raddr) d, SUM(count) c FROM flows WHERE {EXT} \
            GROUP BY exe, d ORDER BY c DESC"), &[]) {
            let t = top.entry(r["exe"].as_str().unwrap_or("").into()).or_default();
            if t.len() < 4 {
                t.push(r["d"].clone());
            }
        }
        let mut listen: HashMap<String, Vec<String>> = HashMap::new();
        for r in self.q("SELECT exe, proto, lport, raddr FROM flows WHERE kind='listen'", &[]) {
            let (pr, lp) = (r["proto"].as_str().unwrap_or(""), r["lport"].as_str().unwrap_or(""));
            if pr == "udp" && lp == "eph" {
                continue;
            }
            let loc = if r["raddr"] == "any" { "" } else { tl(" (локально)") };
            listen.entry(r["exe"].as_str().unwrap_or("").into()).or_default().push(format!("{pr}/{lp}{loc}"));
        }
        let out: Vec<Value> = rows
            .into_iter()
            .map(|mut r| {
                let exe = r["exe"].as_str().unwrap_or("").to_string();
                let pr = procs.get(&exe);
                let g = |k: &str| pr.map(|x| x[k].clone()).unwrap_or(Value::Null);
                let mut l = listen.remove(&exe).unwrap_or_default();
                l.sort();
                l.dedup();
                r.insert("name".into(), json!(short(&exe)));
                r.insert("package".into(), g("package"));
                r.insert("user".into(), g("user"));
                r.insert("comm".into(), g("comm"));
                r.insert("in_profile".into(), json!(prof.contains_key(&exe)));
                r.insert("alerts".into(), json!(alerts.get(&exe).copied().unwrap_or(0)));
                r.insert("top".into(), json!(top.remove(&exe).unwrap_or_default()));
                r.insert("listen".into(), json!(l));
                Value::Object(r)
            })
            .collect();
        json!(out)
    }

    fn program(&self, exe: &str) -> Value {
        let pr = self.q("SELECT * FROM procs WHERE exe=?", &[p(exe)]).into_iter().next().unwrap_or_default();
        let prof = self.e.lock().profile.get(exe).cloned();
        let real = pr.get("real").and_then(|v| v.as_str());
        let package = pr.get("package").and_then(|v| v.as_str());
        let flags = crate::explain::program_flags(real, false, package);
        let flows: Vec<Value> = self
            .q("SELECT * FROM flows WHERE exe=? ORDER BY last_seen DESC", &[p(exe)])
            .into_iter()
            .map(|mut f| {
                let s = |k: &str| f[k].as_str().unwrap_or("").to_string();
                let (kind, proto, raddr, lport) = (s("kind"), s("proto"), s("raddr"), s("lport"));
                let rport = f["rport"].as_i64().unwrap_or(0);
                let domain = f["domain"].as_str().map(str::to_string);
                let (dest, port, ff) = if kind == "listen" {
                    let txt = if raddr == "any" { tl("все интерфейсы — доступен из сети") } else { tl("только этот компьютер") };
                    (json!({"scope": raddr, "scope_text": txt}), port_info(&proto, lport.parse().ok()), vec![])
                } else {
                    let d = dest_info(&raddr, domain.as_deref(), f["domain_src"].as_str());
                    let pn = if kind == "out" { rport as u16 } else { lport.parse().unwrap_or(0) };
                    let port = port_info(&proto, Some(pn));
                    let ff = crate::explain::flow_flags(&d, &port, &kind);
                    (d, port, ff)
                };
                let v = verdict(prof.as_ref(), &kind, &proto, &raddr, rport, &lport, domain.as_deref());
                f.insert("dest".into(), dest);
                f.insert("port".into(), port);
                f.insert("verdict".into(), json!(v));
                f.insert("flags".into(), json!(ff.iter().map(|(l, t)| json!({"level": l, "text": t})).collect::<Vec<_>>()));
                Value::Object(f)
            })
            .collect();
        let alerts: Vec<Value> = self.alerts("all", 500, None).as_array().cloned().unwrap_or_default()
            .into_iter().filter(|a| a["exe"] == exe).take(50).collect();
        json!({"exe": exe, "name": short(exe), "proc": pr, "profile": prof, "vt": null, "vt_on": false,
            "purposes": [], "dests": [], "dnsq": [], "open_conns": [], "traffic_24h": {"tx": null, "rx": null},
            "blocked": false, "beacons": [], "payloads": [],
            "files": self.q("SELECT * FROM file_access WHERE exe=? ORDER BY id DESC LIMIT 50", &[p(exe)]),
            "kernel": self.q("SELECT * FROM kernel_events WHERE exe=? ORDER BY id DESC LIMIT 30", &[p(exe)]),
            "flags": flags.iter().map(|(l, t)| json!({"level": l, "text": t})).collect::<Vec<_>>(),
            "flows": flows, "alerts": alerts})
    }

    fn execs(&self, flagged: bool, q: &str, around: Option<f64>) -> Value {
        let mut w = Vec::new();
        let mut a = Vec::new();
        if flagged {
            w.push("flags != '[]'".to_string());
            if self.e.hide_std() {
                w.push(NOSTD.into());
            }
        }
        if !q.is_empty() {
            w.push("(cmdline LIKE ? OR real LIKE ? OR chain LIKE ?)".into());
            for _ in 0..3 {
                a.push(p(format!("%{q}%")));
            }
        }
        if let Some(t) = around {
            w.push("ts BETWEEN ? AND ?".into());
            a.push(p(t - 120.0));
            a.push(p(t + 30.0));
        }
        let sql = format!("SELECT * FROM execs{} ORDER BY id DESC LIMIT ?",
            if w.is_empty() { String::new() } else { format!(" WHERE {}", w.join(" AND ")) });
        a.push(p(300));
        let mut rows = self.q(&sql, &a);
        for r in &mut rows {
            parse_json_field(r, "chain");
            parse_json_field(r, "flags");
            let e = r["exe"].as_str().or(r["path"].as_str()).unwrap_or("").to_string();
            r.insert("name".into(), json!(short(&e)));
        }
        json!(rows)
    }

    fn events(&self, after: i64, local: bool) -> Value {
        let prof = self.e.lock().profile.progs.clone();
        let w = if local { "id > ?".to_string() } else { format!("id > ? AND {EXT}") };
        let mut rows = self.q(&format!("SELECT * FROM events WHERE {w} ORDER BY id DESC LIMIT 300"), &[p(after)]);
        for r in &mut rows {
            let s = |k: &str| r[k].as_str().unwrap_or("").to_string();
            let (kind, proto, raddr, lport, exe) = (s("kind"), s("proto"), s("raddr"), s("lport"), s("exe"));
            let rport = r["rport"].as_i64().unwrap_or(0);
            let domain = r["domain"].as_str().map(str::to_string);
            let v = verdict(prof.get(&exe), &kind, &proto, &raddr, rport, &lport, domain.as_deref());
            let pn = if kind == "out" { Some(rport as u16) } else { lport.parse().ok() };
            r.insert("verdict".into(), json!(v));
            r.insert("name".into(), json!(short(&exe)));
            r.insert("port".into(), port_info(&proto, pn));
            if kind != "listen" {
                let d = dest_info(&raddr, domain.as_deref(), None);
                r.insert("scope".into(), d["scope"].clone());
                r.insert("org".into(), d["org"].clone());
                r.insert("geo".into(), d["geo"].clone());
            }
        }
        json!(rows)
    }

    fn report(&self, day: Option<&str>) -> Value {
        // начало суток по местному времени — считает SQLite
        let start = match day {
            Some(d) => self.e.store.n("SELECT CAST(strftime('%s', ?, 'utc') AS REAL)", &[p(d)]),
            None => self.e.store.n("SELECT CAST(strftime('%s', 'now', 'localtime', 'start of day', 'utc') AS REAL)", &[]),
        };
        let end = start + 86400.0;
        let alerts = self.q(&format!("SELECT kind, severity, COUNT(*) n FROM alerts WHERE ts BETWEEN ? AND ?{} \
            GROUP BY kind, severity ORDER BY n DESC", self.std_f()), &[p(start), p(end)]);
        let list: Vec<Value> = self.alerts("all", 2000, None).as_array().cloned().unwrap_or_default().into_iter()
            .filter(|a| a["ts"].as_f64().is_some_and(|t| t >= start && t < end)).take(100).collect();
        let mut newp = self.q("SELECT exe, real, package, first_seen FROM procs WHERE first_seen BETWEEN ? AND ? \
            ORDER BY first_seen", &[p(start), p(end)]);
        for r in &mut newp {
            let nm = short(r["exe"].as_str().unwrap_or(""));
            r.insert("name".into(), json!(nm));
        }
        let fl = if self.e.hide_std() { format!(" AND {NOSTD}") } else { String::new() };
        json!({
            "day": self.q("SELECT date(?, 'unixepoch', 'localtime') d", &[p(start)]).first().map(|r| r["d"].clone()),
            "start": start, "alerts": alerts, "alert_list": list,
            "hourly": (0..24).map(|h| json!({"h": h, "tx": 0, "rx": 0})).collect::<Vec<_>>(),
            "top_tx": [], "new_programs": newp,
            "execs": self.q(&format!("SELECT COUNT(*) n, SUM(flags != '[]'{fl}) flagged FROM execs WHERE ts BETWEEN ? AND ?"),
                &[p(start), p(end)]).into_iter().next(),
            "std_hidden": if self.e.hide_std() {
                self.e.store.n("SELECT COUNT(*) FROM alerts WHERE ts BETWEEN ? AND ? AND std != ''", &[p(start), p(end)])
            } else { 0.0 },
            "files_bad": self.e.store.n("SELECT COUNT(*) FROM file_access WHERE allowed=0 AND ts BETWEEN ? AND ?",
                &[p(start), p(end)]) as i64,
            "kernel": self.q("SELECT type, COUNT(*) n FROM kernel_events WHERE ts BETWEEN ? AND ? GROUP BY type",
                &[p(start), p(end)]),
            "persist": self.e.store.n("SELECT COUNT(*) FROM persist_changes WHERE ts BETWEEN ? AND ?", &[p(start), p(end)]) as i64,
            "payloads": {"n": 0, "flagged": 0},
            "connections": self.q(&format!("SELECT COUNT(*) n, COUNT(DISTINCT raddr) d FROM events WHERE ts BETWEEN ? AND ? AND {EXT}"),
                &[p(start), p(end)]).into_iter().next(),
            "days": self.q("SELECT DISTINCT date(ts, 'unixepoch', 'localtime') d FROM alerts ORDER BY d DESC LIMIT 30", &[])
                .into_iter().map(|r| r["d"].clone()).collect::<Vec<_>>(),
        })
    }

    pub fn get(&self, path: &str, qs: &HashMap<String, String>) -> Result<Value, (u16, String)> {
        let mut v = self.get_inner(path, qs)?;
        for f in self.e.feats() {
            f.amend_get(&self.e, path, qs, &mut v);
        }
        Ok(v)
    }

    fn get_inner(&self, path: &str, qs: &HashMap<String, String>) -> Result<Value, (u16, String)> {
        let qn = |k: &str, d: i64| qs.get(k).and_then(|v| v.parse::<i64>().ok()).unwrap_or(d);
        for f in self.e.feats() {
            if let Some(r) = f.get(&self.e, path, qs) {
                return r;
            }
        }
        if qs.get("host").is_some_and(|h| !h.is_empty() && h != "local") {
            return Err((404, tl("нет такого компьютера: сбор с других компьютеров в службе на Rust пока не перенесён").into()));
        }
        Ok(match path {
            "/api/hosts" => json!({"server": {"on": false}, "hosts": [], "client": {"configured": false}}),
            "/api/summary" => self.summary(),
            "/api/alerts" => self.alerts(qs.get("status").map(|s| s.as_str()).unwrap_or("new"),
                qs.get("limit").and_then(|v| v.parse::<usize>().ok()).unwrap_or(200).clamp(1, 200) as _, None),
            "/api/alerts_std" => self.alerts(qs.get("status").map(|s| s.as_str()).unwrap_or("new"), 200, Some(true)),
            "/api/programs" => self.programs(),
            "/api/program" => self.program(qs.get("exe").map(|s| s.as_str()).unwrap_or("")),
            "/api/execs" => self.execs(qs.get("flagged").is_some_and(|f| f == "1"), qs.get("q").map(|s| s.as_str()).unwrap_or(""),
                qs.get("around").and_then(|v| v.parse().ok())),
            "/api/events" => self.events(qn("after", 0), qs.get("local").is_some_and(|f| f == "1")),
            "/api/report" => self.report(qs.get("day").map(|s| s.as_str())),
            "/api/blocks" => json!({"available": false, "error": tl("блокировка в службе на Rust пока не перенесена"),
                "ips": [], "domains": [], "exes": [], "intel": {}, "counters": {}}),
            "/api/timeline" => json!({"items": [], "alert": null}),
            "/api/devices" => json!({"usb": {"devices": []}, "lan": {}, "auth": [], "ext": []}),
            "/api/payloads" | "/api/files" | "/api/kernel" | "/api/dnsq" | "/api/persist" => json!([]),
            "/api/dests" => json!({"rows": [], "cats": []}),
            "/api/traffic" => json!({"programs": [], "hourly": [], "beacons": [], "active": false}),
            "/api/audit" => json!({"counts": {}, "items": [], "running": false, "ts": 0}),
            "/api/ai/jobs" => json!({"status": {}, "jobs": []}),
            _ => return Err((404, "not found".into())),
        })
    }

    fn post(&self, path: &str, data: &Value, qs: &HashMap<String, String>) -> Result<Value, (u16, String)> {
        for f in self.e.feats() {
            if let Some(r) = f.post(&self.e, path, data, qs) {
                return r;
            }
        }
        if qs.get("host").is_some_and(|h| !h.is_empty()) {
            return Err((400, tl("это действие выполняется на самом компьютере").into()));
        }
        let bad = |e: String| (400u16, e);
        Ok(match path {
            "/api/resolve" => {
                let id = data["id"].as_i64().ok_or((400, "id".to_string()))?;
                let act = data["action"].as_u64().ok_or((400, "action".to_string()))? as usize;
                json!({"status": self.e.resolve(id, act).map_err(bad)?})
            }
            "/api/ack_all" => json!({"acked": self.e.ack_all(data["kind"].as_str(), data["exe"].as_str())}),
            "/api/mode" => {
                let mode = data["mode"].as_str().unwrap_or("");
                if !["learn", "monitor"].contains(&mode) {
                    return Err((400, "mode".into()));
                }
                let mut st = self.e.lock();
                self.e.set_mode(&mut st, mode, data["hours"].as_f64());
                json!({"mode": mode})
            }
            "/api/settings" => {
                self.e.set_settings(data.as_object().unwrap_or(&Map::new())).map_err(bad)?;
                Engine::public_settings(&self.e.lock())
            }
            "/api/tray" => {
                let since = data["since"].as_u64().unwrap_or(0);
                let mut st = self.e.lock();
                st.tray_seen = now();
                let items: Vec<Value> = st.tray.iter().filter(|i| i["seq"].as_u64().unwrap_or(0) > since).cloned().collect();
                json!({"seq": st.tray_seq, "items": items})
            }
            "/api/notify_test" => {
                crate::sys::notify(self.e.user.as_deref(), tl("проверка"), tl("Уведомления netmon работают."), false);
                json!({"ok": true})
            }
            _ => return Err((400, tl("это действие в службе на Rust пока не перенесено").into())),
        })
    }
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).unwrap()
}

fn respond(req: Request, code: u16, body: &Value) {
    let r = Response::from_string(body.to_string())
        .with_status_code(code)
        .with_header(header("Content-Type", "application/json; charset=utf-8"))
        .with_header(header("Cache-Control", "no-store"));
    let _ = req.respond(r);
}

fn query(url: &str) -> (String, HashMap<String, String>) {
    let (path, q) = url.split_once('?').unwrap_or((url, ""));
    let qs = q
        .split('&')
        .filter_map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (!k.is_empty()).then(|| (unescape(k), unescape(v)))
        })
        .collect();
    (path.to_string(), qs)
}

fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn serve(e: Arc<Engine>, port: u16, token: String) -> Result<(), String> {
    let server = Server::http(("127.0.0.1", port)).map_err(|err| tr!("порт {}: {}", port, err))?;
    let api = Arc::new(Api { e });
    let allowed = [format!("127.0.0.1:{port}"), format!("localhost:{port}")];
    let server = Arc::new(server);
    for i in 0..4 {
        let (server, api, token, allowed) = (server.clone(), api.clone(), token.clone(), allowed.clone());
        std::thread::Builder::new().name(format!("api{i}")).spawn(move || loop {
            let Ok(mut req) = server.recv() else { return };
            let hv = |n: &'static str| req.headers().iter().find(|h| h.field.equiv(n)).map(|h| h.value.as_str().to_string());
            // защита от DNS rebinding и чужих сайтов
            if !hv("Host").is_some_and(|h| allowed.contains(&h)) {
                respond(req, 403, &json!({"error": "bad host"}));
                continue;
            }
            if let Some(o) = hv("Origin") {
                if !allowed.iter().any(|a| o.ends_with(a.as_str())) {
                    respond(req, 403, &json!({"error": "bad origin"}));
                    continue;
                }
            }
            let (path, qs) = query(req.url());
            if path == "/" {
                respond(req, 200, &json!(tl("netmon: откройте окно netmon")));
                continue;
            }
            let tok = hv("X-Netmon-Token").unwrap_or_default();
            if tok.len() != token.len() || !tok.bytes().zip(token.bytes()).fold(true, |ok, (a, b)| ok & (a == b)) {
                respond(req, 403, &json!({"error": "bad token"}));
                continue;
            }
            let method = req.method().clone();
            let mut body = String::new();
            if method == Method::Post {
                let _ = req.as_reader().take(1 << 20).read_to_string(&mut body);
            }
            // ошибка в одном запросе не должна останавливать поток API
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match method {
                Method::Get => api.get(&path, &qs),
                Method::Post => {
                    let data: Value = serde_json::from_str(if body.is_empty() { "{}" } else { &body }).unwrap_or(json!({}));
                    api.post(&path, &data, &qs)
                }
                _ => Err((405, "method".into())),
            }))
            .unwrap_or_else(|_| Err((500, tl("внутренняя ошибка службы").into())));
            match res {
                Ok(v) => respond(req, 200, &v),
                Err((code, msg)) => respond(req, code, &json!({"error": msg})),
            }
        }).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn query_parsing() {
        let (p, q) = super::query("/api/program?exe=%2Fusr%2Fbin%2Fcurl&x=a+b");
        assert_eq!(p, "/api/program");
        assert_eq!(q["exe"], "/usr/bin/curl");
        assert_eq!(q["x"], "a b");
    }
}
