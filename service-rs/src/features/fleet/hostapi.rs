//! Ответы окну про компьютер-клиента (?host=<hid>): те же запросы к его базе (api::Api над
//! движком-тенью) + последний присланный снимок для «живого» состояния (как RemoteApi прежней службы).
use crate::l10n::tl;

use super::server::{Host, Server};
use crate::api::Api;
use crate::features::{ApiResult, Qs};
use crate::store::{p, Row};
use serde_json::{json, Map, Value};
use std::sync::Arc;

fn or<'a>(snap: &'a Map<String, Value>, k: &str, def: Value) -> Value {
    // как `snap.get(k) or def` в прежней службе: пустые {} и [] — тоже «нет»
    match snap.get(k) {
        Some(Value::Null) | None => def,
        Some(Value::Object(o)) if o.is_empty() => def,
        Some(Value::Array(a)) if a.is_empty() => def,
        Some(v) => v.clone(),
    }
}

pub fn get(srv: &Arc<Server>, hid: &str, path: &str, qs: &Qs) -> ApiResult {
    let mut q2 = qs.clone();
    q2.remove("host");
    if path.starts_with("/api/ai/") {
        // ИИ-разборы — этого компьютера (как в прежней службе)
        return Api { e: srv.e.clone() }.get(path, &q2);
    }
    let h = srv.host(hid)?;
    let e = h.engine(&srv.e)?;
    h.sync(&srv.e, &e);
    let snap = h.snap.lock().unwrap().clone();
    let api = Api { e: e.clone() };
    match path {
        "/api/summary" => return Ok(summary(srv, &h, &e, &snap)),
        "/api/devices" => {
            let mut d = or(&snap, "devices", json!({})).as_object().cloned().unwrap_or_default();
            d.insert("usb_log".into(), json!(e.store.q("SELECT * FROM usb_events ORDER BY id DESC LIMIT 60", &[])));
            d.insert("auth".into(), json!(e.store.q("SELECT * FROM auth_events ORDER BY id DESC LIMIT 300", &[])));
            d.insert("root".into(), json!(false)); // действия с устройствами — только на самом компьютере
            return Ok(Value::Object(d));
        }
        "/api/blocks" => return Ok(or(&snap, "blocks", json!({"ips": [], "domains": [], "exes": []}))),
        "/api/audit" => return Ok(or(&snap, "audit", json!({"results": [], "counts": {}}))),
        _ => {}
    }
    let mut v = api.get(path, &q2)?;
    patch(path, &mut v, &snap);
    Ok(v)
}

/// Подменить «живые» части ответа данными из снимка клиента.
fn patch(path: &str, v: &mut Value, snap: &Map<String, Value>) {
    let Some(o) = v.as_object_mut() else { return };
    match path {
        "/api/files" => {
            let fs = or(snap, "files_status", json!({"status": {}, "honey": {}, "honey_on": false, "pipewire": {}}));
            for (k, x) in fs.as_object().cloned().unwrap_or_default() {
                o.insert(k, x);
            }
        }
        "/api/traffic" => {
            let tl = or(snap, "traffic_live", json!({"beacons": [], "since": null, "active": false, "geo": {}}));
            for (k, x) in tl.as_object().cloned().unwrap_or_default() {
                o.insert(k, x);
            }
        }
        "/api/persist" => {
            let pl = or(snap, "persist_live", json!({"counts": {}, "last_scan": null}));
            if let Some(cats) = o.get_mut("categories").and_then(|c| c.as_array_mut()) {
                for c in cats {
                    let n = pl["counts"].get(c["name"].as_str().unwrap_or("")).cloned().unwrap_or(json!(0));
                    c["count"] = n;
                }
            }
            o.insert("last_scan".into(), pl["last_scan"].clone());
        }
        "/api/dests" => {
            let open: Vec<Value> = or(snap, "open", json!([])).as_array().cloned().unwrap_or_default().into_iter().take(200)
                .map(|mut c| {
                    let nm = crate::explain::short(c["exe"].as_str().unwrap_or(""));
                    c["name"] = json!(nm);
                    c
                })
                .collect();
            o.insert("open".into(), json!(open));
        }
        "/api/program" => {
            let exe = o.get("exe").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let mine = |k: &str, n: usize| -> Vec<Value> {
                or(snap, k, json!([])).as_array().cloned().unwrap_or_default().into_iter()
                    .filter(|c| c["exe"] == exe.as_str()).take(n).collect()
            };
            o.insert("open_conns".into(), json!(mine("open", 50)));
            o.insert("beacons".into(), json!(mine("beacons", 1000)));
            let blocked = or(snap, "blocked_exes", json!([])).as_array().is_some_and(|a| a.iter().any(|x| x == exe.as_str()));
            o.insert("blocked".into(), json!(blocked));
        }
        _ => {}
    }
}

fn std_counts(e: &crate::engine::Engine) -> Map<String, Value> {
    let t = crate::store::now();
    json!({"alerts_std_new": e.store.n("SELECT COUNT(*) FROM alerts WHERE status='new' AND std != ''", &[]) as i64,
        "execs_std_24h": e.store.n("SELECT COUNT(*) FROM execs WHERE ts > ? AND std != ''", &[p(t - 86400.0)]) as i64,
        "show_standard": !e.hide_std()})
    .as_object().cloned().unwrap_or_default()
}

fn summary(srv: &Arc<Server>, h: &Host, e: &crate::engine::Engine, snap: &Map<String, Value>) -> Value {
    let mut s = or(snap, "summary", json!({})).as_object().cloned().unwrap_or_default();
    let f = if srv.e.hide_std() { " AND (std IS NULL OR std = '')" } else { "" };
    let mut sev = Map::new();
    let mut total = 0;
    for r in e.store.q(&format!("SELECT severity, COUNT(*) n FROM alerts WHERE status='new'{f} GROUP BY severity"), &[]) {
        total += r["n"].as_i64().unwrap_or(0);
        sev.insert(r["severity"].as_str().unwrap_or("?").into(), r["n"].clone());
    }
    s.extend(std_counts(e));
    let (settings, days) = {
        let st = srv.e.lock();
        (crate::engine::Engine::public_settings(&st), crate::engine::Engine::setting(&st, "retention_days"))
    };
    let m = h.meta.lock().unwrap().clone();
    let oldest = e.store.q("SELECT MIN(ts) t FROM events", &[]).first().map(|r| r["t"].clone()).unwrap_or(Value::Null);
    let upd = json!({"alerts_new": total, "alerts_by_severity": sev, "settings": settings, "fleet": srv.brief(),
        "db_size": e.store.size(), "history_from": oldest, "retention_days": days,
        "host": {"hid": h.hid, "name": m.get("name"), "online": h.online(), "last_seen": m.get("last_seen"),
            "addr": m.get("addr"), "control": m.get("control").cloned().unwrap_or(json!(false)), "snap_ts": snap.get("ts")}});
    for (k, v) in upd.as_object().cloned().unwrap_or_default() {
        s.insert(k, v);
    }
    s.entry("activity").or_insert(json!([]));
    s.entry("bpf_groups").or_insert(json!({}));
    s.entry("mode").or_insert(json!("monitor"));
    Value::Object(s)
}

/// POST ?host=: на сервере меняем статус, на клиент уходит команда.
pub fn post(srv: &Arc<Server>, hid: &str, path: &str, data: &Value) -> ApiResult {
    let h = srv.host(hid)?;
    let e = h.engine(&srv.e)?;
    h.invalidate(); // число новых тревог в боковом меню посчитать заново
    match path {
        "/api/resolve" => {
            let aid = data["id"].as_i64().ok_or((400, "id".to_string()))?;
            let idx = data["action"].as_i64().ok_or((400, "action".to_string()))?;
            let rows = e.store.q("SELECT * FROM alerts WHERE id=?", &[p(aid)]);
            let a: &Row = rows.first().ok_or((404, tl("нет такой тревоги").to_string()))?;
            let allows: Vec<Value> = serde_json::from_str(a["allow"].as_str().unwrap_or("[]")).unwrap_or_default();
            if idx < 0 || idx as usize >= allows.len() {
                return Err((400, tl("нет такого действия").into()));
            }
            let t = allows[idx as usize]["type"].as_str().unwrap_or("").to_string();
            if t == "ack" || t == "mute" {
                e.store.x("UPDATE alerts SET status='ack' WHERE id=?", &[p(aid)]);
                h.queue(json!({"type": "ack", "id": aid}));
                return Ok(json!({"status": "ack"}));
            }
            if h.meta.lock().unwrap().get("control") != Some(&Value::Bool(true)) {
                return Err((400, tl("этот компьютер не разрешил серверу менять свои правила — нажмите кнопку на нём самом или \
                    включите там «Разрешить серверу решать тревоги» (раздел «Компьютеры»)").into()));
            }
            let st = if t.contains("block") || t == "ask_keep" { "blocked" } else { "allowed" };
            e.store.x("UPDATE alerts SET status=? WHERE id=?", &[p(st), p(aid)]);
            h.queue(json!({"type": "resolve", "id": aid, "action": idx}));
            Ok(json!({"status": st}))
        }
        "/api/ack_all" => {
            let (kind, exe) = (data["kind"].as_str().filter(|s| !s.is_empty()), data["exe"].as_str().filter(|s| !s.is_empty()));
            let n = e.ack_all(kind, exe);
            h.queue(json!({"type": "ack_all", "kind": kind, "exe": exe}));
            Ok(json!({"acked": n}))
        }
        _ => Err((400, tl("это действие выполняется на самом компьютере").into())),
    }
}
