//! Лента вокруг тревоги (/api/timeline): всё, что связано с программой, за минуты до и после —
//! из уже существующих таблиц (запуски, соединения, отправки, секреты, ядро, тревоги, входы,
//! USB, автозапуск). Как Api.timeline в netmonlib/web.py.
use crate::l10n::tl;

use super::ai::s;
use crate::engine::Engine;
use crate::explain::short;
use crate::store::{now, p, Row};
use serde_json::{json, Value};
use std::collections::HashSet;

fn item(ts: &Value, typ: &str, level: Value, text: String) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    m.insert("ts".into(), ts.clone());
    m.insert("type".into(), json!(typ));
    m.insert("level".into(), level);
    m.insert("text".into(), json!(text));
    m
}

fn cut(t: &str, n: usize) -> String {
    t.chars().take(n).collect()
}

fn is_path(exe: &str) -> bool {
    exe.starts_with('/') || exe.get(1..3) == Some(":\\")
}

pub fn timeline(e: &Engine, aid: Option<i64>, exe: Option<String>, ts: Option<f64>, before: f64, after: f64)
    -> Result<Value, String> {
    let q = |sql: &str, a: &[Value]| e.store.q(sql, a);
    let mut alert: Option<Row> = None;
    let (mut exe, mut ts) = (exe.filter(|x| !x.is_empty()), ts);
    if let Some(id) = aid {
        let a = q("SELECT * FROM alerts WHERE id=?", &[p(id)]).into_iter().next().ok_or(tl("нет такой тревоги"))?;
        exe = a.get("exe").and_then(|v| v.as_str()).map(str::to_string);
        ts = a.get("ts").and_then(|v| v.as_f64());
        alert = Some(a);
    }
    let ts = ts.filter(|t| *t != 0.0).unwrap_or_else(now);
    let (lo, hi) = (ts - before, ts + after);
    let mut items: Vec<serde_json::Map<String, Value>> = Vec::new();
    let mut progs: Vec<String> = exe.iter().filter(|x| is_path(x)).cloned().collect();
    let mut pids: HashSet<i64> = HashSet::new();
    let detail = alert.as_ref().map(|a| s(a, "detail")).unwrap_or_default();
    for x in q("SELECT * FROM execs WHERE ts BETWEEN ? AND ? ORDER BY ts", &[p(lo), p(hi)]) {
        let pid = x.get("pid").and_then(|v| v.as_i64()).unwrap_or(-1);
        let ppid = x.get("ppid").and_then(|v| v.as_i64()).unwrap_or(-1);
        if progs.contains(&s(&x, "exe")) || pids.contains(&ppid) || (alert.is_some() && detail.contains(&pid.to_string())) {
            pids.insert(pid);
            let chain = s(&x, "chain");
            let mut it = item(&x["ts"], "exec", json!(if s(&x, "flags") != "[]" { "warning" } else { "info" }),
                tr!("запуск {}", s(&x, "path")));
            it.insert("detail".into(), x["cmdline"].clone());
            it.insert("who".into(), json!(format!("pid {pid} ← {}", if chain.is_empty() { ppid.to_string() } else { chain })));
            items.push(it);
        }
    }
    if !pids.is_empty() {
        let ph = vec!["?"; pids.len()].join(",");
        let args: Vec<Value> = pids.iter().map(|x| p(*x)).collect();
        for r in q(&format!("SELECT DISTINCT exe FROM execs WHERE pid IN ({ph})"), &args) {
            let x = s(&r, "exe");
            if !x.is_empty() && !progs.contains(&x) {
                progs.push(x);
            }
        }
    }
    if !progs.is_empty() {
        let ph = vec!["?"; progs.len()].join(",");
        let mut args: Vec<Value> = progs.iter().map(|x| p(x.as_str())).collect();
        args.push(p(lo));
        args.push(p(hi));
        for x in q(&format!("SELECT * FROM events WHERE exe IN ({ph}) AND ts BETWEEN ? AND ? ORDER BY ts LIMIT 2000"), &args) {
            let t = if s(&x, "kind") == "listen" {
                tr!("слушает {}/{}", s(&x, "proto"), s(&x, "lport"))
            } else {
                let rport = x.get("rport").and_then(|v| v.as_i64()).unwrap_or(0);
                let port = if rport != 0 { rport.to_string() } else { s(&x, "lport") };
                let dom = s(&x, "domain");
                format!("{} {} → {}:{port}", if s(&x, "kind") == "out" { tl("исходящее") } else { tl("входящее") }, s(&x, "proto"),
                    if dom.is_empty() { s(&x, "raddr") } else { dom })
            };
            let mut it = item(&x["ts"], "net", json!("info"), t);
            it.insert("who".into(), json!(format!("{} pid {}", short(&s(&x, "exe")), s(&x, "pid"))));
            items.push(it);
        }
        for x in q(&format!("SELECT * FROM payloads WHERE exe IN ({ph}) AND ts BETWEEN ? AND ?"), &args) {
            let fl = s(&x, "flags");
            let dom = s(&x, "domain");
            let method = s(&x, "method");
            let mut it = item(&x["ts"], "data", json!(if fl.is_empty() || fl == "[]" { "info" } else { "warning" }),
                tr!("отправка {} Б → {}:{}{}", s(&x, "size"), if dom.is_empty() { s(&x, "raddr") } else { dom }, s(&x, "rport"), if method.is_empty() { String::new() } else { format!(" {method} {}", s(&x, "target")) }));
            it.insert("detail".into(), json!(cut(&s(&x, "text"), 400)));
            it.insert("who".into(), json!(short(&s(&x, "exe"))));
            items.push(it);
        }
        for x in q(&format!("SELECT * FROM file_access WHERE exe IN ({ph}) AND ts BETWEEN ? AND ?"), &args) {
            let allowed = x.get("allowed").and_then(|v| v.as_i64()).unwrap_or(0) != 0;
            let mut it = item(&x["ts"], "file", json!(if allowed { "info" } else { "critical" }), tr!("открыла {}", s(&x, "path")));
            it.insert("who".into(), json!(format!("{} pid {}", short(&s(&x, "exe")), s(&x, "pid"))));
            items.push(it);
        }
        for x in q(&format!("SELECT * FROM kernel_events WHERE exe IN ({ph}) AND ts BETWEEN ? AND ?"), &args) {
            let mut it = item(&x["ts"], "kernel", json!("warning"), format!("{}: {}", s(&x, "type"), s(&x, "detail")));
            it.insert("who".into(), json!(short(&s(&x, "exe"))));
            items.push(it);
        }
        for x in q(&format!("SELECT * FROM alerts WHERE exe IN ({ph}) AND ts BETWEEN ? AND ?"), &args) {
            let mut it = item(&x["ts"], "alert", x["severity"].clone(), tr!("ТРЕВОГА: {}", s(&x, "title")));
            it.insert("detail".into(), x["detail"].clone());
            it.insert("who".into(), json!(short(&s(&x, "exe"))));
            it.insert("id".into(), x["id"].clone());
            items.push(it);
        }
    }
    for x in q("SELECT * FROM auth_events WHERE ts BETWEEN ? AND ?", &[p(lo), p(hi)]) {
        let kind = s(&x, "kind");
        let mut it = item(&x["ts"], "auth", json!(if kind.contains("fail") { "warning" } else { "info" }),
            format!("{kind}: {} {}", s(&x, "user"), s(&x, "src")));
        it.insert("detail".into(), x["detail"].clone());
        items.push(it);
    }
    for x in q("SELECT * FROM usb_events WHERE ts BETWEEN ? AND ?", &[p(lo), p(hi)]) {
        let mut it = item(&x["ts"], "usb", json!("info"), format!("USB {}: {}",
            if s(&x, "event") == "added" { tl("подключено") } else { tl("отключено") }, s(&x, "name")));
        it.insert("detail".into(), x["classes"].clone());
        items.push(it);
    }
    for x in q("SELECT * FROM persist_changes WHERE ts BETWEEN ? AND ?", &[p(lo), p(hi)]) {
        let lvl = s(&x, "level");
        let mut it = item(&x["ts"], "persist", json!(if lvl.is_empty() { "info".to_string() } else { lvl }),
            tr!("автозапуск: {} {}", s(&x, "change"), s(&x, "path")));
        it.insert("detail".into(), json!(cut(&s(&x, "diff"), 400)));
        items.push(it);
    }
    items.sort_by(|a, b| {
        let (x, y) = (a["ts"].as_f64().unwrap_or(0.0), b["ts"].as_f64().unwrap_or(0.0));
        x.partial_cmp(&y).unwrap_or(std::cmp::Ordering::Equal)
    });
    items.truncate(3000);
    let proc = exe.as_deref().and_then(|x| q("SELECT * FROM procs WHERE exe=?", &[p(x)]).into_iter().next());
    let sha = proc.as_ref().map(|r| s(r, "sha256")).filter(|x| !x.is_empty());
    let vt = sha.and_then(|h| q("SELECT * FROM vt WHERE sha=?", &[p(h)]).into_iter().next());
    let alert = alert.map(|mut a| {
        for k in ["reasons", "allow"] {
            let v: Value = serde_json::from_str(&s(&a, k)).unwrap_or(json!([]));
            a.insert(k.into(), v);
        }
        Value::Object(a)
    });
    Ok(json!({"alert": alert, "exe": exe, "name": exe.as_deref().map(short), "proc": proc, "vt": vt,
        "from": lo, "to": hi, "items": items}))
}

#[cfg(test)]
mod tests {
    #[test]
    fn paths() {
        assert!(super::is_path("/usr/bin/curl"));
        assert!(super::is_path("C:\\Windows\\x.exe"));
        assert!(!super::is_path("<unknown>"));
    }
}
