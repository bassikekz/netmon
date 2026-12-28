//! Списки известных вредоносных адресов и доменов. Загружаются раз в сутки, проверка — у себя.
//! Наружу уходят только запросы на скачивание самих списков (ваши адреса не отправляются).
//! База — data/intel.db, формат тот же, что у прежней службы.
use crate::l10n::tl;

use crate::store::now;
use rusqlite::{params, Connection};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io::BufRead;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

pub const UA: &str = "netmon (local network monitor)";
pub const REFRESH: f64 = 86400.0;

/// id, название, уровень, тип, url
pub type Source = (&'static str, &'static str, &'static str, &'static str, &'static str);
pub const SOURCES: &[Source] = &[
    ("feodo", "abuse.ch Feodo Tracker — серверы управления ботнетами", "critical", "ip",
        "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"),
    ("drop4", "Spamhaus DROP — сети, захваченные преступниками", "critical", "cidr4",
        "https://www.spamhaus.org/drop/drop_v4.json"),
    ("drop6", "Spamhaus DROP (IPv6)", "critical", "cidr6", "https://www.spamhaus.org/drop/drop_v6.json"),
    ("et", "Emerging Threats — взломанные узлы", "serious", "ip",
        "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"),
    ("ipsum", "IPsum — адрес есть минимум в 3 чёрных списках", "serious", "ip",
        "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt"),
    ("tif", "HaGeZi Threat Intelligence — домены вредоносных программ, фишинга, C2", "critical", "domain",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt"),
];

pub fn source_name(id: &str) -> String {
    SOURCES.iter().find(|s| s.0 == id).map(|s| tl(s.1).to_string()).unwrap_or_else(|| id.to_string())
}

pub fn level(id: &str) -> &'static str {
    SOURCES.iter().find(|s| s.0 == id).map(|s| s.2).unwrap_or("serious")
}

/// Строка без комментариев (# и ;).
fn clean(line: &str) -> &str {
    line.split('#').next().unwrap_or("").split(';').next().unwrap_or("").trim()
}

/// Разбор одной строки списка. ip -> [адрес]; cidr -> [начало, конец, версия]; domain -> [домен].
pub fn parse_line(typ: &str, raw: &str) -> Option<Vec<Value>> {
    match typ {
        "ip" => {
            let tok = clean(raw).split_whitespace().next()?;
            let ip: IpAddr = tok.parse().ok()?;
            Some(vec![json!(ip.to_string())])
        }
        t if t.starts_with("cidr") => {
            let line = raw.trim();
            let cidr = if line.starts_with('{') {
                serde_json::from_str::<Value>(line).ok()?.get("cidr")?.as_str()?.to_string()
            } else if !line.is_empty() && !line.starts_with(';') && !line.starts_with('#') {
                line.split(';').next()?.trim().to_string()
            } else {
                return None;
            };
            let (net, pfx) = super::rules::parse_net(&cidr)?;
            let (start, end, ver) = match net {
                IpAddr::V4(a) => {
                    let s = u32::from(a) as u128;
                    let span = if pfx == 0 { u32::MAX as u128 } else { (1u128 << (32 - pfx)) - 1 };
                    (s, s + span, 4)
                }
                IpAddr::V6(a) => {
                    let s = u128::from(a);
                    let span = if pfx == 0 { u128::MAX } else { (1u128 << (128 - pfx as u32)) - 1 };
                    (s, s | span, 6)
                }
            };
            Some(vec![json!(format!("{start:032x}")), json!(format!("{end:032x}")), json!(ver)])
        }
        "domain" => {
            let d = clean(raw).split_whitespace().last()?.to_lowercase();
            let d = d.trim_start_matches(['*', '.']).trim_end_matches('.').to_string();
            (d.contains('.') && d.len() < 254).then(|| vec![json!(d)])
        }
        _ => None,
    }
}

#[derive(Default)]
struct Data {
    ips: HashMap<String, String>,
    /// версия -> отсортированные (начало, конец, источник)
    nets: HashMap<u8, Vec<(u128, u128, String)>>,
    counts: Map<String, Value>,
    updated: Map<String, Value>,
}

pub struct Intel {
    dbpath: PathBuf,
    data: Mutex<Data>,
    db: Mutex<Option<Connection>>,
    errors: Mutex<Map<String, Value>>,
    busy: Mutex<()>,
}

fn ip_to_u128(ip: &IpAddr) -> (u8, u128) {
    match ip {
        IpAddr::V4(a) => (4, u32::from(*a) as u128),
        IpAddr::V6(a) => (6, u128::from(*a)),
    }
}

impl Intel {
    pub fn new(data_dir: &std::path::Path) -> Self {
        let i = Intel { dbpath: data_dir.join("intel.db"), data: Mutex::new(Data::default()), db: Mutex::new(None),
            errors: Mutex::new(Map::new()), busy: Mutex::new(()) };
        i.load();
        i
    }

    fn load(&self) {
        if !self.dbpath.exists() {
            return;
        }
        let Ok(db) = Connection::open(&self.dbpath) else { return };
        let read = || -> rusqlite::Result<Data> {
            let mut d = Data::default();
            let mut st = db.prepare("SELECT addr, src FROM ip")?;
            for r in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
                let (a, s) = r?;
                d.ips.insert(a, s);
            }
            let mut st = db.prepare("SELECT start, end, ver, src FROM net")?;
            for r in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?)))? {
                let (s, e, v, src) = r?;
                if let (Ok(s), Ok(e)) = (u128::from_str_radix(&s, 16), u128::from_str_radix(&e, 16)) {
                    d.nets.entry(v as u8).or_default().push((s, e, src));
                }
            }
            for v in d.nets.values_mut() {
                v.sort();
            }
            let mut st = db.prepare("SELECT k, v FROM meta")?;
            for r in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
                let (k, v) = r?;
                let m = serde_json::from_str::<Value>(&v).ok().and_then(|v| v.as_object().cloned()).unwrap_or_default();
                if k == "counts" {
                    d.counts = m;
                } else if k == "updated" {
                    d.updated = m;
                }
            }
            Ok(d)
        };
        let Ok(d) = read() else { return };
        *self.data.lock().unwrap() = d;
        *self.db.lock().unwrap() = Some(db);
    }

    /// Пора обновлять (раз в сутки или не все источники загружены).
    pub fn stale(&self) -> bool {
        let d = self.data.lock().unwrap();
        let last = d.updated.values().filter_map(|v| v.as_f64()).fold(f64::INFINITY, f64::min);
        let last = if last.is_finite() { last } else { 0.0 };
        now() - last > REFRESH || d.updated.len() < SOURCES.len()
    }

    pub fn update(&self) {
        self.update_from(SOURCES, &|url| download(url));
    }

    /// Скачать и пересобрать базу. Если источник не скачался — берётся его старое содержимое.
    pub fn update_from(&self, sources: &[Source], fetch: &dyn Fn(&str) -> Result<Box<dyn BufRead>, String>) {
        let Ok(_g) = self.busy.try_lock() else { return }; // уже обновляется
        let tmp = self.dbpath.with_extension("db.tmp");
        let _ = std::fs::remove_file(&tmp);
        let Ok(mut db) = Connection::open(&tmp) else { return };
        let _ = db.execute_batch("PRAGMA journal_mode=OFF;
            CREATE TABLE ip(addr TEXT PRIMARY KEY, src TEXT) WITHOUT ROWID;
            CREATE TABLE net(start TEXT, end TEXT, ver INT, src TEXT);
            CREATE TABLE domain(d TEXT PRIMARY KEY, src TEXT) WITHOUT ROWID;
            CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT);");
        let has_old = self.dbpath.exists();
        if has_old {
            let _ = db.execute("ATTACH DATABASE ? AS old", params![self.dbpath.to_string_lossy()]);
        }
        let (mut counts, mut updated) = {
            let d = self.data.lock().unwrap();
            (d.counts.clone(), d.updated.clone())
        };
        for (sid, _, _, typ, url) in sources {
            let table = if typ.starts_with("cidr") { "net" } else { typ };
            let sql = match table {
                "ip" => "INSERT OR IGNORE INTO ip VALUES(?1, ?2)",
                "domain" => "INSERT OR IGNORE INTO domain VALUES(?1, ?2)",
                _ => "INSERT INTO net VALUES(?1, ?2, ?3, ?4)",
            };
            let res = (|| -> Result<usize, String> {
                let tx = db.transaction().map_err(|e| e.to_string())?;
                let mut n = 0;
                {
                    let mut st = tx.prepare(sql).map_err(|e| e.to_string())?;
                    for line in fetch(url)?.lines() {
                        let line = line.map_err(|e| e.to_string())?;
                        let Some(mut row) = parse_line(typ, &line) else { continue };
                        row.push(json!(sid));
                        let args: Vec<rusqlite::types::Value> = row.iter().map(|v| match v {
                            Value::Number(x) => rusqlite::types::Value::Integer(x.as_i64().unwrap_or(0)),
                            other => rusqlite::types::Value::Text(other.as_str().unwrap_or("").to_string()),
                        }).collect();
                        n += st.execute(rusqlite::params_from_iter(args)).map_err(|e| e.to_string())?;
                    }
                }
                if n == 0 {
                    return Err(tl("пустой список").into());
                }
                tx.commit().map_err(|e| e.to_string())?;
                Ok(n)
            })();
            let n = match res {
                Ok(n) => {
                    self.errors.lock().unwrap().remove(*sid);
                    updated.insert(sid.to_string(), json!(now()));
                    n
                }
                Err(e) => {
                    self.errors.lock().unwrap().insert(sid.to_string(), json!(e.chars().take(200).collect::<String>()));
                    if has_old {
                        db.execute(&format!("INSERT OR IGNORE INTO {table} SELECT * FROM old.{table} WHERE src=?"), params![sid])
                            .unwrap_or(0)
                    } else {
                        0
                    }
                }
            };
            counts.insert(sid.to_string(), json!(n));
        }
        let _ = db.execute("INSERT INTO meta VALUES('counts', ?)", params![Value::Object(counts).to_string()]);
        let _ = db.execute("INSERT INTO meta VALUES('updated', ?)", params![Value::Object(updated).to_string()]);
        if has_old {
            let _ = db.execute("DETACH DATABASE old", []);
        }
        drop(db);
        *self.db.lock().unwrap() = None; // закрыть старую базу до замены файла (Windows)
        let _ = std::fs::rename(&tmp, &self.dbpath);
        self.load();
    }

    /// (источник, уровень) или None.
    pub fn check_ip(&self, ip: &str) -> Option<(String, &'static str)> {
        let a: IpAddr = ip.parse().ok()?;
        let d = self.data.lock().unwrap();
        if let Some(src) = d.ips.get(&a.to_string()) {
            return Some((src.clone(), level(src)));
        }
        if !super::is_global(&a) {
            return None;
        }
        let (ver, x) = ip_to_u128(&a);
        let nets = d.nets.get(&ver)?;
        let i = nets.partition_point(|n| n.0 <= x);
        let n = nets.get(i.checked_sub(1)?)?;
        (n.1 >= x).then(|| (n.2.clone(), level(&n.2)))
    }

    /// (источник, уровень, совпавший домен) или None.
    pub fn check_domain(&self, domain: &str) -> Option<(String, &'static str, String)> {
        if !domain.contains('.') {
            return None;
        }
        let d = domain.to_lowercase();
        let parts: Vec<&str> = d.trim_end_matches('.').split('.').collect();
        let cands: Vec<String> = (0..parts.len().saturating_sub(1)).map(|i| parts[i..].join(".")).collect();
        if cands.is_empty() {
            return None;
        }
        let g = self.db.lock().unwrap();
        let db = g.as_ref()?;
        let q = format!("SELECT d, src FROM domain WHERE d IN ({})", vec!["?"; cands.len()].join(","));
        let row = db.query_row(&q, rusqlite::params_from_iter(cands.iter()), |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .ok()?;
        let lv = level(&row.1);
        Some((row.1, lv, row.0))
    }

    pub fn status(&self, enabled: bool) -> Value {
        let d = self.data.lock().unwrap();
        let errs = self.errors.lock().unwrap();
        json!({"enabled": enabled, "sources": SOURCES.iter().map(|s| json!({"id": s.0, "name": tl(s.1),
            "count": d.counts.get(s.0).cloned().unwrap_or(json!(0)), "updated": d.updated.get(s.0).cloned().unwrap_or(Value::Null),
            "error": errs.get(s.0).cloned().unwrap_or(Value::Null)})).collect::<Vec<_>>()})
    }
}

pub fn agent(timeout: u64) -> ureq::Agent {
    ureq::AgentBuilder::new().user_agent(UA).timeout_connect(Duration::from_secs(20))
        .timeout(Duration::from_secs(timeout)).build()
}

/// Построчно, не держа весь файл в памяти.
pub fn download(url: &str) -> Result<Box<dyn BufRead>, String> {
    let r = agent(120).get(url).call().map_err(|e| e.to_string())?;
    Ok(Box::new(std::io::BufReader::new(r.into_reader())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse() {
        assert_eq!(parse_line("ip", "1.2.3.4 # c2"), Some(vec![json!("1.2.3.4")]));
        assert_eq!(parse_line("ip", "1.2.3.4\t7"), Some(vec![json!("1.2.3.4")]));
        assert_eq!(parse_line("ip", "# comment"), None);
        assert_eq!(parse_line("cidr4", r#"{"cidr":"1.10.16.0/20","sblid":"SBL1"}"#).unwrap()[0],
            json!(format!("{:032x}", u32::from(std::net::Ipv4Addr::new(1, 10, 16, 0)))));
        let r = parse_line("cidr4", "1.10.16.0/20 ; SBL").unwrap();
        assert_eq!(r[1], json!(format!("{:032x}", u32::from(std::net::Ipv4Addr::new(1, 10, 31, 255)))));
        assert_eq!(r[2], json!(4));
        assert_eq!(parse_line("cidr4", r#"{"type":"metadata"}"#), None);
        assert_eq!(parse_line("domain", "*.Evil.Example.COM."), Some(vec![json!("evil.example.com")]));
        assert_eq!(parse_line("domain", "localhost"), None);
    }

    #[test]
    fn update_and_check() {
        let dir = std::env::temp_dir().join(format!("netmon-intel-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let i = Intel::new(&dir);
        let srcs: &[Source] = &[("feodo", "", "critical", "ip", "ip"), ("drop4", "", "critical", "cidr4", "net"),
            ("tif", "", "critical", "domain", "dom"), ("et", "", "serious", "ip", "fail")];
        let fetch = |u: &str| -> Result<Box<dyn BufRead>, String> {
            let t = match u {
                "ip" => "# list\n8.8.4.4\n",
                "net" => "{\"cidr\":\"45.10.20.0/24\"}\n{\"type\":\"metadata\"}\n",
                "dom" => "bad-c2.example\n",
                _ => return Err("сеть недоступна".into()),
            };
            Ok(Box::new(std::io::Cursor::new(t.as_bytes().to_vec())))
        };
        i.update_from(srcs, &fetch);
        assert_eq!(i.check_ip("8.8.4.4").unwrap().0, "feodo");
        assert_eq!(i.check_ip("45.10.20.77").unwrap(), ("drop4".to_string(), "critical"));
        assert!(i.check_ip("45.10.21.1").is_none());
        assert_eq!(i.check_domain("cdn.bad-c2.example").unwrap().2, "bad-c2.example");
        assert!(i.check_domain("good.example").is_none());
        let st = i.status(true);
        assert!(st["sources"].as_array().unwrap().iter().any(|s| s["id"] == "et" && s["error"] == "сеть недоступна"));
        // вторая загрузка: источник не скачался — старые записи сохраняются
        let fail = |_: &str| -> Result<Box<dyn BufRead>, String> { Err("нет".into()) };
        i.update_from(srcs, &fail);
        assert_eq!(i.check_ip("8.8.4.4").unwrap().0, "feodo");
        // база читается заново с диска
        let j = Intel::new(&dir);
        assert!(j.check_domain("bad-c2.example").is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
