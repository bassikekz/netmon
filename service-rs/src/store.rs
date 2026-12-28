//! База SQLite — та же схема, что у прежней службы: история сохраняется при переходе.

use rusqlite::{params_from_iter, types::ValueRef, Connection, ToSql};
use serde_json::{Map, Value};
use std::sync::Mutex;

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS procs(
  exe TEXT PRIMARY KEY, real TEXT, comm TEXT, package TEXT, user TEXT,
  cmdline TEXT, parent TEXT, sha256 TEXT, first_seen REAL, last_seen REAL);
CREATE TABLE IF NOT EXISTS flows(
  id INTEGER PRIMARY KEY, exe TEXT, kind TEXT, proto TEXT, raddr TEXT, rport INTEGER,
  lport TEXT, domain TEXT, domain_src TEXT, first_seen REAL, last_seen REAL,
  count INTEGER DEFAULT 0, last_pid INTEGER,
  UNIQUE(exe, kind, proto, raddr, rport, lport));
CREATE INDEX IF NOT EXISTS flows_exe ON flows(exe);
CREATE INDEX IF NOT EXISTS flows_raddr ON flows(raddr);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY, ts REAL, severity TEXT, kind TEXT, exe TEXT, key TEXT,
  title TEXT, detail TEXT, reasons TEXT, allow TEXT, status TEXT DEFAULT 'new');
CREATE INDEX IF NOT EXISTS alerts_status ON alerts(status);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, ts REAL, kind TEXT, proto TEXT, exe TEXT, pid INTEGER,
  comm TEXT, raddr TEXT, rport INTEGER, lport TEXT, domain TEXT);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS execs(
  id INTEGER PRIMARY KEY, ts REAL, pid INTEGER, ppid INTEGER, uid INTEGER, user TEXT,
  path TEXT, real TEXT, exe TEXT, cmdline TEXT, chain TEXT, package TEXT, flags TEXT,
  alert_id INTEGER);
CREATE INDEX IF NOT EXISTS execs_ts ON execs(ts);
CREATE TABLE IF NOT EXISTS payloads(
  id INTEGER PRIMARY KEY, ts REAL, exe TEXT, pid INTEGER, comm TEXT, lib TEXT,
  raddr TEXT, rport INTEGER, domain TEXT, proto TEXT, method TEXT, target TEXT,
  size INTEGER, captured INTEGER, binary INTEGER, text TEXT, flags TEXT, redacted INTEGER);
CREATE INDEX IF NOT EXISTS payloads_exe ON payloads(exe);
CREATE TABLE IF NOT EXISTS persist(
  path TEXT PRIMARY KEY, category TEXT, sha TEXT, size INTEGER, mtime REAL, content TEXT,
  updated REAL);
CREATE TABLE IF NOT EXISTS traffic(
  ts REAL, exe TEXT, tx INTEGER, rx INTEGER, PRIMARY KEY(ts, exe));
CREATE INDEX IF NOT EXISTS traffic_exe ON traffic(exe);
CREATE TABLE IF NOT EXISTS file_access(
  id INTEGER PRIMARY KEY, ts REAL, exe TEXT, pid INTEGER, comm TEXT, user TEXT, path TEXT,
  category TEXT, allowed INTEGER, tty INTEGER, parent TEXT, alert_id INTEGER);
CREATE INDEX IF NOT EXISTS file_access_ts ON file_access(ts);
CREATE TABLE IF NOT EXISTS kernel_events(
  id INTEGER PRIMARY KEY, ts REAL, type TEXT, pid INTEGER, uid INTEGER, exe TEXT, comm TEXT,
  detail TEXT, flags TEXT, alert_id INTEGER);
CREATE INDEX IF NOT EXISTS kernel_ts ON kernel_events(ts);
CREATE TABLE IF NOT EXISTS dest_hour(
  ts REAL, exe TEXT, raddr TEXT, rport INTEGER, domain TEXT, tx INTEGER DEFAULT 0,
  rx INTEGER DEFAULT 0, conns INTEGER DEFAULT 0, max_dur REAL DEFAULT 0,
  PRIMARY KEY(ts, exe, raddr, rport));
CREATE INDEX IF NOT EXISTS dest_hour_exe ON dest_hour(exe);
CREATE TABLE IF NOT EXISTS dnsq(
  exe TEXT, qname TEXT, qtype INTEGER, count INTEGER, first_seen REAL, last_seen REAL,
  PRIMARY KEY(exe, qname, qtype));
CREATE INDEX IF NOT EXISTS dnsq_last ON dnsq(last_seen);
CREATE TABLE IF NOT EXISTS auth_events(
  id INTEGER PRIMARY KEY, ts REAL, kind TEXT, user TEXT, src TEXT, detail TEXT, alert_id INTEGER);
CREATE INDEX IF NOT EXISTS auth_ts ON auth_events(ts);
CREATE TABLE IF NOT EXISTS usb_events(
  id INTEGER PRIMARY KEY, ts REAL, key TEXT, event TEXT, name TEXT, classes TEXT, alert_id INTEGER);
CREATE TABLE IF NOT EXISTS vt(
  sha TEXT PRIMARY KEY, ts REAL, found INTEGER, malicious INTEGER, suspicious INTEGER,
  harmless INTEGER, undetected INTEGER, name TEXT, label TEXT, exe TEXT);
CREATE TABLE IF NOT EXISTS ai_reports(
  id INTEGER PRIMARY KEY, ts REAL, done REAL, scope TEXT, question TEXT, report TEXT,
  status TEXT, result TEXT, error TEXT, model TEXT, tokens_in INTEGER, tokens_out INTEGER);
CREATE TABLE IF NOT EXISTS persist_changes(
  id INTEGER PRIMARY KEY, ts REAL, path TEXT, category TEXT, change TEXT, diff TEXT,
  level TEXT, during_update INTEGER, notes TEXT, alert_id INTEGER);
"#;

const PRUNE: &[(&str, &str)] = &[("events", "ts"), ("execs", "ts"), ("payloads", "ts"), ("file_access", "ts"),
    ("kernel_events", "ts"), ("auth_events", "ts"), ("usb_events", "ts"), ("traffic", "ts"), ("dest_hour", "ts"),
    ("dnsq", "last_seen"), ("persist_changes", "ts"), ("ai_reports", "ts")];
const MAX_EVENTS: i64 = 1_000_000;
const MAX_EXECS: i64 = 300_000;

pub type Row = Map<String, Value>;

pub struct Store {
    pub path: String,
    db: Mutex<Connection>,
    n: Mutex<u64>,
}

fn to_json(v: ValueRef) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::from(i),
        ValueRef::Real(f) => serde_json::Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null),
        ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => Value::String(String::from_utf8_lossy(b).into_owned()),
    }
}

/// Параметр запроса из JSON.
pub fn p(v: impl Into<Value>) -> Value {
    v.into()
}

struct J<'a>(&'a Value);

impl ToSql for J<'_> {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        use rusqlite::types::{ToSqlOutput, Value as V};
        Ok(ToSqlOutput::Owned(match self.0 {
            Value::Null => V::Null,
            Value::Bool(b) => V::Integer(*b as i64),
            Value::Number(n) => n.as_i64().map(V::Integer).unwrap_or_else(|| V::Real(n.as_f64().unwrap_or(0.0))),
            Value::String(s) => V::Text(s.clone()),
            other => V::Text(other.to_string()),
        }))
    }
}

pub fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

impl Store {
    pub fn open(path: &str) -> rusqlite::Result<Self> {
        let db = Connection::open(path)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "synchronous", "NORMAL")?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        db.execute_batch(SCHEMA)?;
        for t in ["alerts", "execs"] {
            let has: bool = db
                .prepare(&format!("SELECT 1 FROM pragma_table_info('{t}') WHERE name='std'"))?
                .exists([])?;
            if !has {
                db.execute(&format!("ALTER TABLE {t} ADD COLUMN std TEXT"), [])?;
            }
        }
        Ok(Store { path: path.into(), db: Mutex::new(db), n: Mutex::new(0) })
    }

    pub fn q(&self, sql: &str, args: &[Value]) -> Vec<Row> {
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let run = || -> rusqlite::Result<Vec<Row>> {
            let mut st = db.prepare_cached(sql)?;
            let names: Vec<String> = st.column_names().map(|s| s.to_string()).collect();
            let mut rows = st.query(params_from_iter(args.iter().map(J)))?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                let mut m = Map::new();
                for (i, n) in names.iter().enumerate() {
                    m.insert(n.clone(), to_json(r.get_ref(i)?));
                }
                out.push(m);
            }
            Ok(out)
        };
        run().unwrap_or_else(|e| {
            eprintln!("! sql: {e}: {sql}");
            Vec::new()
        })
    }

    /// Одно число из запроса (COUNT, SUM).
    pub fn n(&self, sql: &str, args: &[Value]) -> f64 {
        self.q(sql, args).first().and_then(|r| r.values().next().and_then(|v| v.as_f64())).unwrap_or(0.0)
    }

    pub fn x(&self, sql: &str, args: &[Value]) -> (usize, i64) {
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        match db.execute(sql, params_from_iter(args.iter().map(J))) {
            Ok(n) => (n, db.last_insert_rowid()),
            Err(e) => {
                eprintln!("! sql: {e}: {sql}");
                (0, 0)
            }
        }
    }

    pub fn insert(&self, table: &str, row: &Row) -> i64 {
        let cols: Vec<&str> = row.keys().map(|s| s.as_str()).collect();
        let marks = vec!["?"; cols.len()].join(",");
        let vals: Vec<Value> = row.values().cloned().collect();
        let (_, id) = self.x(&format!("INSERT INTO {table}({}) VALUES({marks})", cols.join(",")), &vals);
        if table == "execs" && id % 500 == 0 {
            self.x("DELETE FROM execs WHERE id <= ?", &[p(id - MAX_EXECS)]);
        }
        id
    }

    pub fn add_flow(&self, kind: &str, proto: &str, exe: &str, pid: u32, comm: &str, raddr: &str, rport: u16,
        lport: &str, domain: Option<&str>, dsrc: Option<&str>) {
        let t = now();
        self.x("INSERT INTO flows(exe, kind, proto, raddr, rport, lport, domain, domain_src, first_seen, last_seen, \
                count, last_pid) VALUES(?,?,?,?,?,?,?,?,?,?,1,?) \
                ON CONFLICT(exe, kind, proto, raddr, rport, lport) DO UPDATE SET last_seen=excluded.last_seen, \
                count=count+1, last_pid=excluded.last_pid, domain=COALESCE(excluded.domain, domain), \
                domain_src=COALESCE(excluded.domain_src, domain_src)",
            &[p(exe), p(kind), p(proto), p(raddr), p(rport), p(lport), p(domain), p(dsrc), p(t), p(t), p(pid)]);
        self.x("INSERT INTO events(ts, kind, proto, exe, pid, comm, raddr, rport, lport, domain) VALUES(?,?,?,?,?,?,?,?,?,?)",
            &[p(t), p(kind), p(proto), p(exe), p(pid), p(comm), p(raddr), p(rport), p(lport), p(domain)]);
        let mut n = self.n.lock().unwrap_or_else(|e| e.into_inner());
        *n += 1;
        if *n % 1000 == 0 {
            self.x("DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?", &[p(MAX_EVENTS)]);
        }
    }

    pub fn upsert_proc(&self, exe: &str, real: Option<&str>, comm: &str, package: Option<&str>, user: &str,
        cmdline: &str, parent: &str, sha: Option<&str>) {
        let t = now();
        self.x("INSERT INTO procs(exe, real, comm, package, user, cmdline, parent, sha256, first_seen, last_seen) \
                VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(exe) DO UPDATE SET real=excluded.real, comm=excluded.comm, \
                package=COALESCE(excluded.package, package), user=excluded.user, \
                cmdline=CASE WHEN excluded.cmdline != '' THEN excluded.cmdline ELSE cmdline END, \
                parent=excluded.parent, sha256=COALESCE(excluded.sha256, sha256), last_seen=excluded.last_seen",
            &[p(exe), p(real), p(comm), p(package), p(user), p(cmdline), p(parent), p(sha), p(t), p(t)]);
    }

    /// Имя домена пришло позже соединения — дописать в недавние записи.
    pub fn set_domain(&self, ip: &str, domain: &str) {
        let t = now() - 120.0;
        self.x("UPDATE flows SET domain=?, domain_src='dns' WHERE raddr=? AND domain IS NULL AND last_seen > ?",
            &[p(domain), p(ip), p(t)]);
    }

    pub fn prune(&self, days: i64) -> usize {
        let cut = now() - days as f64 * 86400.0;
        let mut n = 0;
        for (t, c) in PRUNE {
            n += self.x(&format!("DELETE FROM {t} WHERE {c} < ?"), &[p(cut)]).0;
        }
        n += self.x("DELETE FROM alerts WHERE ts < ? AND status != 'new'", &[p(cut)]).0;
        if n > 20000 {
            let _ = self.db.lock().unwrap_or_else(|e| e.into_inner()).execute_batch("PRAGMA wal_checkpoint(TRUNCATE)");
        }
        n
    }

    /// Для баз других компьютеров (сервер netmon): кроме prune ещё flows/procs по last_seen и строки
    /// без времени или «из будущего» (больше суток вперёд) — они иначе не устаревают никогда.
    pub fn prune_all(&self, days: i64) -> usize {
        let mut n = self.prune(days);
        let (cut, fut) = (now() - days as f64 * 86400.0, now() + 86400.0);
        for t in ["flows", "procs"] {
            n += self.x(&format!("DELETE FROM {t} WHERE last_seen < ? OR last_seen IS NULL OR last_seen > ?"),
                &[p(cut), p(fut)]).0;
        }
        for (t, c) in PRUNE.iter().chain(&[("alerts", "ts")]) {
            n += self.x(&format!("DELETE FROM {t} WHERE {c} IS NULL OR {c} > ?"), &[p(fut)]).0;
        }
        n
    }

    pub fn size(&self) -> u64 {
        ["", "-wal", "-shm"].iter().filter_map(|s| std::fs::metadata(format!("{}{s}", self.path)).ok()).map(|m| m.len()).sum()
    }
}
