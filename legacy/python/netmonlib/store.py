"""История в SQLite: программы, потоки (кто-куда), тревоги, лента событий."""
import json
import sqlite3
import threading
import time

SCHEMA = """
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
"""

# Основное ограничение — срок хранения (retention_days, по умолчанию 30 дней, см. prune).
# Счётчики ниже — только страховка от переполнения диска при «шторме» событий.
MAX_EVENTS = 1_000_000
MAX_EXECS = 300_000
MAX_PAYLOADS = 50_000

# таблица -> столбец времени; строки старше срока удаляются раз в час
PRUNE = {"events": "ts", "execs": "ts", "payloads": "ts", "file_access": "ts",
         "kernel_events": "ts", "auth_events": "ts", "usb_events": "ts", "traffic": "ts",
         "dest_hour": "ts", "dnsq": "last_seen", "persist_changes": "ts", "ai_reports": "ts"}


class Store:
    def __init__(self, path):
        self.path = str(path)
        self.days = 30
        self.lock = threading.RLock()
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)
        # std — почему срабатывание считается стандартным (пусто — нет; NULL — ещё не разобрано)
        for t in ("alerts", "execs"):
            cols = {r[1] for r in self.db.execute(f"PRAGMA table_info({t})")}
            if "std" not in cols:
                self.db.execute(f"ALTER TABLE {t} ADD COLUMN std TEXT")
        self.db.commit()
        self._n = 0

    def prune(self, days=None):
        """Удалить всё старше срока хранения. Новые (непросмотренные) тревоги не трогаем."""
        days = days or self.days
        cut = time.time() - days * 86400
        n = 0
        with self.lock:
            for table, col in PRUNE.items():
                n += self.db.execute(f"DELETE FROM {table} WHERE {col} < ?", (cut,)).rowcount
            n += self.db.execute("DELETE FROM alerts WHERE ts < ? AND status != 'new'", (cut,)).rowcount
            self.db.commit()
            if n > 20000:
                self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return n

    def size(self):
        import os
        return sum(os.path.getsize(self.path + s) for s in ("", "-wal", "-shm")
                   if os.path.exists(self.path + s))

    def oldest(self):
        with self.lock:
            r = self.db.execute("SELECT MIN(ts) FROM events").fetchone()
        return r[0] if r else None

    def q(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def x(self, sql, args=()):
        with self.lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            return cur

    # -- запись --------------------------------------------------------------
    def upsert_proc(self, info, package, sha):
        now = time.time()
        self.x("""INSERT INTO procs(exe, real, comm, package, user, cmdline, parent, sha256,
                    first_seen, last_seen) VALUES(?,?,?,?,?,?,?,?,?,?)
                  ON CONFLICT(exe) DO UPDATE SET real=excluded.real, comm=excluded.comm,
                    package=COALESCE(excluded.package, package), user=excluded.user,
                    cmdline=CASE WHEN excluded.cmdline != '' THEN excluded.cmdline ELSE cmdline END,
                    parent=excluded.parent, sha256=COALESCE(excluded.sha256, sha256),
                    last_seen=excluded.last_seen""",
               (info["exe"], info.get("real"), info.get("comm"), package, info.get("user"),
                info.get("cmdline", ""), info.get("parent"), sha, now, now))

    def touch_proc(self, exe):
        self.x("UPDATE procs SET last_seen=? WHERE exe=?", (time.time(), exe))

    def add_flow(self, ev, exe, domain, domain_src):
        now = ev.get("ts", time.time())
        with self.lock:
            cur = self.db.execute(
                """INSERT INTO flows(exe, kind, proto, raddr, rport, lport, domain, domain_src,
                     first_seen, last_seen, count, last_pid) VALUES(?,?,?,?,?,?,?,?,?,?,1,?)
                   ON CONFLICT(exe, kind, proto, raddr, rport, lport) DO UPDATE SET
                     last_seen=excluded.last_seen, count=count+1, last_pid=excluded.last_pid,
                     domain=COALESCE(excluded.domain, domain),
                     domain_src=COALESCE(excluded.domain_src, domain_src)""",
                (exe, ev["kind"], ev["proto"], ev["raddr"], ev["rport"], str(ev["lport"]),
                 domain, domain_src, now, now, ev.get("pid")))
            self.db.execute(
                """INSERT INTO events(ts, kind, proto, exe, pid, comm, raddr, rport, lport, domain)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (now, ev["kind"], ev["proto"], exe, ev.get("pid"), ev.get("comm"),
                 ev["raddr"], ev["rport"], str(ev["lport"]), domain))
            self.db.commit()
            self._n += 1
            if self._n % 1000 == 0:
                self.db.execute("DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?",
                                (MAX_EVENTS,))
                self.db.commit()
            return cur.lastrowid

    def _insert(self, table, row, keep):
        cols = ",".join(row)
        with self.lock:
            cur = self.db.execute(f"INSERT INTO {table}({cols}) VALUES({','.join('?' * len(row))})",
                                  tuple(row.values()))
            if cur.lastrowid % 500 == 0:
                self.db.execute(f"DELETE FROM {table} WHERE id <= ?", (cur.lastrowid - keep,))
            self.db.commit()
            return cur.lastrowid

    def add_exec(self, row):
        return self._insert("execs", row, MAX_EXECS)

    def add_payload(self, row):
        return self._insert("payloads", row, MAX_PAYLOADS)

    def add_file_access(self, row):
        return self._insert("file_access", row, 20000)

    def add_auth(self, row):
        return self._insert("auth_events", row, 20000)

    def add_usb(self, row):
        return self._insert("usb_events", row, 5000)

    def add_kernel(self, row):
        return self._insert("kernel_events", row, 20000)

    def add_traffic(self, rows):
        with self.lock:
            self.db.executemany(
                "INSERT INTO traffic(ts, exe, tx, rx) VALUES(?,?,?,?) ON CONFLICT(ts, exe) "
                "DO UPDATE SET tx=tx+excluded.tx, rx=rx+excluded.rx", rows)
            self._n += 1
            self.db.commit()

    def add_dest_hour(self, rows):
        if not rows:
            return
        with self.lock:
            self.db.executemany(
                """INSERT INTO dest_hour(ts, exe, raddr, rport, domain, tx, rx, conns, max_dur)
                   VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(ts, exe, raddr, rport) DO UPDATE SET
                   domain=COALESCE(excluded.domain, domain), tx=tx+excluded.tx,
                   rx=rx+excluded.rx, conns=conns+excluded.conns,
                   max_dur=MAX(max_dur, excluded.max_dur)""", rows)
            self._n += 1
            self.db.commit()

    def add_dnsq(self, rows):
        if not rows:
            return
        with self.lock:
            self.db.executemany(
                """INSERT INTO dnsq(exe, qname, qtype, count, first_seen, last_seen)
                   VALUES(?,?,?,?,?,?) ON CONFLICT(exe, qname, qtype) DO UPDATE SET
                   count=count+excluded.count, last_seen=excluded.last_seen""", rows)
            self.db.commit()

    def set_flow_sni(self, ip, rport, name):
        self.x("UPDATE flows SET domain=?, domain_src='sni' WHERE raddr=? AND rport=? AND "
               "kind='out' AND (domain IS NULL OR domain_src != 'sni')", (name, ip, rport))

    def set_domain(self, ip, name, source):
        if source == "sni":
            return                       # SNI пишется точнее — по адресу и порту (set_flow_sni)
        self.x("UPDATE flows SET domain=?, domain_src=? WHERE raddr=? AND "
               "(domain IS NULL OR domain_src='ptr')", (name, source, ip))

    def add_alert(self, severity, kind, exe, key, title, detail, reasons, allow, std=None):
        cur = self.x("""INSERT INTO alerts(ts, severity, kind, exe, key, title, detail, reasons,
                          allow, std) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                     (time.time(), severity, kind, exe, key, title, detail,
                      json.dumps(reasons, ensure_ascii=False),
                      json.dumps(allow, ensure_ascii=False), std))
        return cur.lastrowid
