"""Списки известных вредоносных адресов и доменов. Загружаются раз в сутки, проверка — у себя.

Наружу уходят только запросы на скачивание самих списков (ваши адреса не отправляются).
"""
import bisect
import io
import ipaddress
import json
import os
import sqlite3
import threading
import time
import urllib.request

UA = "netmon (local network monitor)"
REFRESH = 86400

# id, название, уровень, тип, url
SOURCES = [
    ("feodo", "abuse.ch Feodo Tracker — серверы управления ботнетами", "critical", "ip",
     "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"),
    ("drop4", "Spamhaus DROP — сети, захваченные преступниками", "critical", "cidr4",
     "https://www.spamhaus.org/drop/drop_v4.json"),
    ("drop6", "Spamhaus DROP (IPv6)", "critical", "cidr6",
     "https://www.spamhaus.org/drop/drop_v6.json"),
    ("et", "Emerging Threats — взломанные узлы", "serious", "ip",
     "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"),
    ("ipsum", "IPsum — адрес есть минимум в 3 чёрных списках", "serious", "ip",
     "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt"),
    ("tif", "HaGeZi Threat Intelligence — домены вредоносных программ, фишинга, C2", "critical",
     "domain", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt"),
]
NAMES = {s[0]: s[1] for s in SOURCES}
LEVELS = {s[0]: s[2] for s in SOURCES}


def _download(url, timeout=120):
    """Построчно, не держа весь файл в памяти."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        for raw in io.TextIOWrapper(r, encoding="utf-8", errors="replace"):
            yield raw


def _lines(text):
    for line in text:
        line = line.split("#", 1)[0].split(";", 1)[0].strip()
        if line:
            yield line


class Intel:
    def __init__(self, data_dir, enabled=lambda: True):
        self.dir = str(data_dir)
        self.dbpath = os.path.join(self.dir, "intel.db")
        self.enabled = enabled
        self.lock = threading.Lock()
        self.ips = {}            # ip -> source
        self.nets = {4: ([], []), 6: ([], [])}   # version -> (starts, [(end, src)])
        self.counts = {}
        self.updated = {}
        self.errors = {}
        self.db = None
        self._load()

    # -- загрузка с диска -------------------------------------------------------
    def _load(self):
        if not os.path.exists(self.dbpath):
            return
        db = sqlite3.connect(self.dbpath, check_same_thread=False)
        try:
            ips = {r[0]: r[1] for r in db.execute("SELECT addr, src FROM ip")}
            nets = {4: [], 6: []}
            for start, end, ver, src in db.execute("SELECT start, end, ver, src FROM net"):
                nets[ver].append((int(start, 16), int(end, 16), src))
            meta = {r[0]: json.loads(r[1]) for r in db.execute("SELECT k, v FROM meta")}
        except sqlite3.Error:
            db.close()
            return
        built = {}
        for ver, rows in nets.items():
            rows.sort()
            built[ver] = ([r[0] for r in rows], [(r[1], r[2]) for r in rows])
        with self.lock:
            old, self.db = self.db, db
            self.ips, self.nets = ips, built
            self.counts = meta.get("counts", {})
            self.updated = meta.get("updated", {})
        if old:
            old.close()

    def start(self):
        threading.Thread(target=self._loop, daemon=True, name="intel").start()

    def _loop(self):
        time.sleep(15)
        while True:
            if self.enabled():
                last = min(self.updated.values()) if self.updated else 0
                if time.time() - last > REFRESH or len(self.updated) < len(SOURCES):
                    self.update()
            time.sleep(3600)

    def update(self):
        tmp = self.dbpath + ".tmp"
        if os.path.exists(tmp):
            os.unlink(tmp)
        db = sqlite3.connect(tmp)
        db.execute("PRAGMA journal_mode=OFF")
        db.executescript("""
            CREATE TABLE ip(addr TEXT PRIMARY KEY, src TEXT) WITHOUT ROWID;
            CREATE TABLE net(start TEXT, end TEXT, ver INT, src TEXT);
            CREATE TABLE domain(d TEXT PRIMARY KEY, src TEXT) WITHOUT ROWID;
            CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT);""")
        has_old = os.path.exists(self.dbpath)
        if has_old:                            # если источник не скачался — берём старое
            db.execute("ATTACH DATABASE ? AS old", (self.dbpath,))
        counts, updated = dict(self.counts), dict(self.updated)
        for sid, _, _, typ, url in SOURCES:
            table = "net" if typ.startswith("cidr") else typ
            sql = {"ip": "INSERT OR IGNORE INTO ip VALUES(?, ?)",
                   "domain": "INSERT OR IGNORE INTO domain VALUES(?, ?)",
                   "net": "INSERT INTO net VALUES(?, ?, ?, ?)"}[table]
            db.execute("SAVEPOINT src")
            try:
                n = db.executemany(sql, ((*r, sid) for r in self._parse(typ, _download(url)))).rowcount
                if n <= 0:
                    raise ValueError("пустой список")
                db.execute("RELEASE src")
                self.errors.pop(sid, None)
                updated[sid] = time.time()
            except Exception as e:
                db.execute("ROLLBACK TO src")
                db.execute("RELEASE src")
                self.errors[sid] = str(e)[:200]
                n = 0
                if has_old:
                    try:
                        n = db.execute(f"INSERT OR IGNORE INTO {table} SELECT * FROM old.{table} "
                                       f"WHERE src=?", (sid,)).rowcount
                    except sqlite3.Error:
                        n = 0
            counts[sid] = n
        db.execute("INSERT INTO meta VALUES('counts', ?)", (json.dumps(counts),))
        db.execute("INSERT INTO meta VALUES('updated', ?)", (json.dumps(updated),))
        db.commit()
        if has_old:
            db.execute("DETACH DATABASE old")
        db.close()
        os.replace(tmp, self.dbpath)
        self._load()

    @staticmethod
    def _parse(typ, text):
        if typ == "ip":
            for line in _lines(text):
                tok = line.split()[0]
                try:
                    yield (str(ipaddress.ip_address(tok)),)
                except ValueError:
                    continue
        elif typ.startswith("cidr"):
            for line in text:
                line = line.strip()
                cidr = None
                if line.startswith("{"):
                    try:
                        cidr = json.loads(line).get("cidr")
                    except ValueError:
                        continue
                elif line and not line.startswith((";", "#")):
                    cidr = line.split(";")[0].strip()
                if not cidr:
                    continue
                try:
                    n = ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    continue
                yield (f"{int(n.network_address):032x}", f"{int(n.broadcast_address):032x}",
                       n.version)
        elif typ == "domain":
            for line in _lines(text):
                d = line.split()[-1].lower().lstrip("*.").rstrip(".")
                if "." in d and len(d) < 254:
                    yield (d,)

    # -- проверка ------------------------------------------------------------------
    def check_ip(self, ip):
        """(источник, уровень) или None."""
        with self.lock:
            src = self.ips.get(ip)
            if src:
                return src, LEVELS.get(src, "serious")
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                return None
            if not a.is_global:
                return None
            starts, ends = self.nets[a.version] if a.version in self.nets else ([], [])
            i = bisect.bisect_right(starts, int(a)) - 1
            if i >= 0 and ends[i][0] >= int(a):
                return ends[i][1], LEVELS.get(ends[i][1], "serious")
        return None

    def check_domain(self, domain):
        """(источник, уровень, совпавший домен) или None."""
        if not domain or "." not in domain:
            return None
        parts = domain.lower().rstrip(".").split(".")
        cands = [".".join(parts[i:]) for i in range(len(parts) - 1)]
        with self.lock:
            if self.db is None:
                return None
            try:
                q = "SELECT d, src FROM domain WHERE d IN (%s)" % ",".join("?" * len(cands))
                row = self.db.execute(q, cands).fetchone()
            except sqlite3.Error:
                return None
        if row:
            return row[1], LEVELS.get(row[1], "serious"), row[0]
        return None

    def status(self):
        return {"enabled": self.enabled(),
                "sources": [{"id": s[0], "name": s[1], "count": self.counts.get(s[0], 0),
                             "updated": self.updated.get(s[0]), "error": self.errors.get(s[0])}
                            for s in SOURCES]}
