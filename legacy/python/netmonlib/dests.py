"""Куда именно уходит трафик: объём по адресам, длительность соединений, DNS по программам.

* Объём: строки @tx/@rx[pid, адрес, порт] из bpftrace (раз в 10 с) → таблица dest_hour
  (час, программа, адрес, порт, имя, отправлено, получено, соединений, самое долгое).
* Длительность: начало — исходящее TCP (C, с локальным портом), конец — строка Z.
  Открытые сейчас соединения видны с возрастом; долгое соединение к неизвестному адресу —
  типичный канал управления (обратная оболочка, C2 на WebSocket).
* DNS: строка Q — какая программа спросила какое имя (даже если не подключилась).
"""
import threading
import time
from collections import defaultdict

from . import explain, purpose
from .collect import is_loopback

LONG_CONN = 3600          # «долгое» соединение, с


class Dests:
    def __init__(self, engine):
        self.e = engine
        self.lock = threading.Lock()
        self.pending = defaultdict(lambda: [0, 0])        # (exe, addr, port) -> [tx, rx]
        self.open = {}            # (lport, raddr, rport) -> {ts, exe, pid, domain}
        self.conn_hour = defaultdict(lambda: [0, 0.0])    # (exe, addr, port) -> [n, max_dur]
        self.dnsq = defaultdict(lambda: [0, 0.0, 0.0])    # (exe, qname, qtype) -> [n, first, last]
        self.who = {}             # qname -> (exe, pid, ts) — кто последним спросил
        self.last_flush = time.time()
        self.active = False
        self.dns_active = False

    # ---------------------------------------------------------- события
    def on_bytes(self, direction, pid, addr, rport, n, exe):
        if not addr:
            addr, rport = "*", 0          # UDP без адреса (sendto на разные адреса)
        self.active = True
        with self.lock:
            self.pending[(exe, addr, rport)][0 if direction == "tx" else 1] += n

    def on_connect(self, ev, exe, domain):
        if ev["proto"] != "tcp" or not ev.get("sport"):
            return
        with self.lock:
            self.open[(int(ev["sport"]), ev["raddr"], int(ev["rport"]))] = {
                "ts": ev.get("ts", time.time()), "exe": exe, "pid": ev.get("pid"),
                "domain": domain}
            self.conn_hour[(exe, ev["raddr"], int(ev["rport"]))][0] += 1
            if len(self.open) > 50000:            # потерянные закрытия
                cut = sorted(self.open.items(), key=lambda kv: kv[1]["ts"])[:10000]
                for k, _ in cut:
                    del self.open[k]

    def on_close(self, ev):
        k = (ev["lport"], ev["addr"], ev["rport"])
        with self.lock:
            c = self.open.pop(k, None)
            if not c:
                return
            dur = time.time() - c["ts"]
            ch = self.conn_hour[(c["exe"], ev["addr"], ev["rport"])]
            ch[1] = max(ch[1], dur)

    def on_sni(self, lport, raddr, rport, sni):
        with self.lock:
            c = self.open.get((lport, raddr, rport))
            if c:
                c["domain"] = sni

    def on_query(self, exe, pid, qname, qtype):
        self.dns_active = True
        now = time.time()
        with self.lock:
            r = self.dnsq[(exe, qname, qtype or 0)]
            r[0] += 1
            r[1] = r[1] or now
            r[2] = now
            self.who[qname] = (exe, pid, now)
            if len(self.who) > 20000:
                self.who.clear()

    def who_asked(self, qname, within=30):
        r = self.who.get((qname or "").lower().rstrip("."))
        if r and time.time() - r[2] < within:
            return r[0], r[1]
        return None, None

    # ---------------------------------------------------------- запись
    def flush(self, force=False):
        now = time.time()
        if not force and now - self.last_flush < 60:
            return
        self.last_flush = now
        hour = int(now // 3600) * 3600
        with self.lock:
            pend, self.pending = self.pending, defaultdict(lambda: [0, 0])
            ch, self.conn_hour = self.conn_hour, defaultdict(lambda: [0, 0.0])
            dq, self.dnsq = self.dnsq, defaultdict(lambda: [0, 0.0, 0.0])
            # открытые долгие соединения тоже учитываем как «самое долгое»
            for c_key, c in self.open.items():
                k = (c["exe"], c_key[1], c_key[2])
                d = now - c["ts"]
                if d > 60 and d > ch[k][1]:
                    ch[k][1] = d
        keys = set(pend) | set(ch)
        rows = []
        for k in keys:
            exe, addr, port = k
            tx, rx = pend.get(k, (0, 0))
            n, mx = ch.get(k, (0, 0.0))
            if not (tx or rx or n or mx):
                continue
            dom = self.e.dns.lookup(addr)[0] if addr != "*" else None
            rows.append((hour, exe, addr, port, dom, tx, rx, n, mx))
        self.e.store.add_dest_hour(rows)
        self.e.store.add_dnsq([(exe, q, t, n, f, l) for (exe, q, t), (n, f, l) in dq.items()])

    # ---------------------------------------------------------- выдача
    def open_list(self, min_age=0):
        now = time.time()
        with self.lock:
            items = list(self.open.items())
        out = []
        for (lport, raddr, rport), c in items:
            age = now - c["ts"]
            if age < min_age:
                continue
            dom = c["domain"] or self.e.dns.lookup(raddr)[0]
            dest = explain.dest_info(raddr, dom)
            pur = purpose.classify_flow(dom, rport, "tcp", dest["scope"])
            dest["purpose"] = pur
            p = self.e.profile.get(c["exe"])
            from .engine import host_known
            out.append({"exe": c["exe"], "pid": c["pid"], "raddr": raddr, "rport": rport,
                        "lport": lport, "domain": dom, "age": age, "dest": dest,
                        "purpose": pur, "known": bool(p) and host_known(p, raddr, dom),
                        "long": age >= LONG_CONN})
        out.sort(key=lambda r: -r["age"])
        return out


def dest_rows(store, hours=24, exe=None):
    """Сводка по адресам за период: объём, соединения, самое долгое, назначение."""
    since = time.time() - hours * 3600
    args = [since]
    where = "ts >= ?"
    if exe:
        where += " AND exe = ?"
        args.append(exe)
    rows = store.q(f"""SELECT exe, raddr, rport, MAX(domain) domain, SUM(tx) tx, SUM(rx) rx,
                       SUM(conns) conns, MAX(max_dur) max_dur, MAX(ts) last
                       FROM dest_hour WHERE {where} GROUP BY exe, raddr, rport""", args)
    out = []
    for r in rows:
        if r["raddr"] != "*" and is_loopback(r["raddr"]):
            continue
        dest = explain.dest_info(r["raddr"], r["domain"]) if r["raddr"] != "*" else \
            {"ip": "*", "scope": "internet", "scope_text": "разные адреса (UDP)", "domain": None}
        r["dest"] = dest
        r["purpose"] = purpose.classify_flow(r["domain"], r["rport"], "tcp", dest["scope"])
        dest["purpose"] = r["purpose"]
        out.append(r)
    out.sort(key=lambda r: -(r["tx"] + r["rx"]))
    return out
