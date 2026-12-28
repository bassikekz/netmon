"""Локальный API netmon: http://127.0.0.1:8787 (только с этого компьютера).

Веб-страницы больше нет — интерфейс это окно netmon-gpui и значок у часов. Каждый запрос
(и чтение, и изменение) требует заголовок X-Netmon-Token; токен служба при запуске пишет
в /run/netmon/token, доступный только пользователю рабочего стола (--notify-user)."""
import json
import os
import secrets
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import explain, purpose
from .dests import dest_rows
from .dnswatch import dga_score
from .collect import is_loopback
from .engine import host_known, short
from .filemon import CATEGORIES as FILE_CATS
from .persist import CATEGORIES

EXT = ("kind != 'listen' AND raddr NOT LIKE '127.%' AND raddr != '::1'")
NOSTD = "(std IS NULL OR std = '')"     # не «стандартное поведение»


def verdict(p, f):
    if f["kind"] != "listen" and is_loopback(f["raddr"]):
        return "local"
    if p is None:
        return "new"
    if f["kind"] == "listen":
        spec = f"{f['proto']}/{f['lport']}/{f['raddr']}"
        return "ok" if spec.startswith("udp/eph/") or spec in p.get("listen", []) else "new"
    if f["kind"] == "in":
        scope = explain.dest_info(f["raddr"])["scope"]
        return "ok" if scope != "internet" or p.get("inbound_internet") else "new"
    port_ok = f"{f['proto']}/{f['rport']}" in p.get("remote_ports", [])
    return "ok" if port_ok and host_known(p, f["raddr"], f["domain"]) else "new"


class Api:
    """Данные для окна. Этот класс — про этот компьютер; RemoteApi — про компьютер-клиента
    на сервере (те же запросы к его базе + последний снимок его состояния)."""
    remote = False

    def __init__(self, engine):
        self.e = engine
        self.store = engine.store
        self.q = engine.store.q

    # -- живое состояние (у клиента — из снимка) ------------------------------------
    def hide_std(self):
        return not self.e.settings.get("show_standard")

    def _std(self, prefix=" AND "):
        return prefix + NOSTD if self.hide_std() else ""

    def _profile(self):
        return self.e.profile

    def _open(self, sec=60):
        return self.e.dests.open_list(sec)

    def _beacons(self):
        return self.e.traffic.beacon_list()

    def _blocked_exes(self):
        return self.e.blocker.exes

    def sysinfo(self):
        e = self.e
        try:
            osname = next((l.split("=", 1)[1].strip('"\n') for l in open("/etc/os-release")
                           if l.startswith("PRETTY_NAME=")), "Linux")
        except OSError:
            osname = "Linux"
        return {"os": osname, "kernel": os.uname().release, "mode": e.mode(), "source": e.source,
                "bpf_groups": e.bpf_groups, "profile_n": len(e.profile),
                "ask_new": e.settings.get("ask_new", "off")}

    def lan(self):
        return self.e.lan.status()

    def ext(self):
        return self.e.ext.status()

    def audit_status(self):
        return self.e.audit.status()

    def files_status(self):
        e = self.e
        return {"status": e.filemon.status(), "honey": e.honey.status(),
                "honey_on": e.settings.get("honey", True), "pipewire": e.pw.status()}

    def traffic_live(self):
        e = self.e
        return {"beacons": e.traffic.beacon_list(), "since": e.state.get("traffic_since"),
                "active": e.traffic.active, "geo": e.geo.status()}

    def persist_live(self):
        p = self.e.persist
        return {"counts": p.counts if p else {}, "last_scan": p.last_scan if p else None}

    def std_counts(self):
        return {"alerts_std_new": self.q("SELECT COUNT(*) n FROM alerts WHERE status='new' "
                                         "AND std != ''")[0]["n"],
                "execs_std_24h": self.q("SELECT COUNT(*) n FROM execs WHERE ts > ? AND std != ''",
                                        (time.time() - 86400,))[0]["n"],
                "show_standard": not self.hide_std()}

    def fleet_brief(self):
        f = getattr(self.e, "fleet", None)
        return f.brief() if f and f.hosts else []

    def summary(self):
        e, now = self.e, time.time()
        minute = int(now // 60)
        rows = self.q(f"SELECT CAST(ts/60 AS INT) m, COUNT(*) n FROM events "
                      f"WHERE ts > ? AND {EXT} GROUP BY m", (now - 3600,))
        per = {r["m"]: r["n"] for r in rows}
        activity = [{"t": (minute - 59 + i) * 60, "n": per.get(minute - 59 + i, 0)}
                    for i in range(60)]
        sev = {r["severity"]: r["n"] for r in self.q(
            f"SELECT severity, COUNT(*) n FROM alerts WHERE status='new'{self._std()} GROUP BY severity")}
        return {**self.std_counts(), "fleet": self.fleet_brief(), "host": None,
            "mode": e.mode(), "until": e.state.get("until"), "source": e.source,
            "bpf_error": e.bpf_error, "root": e.root, "dns": e.dns.sources,
            "uptime": now - e.started, "profile_programs": len(e.profile),
            "programs_24h": self.q("SELECT COUNT(DISTINCT exe) n FROM flows WHERE last_seen > ?",
                                   (now - 86400,))[0]["n"],
            "connections_1h": sum(a["n"] for a in activity),
            "destinations_1h": self.q(f"SELECT COUNT(DISTINCT raddr) n FROM events "
                                      f"WHERE ts > ? AND {EXT}", (now - 3600,))[0]["n"],
            "alerts_new": sum(sev.values()), "alerts_by_severity": sev,
            "activity": activity, "settings": e.public_settings(),
            "bpf_groups": e.bpf_groups,
            "files_active": e.filemon.fd is not None and not e.filemon.error,
            "files_error": e.filemon.error,
            "files_bad_24h": self.q("SELECT COUNT(*) n FROM file_access WHERE allowed=0 AND ts > ?",
                                    (now - 86400,))[0]["n"],
            "traffic_active": e.traffic.active,
            "tx_1h": self.q("SELECT SUM(tx) n FROM traffic WHERE ts > ?", (now - 3600,))[0]["n"] or 0,
            "rx_1h": self.q("SELECT SUM(rx) n FROM traffic WHERE ts > ?", (now - 3600,))[0]["n"] or 0,
            "beacons_unknown": sum(1 for b in e.traffic.beacon_list() if not b["known"]),
            "blocks": len(e.blocker.ips) + len(e.blocker.domains) + len(e.blocker.exes),
            "remote_configured": e.remote.configured(), "remote_error": e.remote.last_error,
            "guard": e.guard.status(), "pw_error": e.pw.error,
            "payload_libs": e.payload_libs if e.source == "bpftrace" else [],
            "capture_payload": e.capture_payload and e.source == "bpftrace",
            "exec_active": e.source == "bpftrace", "exec_dropped": e.execmon.dropped,
            "execs_1h": self.q("SELECT COUNT(*) n FROM execs WHERE ts > ?", (now - 3600,))[0]["n"],
            "payloads_1h": self.q("SELECT COUNT(*) n FROM payloads WHERE ts > ?", (now - 3600,))[0]["n"],
            "persist_files": sum((e.persist.counts if e.persist else {}).values()),
            "sni": e.sni.status(), "dns_per_program": e.dests.dns_active,
            "dests_active": e.dests.active,
            "db_size": self.e.store.size(), "history_from": self.e.store.oldest(),
            "retention_days": self.e.store.days,
            "long_conns": sum(1 for c in e.dests.open_list(3600) if not c["known"]),
            "audit_counts": e.audit.status()["counts"],
            "ask_kernel": e.askk.status(), "usb_new": sum(1 for d in e.usb.status()["devices"]
                                                          if not d["known"]),
        }

    def dests(self, hours=24, exe=None, cat=None):
        rows = dest_rows(self.store, hours, exe)
        cats = {}
        for r in rows:
            c = cats.setdefault(r["purpose"]["cat"], {"cat": r["purpose"]["cat"],
                                                      "label": r["purpose"]["label"],
                                                      "tx": 0, "rx": 0, "n": 0})
            c["tx"] += r["tx"] or 0
            c["rx"] += r["rx"] or 0
            c["n"] += 1
        if cat:
            rows = [r for r in rows if r["purpose"]["cat"] == cat]
        for r in rows:
            r["name"] = short(r["exe"])
        return {"rows": rows[:600], "cats": sorted(cats.values(), key=lambda c: -(c["tx"] + c["rx"])),
                "categories": purpose.CATEGORIES_PUBLIC,
                "open": [dict(c, name=short(c["exe"])) for c in self._open(60)][:200]}

    def devices(self):
        e = self.e
        return {"usb": e.usb.status(),
                "usb_log": self.q("SELECT * FROM usb_events ORDER BY id DESC LIMIT 60"),
                "auth": self.q("SELECT * FROM auth_events ORDER BY id DESC LIMIT 300"),
                "lan": e.lan.status(), "ext": e.ext.status(), "auth_status": e.auth.status(),
                "vt": e.vt.status(), "root": e.root}

    def timeline(self, aid=None, exe=None, ts=None, before=300, after=120):
        """Всё, что связано с программой, за минуты вокруг тревоги."""
        alert = None
        if aid:
            r = self.q("SELECT * FROM alerts WHERE id=?", (aid,))
            if not r:
                raise KeyError("нет такой тревоги")
            alert = r[0]
            exe, ts = alert["exe"], alert["ts"]
        ts = ts or time.time()
        lo, hi = ts - before, ts + after
        items = []
        progs = {exe} if exe and exe.startswith("/") else set()
        pids = set()
        for x in self.q("SELECT * FROM execs WHERE ts BETWEEN ? AND ? ORDER BY ts", (lo, hi)):
            if x["exe"] in progs or x["ppid"] in pids or (alert and str(x["pid"]) in (alert["detail"] or "")):
                pids.add(x["pid"])
                items.append({"ts": x["ts"], "type": "exec", "level": "warning" if x["flags"] != "[]" else "info",
                              "text": f"запуск {x['path']}", "detail": x["cmdline"],
                              "who": f"pid {x['pid']} ← {x['chain'] or x['ppid']}"})
        chain_exes = {x["exe"] for x in self.q(
            "SELECT exe FROM execs WHERE pid IN (%s)" % ",".join("?" * len(pids)), tuple(pids))} if pids else set()
        progs |= chain_exes
        if progs:
            ph = ",".join("?" * len(progs))
            args = (*progs, lo, hi)
            for x in self.q(f"SELECT * FROM events WHERE exe IN ({ph}) AND ts BETWEEN ? AND ? "
                            f"ORDER BY ts LIMIT 2000", args):
                if x["kind"] == "listen":
                    t = f"слушает {x['proto']}/{x['lport']}"
                else:
                    t = (f"{'исходящее' if x['kind'] == 'out' else 'входящее'} {x['proto']} → "
                         f"{x['domain'] or x['raddr']}:{x['rport'] or x['lport']}")
                items.append({"ts": x["ts"], "type": "net", "level": "info", "text": t,
                              "who": f"{short(x['exe'])} pid {x['pid']}"})
            for x in self.q(f"SELECT * FROM payloads WHERE exe IN ({ph}) AND ts BETWEEN ? AND ?", args):
                items.append({"ts": x["ts"], "type": "data",
                              "level": "warning" if x["flags"] not in (None, "", "[]") else "info",
                              "text": f"отправка {x['size']} Б → {x['domain'] or x['raddr']}:{x['rport']}"
                                      + (f" {x['method']} {x['target']}" if x["method"] else ""),
                              "detail": (x["text"] or "")[:400], "who": short(x["exe"])})
            for x in self.q(f"SELECT * FROM file_access WHERE exe IN ({ph}) AND ts BETWEEN ? AND ?", args):
                items.append({"ts": x["ts"], "type": "file", "level": "info" if x["allowed"] else "critical",
                              "text": f"открыла {x['path']}", "who": f"{short(x['exe'])} pid {x['pid']}"})
            for x in self.q(f"SELECT * FROM kernel_events WHERE exe IN ({ph}) AND ts BETWEEN ? AND ?", args):
                items.append({"ts": x["ts"], "type": "kernel", "level": "warning",
                              "text": f"{x['type']}: {x['detail']}", "who": short(x["exe"])})
            for x in self.q(f"SELECT * FROM alerts WHERE exe IN ({ph}) AND ts BETWEEN ? AND ?", args):
                items.append({"ts": x["ts"], "type": "alert", "level": x["severity"],
                              "text": f"ТРЕВОГА: {x['title']}", "detail": x["detail"],
                              "who": short(x["exe"]), "id": x["id"]})
        for x in self.q("SELECT * FROM auth_events WHERE ts BETWEEN ? AND ?", (lo, hi)):
            items.append({"ts": x["ts"], "type": "auth", "level": "warning" if "fail" in x["kind"] else "info",
                          "text": f"{x['kind']}: {x['user']} {x['src'] or ''}", "detail": x["detail"]})
        for x in self.q("SELECT * FROM usb_events WHERE ts BETWEEN ? AND ?", (lo, hi)):
            items.append({"ts": x["ts"], "type": "usb", "level": "info",
                          "text": f"USB {'подключено' if x['event'] == 'added' else 'отключено'}: {x['name']}",
                          "detail": x["classes"]})
        for x in self.q("SELECT * FROM persist_changes WHERE ts BETWEEN ? AND ?", (lo, hi)):
            items.append({"ts": x["ts"], "type": "persist", "level": x["level"] or "info",
                          "text": f"автозапуск: {x['change']} {x['path']}", "detail": (x["diff"] or "")[:400]})
        items.sort(key=lambda i: i["ts"])
        proc = self.q("SELECT * FROM procs WHERE exe=?", (exe,)) if exe else []
        sha = proc[0]["sha256"] if proc else None
        return {"alert": dict(alert, reasons=json.loads(alert["reasons"] or "[]"),
                              allow=json.loads(alert["allow"] or "[]")) if alert else None,
                "exe": exe, "name": short(exe) if exe else None, "proc": proc[0] if proc else None,
                "vt": self.e.vt.result(sha), "from": lo, "to": hi, "items": items[:3000]}

    def dnsq(self, exe=None, orphan=False, hours=24):
        since = time.time() - hours * 3600
        args, where = [since], "d.last_seen >= ?"
        if exe:
            where += " AND d.exe = ?"
            args.append(exe)
        rows = self.q(f"""SELECT d.*, EXISTS(SELECT 1 FROM flows f WHERE f.exe = d.exe AND
                           (f.domain = d.qname OR f.domain LIKE '%.' || d.qname)) connected
                          FROM dnsq d WHERE {where} ORDER BY d.last_seen DESC LIMIT 1500""", args)
        out = []
        for r in rows:
            if orphan and r["connected"]:
                continue
            r["name"] = short(r["exe"])
            r["purpose"] = purpose.classify(r["qname"])
            r["dga"] = dga_score(r["qname"])
            out.append(r)
        return out[:800]

    def alerts(self, status="new", limit=200, std=None):
        hide = self.hide_std() if std is None else not std
        f = f" AND {NOSTD}" if hide else ""
        if status == "all":
            rows = self.q(f"SELECT * FROM alerts WHERE 1{f} ORDER BY id DESC LIMIT ?", (limit,))
        else:
            rows = self.q(f"SELECT * FROM alerts WHERE status=?{f} ORDER BY id DESC LIMIT ?",
                          (status, limit))
        for r in rows:
            r["reasons"] = json.loads(r["reasons"] or "[]")
            r["allow"] = json.loads(r["allow"] or "[]")
            r["name"] = short(r["exe"])
        return rows

    def programs(self):
        prof = self._profile()
        rows = self.q(f"""SELECT exe, SUM(count) total, MAX(last_seen) last, MIN(first_seen) first,
                  COUNT(DISTINCT CASE WHEN {EXT} THEN raddr END) dests
                  FROM flows GROUP BY exe ORDER BY last DESC""")
        procs = {r["exe"]: r for r in self.q("SELECT * FROM procs")}
        alerts = {r["exe"]: r["n"] for r in self.q(
            f"SELECT exe, COUNT(*) n FROM alerts WHERE status='new'{self._std()} GROUP BY exe")}
        top = {}
        for r in self.q(f"""SELECT exe, COALESCE(domain, raddr) d, SUM(count) c FROM flows
                           WHERE {EXT} GROUP BY exe, d ORDER BY c DESC"""):
            top.setdefault(r["exe"], [])
            if len(top[r["exe"]]) < 4:
                top[r["exe"]].append(r["d"])
        listen = {}
        for r in self.q("SELECT exe, proto, lport, raddr FROM flows WHERE kind='listen'"):
            if not (r["proto"] == "udp" and r["lport"] == "eph"):
                listen.setdefault(r["exe"], []).append(
                    f"{r['proto']}/{r['lport']}" + ("" if r["raddr"] == "any" else " (локально)"))
        out = []
        for r in rows:
            pr = procs.get(r["exe"], {})
            out.append({**r, "name": short(r["exe"]), "package": pr.get("package"),
                        "user": pr.get("user"), "comm": pr.get("comm"),
                        "in_profile": r["exe"] in prof, "alerts": alerts.get(r["exe"], 0),
                        "top": top.get(r["exe"], []), "listen": sorted(set(listen.get(r["exe"], [])))})
        return out

    def program(self, exe):
        pr = (self.q("SELECT * FROM procs WHERE exe=?", (exe,)) or [{}])[0]
        p = self._profile().get(exe)
        info = {"real": pr.get("real"), "deleted": False}
        flags = explain.program_flags(info, pr.get("package"))
        flows = []
        for f in self.q("SELECT * FROM flows WHERE exe=? ORDER BY last_seen DESC", (exe,)):
            if f["kind"] == "listen":
                dest = {"scope": f["raddr"], "scope_text": "все интерфейсы — доступен из сети"
                        if f["raddr"] == "any" else "только этот компьютер"}
                lp = f["lport"]
                port = explain.port_info(f["proto"], int(lp) if lp.isdigit() else "eph")
                ff = []
            else:
                dest = explain.dest_info(f["raddr"], f["domain"], f["domain_src"])
                pn = f["rport"] if f["kind"] == "out" else int(f["lport"] or 0)
                port = explain.port_info(f["proto"], pn)
                ff = explain.flow_flags(dest, port, f["kind"])
            flows.append({**f, "dest": dest, "port": port, "verdict": verdict(p, f),
                          "flags": [{"level": l, "text": t} for l, t in ff]})
        now = time.time()
        tr = self.q("SELECT SUM(tx) tx, SUM(rx) rx FROM traffic WHERE exe=? AND ts > ?",
                    (exe, now - 86400))[0]
        drows = dest_rows(self.store, 24 * 7, exe)
        cats = {}
        for r in drows:
            c = cats.setdefault(r["purpose"]["cat"], {"cat": r["purpose"]["cat"],
                                                      "label": r["purpose"]["label"],
                                                      "tx": 0, "rx": 0, "n": 0, "hosts": []})
            c["tx"] += r["tx"] or 0
            c["rx"] += r["rx"] or 0
            c["n"] += 1
            if len(c["hosts"]) < 6:
                c["hosts"].append(r["domain"] or r["raddr"])
        if not drows:                      # объёма ещё нет — по соединениям
            for f in flows:
                if f["kind"] == "listen" or f["dest"].get("scope") in ("local", "multicast"):
                    continue
                pur = f["dest"].get("purpose") or purpose.classify(f["domain"])
                c = cats.setdefault(pur["cat"], {"cat": pur["cat"], "label": pur["label"],
                                                 "tx": 0, "rx": 0, "n": 0, "hosts": []})
                c["n"] += 1
                if len(c["hosts"]) < 6:
                    c["hosts"].append(f["domain"] or f["raddr"])
        return {"exe": exe, "name": short(exe), "proc": pr, "profile": p,
                "vt": self.e.vt.result(pr.get("sha256")), "vt_on": bool(self.e.settings.get("vt_key")),
                "purposes": sorted(cats.values(), key=lambda c: -(c["tx"] + c["rx"] + c["n"])),
                "dests": drows[:100], "dnsq": self.dnsq(exe=exe, hours=24 * 30)[:200],
                "open_conns": [c for c in self._open() if c["exe"] == exe][:50],
                "traffic_24h": tr, "blocked": exe in self._blocked_exes(),
                "files": self.q("SELECT * FROM file_access WHERE exe=? ORDER BY id DESC LIMIT 50",
                                (exe,)),
                "kernel": self.q("SELECT * FROM kernel_events WHERE exe=? ORDER BY id DESC LIMIT 30",
                                 (exe,)),
                "beacons": [b for b in self._beacons() if b["exe"] == exe],
                "payloads": self.payloads(exe=exe, limit=20),
                "flags": [{"level": l, "text": t} for l, t in flags], "flows": flows,
                "alerts": [a for a in self.alerts("all", 500) if a["exe"] == exe][:50]}

    def execs(self, flagged=False, q="", around=None, limit=300):
        where, args = [], []
        if flagged:
            where.append("flags != '[]'")
            if self.hide_std():
                where.append(NOSTD)
        if q:
            where.append("(cmdline LIKE ? OR real LIKE ? OR chain LIKE ?)")
            args += [f"%{q}%"] * 3
        if around:
            where.append("ts BETWEEN ? AND ?")
            args += [around - 120, around + 30]
        sql = "SELECT * FROM execs" + (" WHERE " + " AND ".join(where) if where else "") + \
              " ORDER BY id DESC LIMIT ?"
        rows = self.q(sql, (*args, limit))
        for r in rows:
            r["chain"] = json.loads(r["chain"] or "[]")
            r["flags"] = json.loads(r["flags"] or "[]")
            r["name"] = short(r["exe"] or r["path"])
        return rows

    def payloads(self, exe=None, flagged=False, q="", limit=200):
        where, args = [], []
        if exe:
            where.append("exe = ?")
            args.append(exe)
        if flagged:
            where.append("(flags != '[]' OR lib = 'tcp')")
        if q:
            where.append("(text LIKE ? OR domain LIKE ? OR exe LIKE ? OR target LIKE ?)")
            args += [f"%{q}%"] * 4
        sql = "SELECT * FROM payloads" + (" WHERE " + " AND ".join(where) if where else "") + \
              " ORDER BY id DESC LIMIT ?"
        rows = self.q(sql, (*args, limit))
        for r in rows:
            r["flags"] = json.loads(r["flags"] or "[]")
            r["name"] = short(r["exe"])
            if r["raddr"]:
                d = explain.dest_info(r["raddr"], r["domain"])
                r["org"], r["scope"], r["geo"] = d["org"], d["scope"], d.get("geo")
        return rows

    def files(self, bad=False, cat=None):
        where, args = [], []
        if bad:
            where.append("allowed=0")
        if cat:
            where.append("category=?")
            args.append(cat)
        rows = self.q("SELECT * FROM file_access" + (" WHERE " + " AND ".join(where) if where else "")
                      + " ORDER BY id DESC LIMIT 300", args)
        for r in rows:
            r["name"] = short(r["exe"])
            r["cat_name"] = FILE_CATS.get(r["category"], ("?",))[0]
        return {**self.files_status(), "rows": rows}

    def traffic(self, hours=24):
        now = time.time()
        since = now - hours * 3600
        top = self.q("SELECT exe, SUM(tx) tx, SUM(rx) rx FROM traffic WHERE ts > ? GROUP BY exe "
                     "ORDER BY tx DESC LIMIT 40", (since,))
        prof = self._profile()
        for r in top:
            r["name"] = short(r["exe"])
            r["max_tx_hour"] = (prof.get(r["exe"]) or {}).get("max_tx_hour")
        step = 3600 if hours > 6 else 300
        per = {int(r["b"]): r for r in self.q(
            "SELECT CAST(ts / ? AS INT) b, SUM(tx) tx, SUM(rx) rx FROM traffic WHERE ts > ? "
            "GROUP BY b", (step, since))}
        first = int(since // step) + 1
        series = [{"t": b * step, "tx": (per.get(b) or {}).get("tx") or 0,
                   "rx": (per.get(b) or {}).get("rx") or 0}
                  for b in range(first, int(now // step) + 1)]
        # страны и владельцы адресов за период
        geo = {}
        for f in self.q(f"SELECT raddr, SUM(count) c FROM flows WHERE last_seen > ? AND {EXT} "
                        f"GROUP BY raddr ORDER BY c DESC LIMIT 400", (since,)):
            g = explain.dest_info(f["raddr"]).get("geo")
            if g and g.get("cc"):
                x = geo.setdefault(g["cc"], {"cc": g["cc"], "country": g["country"],
                                             "flag": g["flag"], "count": 0, "ips": 0})
                x["count"] += f["c"]
                x["ips"] += 1
        return {**self.traffic_live(), "top": top, "series": series, "step": step,
                "countries": sorted(geo.values(), key=lambda x: -x["count"])[:20]}

    def kernel(self):
        rows = self.q("SELECT * FROM kernel_events ORDER BY id DESC LIMIT 300")
        for r in rows:
            r["name"] = short(r["exe"] or r["comm"] or "?")
        return rows

    def blocks(self):
        return {**self.e.blocker.status(), "intel": self.e.intel.status(),
                "geo": self.e.geo.status()}

    def report(self, day=None):
        d = datetime.strptime(day, "%Y-%m-%d") if day else datetime.now()
        start = datetime(d.year, d.month, d.day).timestamp()
        end = start + 86400
        q = self.q
        alerts = q("SELECT kind, severity, COUNT(*) n FROM alerts WHERE ts BETWEEN ? AND ? "
                   f"{self._std()} GROUP BY kind, severity ORDER BY n DESC", (start, end))
        hourly = {int(r["h"]): r for r in q(
            "SELECT CAST((ts - ?) / 3600 AS INT) h, SUM(tx) tx, SUM(rx) rx FROM traffic "
            "WHERE ts BETWEEN ? AND ? GROUP BY h", (start, start, end))}
        top_tx = q("SELECT exe, SUM(tx) tx, SUM(rx) rx FROM traffic WHERE ts BETWEEN ? AND ? "
                   "GROUP BY exe ORDER BY tx DESC LIMIT 10", (start, end))
        for r in top_tx:
            r["name"] = short(r["exe"])
        newp = q("SELECT exe, real, package, first_seen FROM procs WHERE first_seen BETWEEN ? AND ? "
                 "ORDER BY first_seen", (start, end))
        for r in newp:
            r["name"] = short(r["exe"])
        return {
            "day": datetime.fromtimestamp(start).strftime("%Y-%m-%d"), "start": start,
            "alerts": alerts,
            "alert_list": [a for a in self.alerts("all", 2000) if start <= a["ts"] < end][:100],
            "hourly": [{"h": h, "tx": (hourly.get(h) or {}).get("tx") or 0,
                        "rx": (hourly.get(h) or {}).get("rx") or 0} for h in range(24)],
            "top_tx": top_tx, "new_programs": newp,
            "execs": q("SELECT COUNT(*) n, SUM(flags != '[]'"
                       + (f" AND {NOSTD}" if self.hide_std() else "") + ") flagged FROM execs "
                       "WHERE ts BETWEEN ? AND ?", (start, end))[0],
            "std_hidden": q("SELECT COUNT(*) n FROM alerts WHERE ts BETWEEN ? AND ? AND std != ''",
                            (start, end))[0]["n"] if self.hide_std() else 0,
            "files_bad": q("SELECT COUNT(*) n FROM file_access WHERE allowed=0 AND ts BETWEEN ? AND ?",
                           (start, end))[0]["n"],
            "kernel": q("SELECT type, COUNT(*) n FROM kernel_events WHERE ts BETWEEN ? AND ? "
                        "GROUP BY type", (start, end)),
            "persist": q("SELECT COUNT(*) n FROM persist_changes WHERE ts BETWEEN ? AND ?",
                         (start, end))[0]["n"],
            "payloads": q("SELECT COUNT(*) n, SUM(flags != '[]') flagged FROM payloads "
                          "WHERE ts BETWEEN ? AND ?", (start, end))[0],
            "connections": q(f"SELECT COUNT(*) n, COUNT(DISTINCT raddr) d FROM events "
                             f"WHERE ts BETWEEN ? AND ? AND {EXT}", (start, end))[0],
            "days": [r["d"] for r in q("SELECT DISTINCT date(ts, 'unixepoch', 'localtime') d "
                                      "FROM alerts ORDER BY d DESC LIMIT 30")],
        }

    def persist(self):
        live = self.persist_live()
        counts = live["counts"]
        changes = self.q("SELECT * FROM persist_changes ORDER BY id DESC LIMIT 200")
        cats = [{"name": c, "level": l, "desc": d, "count": counts.get(c, 0),
                 "files": [r["path"] for r in self.q(
                     "SELECT path FROM persist WHERE category=? ORDER BY path", (c,))]}
                for c, l, d, _ in CATEGORIES]
        return {"categories": cats, "changes": changes, "last_scan": live["last_scan"]}

    def events(self, after=0, local=False):
        where = "id > ?" + ("" if local else f" AND {EXT}")
        rows = self.q(f"SELECT * FROM events WHERE {where} ORDER BY id DESC LIMIT 300", (after,))
        for r in rows:
            r["verdict"] = verdict(self._profile().get(r["exe"]), r)
            r["name"] = short(r["exe"])
            pn = r["rport"] if r["kind"] == "out" else (
                int(r["lport"]) if str(r["lport"]).isdigit() else "eph")
            r["port"] = explain.port_info(r["proto"], pn)
            if r["kind"] != "listen":
                d = explain.dest_info(r["raddr"], r["domain"])
                r["scope"], r["org"], r["geo"] = d["scope"], d["org"], d.get("geo")
        return rows


class RemoteApi(Api):
    """Компьютер-клиент на сервере: его база + последний присланный снимок состояния."""
    remote = True

    def __init__(self, engine, host):
        self.e = engine
        self.h = host
        self.store = host.store
        self.q = host.store.q
        self.snap = host.snap or {}

    def _profile(self):
        return self.snap.get("profile") or {}

    def _open(self, sec=60):
        return self.snap.get("open") or []

    def _beacons(self):
        return self.snap.get("beacons") or []

    def _blocked_exes(self):
        return set(self.snap.get("blocked_exes") or [])

    def sysinfo(self):
        return self.snap.get("sysinfo") or {}

    def lan(self):
        return (self.snap.get("devices") or {}).get("lan") or {}

    def ext(self):
        return (self.snap.get("devices") or {}).get("ext") or {"extensions": []}

    def audit_status(self):
        return self.snap.get("audit") or {"results": [], "counts": {}}

    def files_status(self):
        return self.snap.get("files_status") or {"status": {}, "honey": {}, "honey_on": False,
                                                 "pipewire": {}}

    def traffic_live(self):
        return self.snap.get("traffic_live") or {"beacons": [], "since": None, "active": False,
                                                 "geo": {}}

    def persist_live(self):
        return self.snap.get("persist_live") or {"counts": {}, "last_scan": None}

    def summary(self):
        s = dict(self.snap.get("summary") or {})
        sev = {r["severity"]: r["n"] for r in self.q(
            f"SELECT severity, COUNT(*) n FROM alerts WHERE status='new'{self._std()} GROUP BY severity")}
        h = self.h
        s.update(self.std_counts())
        s.update({"alerts_new": sum(sev.values()), "alerts_by_severity": sev,
                  "settings": self.e.public_settings(), "fleet": self.fleet_brief(),
                  "db_size": self.store.size(), "history_from": self.store.oldest(),
                  "retention_days": self.e.store.days,
                  "host": {"hid": h.hid, "name": h.meta.get("name"), "online": h.online(),
                           "last_seen": h.meta.get("last_seen"), "addr": h.meta.get("addr"),
                           "control": h.meta.get("control", False),
                           "snap_ts": self.snap.get("ts")}})
        s.setdefault("activity", [])
        s.setdefault("bpf_groups", {})
        s.setdefault("mode", "monitor")
        return s

    def devices(self):
        d = dict(self.snap.get("devices") or {})
        d["usb_log"] = self.q("SELECT * FROM usb_events ORDER BY id DESC LIMIT 60")
        d["auth"] = self.q("SELECT * FROM auth_events ORDER BY id DESC LIMIT 300")
        d["root"] = False                # действия с устройствами — только на самом компьютере
        return d

    def blocks(self):
        return self.snap.get("blocks") or {"ips": [], "domains": [], "exes": []}

    # -- действия: на сервере меняем статус, на клиент уходит команда ----------------
    def resolve(self, aid, idx):
        rows = self.q("SELECT * FROM alerts WHERE id=?", (aid,))
        if not rows:
            raise KeyError("нет такой тревоги")
        allows = json.loads(rows[0]["allow"] or "[]")
        if not 0 <= idx < len(allows):
            raise ValueError("нет такого действия")
        t = allows[idx].get("type")
        if t in ("ack", "mute"):
            self.store.x("UPDATE alerts SET status='ack' WHERE id=?", (aid,))
            self.h.queue({"type": "ack", "id": aid})
            return "ack"
        if not self.h.meta.get("control"):
            raise ValueError("этот компьютер не разрешил серверу менять свои правила — нажмите "
                             "кнопку на нём самом или включите там «Разрешить серверу "
                             "решать тревоги» (раздел «Компьютеры»)")
        st = "blocked" if t and ("block" in t or t == "ask_keep") else "allowed"
        self.store.x("UPDATE alerts SET status=? WHERE id=?", (st, aid))
        self.h.queue({"type": "resolve", "id": aid, "action": idx})
        return st

    def ack_all(self, kind=None, exe=None):
        sql, args = "UPDATE alerts SET status='ack' WHERE status='new'", []
        if kind:
            sql += " AND kind=?"
            args.append(kind)
        if exe:
            sql += " AND exe=?"
            args.append(exe)
        n = self.store.x(sql, args).rowcount
        self.h.queue({"type": "ack_all", "kind": kind, "exe": exe})
        return n


def make_handler(api, token, port):
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    local = api

    def api_for(hid):
        if not hid or hid == "local":
            return local
        return RemoteApi(local.e, local.e.fleet.host(hid))

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="application/json; charset=utf-8"):
            if not isinstance(body, (bytes, str)):
                body = json.dumps(body, ensure_ascii=False, default=str)
            if isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; script-src 'unsafe-inline'; "
                             "style-src 'unsafe-inline'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def _host_ok(self):
            # защита от DNS rebinding: страница должна быть открыта именно как localhost
            return self.headers.get("Host") in allowed_hosts

        def _token_ok(self):
            return secrets.compare_digest(self.headers.get("X-Netmon-Token", ""), token)

        def do_GET(self):
            if not self._host_ok():
                return self._send(403, {"error": "bad host"})
            u = urlparse(self.path)
            if u.path == "/":
                return self._send(200, "netmon: веб-интерфейса нет, откройте окно netmon "
                                       "(меню приложений или netmon-gpui).\n", "text/plain; charset=utf-8")
            if not self._token_ok():
                return self._send(403, {"error": "bad token"})
            qs = {k: v[0] for k, v in parse_qs(u.query).items()}
            try:
                if u.path == "/api/hosts":
                    return self._send(200, local.e.fleet.status())
                api_ = api_for(qs.get("host"))
                if u.path == "/api/summary":
                    return self._send(200, api_.summary())
                if u.path == "/api/alerts":
                    return self._send(200, api_.alerts(qs.get("status", "new")))
                if u.path == "/api/alerts_std":
                    return self._send(200, api_.alerts(qs.get("status", "new"), std=True))
                if u.path == "/api/programs":
                    return self._send(200, api_.programs())
                if u.path == "/api/program":
                    return self._send(200, api_.program(qs.get("exe", "")))
                if u.path == "/api/execs":
                    return self._send(200, api_.execs(qs.get("flagged") == "1", qs.get("q", ""),
                                                     float(qs["around"]) if qs.get("around") else None))
                if u.path == "/api/payloads":
                    return self._send(200, api_.payloads(qs.get("exe"), qs.get("flagged") == "1",
                                                        qs.get("q", "")))
                if u.path == "/api/persist":
                    return self._send(200, api_.persist())
                if u.path == "/api/files":
                    return self._send(200, api_.files(qs.get("bad") == "1", qs.get("cat")))
                if u.path == "/api/traffic":
                    return self._send(200, api_.traffic(min(720, max(1, int(qs.get("hours", 24))))))
                if u.path == "/api/kernel":
                    return self._send(200, api_.kernel())
                if u.path == "/api/blocks":
                    return self._send(200, api_.blocks())
                if u.path == "/api/report":
                    return self._send(200, api_.report(qs.get("day")))
                if u.path == "/api/dests":
                    return self._send(200, api_.dests(min(720, max(1, int(qs.get("hours", 24)))),
                                                     qs.get("exe"), qs.get("cat")))
                if u.path == "/api/dnsq":
                    return self._send(200, api_.dnsq(qs.get("exe"), qs.get("orphan") == "1",
                                                    min(720, max(1, int(qs.get("hours", 24))))))
                if u.path == "/api/ai/report":
                    return self._send(200, api_.e.ai.build(
                        min(720, max(1, int(qs.get("hours", 24)))), qs.get("alert") or None,
                        qs.get("redact", "1") != "0", api=api))
                if u.path == "/api/ai/jobs":
                    return self._send(200, {"status": api_.e.ai.status(), "jobs": api_.e.ai.jobs()})
                if u.path == "/api/ai/job":
                    r = api_.q("SELECT * FROM ai_reports WHERE id=?", (int(qs["id"]),))
                    if not r:
                        raise KeyError("нет такого разбора")
                    return self._send(200, r[0])
                if u.path == "/api/devices":
                    return self._send(200, api_.devices())
                if u.path == "/api/timeline":
                    t = api_.timeline(int(qs["alert"]) if qs.get("alert") else None, qs.get("exe"),
                                     float(qs["ts"]) if qs.get("ts") else None,
                                     min(86400, int(qs.get("before", 300))),
                                     min(86400, int(qs.get("after", 120))))
                    if qs.get("download") == "1":
                        body = json.dumps(t, ensure_ascii=False, indent=1, default=str).encode()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json; charset=utf-8")
                        self.send_header("Content-Disposition", 'attachment; filename="netmon-'
                                         f'{qs.get("alert") or "timeline"}.json"')
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    return self._send(200, t)
                if u.path == "/api/audit":
                    return self._send(200, api_.audit_status())
                if u.path == "/api/events":
                    return self._send(200, api_.events(int(qs.get("after", 0)),
                                                      qs.get("local") == "1"))
            except KeyError as ex:
                return self._send(404, {"error": str(ex).strip("'\"")})
            except Exception as ex:
                return self._send(500, {"error": repr(ex)})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if not self._host_ok():
                return self._send(403, {"error": "bad host"})
            origin = self.headers.get("Origin")
            if origin and urlparse(origin).netloc not in allowed_hosts:
                return self._send(403, {"error": "bad origin"})
            if not self._token_ok():
                return self._send(403, {"error": "bad token"})
            n = int(self.headers.get("Content-Length") or 0)
            try:
                data = json.loads(self.rfile.read(n) or b"{}")
                u = urlparse(self.path)
                qs = {k: v[0] for k, v in parse_qs(u.query).items()}
                if qs.get("host"):
                    rapi = api_for(qs["host"])
                    if u.path == "/api/resolve":
                        return self._send(200, {"status": rapi.resolve(int(data["id"]),
                                                                       int(data["action"]))})
                    if u.path == "/api/ack_all":
                        return self._send(200, {"acked": rapi.ack_all(data.get("kind"),
                                                                      data.get("exe"))})
                    return self._send(400, {"error": "это действие выполняется на самом компьютере"})
                if u.path == "/api/resolve":
                    st = api.e.resolve_alert(int(data["id"]), int(data["action"]))
                    return self._send(200, {"status": st})
                if u.path == "/api/server":
                    api.e.fleet.set_server(data.get("on"), data.get("port"), bool(data.get("regen")))
                    return self._send(200, api.e.fleet.status())
                if u.path == "/api/join":
                    api.e.fleet.uplink.set_code(str(data.get("code") or ""))
                    return self._send(200, api.e.fleet.status())
                if u.path == "/api/host_forget":
                    api.e.fleet.forget(str(data["hid"]))
                    return self._send(200, api.e.fleet.status())
                if u.path == "/api/settings":
                    api.e.set_settings(**{k: v for k, v in data.items()
                                          if k in ("notify", "redact", "store_payloads", "quiet_tty",
                                                   "mute", "unmute", "intel", "geo", "remote",
                                                   "daily_report", "tg_token", "tg_chat",
                                                   "ntfy_url", "ntfy_token", "honey",
                                                   "heartbeat_url", "ask_new", "vt_key",
                                                   "usb_guard", "ai_key", "retention_days",
                                                   "show_standard", "upstream_control")})
                    return self._send(200, api.e.public_settings())
                if u.path == "/api/block":
                    kind, val = data.get("kind"), str(data.get("value", "")).strip()
                    b = api.e.blocker
                    if kind == "ip":
                        b.block_ip(val, data.get("note", "вручную"))
                    elif kind == "domain":
                        b.block_domain(val, data.get("note", "вручную"))
                    elif kind == "exe":
                        b.block_exe(val, data.get("note", "вручную"))
                    else:
                        raise ValueError("kind")
                    if b.error:
                        raise RuntimeError(b.error)
                    return self._send(200, {"ok": True})
                if u.path == "/api/unblock":
                    api.e.blocker.unblock(data["kind"], data["key"])
                    return self._send(200, {"ok": True})
                if u.path == "/api/audit_run":
                    api.e.audit.run_async()
                    return self._send(200, {"ok": True})
                if u.path == "/api/notify_test":
                    api.e.remote.send("warning", "проверка", "Уведомления netmon работают.")
                    return self._send(200, {"ok": True})
                if u.path == "/api/tg_chats":
                    return self._send(200, api.e.remote.tg_chats())
                if u.path == "/api/intel_update":
                    threading.Thread(target=api.e.intel.update, daemon=True).start()
                    threading.Thread(target=api.e.geo.update, daemon=True).start()
                    return self._send(200, {"ok": True})
                if u.path == "/api/ai/run":
                    jid = api.e.ai.run(str(data.get("text", "")), str(data.get("scope", ""))[:100],
                                       str(data.get("question", "")))
                    return self._send(200, {"id": jid})
                if u.path == "/api/tray":
                    return self._send(200, api.e.tray_poll(int(data.get("since", 0))))
                if u.path == "/api/ack_all":
                    n = api.e.ack_all(data.get("kind"), data.get("exe"))
                    return self._send(200, {"acked": n})
                if u.path == "/api/mode":
                    mode = data.get("mode")
                    if mode not in ("learn", "monitor"):
                        raise ValueError("mode")
                    api.e.set_mode(mode, float(data["hours"]) if data.get("hours") else None)
                    return self._send(200, {"mode": api.e.mode()})
            except (KeyError, ValueError) as ex:
                return self._send(400, {"error": str(ex)})
            except Exception as ex:
                return self._send(500, {"error": str(ex) or repr(ex)})
            self._send(404, {"error": "not found"})

    return H


def token_path(engine):
    if os.environ.get("NETMON_TOKEN_FILE"):
        return Path(os.environ["NETMON_TOKEN_FILE"])
    return Path("/run/netmon/token") if os.geteuid() == 0 else engine.state_path.parent / "token"


def write_token(engine, token):
    """Токен читает только пользователь рабочего стола: окно и значок у часов."""
    p = token_path(engine)
    p.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(p.parent, 0o755)
    tmp = p.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(token)
    if os.geteuid() == 0 and engine.notify_user:
        try:
            import pwd
            pw = pwd.getpwnam(engine.notify_user)
            os.chown(tmp, pw.pw_uid, pw.pw_gid)
        except (KeyError, OSError) as ex:
            print(f"! токен API: {ex!r}", flush=True)
    os.replace(tmp, p)
    return p


def serve(engine, port=8787):
    token = secrets.token_urlsafe(24)
    write_token(engine, token)
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(Api(engine), token, port))
    threading.Thread(target=srv.serve_forever, daemon=True, name="web").start()
    return srv
