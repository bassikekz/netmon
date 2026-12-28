"""IP -> доменное имя.

Источники (по убыванию точности):
  1. resolvectl monitor — живой поток DNS-ответов systemd-resolved (нужен root);
  2. resolvectl show-cache — кэш systemd-resolved, раз в минуту (нужен root);
  3. обратный DNS (PTR) — в фоне, для публичных адресов; часто даёт имя хостинга.
"""
import ipaddress
import json
import os
import queue
import re
import shutil
import socket
import subprocess
import threading
import time

CACHE_RE = re.compile(r"^\s*(\S+?)\.?\s+IN\s+(A|AAAA|CNAME)\s+(\S+?)\.?\s*$")


def _ip_from_bytes(b):
    try:
        if len(b) == 4:
            return str(ipaddress.IPv4Address(bytes(b)))
        if len(b) == 16:
            return str(ipaddress.IPv6Address(bytes(b)))
    except (ValueError, TypeError):
        pass
    return None


class Dns:
    def __init__(self):
        self.lock = threading.Lock()
        self.names = {}          # ip -> (name, source)
        self.ptr_q = queue.Queue()
        self.ptr_done = set()
        self.sources = []
        self.listeners = []      # callback(ip, name) — для дописывания имён в историю
        self.query_listeners = []  # callback(qname, qtype, rcode) — все запросы (resolved)

    def start(self):
        if os.geteuid() == 0 and shutil.which("resolvectl"):
            threading.Thread(target=self._monitor, daemon=True, name="dns-monitor").start()
            threading.Thread(target=self._cache_loop, daemon=True, name="dns-cache").start()
            self.sources += ["resolved"]
        for _ in range(2):
            threading.Thread(target=self._ptr_worker, daemon=True, name="dns-ptr").start()
        self.sources.append("ptr")

    def lookup(self, ip):
        """Имя и источник или (None, None); при промахе ставит PTR-запрос в очередь."""
        with self.lock:
            r = self.names.get(ip)
        if r:
            return r
        try:
            a = ipaddress.ip_address(ip)
            if a.is_global and ip not in self.ptr_done:
                self.ptr_done.add(ip)
                self.ptr_q.put(ip)
        except ValueError:
            pass
        return None, None

    def learn(self, ip, name, source):
        """Имя из другого источника (SNI)."""
        self._set(ip, name, source)

    def _set(self, ip, name, source):
        name = name.rstrip(".").lower()
        with self.lock:
            old = self.names.get(ip)
            if old and old[1] in ("dns", "sni") and source == "ptr":
                return
            self.names[ip] = (name, source)
        for cb in self.listeners:
            try:
                cb(ip, name, source)
            except Exception:
                pass

    # -- systemd-resolved ------------------------------------------------
    def _monitor(self):
        while True:
            try:
                p = subprocess.Popen(["resolvectl", "monitor", "--json=short"],
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                for line in p.stdout:
                    try:
                        self._parse_monitor(json.loads(line))
                    except (ValueError, TypeError, AttributeError):
                        continue
                p.wait()
            except OSError:
                return
            time.sleep(30)

    def _parse_monitor(self, obj):
        qnames = [q.get("name") for q in obj.get("question", []) if isinstance(q, dict)]
        qname = next((n for n in qnames if n), None)
        if not qname:
            return
        qtype = next((q.get("type") for q in obj.get("question", []) if isinstance(q, dict)), None)
        rcode = obj.get("rcode", obj.get("result"))
        for cb in self.query_listeners:
            try:
                cb(qname, qtype, rcode)
            except Exception as ex:
                print(f"! dns listener: {ex!r}", flush=True)
        for ans in obj.get("answer", []) or []:
            rr = ans.get("rr", ans) if isinstance(ans, dict) else {}
            addr = rr.get("address")
            ip = _ip_from_bytes(addr) if isinstance(addr, list) else (
                addr if isinstance(addr, str) else None)
            if ip:
                self._set(ip, qname, "dns")

    def _cache_loop(self):
        while True:
            try:
                out = subprocess.run(["resolvectl", "show-cache"], capture_output=True,
                                     text=True, timeout=10).stdout
                cname_of = {}   # цель CNAME -> исходное имя
                recs = []
                for line in out.splitlines():
                    m = CACHE_RE.match(line)
                    if not m:
                        continue
                    name, typ, val = m.groups()
                    if typ == "CNAME":
                        cname_of[val.lower()] = name.lower()
                    else:
                        recs.append((name.lower(), val))
                for name, ip in recs:
                    seen = set()
                    while name in cname_of and name not in seen:   # к исходному имени
                        seen.add(name)
                        name = cname_of[name]
                    self._set(ip, name, "dns")
            except (OSError, subprocess.SubprocessError):
                pass
            time.sleep(60)

    # -- PTR ---------------------------------------------------------------
    def _ptr_worker(self):
        while True:
            ip = self.ptr_q.get()
            try:
                name = socket.gethostbyaddr(ip)[0]
            except (OSError, UnicodeError):
                continue
            with self.lock:
                if ip in self.names:
                    continue
            self._set(ip, name, "ptr")
