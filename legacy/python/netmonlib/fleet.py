"""Несколько компьютеров: клиенты отправляют свои данные на сервер netmon, сервер хранит их
отдельно по компьютерам и показывает в своём окне (выбор компьютера в боковом меню).

Сервер (настройка server_on): слушает TLS-порт (8788) на всех интерфейсах. Сертификат
самоподписанный, клиент сверяет его отпечаток с кодом подключения — подменить сервер в той
же сети нельзя. Код подключения = адреса сервера + порт + ключ + отпечаток сертификата.
Ключ нужен только при первом подключении: сервер выдаёт клиенту личный токен.

Клиент (настройка join_code): раз в несколько секунд отправляет новые строки своей базы
(соединения, запуски, тревоги, отправки, чтение секретов, ядро, входы, USB, автозапуск,
трафик, DNS) и снимок состояния (сводка, проверка системы, устройства, профиль). Свою работу
клиент не меняет: тревоги и уведомления у него остаются, окно на клиенте не обязательно.

Сервер у себя заново разбирает тревоги клиента (в том числе «стандартное поведение») и
показывает уведомления «<компьютер>: <тревога>»."""
import base64
import gzip
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import standard
from .store import Store

# таблицы с автоинкрементным id: новые строки отправляются по курсору id
SYNC_ID = ("alerts", "events", "execs", "payloads", "file_access", "kernel_events",
           "auth_events", "usb_events", "persist_changes")
# таблицы, где строки обновляются на месте: отправляются по времени изменения
SYNC_TS = {"flows": "last_seen", "procs": "last_seen", "dnsq": "last_seen",
           "dest_hour": "ts", "traffic": "ts"}
BATCH = 4000                      # строк за одну отправку
MAX_BODY = 48 << 20               # сжатое тело запроса
MAX_RAW = 160 << 20               # после распаковки (защита от «zip-бомбы»)
ONLINE_SEC = 90
HID_RX = re.compile(r"^[a-f0-9]{16,64}$")
SKIP_IFACES = ("lo", "docker", "br-", "veth", "virbr", "lxc", "cni", "flannel", "podman",
               "vmnet", "vboxnet", "zt")


class AuthError(Exception):
    """Сервер не принял ключ или токен (не путать с сетевыми ошибками — те OSError)."""


def _sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def local_addrs():
    """IPv4-адреса этого компьютера, по которым к нему могут подключиться клиенты."""
    out = []
    try:
        data = json.loads(subprocess.run(["ip", "-j", "-4", "addr"], capture_output=True,
                                         text=True, timeout=5).stdout or "[]")
        for it in data:
            name = it.get("ifname") or ""
            if name.startswith(SKIP_IFACES) or "UP" not in (it.get("flags") or []) or \
                    os.path.exists(f"/sys/class/net/{name}/bridge"):   # мосты Docker/VM
                continue
            for a in it.get("addr_info") or []:
                if a.get("family") == "inet" and a.get("local"):
                    out.append(a["local"])
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    # адрес маршрута по умолчанию — первым
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 9))
        main = s.getsockname()[0]
        s.close()
        if main in out:
            out.remove(main)
        out.insert(0, main)
    except OSError:
        pass
    return out[:6]


def encode_code(addrs, port, key, fp):
    raw = json.dumps({"a": addrs, "p": port, "k": key, "f": fp}, separators=(",", ":"))
    return "NM1-" + base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def parse_code(code):
    """Код подключения → {"a": [адреса], "p": порт, "k": ключ, "f": отпечаток} или ValueError."""
    code = (code or "").strip()
    if not code.startswith("NM1-"):
        raise ValueError("код подключения должен начинаться с NM1-")
    body = code[4:]
    try:
        d = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except (ValueError, TypeError) as ex:
        raise ValueError(f"код повреждён: {ex}") from None
    addrs = [str(a) for a in d.get("a") or [] if isinstance(a, str) and len(a) < 256]
    port = int(d.get("p") or 0)
    key, fp = str(d.get("k") or ""), str(d.get("f") or "").lower()
    if not addrs or not 0 < port < 65536 or len(key) < 16 or not re.fullmatch(r"[0-9a-f]{64}", fp):
        raise ValueError("в коде нет адреса, порта, ключа или отпечатка")
    return {"a": addrs, "p": port, "k": key, "f": fp}


def ufw_active():
    if not shutil.which("ufw") or os.geteuid() != 0:
        return None
    try:
        out = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=5).stdout
        return "Status: active" in out or "Состояние: активен" in out
    except (OSError, subprocess.SubprocessError):
        return None


# ===================================================================== сервер
class Host:
    """Один компьютер-клиент на сервере: своя база и последний снимок состояния."""

    def __init__(self, fleet, hid, meta):
        self.fleet, self.hid, self.meta = fleet, hid, meta
        self.dir = fleet.dir / hid
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        self._store = None
        self.snap = {}
        p = self.dir / "snapshot.json"
        if p.exists():
            try:
                self.snap = json.loads(p.read_text())
            except ValueError:
                self.snap = {}
        self.cmds = []
        self.lock = threading.Lock()
        self.cols = {}

    @property
    def store(self):
        if self._store is None:
            self._store = Store(self.dir / "netmon.db")
            self._store.days = self.fleet.e.store.days
        return self._store

    def columns(self, table):
        if table not in self.cols:
            self.cols[table] = [r["name"] for r in self.store.q(f"PRAGMA table_info({table})")]
        return self.cols[table]

    def online(self):
        return time.time() - (self.meta.get("last_seen") or 0) < ONLINE_SEC

    def ingest(self, tables):
        """Записать строки клиента. Возвращает id новых тревог."""
        new_alerts = []
        st = self.store
        with st.lock:
            for table, rows in (tables or {}).items():
                if table not in SYNC_ID and table not in SYNC_TS or not isinstance(rows, list):
                    continue
                cols = self.columns(table)
                for r in rows:
                    if not isinstance(r, dict):
                        continue
                    row = {c: r.get(c) for c in cols if c in r}
                    if not row:
                        continue
                    if table in ("alerts", "execs"):
                        row["std"] = None          # сервер разбирает сам
                    if table == "alerts":
                        row.setdefault("status", "new")
                    vals = [v if isinstance(v, (str, int, float)) or v is None
                            else json.dumps(v, ensure_ascii=False) for v in row.values()]
                    verb = "INSERT OR IGNORE" if table == "alerts" else "INSERT OR REPLACE"
                    cur = st.db.execute(f"{verb} INTO {table}({','.join(row)}) "
                                        f"VALUES({','.join('?' * len(row))})", vals)
                    if table == "alerts" and cur.rowcount == 1:
                        new_alerts.append(row.get("id"))
            st.db.commit()
        if (tables or {}).get("alerts") or (tables or {}).get("execs"):
            standard.backfill(st, 5000)
        return new_alerts

    def apply_status(self, pairs):
        """Клиент сам разобрал тревоги у себя — отражаем это на сервере."""
        st = self.store
        for item in pairs or []:
            try:
                aid, status = int(item[0]), str(item[1])
            except (TypeError, ValueError, IndexError):
                continue
            if status in ("ack", "allowed", "blocked"):
                st.x("UPDATE alerts SET status=? WHERE id=? AND status='new'", (status, aid))

    def save_snap(self, snap):
        if "profile" not in snap and "profile" in self.snap:
            snap["profile"] = self.snap["profile"]
        self.snap = snap
        tmp = self.dir / "snapshot.tmp"
        tmp.write_text(json.dumps(snap, ensure_ascii=False, default=str))
        tmp.replace(self.dir / "snapshot.json")

    def queue(self, cmd):
        with self.lock:
            self.cmds.append(cmd)
            self.cmds = self.cmds[-500:]

    def take_cmds(self):
        with self.lock:
            out, self.cmds = self.cmds, []
        return out

    def counts(self, hide_std):
        f = " AND (std IS NULL OR std = '')" if hide_std else ""
        try:
            sev = {r["severity"]: r["n"] for r in self.store.q(
                f"SELECT severity, COUNT(*) n FROM alerts WHERE status='new'{f} GROUP BY severity")}
        except Exception:
            sev = {}
        return sum(sev.values()), sev.get("critical", 0)


class Fleet:
    def __init__(self, engine):
        self.e = engine
        self.dir = Path(engine.state_path.parent) / "hosts"
        self.srv_dir = Path(engine.state_path.parent) / "server"
        self.hosts = {}
        self.lock = threading.RLock()
        self.srv = None
        self.srv_error = None
        self.fp = None
        self._ufw = (0, None)
        self._meta_saved = 0
        self.uplink = Uplink(engine)
        if self.dir.exists():
            try:
                meta = json.loads((self.dir / "hosts.json").read_text())
            except (OSError, ValueError):
                meta = {}
            for hid, m in meta.items():
                if HID_RX.match(hid):
                    self.hosts[hid] = Host(self, hid, m)

    # -- жизненный цикл -------------------------------------------------------
    def start(self):
        if self.e.settings.get("server_on"):
            self.start_server()
        self.uplink.start()
        threading.Thread(target=self._backfill_all, daemon=True, name="fleet-std").start()

    def stop(self):
        if self.srv:
            self.srv.shutdown()
            self.srv.server_close()
            self.srv = None

    def _backfill_all(self):
        for h in list(self.hosts.values()):
            try:
                standard.backfill(h.store)
            except Exception as ex:
                print(f"! разбор стандартного ({h.meta.get('name')}): {ex!r}", flush=True)

    def prune(self):
        n = 0
        for h in list(self.hosts.values()):
            h.store.days = self.e.store.days
            n += h.store.prune()
        return n

    def save_meta(self, force=False):
        if not force and time.time() - self._meta_saved < 30:
            return
        self._meta_saved = time.time()
        with self.lock:
            self.dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self.dir, 0o700)
            data = {hid: h.meta for hid, h in self.hosts.items()}
            tmp = self.dir / "hosts.tmp"
            tmp.write_text(json.dumps(data, ensure_ascii=False))
            os.chmod(tmp, 0o600)
            tmp.replace(self.dir / "hosts.json")

    # -- сертификат и код -------------------------------------------------------
    def ensure_cert(self):
        self.srv_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.srv_dir, 0o700)
        cert, key = self.srv_dir / "cert.pem", self.srv_dir / "key.pem"
        if not (cert.exists() and key.exists()):
            if not shutil.which("openssl"):
                raise RuntimeError("нужен openssl для сертификата сервера (sudo apt install openssl)")
            r = subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                                "ec_paramgen_curve:P-256", "-nodes", "-days", "3650",
                                "-subj", "/CN=netmon", "-keyout", str(key), "-out", str(cert)],
                               capture_output=True, text=True, timeout=60)
            if r.returncode:
                raise RuntimeError("openssl: " + (r.stderr or "").strip()[-300:])
            os.chmod(key, 0o600)
        der = ssl.PEM_cert_to_DER_cert(cert.read_text())
        self.fp = hashlib.sha256(der).hexdigest()
        return cert, key

    def server_key(self):
        k = self.e.settings.get("server_key")
        if not k:
            k = secrets.token_urlsafe(18)
            self.e.settings["server_key"] = k
            self.e.save_state()
        return k

    def code(self):
        if not self.fp:
            try:
                self.ensure_cert()
            except Exception as ex:
                self.srv_error = str(ex)
                return None
        return encode_code(local_addrs(), int(self.e.settings.get("server_port") or 8788),
                           self.server_key(), self.fp)

    # -- приёмник ---------------------------------------------------------------
    def start_server(self):
        self.stop()
        port = int(self.e.settings.get("server_port") or 8788)
        try:
            cert, key = self.ensure_cert()
            self.server_key()
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(str(cert), str(key))
            srv = ThreadingHTTPServer(("0.0.0.0", port), make_ingest_handler(self))
            srv.daemon_threads = True
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True,
                                         do_handshake_on_connect=False)
            threading.Thread(target=srv.serve_forever, daemon=True, name="fleet-srv").start()
            self.srv = srv
            self.srv_error = None
            print(f"netmon: приём данных с других компьютеров на порту {port} (TLS)", flush=True)
        except Exception as ex:
            self.srv = None
            self.srv_error = str(ex)
            print(f"! сервер netmon: {ex}", flush=True)

    def set_server(self, on=None, port=None, regen=False):
        s = self.e.settings
        if port is not None:
            port = int(port)
            if not 1024 <= port < 65536:
                raise ValueError("порт от 1024 до 65535")
            s["server_port"] = port
        if regen:
            s["server_key"] = secrets.token_urlsafe(18)
        if on is not None:
            s["server_on"] = bool(on)
        self.e.save_state()
        if s.get("server_on"):
            if on is not None or port is not None or not self.srv:
                self.start_server()
        else:
            self.stop()

    def hello(self, data, addr):
        if not secrets.compare_digest(str(data.get("key") or ""), self.server_key()):
            time.sleep(1)
            raise PermissionError("неверный ключ: возьмите новый код подключения на сервере")
        hid = str(data.get("hid") or "")
        if not HID_RX.match(hid):
            raise ValueError("hid")
        token = secrets.token_urlsafe(24)
        with self.lock:
            h = self.hosts.get(hid)
            meta = {**(h.meta if h else {}), "name": str(data.get("name") or "?")[:80],
                    "os": str(data.get("os") or "")[:120], "version": str(data.get("version") or "")[:40],
                    "token_sha": _sha(token), "addr": addr, "added": (h.meta.get("added") if h else None)
                    or time.time(), "last_seen": time.time()}
            if h:
                h.meta = meta
            else:
                self.hosts[hid] = Host(self, hid, meta)
        self.save_meta(force=True)
        print(f"netmon: подключился компьютер {meta['name']} ({addr})", flush=True)
        return {"token": token, "server": socket.gethostname()}

    def auth(self, hid, token):
        h = self.hosts.get(hid or "")
        if not h or not token or not secrets.compare_digest(_sha(token), h.meta.get("token_sha") or ""):
            raise PermissionError("компьютер не зарегистрирован на сервере")
        return h

    def push(self, h, data, addr):
        h.meta["last_seen"] = time.time()
        h.meta["addr"] = addr
        new = h.ingest(data.get("tables"))
        snap = data.get("snapshot")
        if isinstance(snap, dict):
            h.apply_status(snap.pop("statuses", None))
            h.meta["name"] = str(snap.get("name") or h.meta.get("name"))[:80]
            h.meta["control"] = bool(snap.get("control"))
            h.save_snap(snap)
        if new:
            self._notify(h, new)
        self.save_meta()
        return {"ok": True, "commands": h.take_cmds()}

    def _notify(self, h, ids):
        e = self.e
        ph = ",".join("?" * len(ids))
        rows = h.store.q(f"SELECT * FROM alerts WHERE id IN ({ph}) AND status='new'", tuple(ids))
        name = h.meta.get("name") or "?"
        for a in rows[-10:]:
            if a.get("std") and not e.settings.get("show_standard"):
                continue
            level = e.settings.get("notify", "all")
            title = f"{name}: {a['title']}"
            if level == "all" or (level == "critical" and a["severity"] == "critical"):
                e.notify(title, a["detail"] or "", "critical" if a["severity"] == "critical" else "normal",
                         aid=None, severity=a["severity"], detail=a["detail"], exe=a["exe"],
                         frag=f"host={h.hid}&alert-{a['id']}")
            e.remote.maybe_send(a["severity"], title, a["detail"] or "")

    def forget(self, hid):
        with self.lock:
            h = self.hosts.pop(hid, None)
        if not h:
            raise KeyError("нет такого компьютера")
        if h._store:
            h._store.db.close()
        shutil.rmtree(h.dir, ignore_errors=True)
        self.save_meta(force=True)

    def host(self, hid):
        h = self.hosts.get(hid or "")
        if not h:
            raise KeyError("нет такого компьютера (возможно, его удалили)")
        return h

    # -- для окна ---------------------------------------------------------------
    def brief(self):
        """Короткий список для бокового меню (идёт в каждую сводку)."""
        hide = not self.e.settings.get("show_standard")
        out = []
        for hid, h in sorted(self.hosts.items(), key=lambda x: (x[1].meta.get("name") or "")):
            n, crit = h.counts(hide)
            out.append({"hid": hid, "name": h.meta.get("name"), "online": h.online(),
                        "alerts_new": n, "critical": crit})
        return out

    def status(self):
        s = self.e.settings
        now = time.time()
        if now - self._ufw[0] > 60:
            self._ufw = (now, ufw_active())
        hosts = []
        hide = not s.get("show_standard")
        for hid, h in self.hosts.items():
            n, crit = h.counts(hide)
            sm = h.snap.get("summary") or {}
            hosts.append({"hid": hid, "name": h.meta.get("name"), "addr": h.meta.get("addr"),
                          "os": h.meta.get("os") or h.snap.get("os"), "version": h.meta.get("version"),
                          "added": h.meta.get("added"), "last_seen": h.meta.get("last_seen"),
                          "online": h.online(), "alerts_new": n, "critical": crit,
                          "control": h.meta.get("control", False), "mode": sm.get("mode"),
                          "db_size": h.store.size() if h._store or (h.dir / "netmon.db").exists() else 0})
        hosts.sort(key=lambda x: (not x["online"], x["name"] or ""))
        return {"server": {"on": bool(s.get("server_on")), "running": self.srv is not None,
                           "port": int(s.get("server_port") or 8788), "error": self.srv_error,
                           "code": self.code() if s.get("server_on") else None,
                           "addrs": local_addrs(), "fp": self.fp, "ufw": self._ufw[1]},
                "hosts": hosts, "uplink": self.uplink.status()}


def make_ingest_handler(fleet):
    class H(BaseHTTPRequestHandler):
        timeout = 60
        server_version = "netmon"
        sys_version = ""

        def log_message(self, *a):
            pass

        def _send(self, code, obj):
            body = json.dumps(obj, ensure_ascii=False, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._send(200, {"netmon": "server"})

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                return self._send(413, {"error": "слишком большой запрос"})
            raw = self.rfile.read(n)
            try:
                if self.headers.get("Content-Encoding") == "gzip":
                    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                    raw = d.decompress(raw, MAX_RAW)
                    if d.unconsumed_tail:
                        return self._send(413, {"error": "слишком большой запрос"})
                data = json.loads(raw or b"{}")
                addr = self.client_address[0]
                if self.path == "/v1/hello":
                    return self._send(200, fleet.hello(data, addr))
                if self.path == "/v1/push":
                    h = fleet.auth(self.headers.get("X-Netmon-Host"), self.headers.get("X-Netmon-Token"))
                    return self._send(200, fleet.push(h, data, addr))
                self._send(404, {"error": "not found"})
            except PermissionError as ex:
                self._send(401, {"error": str(ex)})
            except (ValueError, KeyError) as ex:
                self._send(400, {"error": str(ex)})
            except Exception as ex:
                print(f"! приём данных: {ex!r}", flush=True)
                self._send(500, {"error": repr(ex)[:300]})
    return H


# ===================================================================== клиент
class Uplink:
    """Отправка своих данных на сервер netmon."""

    def __init__(self, engine):
        self.e = engine
        self.last_ok = None
        self.error = None
        self.backlog = False
        self.sent = 0
        self.addr = None
        self.server_name = None
        self._last_ts_push = 0
        self._last_snap = 0
        self._last_profile = 0
        self.wake = threading.Event()

    def cfg(self):
        code = self.e.settings.get("join_code")
        if not code:
            return None
        try:
            return parse_code(code)
        except ValueError as ex:
            self.error = str(ex)
            return None

    @property
    def st(self):
        return self.e.state.setdefault("uplink", {})

    def start(self):
        threading.Thread(target=self._loop, daemon=True, name="uplink").start()

    def set_code(self, code):
        code = (code or "").strip()
        if code:
            c = parse_code(code)
            if self.st.get("fp") != c["f"]:          # другой сервер — начинаем заново
                self.e.state["uplink"] = {"fp": c["f"]}
        else:
            self.e.state.pop("uplink", None)
        self.e.settings["join_code"] = code
        self.e.save_state()
        self.error = None
        self.last_ok = None
        self.wake.set()

    def status(self):
        c = self.cfg()
        return {"configured": c is not None, "server": self.addr or (c["a"][0] if c else None),
                "server_name": self.server_name, "port": c["p"] if c else None,
                "last_ok": self.last_ok, "error": self.error, "backlog": self.backlog,
                "sent": self.sent, "registered": bool(self.st.get("token")),
                "control": bool(self.e.settings.get("upstream_control"))}

    # -- связь ----------------------------------------------------------------
    def _request(self, c, path, obj, headers=None):
        body = gzip.compress(json.dumps(obj, ensure_ascii=False, default=str).encode(), 5)
        errors = []
        addrs = ([self.addr] if self.addr in c["a"] else []) + [a for a in c["a"] if a != self.addr]
        for addr in addrs:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE        # проверяем сами — по отпечатку из кода
            conn = http.client.HTTPSConnection(addr, c["p"], context=ctx, timeout=30)
            try:
                conn.connect()
                der = conn.sock.getpeercert(binary_form=True)
                if hashlib.sha256(der).hexdigest() != c["f"]:
                    raise ssl.SSLError("сертификат сервера не совпадает с кодом подключения — "
                                       "это не тот сервер (или его переустановили)")
                conn.request("POST", path, body, {"Content-Type": "application/json",
                                                  "Content-Encoding": "gzip", **(headers or {})})
                r = conn.getresponse()
                data = json.loads(r.read() or b"{}")
                self.addr = addr
                if r.status == 401:
                    raise AuthError(data.get("error") or "сервер не принял токен")
                if r.status >= 400:
                    raise RuntimeError(data.get("error") or f"HTTP {r.status}")
                return data
            except (OSError, ssl.SSLError) as ex:
                errors.append(f"{addr}: {ex}")
            finally:
                conn.close()
        raise ConnectionError("; ".join(errors) or "нет адреса сервера")

    def _hello(self, c):
        st = self.st
        if not st.get("hid"):
            st["hid"] = secrets.token_hex(16)
        r = self._request(c, "/v1/hello", {"key": c["k"], "hid": st["hid"],
                                            "name": socket.gethostname(), "os": _osname(),
                                            "version": "netmon"})
        st["token"] = r["token"]
        st["fp"] = c["f"]
        self.server_name = r.get("server")
        self.e.save_state()

    # -- что отправлять ---------------------------------------------------------
    def _collect(self):
        q = self.e.store.q
        cur = self.st.setdefault("cursors", {})
        tables, newcur, budget, full = {}, {}, BATCH, False
        for t in SYNC_ID:
            c = int(cur.get(t) or 0)
            mx = q(f"SELECT MAX(id) m FROM {t}")[0]["m"] or 0
            if mx < c:                       # базу на клиенте пересоздали
                c = 0
            if budget <= 0:
                full = True
                break
            rows = q(f"SELECT * FROM {t} WHERE id > ? ORDER BY id LIMIT ?", (c, budget))
            if rows:
                tables[t] = rows
                newcur[t] = rows[-1]["id"]
                budget -= len(rows)
                if rows[-1]["id"] < mx:
                    full = True
        now = time.time()
        if now - self._last_ts_push > 30 and budget > 0:
            for t, col in SYNC_TS.items():
                c = float(cur.get(t) or 0)
                rows = q(f"SELECT * FROM {t} WHERE {col} >= ? ORDER BY {col} LIMIT ?", (c, budget))
                if rows:
                    tables[t] = rows
                    newcur[t] = rows[-1][col]
                    budget -= len(rows)
                    if len(rows) >= BATCH // 2:
                        full = True
            newcur["_ts"] = now
        return tables, newcur, full

    def _snapshot(self):
        from .web import Api
        e = self.e
        api = Api(e)
        summ = api.summary()
        summ.pop("settings", None)
        summ.pop("fleet", None)
        snap = {"name": socket.gethostname(), "os": _osname(), "ts": time.time(),
                "summary": summ, "sysinfo": api.sysinfo(), "devices": api.devices(),
                "files_status": api.files_status(), "traffic_live": api.traffic_live(),
                "blocks": api.blocks(), "persist_live": api.persist_live(),
                "audit": e.audit.status(), "open": api._open(60)[:300],
                "beacons": api._beacons(), "blocked_exes": sorted(e.blocker.exes),
                "control": bool(e.settings.get("upstream_control")),
                "statuses": [[r["id"], r["status"]] for r in e.store.q(
                    "SELECT id, status FROM alerts WHERE status != 'new' ORDER BY id DESC LIMIT 1000")]}
        if time.time() - self._last_profile > 600:
            snap["profile"] = e.profile
        return snap

    def _cycle(self, c):
        if not self.st.get("token") or self.st.get("fp") != c["f"]:
            self._hello(c)
        tables, newcur, full = self._collect()
        payload = {"tables": tables}
        now = time.time()
        with_snap = now - self._last_snap > 30
        if with_snap:
            payload["snapshot"] = self._snapshot()
        try:
            r = self._request(c, "/v1/push", payload, {"X-Netmon-Host": self.st["hid"],
                                                        "X-Netmon-Token": self.st["token"]})
        except AuthError:
            # сервер забыл компьютер — зарегистрируемся снова и отправим историю заново
            self.st.pop("token", None)
            self.st.pop("cursors", None)
            self._last_ts_push = self._last_snap = self._last_profile = 0
            raise
        cur = self.st.setdefault("cursors", {})
        ts = newcur.pop("_ts", None)
        cur.update(newcur)
        if ts:
            self._last_ts_push = ts
        if with_snap:
            self._last_snap = now
            if "profile" in payload["snapshot"]:
                self._last_profile = now
        self.sent += sum(len(v) for v in tables.values())
        self.last_ok = time.time()
        self.error = None
        self.backlog = full
        self._commands(r.get("commands") or [])
        if tables:
            self.e.save_state()
        return full

    def _commands(self, cmds):
        e = self.e
        for c in cmds[:200]:
            try:
                t = c.get("type")
                if t == "ack":
                    e.store.x("UPDATE alerts SET status='ack' WHERE id=? AND status='new'", (int(c["id"]),))
                elif t == "ack_all":
                    e.ack_all(c.get("kind"), c.get("exe"))
                elif t == "resolve" and e.settings.get("upstream_control"):
                    e.resolve_alert(int(c["id"]), int(c["action"]))
            except Exception as ex:
                print(f"! команда сервера {c!r}: {ex!r}", flush=True)

    def _loop(self):
        delay = 5
        while True:
            c = self.cfg()
            if not c:
                self.wake.wait(5)
                self.wake.clear()
                continue
            try:
                more = self._cycle(c)
                delay = 5
                if more:
                    continue                 # догоняем историю без пауз
            except Exception as ex:
                self.error = f"{time.strftime('%H:%M:%S')}: {ex}"[:400]
                delay = min(120, delay * 2)
            self.wake.wait(delay)
            self.wake.clear()


def _osname():
    try:
        return next((l.split("=", 1)[1].strip('"\n') for l in open("/etc/os-release")
                     if l.startswith("PRETTY_NAME=")), "Linux")
    except OSError:
        return "Linux"
