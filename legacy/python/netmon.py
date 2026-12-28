#!/usr/bin/env python3
"""netmon — сетевой мониторинг программ по профилю; окно — netmon-gpui.

Команды:
  run       — запустить (eBPF/ss + локальный API для окна, 127.0.0.1:8787)
  learn     — то же, что run в режиме обучения
  monitor   — то же, что run в режиме мониторинга
  show      — показать профиль в терминале
  selftest  — проверить eBPF-пробы (нужен sudo)
"""
import argparse
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))

from netmonlib import collect                           # noqa: E402
from netmonlib.engine import Engine, load_profile      # noqa: E402

DEFAULT_PROFILE = BASE / "profile.yaml"
DEFAULT_DATA = BASE / "data"


def cmd_run(a, mode=None):
    os.umask(0o077)       # база с содержимым запросов — только для владельца (root)
    if os.geteuid() != 0:
        print("! Без root: eBPF недоступен, видны только сокеты ваших процессов. "
              "Для полной картины: sudo.", file=sys.stderr)
    url = f"http://127.0.0.1:{a.port}" if not a.no_web else None
    eng = Engine(a.profile, a.data, notify_user=a.notify_user or os.environ.get("SUDO_USER"),
                 use_bpf=not a.no_bpf, ui_url=url, cooldown=a.cooldown,
                 capture_payload=not a.no_payload)
    if a.notify:
        eng.set_settings(notify=a.notify)
    hours = getattr(a, "hours", None)
    if mode:
        eng.set_mode(mode, hours)
    if eng.mode() == "monitor" and not eng.profile:
        print("Профиль пуст — начинаю с обучения.")
        eng.set_mode("learn", hours)
    eng.start()
    if url:
        from netmonlib.web import serve
        serve(eng, a.port)
    print(f"netmon: режим {'обучение' if eng.mode() == 'learn' else 'мониторинг'}, "
          f"источник {eng.source}, программ в профиле {len(eng.profile)}"
          + (f", API {url}" if url else ""), flush=True)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    end = time.time() + a.duration if getattr(a, "duration", 0) else None
    while not stop.wait(1):
        if end and time.time() > end:
            break
    eng.stop()
    print(f"\nОстановлено. Программ в профиле: {len(eng.profile)}")


def _local_api(path, body=None):
    """Запрос к работающей службе (как окно): токен из /run/netmon/token."""
    import json
    import urllib.request
    tok = None
    for f in (os.environ.get("NETMON_TOKEN_FILE"), "/run/netmon/token", str(DEFAULT_DATA / "token")):
        if f and os.path.exists(f):
            try:
                tok = open(f).read().strip()
                break
            except OSError:
                continue
    if not tok:
        sys.exit("! Нет токена службы (/run/netmon/token): служба не запущена или нужен sudo.")
    req = urllib.request.Request(os.environ.get("NETMON_URL", "http://127.0.0.1:8787") + path,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"X-Netmon-Token": tok, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as ex:
        sys.exit(f"! {json.loads(ex.read() or b'{}').get('error') or ex}")
    except OSError as ex:
        sys.exit(f"! Служба netmon не отвечает: {ex}")


def cmd_join(a):
    """Клиент: отправлять данные на сервер netmon (код берётся в окне сервера)."""
    code = "" if a.code in ("off", "stop", "-") else a.code
    st = _local_api("/api/join", {"code": code})["uplink"]
    if not code:
        print("Отправка на сервер выключена.")
        return
    print(f"Сервер: {st.get('server')}:{st.get('port')}. Проверяю связь…")
    for _ in range(15):
        time.sleep(1)
        st = _local_api("/api/hosts")["uplink"]
        if st.get("last_ok"):
            print("✓ Подключено: данные этого компьютера уходят на сервер"
                  + (f" ({st['server_name']})" if st.get("server_name") else "") + ".")
            return
        if st.get("error"):
            break
    print(f"! Пока не получилось: {st.get('error') or 'нет ответа'}\n"
          "  Проверьте, что на сервере включён приём, а порт открыт в его файрволе "
          "(sudo ufw allow 8788/tcp). Попытки продолжатся сами.")


def cmd_server(a):
    """Сервер: принимать данные с других компьютеров."""
    body = {}
    if a.action in ("on", "off"):
        body["on"] = a.action == "on"
    if a.port:
        body["port"] = a.port
    if a.action == "newcode":
        body["regen"] = True
    st = _local_api("/api/server", body) if body else _local_api("/api/hosts")
    srv = st["server"]
    if not srv["on"]:
        print("Приём данных с других компьютеров выключен. Включить: netmon.py server on")
        return
    if srv.get("error"):
        print(f"! Ошибка: {srv['error']}")
    print(f"Принимаю данные на порту {srv['port']} (адреса: {', '.join(srv['addrs']) or '?'}).")
    if srv.get("ufw"):
        print(f"Файрвол ufw включён — откройте порт: sudo ufw allow {srv['port']}/tcp")
    print(f"\nКод подключения (на клиенте: sudo /opt/netmon/netmon.py join КОД):\n{srv.get('code')}\n")
    for h in st["hosts"]:
        print(f"  {'●' if h['online'] else '○'} {h['name']} ({h.get('addr')}) — новых тревог: {h['alerts_new']}")


def cmd_show(a):
    prof = load_profile(a.profile)
    for exe, p in sorted(prof.items()):
        hosts = p.get("hosts")
        hosts = hosts if hosts == "any" else f"{len(hosts or [])} шт."
        print(f"{exe}\n  listen: {', '.join(p.get('listen', [])) or '-'}\n"
              f"  ports:  {', '.join(p.get('remote_ports', [])) or '-'}\n"
              f"  hosts:  {hosts}   max_conns: {p.get('max_conns')}   "
              f"max_per_min: {p.get('max_per_min')}")


def _tls_server(port_holder, ready, stop, tmp):
    """Локальный TLS-сервер с самоподписанным сертификатом для проверки проб."""
    import ssl
    key, crt = os.path.join(tmp, "k.pem"), os.path.join(tmp, "c.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                    "-out", crt, "-days", "1", "-subj", "/CN=localhost"],
                   capture_output=True, check=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    srv.settimeout(0.5)
    port_holder.append(srv.getsockname()[1])
    ready.set()
    while not stop.is_set():
        try:
            c, _ = srv.accept()
        except socket.timeout:
            continue
        try:
            with ctx.wrap_socket(c, server_side=True) as t:
                t.settimeout(3)
                t.recv(4096)
                t.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except (OSError, ssl.SSLError):
            pass
    srv.close()


def cmd_selftest(a):
    """Запускает пробы, сам делает тестовые соединения и проверяет, что их видно."""
    import shutil
    import ssl
    import tempfile
    if os.geteuid() != 0:
        sys.exit("Нужен root: sudo ./netmon.py selftest")
    seen = []
    ptext, tls_libs = collect.payload_probes()
    groups = {
        "ask": collect.BpfSource(seen.append, 'BEGIN { ' + collect.ASK_INIT +
                                 ' printf("READY\\n"); }\n' + collect.ask_text(), "ask"),
        "base": collect.BpfSource(seen.append, collect.base_text(), "base"),
        "payload": collect.BpfSource(seen.append, 'BEGIN { printf("READY\\n"); }\n' + ptext,
                                     "payload"),
    }
    print(f"Компилирую и загружаю 3 группы проб (до 90 с), TLS-библиотеки: {tls_libs or 'нет'}...")
    for g in groups.values():
        g.start()
    failed = {}
    for name, g in groups.items():
        g.ready.wait(90)
        if g.error or not g.ready.is_set():
            failed[name] = g.error or "таймаут"
            print(f"  FAIL группа «{name}»: {failed[name]}")
    if "base" in failed:
        sys.exit("Основные пробы не загрузились — дальше проверять нечего.")
    src = groups["payload"]
    src.tls_libs = tls_libs if "payload" not in failed else []
    me = os.getpid()
    from netmonlib import sni as sni_mod
    sni_seen = []
    sw = sni_mod.SniWatch(lambda *x: sni_seen.append(x))
    sw.start()
    time.sleep(0.5)
    # TCP: listen + connect + accept + нешифрованные данные
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]
    c = socket.create_connection(("127.0.0.1", port))
    conn, _ = srv.accept()
    c.sendall(b"GET /netmon-selftest-plain HTTP/1.0\r\nHost: selftest\r\n\r\n" + b"x" * 300)
    c_lport = c.getsockname()[1]
    time.sleep(0.2)
    c.close()                               # закрытие → строка Z
    # DNS-запрос с именем программы (через systemd-resolved, 127.0.0.53)
    dq = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dq.settimeout(2)
    qname = b"".join(bytes([len(x)]) + x for x in (b"netmon-selftest", b"invalid")) + b"\0"
    try:
        dq.sendto(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x01\x00\x01",
                  ("127.0.0.53", 53))
    except OSError:
        pass
    dq.close()
    # не локальный адрес (TEST-NET, в интернет не уходит дальше роутера): трафик по адресу
    # и QUIC Initial для SNI
    ext_ok = True
    try:
        ue = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ue.sendto(b"x" * 100, ("192.0.2.1", 9))
        qi = sni_mod.build_test_initial("netmon-selftest.example")
        if qi:
            ue.sendto(qi, ("192.0.2.1", 443))
        ue.close()
    except OSError:
        ext_ok = False
    # UDP v4 и v6
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.sendto(b"x", ("127.0.0.1", 9))
    try:
        u6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        u6.sendto(b"x", ("::1", 9))
    except OSError:
        pass
    subprocess.run(["true"])
    # TLS: OpenSSL (Python ssl) и GnuTLS (git)
    tls_port, tls_ok = [], threading.Event()
    stop = threading.Event()
    tmp = tempfile.mkdtemp(prefix="netmon-selftest-")
    gnutls_tried = False
    try:
        threading.Thread(target=_tls_server, args=(tls_port, tls_ok, stop, tmp), daemon=True).start()
        if tls_ok.wait(15):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection(("127.0.0.1", tls_port[0])) as raw:
                with ctx.wrap_socket(raw) as t:
                    t.sendall(b"POST /netmon-selftest-tls HTTP/1.1\r\nHost: selftest\r\n"
                              b"Authorization: Bearer secret123\r\nContent-Length: 300\r\n\r\n"
                              + b"y" * 300)
                    try:
                        t.recv(100)
                    except OSError:
                        pass
            if shutil.which("git"):
                gnutls_tried = True
                subprocess.run(["git", "ls-remote", f"https://127.0.0.1:{tls_port[0]}/netmon-selftest-gnutls"],
                               env=dict(os.environ, GIT_SSL_NO_VERIFY="1", GIT_TERMINAL_PROMPT="0"),
                               capture_output=True, timeout=15)
            if "node" in tls_libs and shutil.which("node"):
                subprocess.run(["node", "-e", "const t=require('tls');const s=t.connect({host:"
                                f"'127.0.0.1',port:{tls_port[0]},rejectUnauthorized:false}},()=>"
                                "{s.write('GET /netmon-selftest-node HTTP/1.1\\r\\n\\r\\n');"
                                "setTimeout(()=>process.exit(0),500)});s.on('error',()=>"
                                "process.exit(0))"], capture_output=True, timeout=15)
            if "go" in tls_libs and "/usr/bin/docker" in collect.go_binaries():
                # без --tlscacert docker не подключается вовсе (ищет ca.pem в DOCKER_CONFIG)
                subprocess.run(["docker", "--tls", "--tlscacert", os.path.join(tmp, "c.pem"),
                                "-H", f"tcp://127.0.0.1:{tls_port[0]}", "version"],
                               capture_output=True, timeout=15,
                               env=dict(os.environ, DOCKER_CONFIG=tmp))
    except (OSError, subprocess.SubprocessError) as ex:
        print(f"  (TLS-проверка не удалась: {ex})")
    # ядро: ptrace (seize дочернего sleep) и получение root через setuid-sudo
    child = subprocess.Popen(["sleep", "5"])
    try:
        import ctypes
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
        if libc.ptrace(0x4206, child.pid, None, None) == 0:
            libc.ptrace(17, child.pid, None, None)
    except OSError:
        pass
    root_tried = bool(shutil.which("setpriv") and shutil.which("sudo"))
    if root_tried:
        subprocess.run(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
                        "sudo", "-n", "true"], capture_output=True, timeout=10)
    child.kill()
    ask_res = _ask_test(groups["ask"], seen) if "ask" not in failed else None
    time.sleep(11)          # объём трафика печатается раз в 10 с
    stop.set()
    for g in groups.values():
        g.stop()
    shutil.rmtree(tmp, ignore_errors=True)
    for s_ in (conn, srv, u):
        s_.close()

    def has(pred):
        return any(pred(e) for e in seen)

    def chunk_has(lib, marker, **kw):
        return has(lambda e: e["kind"] == "pchunk" and e["lib"] == lib and marker in e["data"]
                   and all(e.get(k) == v for k, v in kw.items()))
    checks = [
        ("listen()      (tracepoint sock:inet_sock_set_state)",
         has(lambda e: e["kind"] == "listen" and e["pid"] == me and e["lport"] == port)),
        ("connect()     (tracepoint sock:inet_sock_set_state)",
         has(lambda e: e["kind"] == "out" and e["proto"] == "tcp" and e["pid"] == me
             and e["rport"] == port)),
        ("accept()      (kretprobe inet_csk_accept)",
         has(lambda e: e["kind"] == "in" and e["pid"] == me and e["lport"] == port)),
        ("UDP IPv4      (kprobe udp_sendmsg)",
         has(lambda e: e["kind"] == "out" and e["proto"] == "udp" and e["pid"] == me
             and e["addr"] == "127.0.0.1" and e["rport"] == 9)),
        ("UDP IPv6      (kprobe udpv6_sendmsg)",
         has(lambda e: e["kind"] == "out" and e["proto"] == "udp" and e["pid"] == me
             and e["addr"] == "::1")),
        ("exec          (tracepoint sched:sched_process_exec)",
         has(lambda e: e["kind"] == "exec" and e["addr"].endswith("true"))),
        ("TCP данные    (kprobe tcp_sendmsg, кусок 1)",
         chunk_has("tcp", b"netmon-selftest-plain", pid=me, rport=port)),
        ("TCP данные    (кусок 2+, смещение 128)",
         has(lambda e: e["kind"] == "pchunk" and e["lib"] == "tcp" and e["pid"] == me
             and e["idx"] >= 1 and b"xxxx" in e["data"])),
    ]
    checks += [
        ("DNS по программам (kprobe udp_sendmsg → порт 53)",
         has(lambda e: e["kind"] == "dnsq" and e["pid"] == me
             and e["qname"] == "netmon-selftest.invalid")),
        ("закрытие TCP  (длительность соединений)",
         has(lambda e: e["kind"] == "close" and e["lport"] == c_lport)),
    ]
    if ext_ok:
        checks += [
            ("трафик по адресам (@tx[pid, адрес, порт])",
             has(lambda e: e["kind"] == "traffic" and e["pid"] == me and e["dir"] == "tx"
                 and e.get("addr") == "192.0.2.1" and e.get("rport") == 9)),
            ("SNI / QUIC   (имя сайта из ClientHello, пакетный сокет)"
             + ("" if sw.active else f": {sw.error}"),
             any(x[4] == "netmon-selftest.example" for x in sni_seen)),
        ]
    else:
        print("  ----  трафик по адресам и SNI: нет маршрута в сеть, пропущено")
    if "extra" not in failed:
        checks += [
            ("ptrace       (tracepoint sys_enter_ptrace)",
             has(lambda e: e["kind"] == "ptrace" and e["pid"] == me and e["target"] == child.pid)),
        ]
        if root_tried:
            checks.append(("root         (kprobe commit_creds: setuid sudo от nobody)",
                           has(lambda e: e["kind"] == "root" and e["uid"] == 65534)))
    if "ssl" in src.tls_libs:
        checks += [
            ("TLS OpenSSL   (uprobe SSL_write/SSL_write_ex)",
             chunk_has("ssl", b"netmon-selftest-tls", pid=me)),
            ("TLS OpenSSL   (кусок 2+)",
             has(lambda e: e["kind"] == "pchunk" and e["lib"] == "ssl" and e["pid"] == me
                 and e["idx"] >= 1 and b"yyyy" in e["data"])),
            ("TLS → адрес   (kprobe tcp_sendmsg внутри SSL_write)",
             has(lambda e: e["kind"] == "plink" and tls_port and e["rport"] == tls_port[0])),
        ]
    if "node" in src.tls_libs:
        checks.append(("TLS Node.js   (uprobe SSL_write в /usr/bin/node)",
                       chunk_has("node", b"netmon-selftest-node")))
    if "go" in src.tls_libs:
        gos = collect.go_binaries()
        if "/usr/bin/docker" in gos:
            checks.append((f"TLS Go        (uprobe crypto/tls, {len(gos)} программ; через docker)",
                           has(lambda e: e["kind"] == "pchunk" and e["lib"] == "go"
                               and b"/_ping" in e["data"])))
        else:
            print(f"  ----  TLS Go: пробы на {len(gos)} программ, проверить нечем")
    gnutls = None
    if "gnutls" in src.tls_libs and gnutls_tried:
        gnutls = chunk_has("gnutls", b"netmon-selftest-gnutls")
    # fanotify: кто открыл файл
    fan = _fanotify_test()
    checks.append(("fanotify     (кто читает секреты)", fan))
    # nftables + cgroup для блокировки
    nft_ok, nft_err = False, "nft не установлен"
    if shutil.which("nft"):
        cg = "/sys/fs/cgroup/netmon.blocked"
        try:
            os.makedirs(cg, exist_ok=True)
        except OSError as ex:
            nft_err = f"cgroup: {ex}"
        r = subprocess.run(["nft", "-c", "-f", "-"], capture_output=True, text=True, input=(
            'table inet netmon_selftest {\n'
            '  set b4 { type ipv4_addr; flags interval; elements = { 203.0.113.0/24 } }\n'
            '  chain o {\n    type filter hook output priority -5; policy accept;\n'
            '    ip daddr @b4 counter reject\n'
            '    socket cgroupv2 level 1 "netmon.blocked" counter drop\n  }\n}\n'))
        nft_ok = r.returncode == 0
        nft_err = (r.stderr or "").strip().splitlines()[0] if r.stderr.strip() else nft_err
    checks.append(("nftables     (блокировка адресов и программ, проверка синтаксиса)"
                   + ("" if nft_ok else f": {nft_err}"), nft_ok))
    ok = not failed
    for name, res in checks:
        print(f"  {'OK  ' if res else 'FAIL'} {name}")
        ok &= res
    if ask_res is not None:
        for name, res in ask_res:
            print(f"  {'OK  ' if res else 'FAIL'} {name}")
            ok &= res
    elif "ask" in failed:
        print("  (без блокировки в ядре служба работает как раньше: «спрашивать» через cgroup)")
    if gnutls is not None:
        print(f"  {'OK  ' if gnutls else 'WARN'} TLS GnuTLS    (uprobe gnutls_record_send, через git)")
    print(f"Всего событий за тест: {len(seen)}")
    sys.exit(0 if ok else 1)


def _ask_test(src, seen):
    """Блокировка в ядре: копия bash, принадлежащая nobody, пытается connect() — EPERM и D;
    после разрешения ключа — проходит."""
    import shutil
    import tempfile
    from netmonlib.askk import AskKernel
    out = []
    tmp = tempfile.mkdtemp(prefix="netmon-asktest-")
    try:
        os.chmod(tmp, 0o755)
        b = os.path.join(tmp, "bash")
        shutil.copy("/bin/bash", b)
        os.chown(b, 65534, 65534)

        class _E:
            settings = {"ask_new": "unpackaged"}
            source = "bpftrace"
            profile = {}
            state = {}
            bpf = src
        ak = AskKernel(_E())
        if not ak.find_maps(pid=src.proc.pid) or not ak._update("ask_on", 0, 1):
            return [("блокировка в ядре: карты bpftrace" + f" ({ak.error})", False)]

        def attempt():
            r = subprocess.run([b, "-c", "exec 3<>/dev/tcp/192.0.2.1/9"], capture_output=True,
                               text=True, timeout=10)
            return r.stderr
        err1 = attempt()
        time.sleep(0.5)
        d = [e for e in seen if e["kind"] == "deny" and e["comm"] == "bash"]
        out.append(("блокировка в ядре (connect новой программы → EPERM до первого пакета)",
                    "not permitted" in err1 and bool(d)))
        if d:
            ak._update("ask_ok", d[-1]["key"], 1)
            exp = __import__("netmonlib.askk", fromlist=["key_of"]).key_of(b)
            out.append(("  ключ файла: ядро и netmon считают одинаково", exp == d[-1]["key"]))
            err2 = subprocess.run(["timeout", "2", b, "-c", "exec 3<>/dev/tcp/192.0.2.1/9"],
                                  capture_output=True, text=True).stderr
            out.append(("блокировка в ядре: разрешённая программа проходит", "not permitted" not in err2))
        ak._update("ask_on", 0, 0)
    except Exception as ex:
        out.append((f"блокировка в ядре: {ex!r}", False))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return out


def _fanotify_test():
    import ctypes
    import struct
    import tempfile
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int,
                                       ctypes.c_char_p]
        fd = libc.fanotify_init(0x1, 0o100000 | 0o2000000)
        if fd < 0:
            return False
        tmp = tempfile.NamedTemporaryFile(prefix="netmon-fan-", delete=False)
        tmp.close()
        if libc.fanotify_mark(fd, 1, 0x20, -100, tmp.name.encode()) != 0:
            return False
        child = subprocess.Popen(["cat", tmp.name], stdout=subprocess.DEVNULL)
        child.wait()
        os.set_blocking(fd, False)
        time.sleep(0.2)
        try:
            buf = os.read(fd, 4096)
        except BlockingIOError:
            buf = b""
        pids = []
        off = 0
        while off + 24 <= len(buf):
            ln, _, _, _, _, efd, pid = struct.unpack_from("<IBBHQii", buf, off)
            pids.append(pid)
            if efd >= 0:
                os.close(efd)
            off += ln or 24
        os.close(fd)
        os.unlink(tmp.name)
        return child.pid in pids
    except OSError:
        return False


def main():
    sys.stdout.reconfigure(line_buffering=True)
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", type=Path, default=DEFAULT_PROFILE)
    ap.add_argument("--data", type=Path, default=DEFAULT_DATA, help="база и состояние")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--port", type=int, default=8787, help="порт локального API")
        p.add_argument("--no-web", action="store_true")
        p.add_argument("--no-bpf", action="store_true", help="только опрос ss")
        p.add_argument("--no-payload", action="store_true",
                       help="не перехватывать содержимое отправок")
        p.add_argument("--notify", choices=["all", "critical", "off"],
                       help="уведомления на рабочий стол (запоминается)")
        p.add_argument("--notify-user", help="кому показывать уведомления (при запуске от root)")
        p.add_argument("--cooldown", type=float, default=600)
        p.add_argument("--duration", type=float, default=0, help="остановиться через N секунд")

    common(sub.add_parser("run"))
    lp = sub.add_parser("learn")
    common(lp)
    lp.add_argument("--hours", type=float, help="через сколько часов перейти в мониторинг")
    common(sub.add_parser("monitor"))
    sub.add_parser("show")
    sub.add_parser("selftest")
    jp = sub.add_parser("join", help="отправлять данные на сервер netmon: join КОД | join off")
    jp.add_argument("code")
    sp = sub.add_parser("server", help="принимать данные с других компьютеров: on | off | code | newcode")
    sp.add_argument("action", nargs="?", default="code", choices=["on", "off", "code", "newcode"])
    sp.add_argument("--port", type=int)
    a = ap.parse_args()
    if a.cmd == "run":
        cmd_run(a)
    elif a.cmd == "learn":
        cmd_run(a, "learn")
    elif a.cmd == "monitor":
        cmd_run(a, "monitor")
    elif a.cmd == "show":
        cmd_show(a)
    elif a.cmd == "join":
        cmd_join(a)
    elif a.cmd == "server":
        cmd_server(a)
    else:
        cmd_selftest(a)


if __name__ == "__main__":
    main()
