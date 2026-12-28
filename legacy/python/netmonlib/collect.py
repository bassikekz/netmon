"""Сбор данных: eBPF (bpftrace), снимки `ss`, сведения о процессах."""
import hashlib
import ipaddress
import os
import pwd
import re
import shlex
import socket
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

PROBES = Path(__file__).with_name("probes.bt")
EXTRA = Path(__file__).with_name("extra.bt")
UNKNOWN = "<unknown>"
PROC_RE = re.compile(r'\("([^"]*)",pid=(\d+),fd=\d+\)')
VERSION_RE = re.compile(r"^v?\d+(\.\d+)*$")
LISTEN_STATES = {"LISTEN", "UNCONN"}

try:
    EPH_LO, EPH_HI = map(int, Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split())
except OSError:
    EPH_LO, EPH_HI = 32768, 60999


# ---------------------------------------------------------------- адреса

def clean_host(h):
    h = h.strip("[]").split("%", 1)[0]
    if h.startswith("::ffff:") and "." in h:
        h = h[7:]
    return h


def split_addr(s):
    host, _, port = s.rpartition(":")
    return clean_host(host), (int(port) if port.isdigit() else None)


def is_loopback(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def is_unspecified(host):
    return host in ("*", "0.0.0.0", "::", "")


def listen_spec(proto, port, host):
    """Ключ слушающего порта для профиля: tcp/22/any, tcp/eph/local, udp/eph/any."""
    scope = "local" if is_loopback(host) else "any"
    # случайные порты (Docker, IDE, отладчики, UDP-клиенты) — одним правилом
    eph = port and EPH_LO <= port <= EPH_HI
    return f"{proto}/{'eph' if eph else port}/{scope}"


SCRIPT_HOSTS = re.compile(r"^(python[0-9.]*|node|nodejs|ruby[0-9.]*|perl[0-9.]*|php[0-9.]*|"
                          r"bash|sh|dash|zsh|java)$")


def script_of(args, cwd):
    """Какой скрипт выполняет интерпретатор: python3 /x/scan.py -> /x/scan.py."""
    i = 1
    while i < len(args):
        a = args[i]
        if a in ("-m", "-jar") and i + 1 < len(args):
            nxt = args[i + 1]
            if a == "-jar" and not nxt.startswith("/"):
                nxt = os.path.normpath(os.path.join(cwd or "", nxt))
            return f"{a} {norm_exe(nxt)}"
        if a in ("-c", "-e"):
            return a
        if a in ("-W", "-X", "-cp", "-classpath", "--require", "-r"):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        path = a if a.startswith("/") else os.path.normpath(os.path.join(cwd or "", a))
        return norm_exe(path)
    return None


# ---------------------------------------------------------------- исполняемые файлы

def norm_exe(path):
    """Версии в пути -> *, чтобы обновление не делало программу «новой»."""
    return "/".join("*" if VERSION_RE.match(c) else c for c in path.split("/"))


_hash_cache = {}


def exe_hash(path):
    try:
        st = os.stat(path)
    except OSError:
        return None
    key = (path, st.st_mtime_ns, st.st_size)
    if key not in _hash_cache:
        h = hashlib.sha256()
        try:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            _hash_cache[key] = h.hexdigest()
        except OSError:
            _hash_cache[key] = None
    return _hash_cache[key]


def _read(path, default=""):
    try:
        with open(path, "rb") as f:
            return f.read().decode(errors="replace")
    except OSError:
        return default


def user_name(uid):
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError, TypeError):
        return str(uid) if uid is not None else "?"


class Procs:
    """Сведения о процессах по pid: путь, командная строка, родитель, пользователь.
    Пути процессов, уже завершившихся, берутся из событий exec (bpftrace)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.execs = {}   # pid -> (filename, comm, ppid, uid, ts)
        self.cache = {}   # pid -> (info, ts)

    def note_exec(self, pid, filename, comm, ppid, uid):
        with self.lock:
            self.execs[pid] = (filename, comm, ppid, uid, time.time())
            self.cache.pop(pid, None)
            if len(self.execs) > 20000:
                for k in sorted(self.execs, key=lambda k: self.execs[k][4])[:5000]:
                    del self.execs[k]
        # командную строку читаем сразу, пока процесс жив
        self.info(pid, comm=comm, ppid=ppid, uid=uid)

    def info(self, pid, comm=None, ppid=None, uid=None):
        now = time.time()
        with self.lock:
            c = self.cache.get(pid)
            if c and now - c[1] < 30:
                return c[0]
        real = None
        try:
            real = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            pass
        deleted = bool(real and real.endswith(" (deleted)"))
        if real:
            real = real.removesuffix(" (deleted)")
        raw = _read(f"/proc/{pid}/cmdline")
        args = [a for a in raw.split("\0") if a]
        cmdline = " ".join(args)
        status = _read(f"/proc/{pid}/status")
        stat = _read(f"/proc/{pid}/stat")
        try:
            tty = int(stat[stat.rindex(")") + 2:].split()[4]) != 0
        except (ValueError, IndexError):
            tty = False
        m = re.search(r"^PPid:\s*(\d+)", status, re.M)
        if m:
            ppid = int(m.group(1))
        m = re.search(r"^Uid:\s*(\d+)", status, re.M)
        if m:
            uid = int(m.group(1))
        comm = _read(f"/proc/{pid}/comm").strip() or comm
        ex = self.execs.get(pid)
        if not real and ex:
            real = os.path.realpath(ex[0]) if ex[0].startswith("/") else ex[0]
            comm = comm or ex[1]
            ppid = ppid if ppid is not None else ex[2]
            uid = uid if uid is not None else ex[3]
        parent = _read(f"/proc/{ppid}/comm").strip() if ppid else ""
        if not parent and ppid in self.execs:
            parent = self.execs[ppid][1]
        exe = norm_exe(real) if real and real.startswith("/") else (
            f"<{comm}>" if comm else UNKNOWN)
        script = None
        if real and SCRIPT_HOSTS.match(os.path.basename(real)) and args:
            try:
                cwd = os.readlink(f"/proc/{pid}/cwd")
            except OSError:
                cwd = None
            script = script_of(args, cwd)
            if script:
                exe = f"{exe} {script}"
        info = {"pid": pid, "exe": exe, "real": real if real and real.startswith("/") else None,
                "deleted": deleted, "comm": comm or "?", "cmdline": cmdline[:1000],
                "ppid": ppid, "parent": parent, "user": user_name(uid), "tty": tty,
                "script": script}
        with self.lock:
            self.cache[pid] = (info, now)
            if len(self.cache) > 5000:
                for k in [k for k, v in self.cache.items() if now - v[1] > 30]:
                    del self.cache[k]
        return info


# ---------------------------------------------------------------- ss

def ss_sockets():
    """Сокеты через `ss -tunap`: список dict."""
    out = subprocess.run(["ss", "-tunapH"], capture_output=True, text=True).stdout
    res = []
    for line in out.splitlines():
        parts = line.split(None, 6)
        if len(parts) < 6:
            continue
        proto, state, _, _, local, peer = parts[:6]
        if state == "TIME-WAIT":
            continue
        lhost, lport = split_addr(local)
        phost, pport = split_addr(peer)
        pids = [int(p) for _, p in PROC_RE.findall(parts[6])] if len(parts) > 6 else []
        listening = state in LISTEN_STATES and pport is None
        res.append({"proto": proto, "state": state, "lhost": lhost, "lport": lport,
                    "phost": phost, "pport": pport, "pids": pids, "listening": listening})
    return res


# ---------------------------------------------------------------- bpftrace

LIBSSL = "/usr/lib/x86_64-linux-gnu/libssl.so.3"
LIBGNUTLS = "/usr/lib/x86_64-linux-gnu/libgnutls.so.30"
CHUNK = 128            # байт за одну пробу: стек eBPF — 512 байт
TLS_CHUNKS = 4         # до 512 байт открытого текста на одну отправку через TLS
TCP_CHUNKS = 3         # до 384 байт на одну отправку по обычному TCP
WRITES_PER_CONN = 3    # сколько первых отправок на соединение захватывать (TCP — 2)
ENCRYPTED_PORTS = (443, 853, 993, 995, 465, 5223, 8443)


def elf_symbols(path, names, dynamic=False):
    """Какие из имён есть в таблице символов ELF (.symtab или .dynsym). Без внешних утилит."""
    try:
        with open(path, "rb") as f:
            hdr = f.read(64)
            if hdr[:4] != b"\x7fELF" or hdr[4] != 2:
                return set()
            shoff, = struct.unpack_from("<Q", hdr, 0x28)
            shentsize, shnum, shstrndx = struct.unpack_from("<HHH", hdr, 0x3a)
            f.seek(shoff)
            raw = f.read(shentsize * shnum)
            secs = [struct.unpack_from("<IIQQQQIIQQ", raw, i * shentsize) for i in range(shnum)]
            want = 11 if dynamic else 2               # SHT_DYNSYM / SHT_SYMTAB
            for sh in secs:
                if sh[1] == want:
                    strtab = secs[sh[6]]
                    if strtab[5] > 64 << 20:
                        return set()
                    f.seek(strtab[4])
                    data = f.read(strtab[5])
                    return {n for n in names if b"\0" + n.encode() + b"\0" in data}
    except (OSError, struct.error, IndexError):
        pass
    return set()


def elf_has_section(path, name):
    try:
        with open(path, "rb") as f:
            hdr = f.read(64)
            if hdr[:4] != b"\x7fELF" or hdr[4] != 2:
                return False
            shoff, = struct.unpack_from("<Q", hdr, 0x28)
            shentsize, shnum, shstrndx = struct.unpack_from("<HHH", hdr, 0x3a)
            f.seek(shoff)
            raw = f.read(shentsize * shnum)
            sh = struct.unpack_from("<IIQQQQIIQQ", raw, shstrndx * shentsize)
            f.seek(sh[4])
            return b"\0" + name.encode() + b"\0" in f.read(min(sh[5], 65536))
    except (OSError, struct.error):
        return False


GO_SYM = "crypto/tls.(*Conn).Write"
GO_DIRS = ["/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/usr/sbin", "/opt"]
GO_MAX = 25


def go_binaries():
    """Go-программы с таблицей символов (не stripped): у них можно читать данные до TLS.
    Ищем в ~/go/bin, ~/.local/bin, /usr/local/bin, /usr/bin, /opt (2 уровня)."""
    dirs = []
    for home in Path("/home").glob("*"):
        dirs += [home / "go" / "bin", home / ".local" / "bin", home / "bin"]
    dirs += [Path("/root/go/bin")] + [Path(d) for d in GO_DIRS]
    seen, found = set(), []
    for d in dirs:
        try:
            if d == Path("/opt"):
                files = [p for p in d.glob("*/*") if p.is_file()] + \
                        [p for p in d.glob("*/bin/*") if p.is_file()]
            else:
                files = [p for p in d.iterdir() if p.is_file()]
        except OSError:
            continue
        for p in files:
            try:
                real = os.path.realpath(p)
                st = os.stat(real)
            except OSError:
                continue
            if real in seen or not st.st_mode & 0o111 or st.st_size < 1 << 20:
                continue
            seen.add(real)
            if elf_has_section(real, ".go.buildinfo") and elf_symbols(real, [GO_SYM]):
                found.append(real)
                if len(found) >= GO_MAX:
                    return found
    return found


def tls_targets():
    """Куда ставить uprobe: OpenSSL, GnuTLS, Node.js (OpenSSL внутри), Go crypto/tls.
    args — выражения bpftrace для (сессия, буфер, длина)."""
    c_args = ("arg0", "arg1", "arg2")
    out = []
    if os.path.exists(LIBSSL):
        out.append({"tag": "ssl", "paths": [LIBSSL], "fns": ["SSL_write", "SSL_write_ex"],
                    "args": c_args, "uret": True})
    if os.path.exists(LIBGNUTLS):
        out.append({"tag": "gnutls", "paths": [LIBGNUTLS], "fns": ["gnutls_record_send"],
                    "args": c_args, "uret": True})
    nodes = []
    for cand in ("/usr/bin/node", "/usr/local/bin/node", "/usr/bin/nodejs"):
        real = os.path.realpath(cand)
        if os.path.exists(real) and real not in nodes and \
                "SSL_write" in elf_symbols(real, ["SSL_write"], dynamic=True):
            nodes.append(real)
    if nodes:
        out.append({"tag": "node", "paths": nodes, "fns": ["SSL_write", "SSL_write_ex"],
                    "args": c_args, "uret": True})
    if os.environ.get("NETMON_NO_GO") != "1":
        gos = go_binaries()
        if gos:
            # регистровая ABI Go (amd64): получатель — AX, срез: указатель BX, длина CX
            out.append({"tag": "go", "paths": gos, "fns": [GO_SYM],
                        "args": ('reg("ax")', 'reg("bx")', 'reg("cx")'), "uret": False})
    return out


def payload_probes():
    """Пробы для содержимого отправляемых данных.
    TLS: uprobe на SSL_write/SSL_write_ex (OpenSSL) и gnutls_record_send (GnuTLS) —
    открытый текст до шифрования. Строка K связывает TLS-сессию с адресом:
    tcp_sendmsg вызывается внутри SSL_write тем же потоком.
    Обычный TCP: kprobe tcp_sendmsg, пользовательский буфер из msg_iter.
    Каждый кусок по CHUNK байт читается отдельной программой (свой стек)."""
    libs = tls_targets()
    out, maps = [], ["@inssl", "@sslpend", "@ingo"]
    for lib in libs:
        tag, (h, bp, ln) = lib["tag"], lib["args"]
        att = ", ".join(f'uprobe:{path}:"{f}"' if not f.isidentifier() else f"uprobe:{path}:{f}"
                        for path in lib["paths"] for f in lib["fns"])
        if lib["uret"]:
            ratt = ", ".join(f"uretprobe:{path}:{f}" for path in lib["paths"] for f in lib["fns"])
            out.append(f"{att}\n{{ @inssl[tid] = 1; }}")
            out.append(f"{ratt}\n{{ delete(@inssl[tid]); delete(@sslpend[tid]); }}")
        else:
            # Go: uretprobe ломает программы (стек горутин переезжает) — снимаем флаг в K
            out.append(f"{att}\n{{ @inssl[tid] = 1; @ingo[tid] = 1; }}")
        for i in range(TLS_CHUNKS):
            m = f"@w{tag}{i}"
            maps.append(m)
            pend = f"@sslpend[tid] = {h};" if i == 0 else ""
            out.append(f"""{att}
/{ln} > {i * CHUNK}/
{{
  $c = {m}[tid, {h}];
  if ($c < {WRITES_PER_CONN}) {{
    {m}[tid, {h}] = $c + 1;
    {pend}
    $n = {ln} - {i * CHUNK};
    if ($n > {CHUNK}) {{ $n = (uint64){CHUNK}; }}
    printf("S\\t%llu\\t%d\\t%llu\\t%llu\\t%llu\\t{i}\\t{tag}\\t%s\\t%rh\\n",
           tid, pid, {h}, {bp}, {ln}, comm, buf(uptr((uint8 *){bp} + {i * CHUNK}), $n));
  }}
}}""")
    if libs:
        out.append("""kprobe:tcp_sendmsg
/@sslpend[tid] != 0/
{
  $sk = (struct sock *)arg0;
  $d = ntop(0);
  if ($sk->__sk_common.skc_family == 2) {
    $d = ntop($sk->__sk_common.skc_daddr);
  } else {
    $d = ntop($sk->__sk_common.skc_v6_daddr.in6_u.u6_addr8);
  }
  $dp = $sk->__sk_common.skc_dport;
  $dport = (($dp >> 8) | (($dp << 8) & 0xff00));
  printf("K\\t%llu\\t%llu\\t%s\\t%d\\t%d\\n", tid, @sslpend[tid], $d, $dport,
         $sk->__sk_common.skc_num);
  delete(@sslpend[tid]);
  if (@ingo[tid]) { delete(@ingo[tid]); delete(@inssl[tid]); }
}""")
    skip = " && ".join(f"$dport != {p}" for p in ENCRYPTED_PORTS)
    # адрес соединения — отдельной маленькой программой (строка K с handle = sk),
    # чтобы программы с кусками данных не упирались в 512 байт стека
    maps.append("@wtcpk")
    out.append(f"""kprobe:tcp_sendmsg
/@inssl[tid] == 0 && arg2 > 0/
{{
  $sk = (struct sock *)arg0;
  $dp = $sk->__sk_common.skc_dport;
  $dport = (($dp >> 8) | (($dp << 8) & 0xff00));
  if ({skip}) {{
    $c = @wtcpk[arg0];
    if ($c < 2) {{
      @wtcpk[arg0] = $c + 1;
      $d = ntop(0);
      if ($sk->__sk_common.skc_family == 2) {{
        $d = ntop($sk->__sk_common.skc_daddr);
      }} else {{
        $d = ntop($sk->__sk_common.skc_v6_daddr.in6_u.u6_addr8);
      }}
      printf("K\\t%llu\\t%llu\\t%s\\t%d\\t%d\\n", tid, arg0, $d, $dport,
             $sk->__sk_common.skc_num);
    }}
  }}
}}""")
    for i in range(TCP_CHUNKS):
        m = f"@wtcp{i}"
        maps.append(m)
        out.append(f"""kprobe:tcp_sendmsg
/@inssl[tid] == 0 && arg2 > {i * CHUNK}/
{{
  $sk = (struct sock *)arg0;
  $dp = $sk->__sk_common.skc_dport;
  $dport = (($dp >> 8) | (($dp << 8) & 0xff00));
  if ({skip}) {{
    $c = {m}[arg0];
    if ($c < 2) {{
      {m}[arg0] = $c + 1;
      $msg = (struct msghdr *)arg1;
      $t = $msg->msg_iter.iter_type;
      $p = (uint8 *)$msg->msg_iter.ubuf;
      if ($t == 1) {{ $p = (uint8 *)$msg->msg_iter.__iov->iov_base; }}
      if ($t <= 1) {{
        $n = arg2 - {i * CHUNK};
        if ($n > {CHUNK}) {{ $n = (uint64){CHUNK}; }}
        printf("P\\t%llu\\t%d\\t%llu\\t%llu\\t%llu\\t{i}\\t%d\\t%s\\t%rh\\n",
               tid, pid, arg0, (uint64)$p, arg2, $dport, comm,
               buf(uptr($p + {i * CHUNK}), $n));
      }}
    }}
  }}
}}""")
    clear = " ".join(f"clear({m});" for m in maps if m.startswith("@w"))
    out.append(f"interval:s:60 {{ {clear} }}")
    out.append(f"END {{ {' '.join(f'clear({m});' for m in maps)} }}")
    return "\n\n".join(out) + "\n", [lib["tag"] for lib in libs]


def _hex(s):
    try:
        return bytes.fromhex(s.strip())
    except ValueError:
        return b""


TRAFFIC_RE = re.compile(r"^@(tx|rx)\[(\d+), (\d+), (\d+), (\d+)\]: (\d+)")


def _addr(hi, lo):
    if hi == 0 and lo < (1 << 32):
        return socket.inet_ntop(socket.AF_INET, struct.pack("<I", lo)) if lo else None
    a = socket.inet_ntop(socket.AF_INET6, struct.pack("<QQ", hi, lo))
    return a[7:] if a.startswith("::ffff:") and "." in a else a


def parse_dns_query(b):
    """(qname, qtype) из начала DNS-пакета."""
    if len(b) < 17 or b[2] & 0x80:          # ответ, а не запрос
        return None, None
    i, labels = 12, []
    while i < len(b):
        n = b[i]
        if n == 0:
            i += 1
            break
        if n > 63:
            return None, None
        labels.append(b[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    else:
        return (".".join(labels).lower() or None), None   # обрезано на 128 байтах
    qt = int.from_bytes(b[i:i + 2], "big") if i + 2 <= len(b) else None
    return ".".join(labels).lower() or None, qt


def parse_bpf_line(line):
    line = line.rstrip("\n")
    t = line[:1]
    if t == "@":
        m = TRAFFIC_RE.match(line)
        if not m:
            return None
        return {"kind": "traffic", "dir": m.group(1), "pid": int(m.group(2)),
                "addr": _addr(int(m.group(3)), int(m.group(4))), "rport": int(m.group(5)),
                "bytes": int(m.group(6))}
    if line == "TEND":
        return {"kind": "tflush"}
    try:
        if t == "M":
            _, pid, uid, name, comm = line.split("\t", 4)
            return {"kind": "module", "pid": int(pid), "uid": int(uid), "name": name, "comm": comm}
        if t == "R":
            _, pid, ppid, uid, comm = line.split("\t", 4)
            return {"kind": "root", "pid": int(pid), "ppid": int(ppid), "uid": int(uid),
                    "comm": comm}
        if t == "X":
            _, pid, uid, target, req, comm = line.split("\t", 5)
            return {"kind": "ptrace", "pid": int(pid), "uid": int(uid), "target": int(target),
                    "request": int(req), "comm": comm}
        if t == "S":
            _, tid, pid, h, bp, ln, idx, lib, comm, data = line.split("\t", 9)
            return {"kind": "pchunk", "lib": lib, "tid": int(tid), "pid": int(pid),
                    "handle": int(h), "bufp": int(bp), "len": int(ln), "idx": int(idx),
                    "comm": comm, "data": _hex(data)}
        if t == "P":
            _, tid, pid, h, bp, ln, idx, dport, comm, data = line.split("\t", 9)
            return {"kind": "pchunk", "lib": "tcp", "tid": int(tid), "pid": int(pid),
                    "handle": int(h), "bufp": int(bp), "len": int(ln), "idx": int(idx),
                    "rport": int(dport), "comm": comm, "data": _hex(data)}
        if t == "Q":
            _, pid, uid, data, comm = line.split("\t", 4)
            qname, qtype = parse_dns_query(_hex(data))
            if not qname:
                return None
            return {"kind": "dnsq", "pid": int(pid), "uid": int(uid), "qname": qname,
                    "qtype": qtype, "comm": comm}
        if t == "D":
            _, pid, uid, key, comm = line.split("\t", 4)
            return {"kind": "deny", "pid": int(pid), "uid": int(uid), "key": int(key),
                    "comm": comm}
        if t == "Z":
            _, lport, addr, rport = line.split("\t", 3)
            return {"kind": "close", "lport": int(lport), "addr": clean_host(addr),
                    "rport": int(rport)}
        if t == "K":
            _, tid, h, addr, dport, lport = line.split("\t", 5)
            return {"kind": "plink", "tid": int(tid), "handle": int(h),
                    "addr": clean_host(addr), "rport": int(dport), "lport": int(lport)}
    except ValueError:
        return None
    parts = line.split("\t", 8)
    if len(parts) != 9:
        return None
    t, proto, pid, ppid, uid, addr, rport, lport, comm = parts
    try:
        pid, ppid, uid, rport, lport = int(pid), int(ppid), int(uid), int(rport), int(lport)
    except ValueError:
        return None
    kind = {"C": "out", "A": "in", "L": "listen", "U": "out", "E": "exec"}.get(t)
    if not kind:
        return None
    return {"kind": kind, "proto": proto, "pid": pid, "ppid": ppid, "uid": uid,
            "addr": clean_host(addr) if kind != "exec" else addr,
            "rport": rport, "lport": lport, "comm": comm}


def base_text():
    """Основные пробы + дополнительные (трафик, ядро) — один процесс bpftrace."""
    extra = re.sub(r"(?m)^BEGIN\s*\{.*\}\s*$", "", EXTRA.read_text())
    return merge_end(PROBES.read_text() + "\n" + extra)


ASK_BODY = """kprobe:__x64_sys_{sc}
/@ask_on[0]/
{{
  $f = (struct inode *)curtask->mm->exe_file->f_inode;
  if ($f->i_uid.val != 0 || ($f->i_mode & 0x12) != 0) {{
    $regs = (struct pt_regs *)arg0;
    $p = $regs->{reg};
    if ($p != 0) {{
      $sa = (struct sockaddr *)uptr($p);
      $fam = $sa->sa_family;
      if ($fam == 2 || $fam == 10) {{
        $sb = (struct super_block *)$f->i_sb;
        $k = ((uint64)$sb->s_dev << 40) ^ (uint64)$f->i_ino;
        if (@ask_ok[$k] == 0) {{
          printf("D\\t%d\\t%d\\t%llu\\t%s\\n", pid, uid, $k, comm);
          override(-1);
        }}
      }}
    }}
  }}
}}
"""


def ask_text():
    """Режим «спрашивать» в ядре: connect()/sendto() на IP-адрес из программы, чей файл
    принадлежит не root (или доступен на запись группе/всем), и которой нет в @ask_ok,
    завершается с EPERM ещё до первого пакета. Включается @ask_on[0] = 1 из netmon
    (bpftool map update). Ключ: (s_dev << 40) ^ inode файла программы."""
    return ASK_BODY.format(sc="connect", reg="si") + "\n" + ASK_BODY.format(sc="sendto", reg="r8")


ASK_INIT = "@ask_on[0] = 0; @ask_ok[(uint64)0] = 1;"


def all_text(ask=True):
    """Всё в одном процессе (экономит ~150 МБ на каждом лишнем bpftrace)."""
    ptext, libs = payload_probes()
    text = base_text() + "\n" + ptext
    if ask:
        text = text.replace('BEGIN { printf("READY\\n"); }',
                            'BEGIN { ' + ASK_INIT + ' printf("READY\\n"); }', 1) + "\n" + ask_text()
    return merge_end(text), libs


def merge_end(text):
    """bpftrace допускает один END: собрать тела всех END в один в конце."""
    bodies = []

    def take(m):
        bodies.append(m.group(1).strip())
        return ""
    text = re.sub(r"(?m)^END\s*\{([^{}]*)\}\s*$", take, text)
    if bodies:
        text = text.rstrip() + "\n\nEND { " + " ".join(bodies) + " }\n"
    return text


class BpfSource(threading.Thread):
    """Запускает bpftrace и передаёт события в callback.
    NETMON_BPF_CMD позволяет подменить команду (для тестов)."""

    def __init__(self, callback, text=None, name="base", payload=False):
        super().__init__(daemon=True, name=f"bpftrace-{name}")
        self.group = name
        self.callback = callback
        self.ready = threading.Event()
        self.error = None
        self.proc = None
        self.tls_libs = []
        self.script = None
        cmd = os.environ.get("NETMON_BPF_CMD")
        if cmd:
            self.cmd = shlex.split(cmd)
            return
        if text is None:
            text = PROBES.read_text()
            if payload:                  # всё в одном процессе (для отладки)
                extra, self.tls_libs = payload_probes()
                text = merge_end(text + "\n" + extra)
        fd, self.script = tempfile.mkstemp(prefix=f"netmon-{name}-", suffix=".bt")
        with os.fdopen(fd, "w") as f:
            f.write(text)
        self.cmd = ["bpftrace", "-B", "line"] + (["--unsafe"] if "override(" in text else []) + \
            [self.script]

    def run(self):
        env = dict(os.environ, BPFTRACE_MAX_STRLEN="200")
        env.pop("BPFTRACE_STRLEN", None)
        try:
            self.proc = subprocess.Popen(self.cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                         text=True, errors="replace", env=env, bufsize=1)
        except OSError as e:
            self.error = str(e)
            self.ready.set()
            return
        for line in self.proc.stdout:
            if line.startswith("READY"):
                self.ready.set()
                if self.script:
                    try:
                        os.unlink(self.script)
                    except OSError:
                        pass
                continue
            ev = parse_bpf_line(line)
            if ev:
                try:
                    self.callback(ev)
                except Exception as e:   # не роняем сбор из-за одной строки
                    print(f"! ошибка обработки события: {e!r}: {line!r}", flush=True)
        self.proc.wait()
        err = self.proc.stderr.read().strip().splitlines()
        self.error = "; ".join(err[-5:]) or f"bpftrace завершился (код {self.proc.returncode})"
        self.ready.set()

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
