"""Обратная оболочка и подгрузка чужих библиотек.

* Обратная оболочка: у оболочки или интерпретатора стандартный ввод/вывод — сетевой сокет
  (bash -i >& /dev/tcp/…, nc -e, socat exec:…), или оболочка на pty, которым управляет
  интерпретатор с открытым соединением в интернет (python -c 'pty.spawn…').
  Проверка — после запуска оболочки/интерпретатора и после его исходящего соединения.
* LD_PRELOAD в окружении процесса, указывающий на библиотеку не от root или во временной
  папке (подмена функций — кейлоггеры, руткиты пользовательского уровня).
"""
import ipaddress
import os
import time

SHELLS = {"bash", "sh", "dash", "zsh", "fish", "ksh", "mksh", "tcsh", "csh", "ash", "busybox"}
INTERP = {"python", "python2", "python3", "perl", "ruby", "php", "node", "lua", "awk", "gawk",
          "nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "socat", "telnet", "openssl",
          "java", "pwsh", "script", "expect", "tclsh", "bun", "deno"}
WATCH = SHELLS | INTERP
TMP = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")


def _base(comm):
    b = os.path.basename(comm or "")
    if b.startswith("python"):
        return "python3"
    return b


def _sock_inodes(pid, fds=None):
    out = {}
    try:
        names = fds if fds is not None else os.listdir(f"/proc/{pid}/fd")
    except OSError:
        return out
    for fd in names:
        try:
            t = os.readlink(f"/proc/{pid}/fd/{fd}")
        except OSError:
            continue
        if t.startswith("socket:["):
            out[int(t[8:-1])] = str(fd)
        elif t == "/dev/ptmx":
            out.setdefault("ptmx", str(fd))
    return out


def _hex_addr(h):
    ip, port = h.split(":")
    b = bytes.fromhex(ip)
    if len(b) == 4:
        a = ipaddress.IPv4Address(b[::-1])
    else:
        a = ipaddress.IPv6Address(b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4)))
        if a.ipv4_mapped:
            a = a.ipv4_mapped
    return str(a), int(port, 16), a


def tcp_peers(pid, inodes):
    """inode -> (адрес, порт) для установленных TCP-соединений не с этим компьютером."""
    out = {}
    for f in ("tcp", "tcp6"):
        try:
            with open(f"/proc/{pid}/net/{f}") as fh:
                next(fh)
                for line in fh:
                    p = line.split()
                    if len(p) < 10 or p[3] != "01":
                        continue
                    ino = int(p[9])
                    if ino in inodes:
                        addr, port, a = _hex_addr(p[2])
                        if not a.is_loopback:
                            out[ino] = (addr, port)
        except (OSError, StopIteration, ValueError):
            continue
    return out


class RevShell:
    def __init__(self, engine):
        self.e = engine
        self.done = {}          # pid -> ts (уже тревожили)

    def on_exec(self, pid, comm, exe):
        b = _base(os.path.basename(exe or "") or comm)
        if b in WATCH or _base(comm) in WATCH:
            for d in (0.5, 3.0):
                self.e._later(d, lambda: self.check(pid))
        self.e._later(0.3, lambda: self.check_preload(pid))

    def on_connect(self, pid, comm):
        if _base(comm) in WATCH:
            self.e._later(0.7, lambda: self.check(pid))

    # ------------------------------------------------------------ оболочка
    def check(self, pid):
        if pid in self.done or pid == os.getpid():
            return
        std = _sock_inodes(pid, ["0", "1", "2"])
        socks = {k: v for k, v in std.items() if k != "ptmx"}
        info = None
        if socks:
            peers = tcp_peers(pid, socks)
            if peers:
                addr, port = next(iter(peers.values()))
                info = self.e.procs.info(pid)
                comm = info.get("comm") or "?"
                shell = _base(comm) in SHELLS
                self._alert(pid, info, addr, port,
                            "Обратная оболочка" if shell else "Ввод-вывод программы подключён к сети",
                            f"{'Оболочка' if shell else 'Программа'} {comm} (pid {pid}) получает "
                            f"команды и отправляет вывод через соединение с {addr}:{port}.",
                            "Так выглядит удалённое управление компьютером: атакующий печатает "
                            "команды у себя, они выполняются здесь.")
                return
        # pty: ввод — терминал, которым управляет родитель-интерпретатор с соединением наружу
        try:
            tty = os.readlink(f"/proc/{pid}/fd/0")
        except OSError:
            return
        if not tty.startswith("/dev/pts/"):
            return
        info = self.e.procs.info(pid)
        if _base(info.get("comm")) not in SHELLS:
            return
        ppid = self._ppid(pid)
        if not ppid:
            return
        pinfo = self.e.procs.info(ppid)
        if _base(pinfo.get("comm")) not in INTERP:
            return
        pfds = _sock_inodes(ppid)
        if "ptmx" not in pfds:
            return
        peers = tcp_peers(ppid, {k for k in pfds if k != "ptmx"})
        if not peers:
            return
        addr, port = next(iter(peers.values()))
        self._alert(pid, info, addr, port, "Обратная оболочка (через терминал)",
                    f"Оболочка {info.get('comm')} (pid {pid}) работает в терминале, которым "
                    f"управляет {pinfo.get('comm')} (pid {ppid}) — у него соединение с "
                    f"{addr}:{port}.",
                    "Типичный приём после взлома: python -c 'import pty; pty.spawn(\"/bin/bash\")' "
                    "делает из простой обратной оболочки полноценный терминал.")

    @staticmethod
    def _ppid(pid):
        try:
            with open(f"/proc/{pid}/stat") as f:
                return int(f.read().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            return None

    def _alert(self, pid, info, addr, port, title, what, why):
        now = time.time()
        self.done[pid] = now
        if len(self.done) > 5000:
            self.done = {k: v for k, v in self.done.items() if now - v < 3600}
        exe = info.get("exe") or "?"
        reasons = [("critical", what), ("serious", why),
                   ("info", f"Кто запустил: {info.get('parent') or '?'}; команда: "
                            f"{(info.get('cmdline') or '')[:200]}"),
                   ("info", "Если это вы на учебном стенде или CTF — «Отметить просмотренным». "
                            "Иначе: «Завершить процесс», затем заблокируйте адрес и посмотрите "
                            "«Хронологию» — откуда это запустилось.")]
        self.e.alert("critical", "revshell", exe, f"revshell:{exe}|{addr}", title,
                     f"{os.path.basename(exe)} (pid {pid}) ↔ {addr}:{port}", reasons, [],
                     ctx={"ip": addr, "pid": pid})

    # ------------------------------------------------------------ LD_PRELOAD
    def check_preload(self, pid):
        """Библиотека из LD_PRELOAD не от root, во временной/домашней папке или пропавшая."""
        try:
            with open(f"/proc/{pid}/environ", "rb") as f:
                env = f.read(1 << 16)
        except OSError:
            return
        for item in env.split(b"\0"):
            if not item.startswith(b"LD_PRELOAD="):
                continue
            libs = [x for x in item[11:].decode("utf-8", "replace").replace(":", " ").split() if x]
            bad = []
            for lib in libs:
                real = expand_ld(lib, pid)
                st = None
                # путь смотрим глазами процесса: у snap и контейнеров свои файлы
                for cand in (f"/proc/{pid}/root{real}" if real.startswith("/") else None, real):
                    try:
                        st = os.stat(cand) if cand else None
                    except OSError:
                        continue
                    if st:
                        break
                if st is not None:
                    if st.st_uid != 0 or st.st_mode & 0o022 or real.startswith(TMP) or \
                            real.startswith("/home/"):
                        bad.append(lib)
                elif lib.startswith(("/", ".")) and _mapped(pid, os.path.basename(real)):
                    bad.append(lib + " (файл удалён после загрузки)")
                # файла нет и в памяти процесса его нет — загрузчик его пропустил, это безвредно
            if not bad:
                return
            info = self.e.procs.info(pid)
            exe = info.get("exe") or "?"
            self.e.alert("critical", "preload", exe, f"preload:{exe}|{bad[0]}",
                         "Подмена функций через LD_PRELOAD",
                         f"{os.path.basename(exe)} (pid {pid}) загружает {', '.join(bad)[:200]}",
                         [("critical", "Библиотека из LD_PRELOAD загружается раньше системных и "
                                       "может перехватывать что угодно: ввод паролей, сетевые "
                                       "функции, список процессов (руткиты пользовательского уровня)."),
                          ("serious", "Файл библиотеки принадлежит не root или лежит во временной/"
                                      "домашней папке — его мог подложить кто угодно."),
                          ("info", f"Кто запустил: {info.get('parent') or '?'}")],
                         [], ctx={"pid": pid})
            return


def _mapped(pid, name):
    try:
        with open(f"/proc/{pid}/maps") as f:
            return any(line.rstrip().endswith("/" + name) or line.rstrip().endswith(name + " (deleted)")
                       for line in f)
    except OSError:
        return False


def expand_ld(lib, pid=None):
    """Загрузчик сам подставляет $LIB, $PLATFORM, $ORIGIN (snap пишет так в LD_PRELOAD)."""
    if "$" not in lib:
        return lib
    arch = os.uname().machine
    multi = {"x86_64": "x86_64-linux-gnu", "aarch64": "aarch64-linux-gnu"}.get(arch, arch)
    out = lib
    for k, v in (("LIB", f"lib/{multi}"), ("PLATFORM", arch)):
        out = out.replace("${" + k + "}", v).replace("$" + k, v)
    if "$ORIGIN" in out or "${ORIGIN}" in out:
        try:
            origin = os.path.dirname(os.readlink(f"/proc/{pid}/exe"))
        except OSError:
            origin = "/"
        out = out.replace("${ORIGIN}", origin).replace("$ORIGIN", origin)
    if not os.path.exists(out) and "/lib/" in out:        # старые snap: $LIB = lib/<multiarch>
        alt = out.replace(f"lib/{multi}", "lib")
        if os.path.exists(alt):
            return alt
    return out
