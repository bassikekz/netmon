"""Контроль запусков программ: откуда запущено, кем (цепочка родителей), с какой
командной строкой. Подозрительное — тревога; обычное для этого компьютера
выучивается в profile_exec.yaml."""
import json
import os
import queue
import re
import threading
import time
from pathlib import Path

import yaml

from . import explain, standard
from .collect import _read, norm_exe

def other_mnt(pid):
    """Процесс видит другие файлы (snap, контейнер): его пути нельзя проверять по хосту."""
    try:
        return os.readlink(f"/proc/{pid}/ns/mnt") != os.readlink("/proc/self/ns/mnt")
    except OSError:
        return False


TMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/run/shm/")
DOWNLOAD_RE = re.compile(r"/(Downloads|Загрузки|Desktop|Рабочий стол)/")

# программы, которые открывают чужое содержимое (сайты, документы, сообщения):
# если они запускают оболочку/интерпретатор — классический признак эксплойта или макроса
RISKY_PARENTS = {"brave", "chrome", "chromium", "google-chrome", "firefox", "firefox-bin",
                 "thunderbird", "telegram-desktop", "Telegram", "evince", "okular", "atril",
                 "xreader", "soffice.bin", "libreoffice", "discord", "slack", "zoom",
                 "skypeforlinux", "teams", "teams-for-linux", "wps", "et", "wpp",
                 "file-roller", "engrampa", "ark", "evolution", "geary", "transmission-gtk",
                 "qbittorrent", "vlc", "totem", "eog", "gimp"}
SHELLS = {"sh", "bash", "dash", "zsh", "fish", "ksh", "csh", "tcsh", "busybox"}
DANGEROUS_CHILDREN = SHELLS | {"python", "python3", "perl", "ruby", "php", "node", "curl", "wget",
                               "nc", "ncat", "netcat", "socat", "base64", "openssl", "telnet",
                               "ssh", "scp", "crontab", "systemctl", "chmod", "pkexec", "sudo"}
INTERPRETERS = SHELLS | {"python", "python3", "perl", "ruby", "php", "node"}

# (id, уровень, regex по командной строке, пояснение)
CMD_PATTERNS = [
    ("pipe_sh", "critical", r"\b(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(ba|da|z)?sh\b",
     "Скачивает скрипт из интернета и сразу выполняет его (curl | sh)."),
    ("pipe_py", "critical", r"\b(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(python|perl|ruby|node)",
     "Скачивает и сразу выполняет код (curl | python)."),
    ("devtcp", "critical", r"/dev/(tcp|udp)/",
     "Открывает сетевое соединение средствами bash — типичный reverse shell."),
    ("nc_exec", "critical", r"\b(nc|ncat|netcat)\b.*\s-[a-z]*[ec]\b",
     "netcat запускает командную оболочку для удалённого управления."),
    ("socat_exec", "critical", r"\bsocat\b.*\b(exec|system):",
     "socat запускает программу для удалённого управления."),
    ("b64_sh", "critical", r"base64\s+(-d|--decode)[^|]*\|\s*(ba|da|z)?sh",
     "Расшифровывает скрытый (base64) скрипт и выполняет его."),
    ("py_revshell", "critical", r"python[0-9.]*\s+-c\s+.*socket.*(subprocess|pty|dup2)",
     "Однострочник Python с сокетом и запуском оболочки — reverse shell."),
    ("perl_socket", "serious", r"\bperl\s+-e\s+.*socket", "Однострочник Perl с сетевым сокетом."),
    ("chmod_tmp", "serious", r"chmod\s+[+0-7ugoa]*x?\S*\s+/(tmp|dev/shm|var/tmp)/",
     "Делает исполняемым файл во временной папке."),
    ("authkeys", "critical", r">>?\s*\S*\.ssh/authorized_keys",
     "Дописывает ключ в authorized_keys — даёт кому-то удалённый вход по SSH."),
    ("nohist", "serious", r"unset\s+HISTFILE|history\s+-c|HISTFILE=/dev/null|HISTSIZE=0",
     "Отключает историю команд — заметает следы."),
    ("preload", "serious", r"\bLD_PRELOAD=", "Подгружает стороннюю библиотеку (LD_PRELOAD)."),
    ("miner", "critical", r"xmrig|minerd|cpuminer|stratum\+(tcp|ssl)://|--donate-level",
     "Признаки майнера криптовалюты."),
    ("dl_tmp_exec", "critical", r"\b(curl|wget)\b.*-[oO]\s*/(tmp|dev/shm|var/tmp)/\S+.*(&&|;)\s*\S*(chmod|/(tmp|dev/shm|var/tmp)/)",
     "Скачивает файл во временную папку и запускает его."),
]
CMD_RX = [(i, l, re.compile(r, re.I), t) for i, l, r, t in CMD_PATTERNS]


def ancestors(pid, limit=6):
    """Цепочка родителей: [{pid, name, exe}] от ближайшего к дальнему."""
    out = []
    while pid and pid > 1 and len(out) < limit:
        stat = _read(f"/proc/{pid}/stat")
        if not stat or ")" not in stat:
            break
        comm = stat[stat.index("(") + 1:stat.rindex(")")]
        try:
            ppid = int(stat[stat.rindex(")") + 2:].split()[1])
        except (ValueError, IndexError):
            break
        try:
            exe = norm_exe(os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)"))
        except OSError:
            exe = None
        out.append({"pid": pid, "name": comm, "exe": exe})
        pid = ppid
    return out


def base(path):
    b = os.path.basename(path or "")
    return re.sub(r"[0-9.]+$", "", b) or b


class ExecMonitor:
    def __init__(self, engine):
        self.e = engine
        self.path = engine.profile_path.with_name(engine.profile_path.stem + "_exec.yaml")
        self.prof = self._load()
        self.dirty = False
        self.q = queue.Queue(maxsize=20000)
        self.dropped = 0
        self.mypid = os.getpid()
        threading.Thread(target=self._worker, daemon=True, name="exec").start()

    # -- профиль запусков ------------------------------------------------------
    def _load(self):
        d = yaml.safe_load(self.path.read_text()) if self.path.exists() else None
        d = d or {}
        for k in ("unusual_parents", "cmd_allow", "allowed_paths", "known_unpackaged"):
            d.setdefault(k, [])
        d.setdefault("chains", {})
        return d

    def save(self):
        hdr = ("# Профиль запусков (netmon). unusual_parents — кому можно запускать из /tmp и\n"
               "# памяти; chains — какие дочерние программы нормальны для браузеров/офиса и т.п.\n")
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(hdr + yaml.safe_dump(self.prof, allow_unicode=True, sort_keys=True))
        tmp.replace(self.path)
        self.dirty = False

    def _add(self, key, value):
        lst = self.prof.setdefault(key, [])
        if value and value not in lst:
            lst.append(value)
            lst.sort()
            self.dirty = True

    def allow(self, act):
        t = act["type"]
        if t == "exec_parent":
            self._add("unusual_parents", act["parent"])
        elif t == "exec_chain":
            ch = self.prof["chains"].setdefault(act["parent"], [])
            if act["child"] not in ch:
                ch.append(act["child"])
        elif t == "exec_cmd":
            self._add("cmd_allow", f"{act['parent']}|{act['pattern']}")
        elif t == "exec_path":
            self._add("allowed_paths", act["path"])
        self.save()

    # -- обработка ---------------------------------------------------------------
    def submit(self, ev):
        try:
            self.q.put_nowait(ev)
        except queue.Full:
            self.dropped += 1

    def _worker(self):
        last_save = time.time()
        while True:
            ev = self.q.get()
            try:
                self._process(ev)
            except Exception as ex:
                print(f"! ошибка обработки запуска: {ex!r}", flush=True)
            if self.dirty and time.time() - last_save > 10:
                self.save()
                last_save = time.time()

    def _process(self, ev):
        pid, ppid = ev["pid"], ev["ppid"]
        if pid == self.mypid or ppid == self.mypid:
            return
        chain = ancestors(ppid)
        if any(c["pid"] == self.mypid for c in chain):
            return                       # собственные подпроцессы netmon (ss, dpkg, …)
        info = self.e.procs.info(pid, ev["comm"], ppid, ev["uid"])
        filename = ev["addr"]
        real = info.get("real") or (os.path.realpath(filename) if filename.startswith("/") else filename)
        cmdline = info.get("cmdline") or filename
        parent = chain[0] if chain else {"pid": ppid, "name": info.get("parent") or "?", "exe": None}
        pexe = parent.get("exe") or f"<{parent['name']}>"
        pname = base(parent.get("exe")) or parent["name"]
        package = explain.package_of(real)
        if not package and real.startswith("/") and not os.path.exists(real) and other_mnt(pid):
            package = "внутри snap/контейнера"   # путь из чужого пространства имён файлов
        learning = self.e.mode() == "learn"
        flags = []          # (level, id, text, allow_action|None, allowed?)

        # 1. откуда запущено
        loc = None
        # systemd 255+ и snap-confine запускают обычные файлы из пакетов через fexecve
        # (/proc/self/fd/N) — это не «бесфайловый» запуск
        fexec_pkg = filename.startswith(("/dev/fd/", "/proc/self/fd/")) and not info.get("deleted") \
            and real.startswith("/") and not real.startswith("/memfd:") \
            and (package or "").startswith(("deb:", "snap:"))
        if (real.startswith("/memfd:") or filename.startswith(("/dev/fd/", "/proc/self/fd/"))
                or info.get("deleted")) and not fexec_pkg:
            loc = ("critical", "memfd", "Программа запущена из памяти или удалённого файла — "
                                        "«бесфайловый» запуск, так прячутся вредоносы.")
        elif real.startswith(TMP_DIRS) or filename.startswith(TMP_DIRS):
            loc = ("critical", "tmp", "Программа запущена из временной папки — нормальные "
                                      "приложения туда себя не ставят.")
        elif base(real) in INTERPRETERS and any(a.startswith(TMP_DIRS) for a in cmdline.split()[1:]):
            loc = ("serious", "tmp_script", "Интерпретатор выполняет скрипт из временной папки.")
        if loc:
            ok = pexe in self.prof["unusual_parents"]
            if learning:
                self._add("unusual_parents", pexe)
            flags.append((*loc, {"label": f"Нормально для {pname}: разрешить ему такие запуски",
                                 "type": "exec_parent", "parent": pexe}, ok or learning))
        if DOWNLOAD_RE.search(real) or DOWNLOAD_RE.search(filename):
            ok = real in self.prof["allowed_paths"] or filename in self.prof["allowed_paths"]
            if learning:
                self._add("allowed_paths", real)
            flags.append(("serious", "downloads", "Запущен файл из «Загрузок» / с рабочего стола — "
                                                  "проверьте, что вы его знаете.",
                          {"label": "Я знаю этот файл", "type": "exec_path", "path": real},
                          ok or learning))

        # 2. кто запустил
        child = base(real)
        script_child = base(cmdline.split()[0]) if cmdline else child
        if pname in RISKY_PARENTS and (child in DANGEROUS_CHILDREN or script_child in DANGEROUS_CHILDREN):
            ok = child in self.prof["chains"].get(pexe, [])
            if learning:
                ch = self.prof["chains"].setdefault(pexe, [])
                if child not in ch:
                    ch.append(child)
                    self.dirty = True
            flags.append(("critical", "chain",
                          f"{pname} запустил {child}. Браузеры, офис, мессенджеры и просмотрщики "
                          "открывают чужие файлы — запуск оболочки/интерпретатора из них — "
                          "типичный признак эксплойта или вредного макроса.",
                          {"label": f"Нормально: разрешить {pname} → {child}", "type": "exec_chain",
                           "parent": pexe, "child": child}, ok or learning))

        # 3. что делает
        for pid_, level, rx, text in CMD_RX:
            if rx.search(cmdline):
                key = f"{pexe}|{pid_}"
                ok = key in self.prof["cmd_allow"]
                if learning:
                    self._add("cmd_allow", key)
                flags.append((level, f"cmd:{pid_}", text,
                              {"label": "Это я / это нормально", "type": "exec_cmd",
                               "parent": pexe, "pattern": pid_}, ok or learning))

        # 4. новый файл не из пакета (только пометка, без уведомления)
        if real.startswith("/") and not package and not real.startswith(TMP_DIRS):
            n = norm_exe(real)
            if n not in self.prof["known_unpackaged"]:
                self._add("known_unpackaged", n)
                if not learning:
                    flags.append(("info", "new_binary", "Новый исполняемый файл не из пакета — "
                                  "раньше не запускался.", None, True))

        alert_flags = [f for f in flags if not f[4] and f[0] in ("critical", "serious")]
        chain_txt = " › ".join(c["name"] for c in reversed(chain)) or "?"
        row = {"ts": time.time(), "pid": pid, "ppid": ppid, "uid": ev["uid"],
               "user": info.get("user"), "path": filename, "real": real, "exe": norm_exe(real),
               "cmdline": cmdline[:2000], "chain": json.dumps(list(reversed(chain)), ensure_ascii=False),
               "package": package,
               "flags": json.dumps([{"level": l, "id": i, "text": t, "allowed": a}
                                    for l, i, t, _, a in flags], ensure_ascii=False)}
        std = standard.exec_reason({**row, "flags": [{"level": l, "id": i, "allowed": a}
                                                     for l, i, _, _, a in flags]})
        row["std"] = std
        aid = None
        if alert_flags:
            sev = "critical" if any(f[0] == "critical" for f in alert_flags) else "warning"
            reasons = [(l, t) for l, _, t, _, a in flags if not a]
            reasons += [("info", f"Цепочка запуска: {chain_txt} › {child}"),
                        ("info", f"Командная строка: {cmdline[:400]}"),
                        ("info", f"Файл: {real}" + (f" (скрипт {filename})" if filename != real else "")
                         + f"; пользователь: {info.get('user')}; " + (package or "не из пакета"))]
            allows = [f[3] for f in alert_flags if f[3]]
            ids = ",".join(sorted({f[1] for f in alert_flags}))
            aid = self.e.alert(sev, "exec", norm_exe(real), f"exec:{pexe}|{norm_exe(real)}|{ids}",
                               "Подозрительный запуск программы",
                               f"{chain_txt} › {cmdline[:200]}", reasons, allows, std=std)
        row["alert_id"] = aid
        self.e.store.add_exec(row)
