"""«Стандартное поведение»: срабатывания, которые на обычной Ubuntu происходят сами —
службы systemd, snap-приложения, обновления, тесты сборки, проверка самого netmon.

Они не удаляются: тревога или запуск сохраняются с причиной в поле std, но по умолчанию
не показываются в окне, не попадают в отчёт и не присылают уведомлений. Флаг
«Показывать стандартное» (настройка show_standard) возвращает их на экран.

Правила нарочно узкие: признак взлома, который случайно совпал с правилом, не должен
спрятаться. Поэтому каждое правило требует и «кто», и «что», и не срабатывает, если у
запуска есть другие подозрительные признаки (reverse shell, curl | sh и т.п.)."""
import functools
import json
import os
import re

from . import explain

# сборщики и тест-раннеры: собирают файл во временной папке и тут же его запускают
BUILD_TOOLS = {"java", "gradle", "gradlew", "go", "cargo", "rustc", "make", "gmake", "ctest",
               "mvn", "bazel", "ninja"}
# IDE с собственным терминалом (подсовывают bash свой --init-file во временной папке)
IDE_SHELL_RX = re.compile(r"--init-file\s+/tmp/[\w.+-]*shell-integration[\w.+-]*/|"
                          r"/tmp/[\w.+-]*shell-integration[\w.+-]*/")
BROWSERS = {"brave", "chrome", "chromium", "google-chrome", "firefox", "firefox-bin",
            "msedge", "microsoft-edge", "opera", "vivaldi-bin"}
# служебные скрипты браузеров и рабочего стола (браузер так проверяет, браузер ли он по
# умолчанию, перезапускает себя через обёртку и т.п.)
BROWSER_HELPERS_RX = re.compile(
    r"(^|\s|/)(xdg-settings|xdg-mime|xdg-open|xdg-email|xdg-icon-resource|xdg-desktop-menu|"
    r"xdg-screensaver)(\s|$)|"
    r"^(\S*/)?(ba|da)?sh\s+(/usr/bin/(google-chrome(-stable|-beta)?|chromium(-browser)?|"
    r"brave-browser|microsoft-edge(-stable)?|opera|vivaldi)|/opt/google/chrome/google-chrome|"
    r"/opt/brave\.com/brave/brave-browser)(\s|$)")
# что делают стартовые скрипты snap (desktop-launch) с папкой ~/snap/<приложение>
SNAP_LAUNCH_TOOLS = {"chmod", "mkdir", "rm", "cp", "ln", "mv", "cat", "ls", "touch", "sed",
                     "grep", "cut", "head", "tail", "dirname", "basename", "readlink",
                     "realpath", "md5sum", "sha256sum", "xdg-user-dirs-update", "find",
                     "sort", "tr", "date", "id", "stat", "awk", "gawk", "mawk", "dbus-send"}
# системные учётные записи, от которых служебные программы законно поднимают права
SYSTEM_ROOT_OK = {"systemd-executor", "install", "geoclue", "mandb", "unix_chkpwd",
                  "polkit-agent-helper-1", "dbus-daemon-launch-helper", "fwupd"}
SHADOW_READERS = {"dpkg-preconfigure", "debconf", "frontend", "passwd", "chage", "unix_chkpwd",
                  "usermod", "useradd", "chpasswd", "pwck", "grpck", "gpasswd", "shadowconfig"}
DOCKER_CLIENTS = {"docker", "docker-compose", "dockerd", "com.docker.cli", "docker-buildx",
                  "containerd", "podman", "java", "testcontainers"}

SELFTEST_RX = re.compile(r"netmon-asktest|/dev/(tcp|udp)/192\.0\.2\.\d+/")
CLAUDE_TMP_RX = re.compile(r"/tmp/claude-\d+/")
CONTAINER_MARK = "работает внутри контейнера"


def _base(p):
    return os.path.basename(p or "").split()[0] if p else ""


@functools.lru_cache(maxsize=4096)
def _pkg(real):
    try:
        return explain.package_of(real) or ""
    except Exception:
        return ""


def _parent(chain):
    """Непосредственный родитель из цепочки запуска (список словарей от systemd к родителю)."""
    if not chain:
        return ""
    p = chain[-1]
    return _base(p.get("exe")) or p.get("name") or ""


def exec_reason(row):
    """row: строка таблицы execs (chain и flags — списки или JSON). Пусто — не стандартное."""
    flags = row.get("flags")
    chain = row.get("chain")
    if isinstance(flags, str):
        flags = json.loads(flags or "[]")
    if isinstance(chain, str):
        chain = json.loads(chain or "[]")
    bad = {f.get("id") for f in flags or [] if not f.get("allowed")
           and f.get("level") in ("critical", "serious")}
    if not bad:
        return ""
    path, real = row.get("path") or "", row.get("real") or ""
    cmd = row.get("cmdline") or ""
    # пакет — как его увидел сам компьютер (у клиента на сервере свой dpkg)
    pkg = (row.get("package") or "") if "package" in row else _pkg(real)
    names = [c.get("name") or "" for c in chain or []] + [_base(c.get("exe")) for c in chain or []]
    parent = _parent(chain)

    if SELFTEST_RX.search(cmd) or SELFTEST_RX.search(path):
        return "проверка самого netmon (selftest)"
    # systemd 255+ и snap запускают свои программы через дескриптор уже открытого файла
    if bad <= {"memfd"} and path.startswith(("/proc/self/fd/", "/dev/fd/")) \
            and real.startswith("/") and not real.startswith("/memfd:") \
            and pkg.startswith(("deb:", "snap:")):
        return "служба запущена systemd или snap через дескриптор файла из пакета"
    if bad <= {"tmp", "tmp_script", "cmd:chmod_tmp"} and (
            CLAUDE_TMP_RX.search(cmd) or CLAUDE_TMP_RX.search(path)) and \
            any(n in ("claude", "node") for n in names):
        return "скрипты Claude Code (ИИ-ассистент в терминале)"
    if bad <= {"tmp"} and parent in BUILD_TOOLS and real.startswith("/tmp/") and not pkg:
        return f"тесты или сборка проекта ({parent} запускает собранный файл)"
    if bad <= {"tmp_script"} and IDE_SHELL_RX.search(cmd):
        return "встроенный терминал редактора кода (IDE)"
    if bad <= {"chain"}:
        if parent in BROWSERS and BROWSER_HELPERS_RX.search(cmd):
            return "браузер запускает свои служебные скрипты"
        child = _base(real)
        snap_parent = any((c.get("exe") or "").startswith("/snap/") for c in chain or [])
        if child in SNAP_LAUNCH_TOOLS and re.search(r"/snap/[\w.-]+/", cmd) and (
                snap_parent or parent in ("telegram-desktop", "telegram-deskto", "Telegram")):
            return "стартовый скрипт snap-приложения настраивает свою папку"
    return ""


def alert_reason(a, store=None):
    """a: строка таблицы alerts (reasons — список или JSON). Для тревог о запуске смотрит
    сам запуск в store. Пусто — не стандартное."""
    kind = a.get("kind") or ""
    reasons = a.get("reasons")
    if isinstance(reasons, str):
        reasons = json.loads(reasons or "[]")
    texts = [r.get("text") or "" for r in reasons or [] if isinstance(r, dict)]
    detail = a.get("detail") or ""
    exe = a.get("exe") or ""
    blob = "\n".join([detail, exe, *texts])

    if SELFTEST_RX.search(blob):
        return "проверка самого netmon (selftest)"
    if kind == "exec":
        rows = store.q("SELECT * FROM execs WHERE alert_id=? LIMIT 1", (a["id"],)) \
            if store is not None and a.get("id") else []
        return exec_reason(rows[0] if rows else exec_from_alert(reasons or []))
    if kind == "preload":
        libs = re.findall(r"загружает (.+?)(?: \(файла нет\))?$", detail)
        lib = libs[0] if libs else ""
        if lib.startswith("/snap/") and ("$LIB" in lib or "${LIB}" in lib or "/gnome-platform/" in lib):
            return "snap-приложение подключает свою библиотеку перевода (gnome-platform)"
        return ""
    if kind == "kernel" and a.get("title", "").startswith("Получение root"):
        m = re.search(r"был uid (\d+)\)", detail)
        uid = int(m.group(1)) if m else -1
        name = _base(exe)
        if 0 < uid < 1000 and name in SYSTEM_ROOT_OK and _pkg(exe).startswith("deb:") \
                and explain.dpkg_verified(exe):
            return "системная служба из пакета (файл не изменён) меняет учётную запись"
        return ""
    if kind == "file":
        m = re.search(r"→ (\S+)$", detail)
        path = m.group(1) if m else ""
        prog = _base(exe)
        if "netmon.py" in exe or "netmon.py" in blob.split("\n")[0]:
            return "сам netmon (проверка системы)"
        if path.endswith("/.docker/config.json") and (
                prog in DOCKER_CLIENTS or prog.startswith("docker-credential-")):
            return "клиент Docker читает свой конфиг"
        if path in ("/etc/shadow", "/etc/gshadow") and prog in SHADOW_READERS:
            return "системная утилита учётных записей (обновление пакетов)"
        return ""
    if kind in ("new_listen", "new_host", "new_port", "new_program") and CONTAINER_MARK in blob:
        if kind == "new_listen":
            return "порт внутри контейнера: снаружи доступен, только если Docker его опубликовал"
        if re.search(r"локальная сеть|172\.(1[6-9]|2\d|3[01])\.|10\.\d+\.\d+\.\d+|192\.168\.", detail) \
                and "internet" not in blob:
            return "контейнеры общаются между собой во внутренней сети Docker"
    return ""


# тексты признаков запуска (execmon) → их id: для старых тревог и тревог без строки запуска
FLAG_TEXTS = (("Программа запущена из памяти", "memfd"), ("Программа запущена из временной", "tmp"),
              ("Интерпретатор выполняет скрипт из временной", "tmp_script"),
              ("Запущен файл из «Загрузок»", "downloads"),
              ("Браузеры, офис, мессенджеры и просмотрщики", "chain"),
              ("Делает исполняемым файл во временной папке", "cmd:chmod_tmp"))


def exec_from_alert(reasons):
    """Восстановить запуск по тексту тревоги «Подозрительный запуск программы»."""
    row = {"flags": [], "chain": [], "path": "", "real": "", "cmdline": "", "package": ""}
    for r in reasons:
        t, lvl = r.get("text") or "", r.get("level")
        if lvl == "info":
            if t.startswith("Цепочка запуска: "):
                names = t[len("Цепочка запуска: "):].split(" › ")
                row["chain"] = [{"name": n} for n in names[:-1]]
            elif t.startswith("Командная строка: "):
                row["cmdline"] = t[len("Командная строка: "):]
            elif t.startswith("Файл: "):
                m = re.match(r"Файл: (\S+)(?: \(скрипт (\S+)\))?; пользователь: [^;]*; (.*)$", t)
                if m:
                    row["real"] = m.group(1)
                    row["path"] = m.group(2) or m.group(1)
                    row["package"] = "" if m.group(3).startswith("не из пакета") else m.group(3)
            continue
        fid = next((i for pre, i in FLAG_TEXTS if pre in t), "other")
        row["flags"].append({"id": fid, "level": "critical", "allowed": False})
    return row


def backfill(store, limit=20000):
    """Пометить ещё не разобранные строки (после обновления netmon или приёма с клиента)."""
    n = 0
    for a in store.q("SELECT * FROM alerts WHERE std IS NULL ORDER BY id DESC LIMIT ?", (limit,)):
        try:
            r = alert_reason(a, store)
        except Exception:
            r = ""
        store.x("UPDATE alerts SET std=? WHERE id=?", (r, a["id"]))
        n += 1
    for x in store.q("SELECT * FROM execs WHERE std IS NULL AND flags NOT IN ('[]', '') "
                     "ORDER BY id DESC LIMIT ?", (limit,)):
        try:
            r = exec_reason(x)
        except Exception:
            r = ""
        store.x("UPDATE execs SET std=? WHERE id=?", (r, x["id"]))
        n += 1
    # запуски без признаков — заведомо не «стандартные срабатывания»
    store.x("UPDATE execs SET std='' WHERE std IS NULL AND flags IN ('[]', '')")
    return n
