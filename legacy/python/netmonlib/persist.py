"""Контроль «закрепления»: места, через которые программа прописывается в автозапуск
или получает права. Опрос раз в 30 с, изменения — с diff и тревогой."""
import difflib
import glob
import hashlib
import os
import pwd
import threading
import time

# (категория, уровень, что это, шаблоны путей; {home} — домашние папки)
CATEGORIES = [
    ("Автозапуск при входе", "serious",
     "Программы, которые стартуют автоматически при входе в систему.",
     ["{home}/.config/autostart/*", "/etc/xdg/autostart/*"]),
    ("Службы systemd", "serious",
     "Службы и таймеры: запускаются автоматически, часто от root.",
     ["/etc/systemd/system/**", "{home}/.config/systemd/user/**"]),
    ("Расписание cron", "serious", "Команды, которые выполняются по расписанию.",
     ["/etc/crontab", "/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*",
      "/etc/cron.weekly/*", "/etc/cron.monthly/*", "/var/spool/cron/crontabs/*"]),
    ("Профиль оболочки", "serious",
     "Выполняется при каждом открытии терминала или входе — удобное место для подмены команд.",
     ["{home}/.bashrc", "{home}/.profile", "{home}/.bash_profile", "{home}/.bash_login",
      "{home}/.bash_logout", "{home}/.zshrc", "{home}/.zprofile", "{home}/.zshenv",
      "{home}/.xprofile", "{home}/.xsessionrc", "{home}/.pam_environment",
      "{home}/.config/environment.d/*", "/etc/profile", "/etc/profile.d/*",
      "/etc/bash.bashrc", "/etc/environment", "/etc/zsh/*"]),
    ("Удалённый вход SSH", "critical", "Кто может войти на компьютер по SSH.",
     ["{home}/.ssh/authorized_keys", "{home}/.ssh/authorized_keys2", "/etc/ssh/sshd_config",
      "/etc/ssh/sshd_config.d/*"]),
    ("Права администратора", "critical", "Кто и как может получить root.",
     ["/etc/sudoers", "/etc/sudoers.d/*", "/etc/passwd", "/etc/group"]),
    ("Подгрузка библиотек", "critical",
     "Библиотеки, которые подгружаются в каждую программу — так ставят руткиты.",
     ["/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/ld.so.conf.d/*"]),
    ("Команды в PATH", "warning",
     "Папки, где система ищет команды раньше или вместе с системными.",
     ["{home}/.local/bin/*", "{home}/bin/*", "{home}/.npm-global/bin/*", "/usr/local/bin/*",
      "/usr/local/sbin/*"]),
    ("Правила udev и rc.local", "warning", "Запуск команд при подключении устройств и загрузке.",
     ["/etc/udev/rules.d/*", "/etc/rc.local"]),
]
SYSTEM_BIN = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")
MAX_TEXT = 64 * 1024
UPDATERS = {"dpkg", "apt", "apt-get", "aptitude", "dpkg-deb"}


def homes():
    out = []
    for p in pwd.getpwall():
        if (p.pw_uid >= 1000 and p.pw_dir.startswith("/home/")) or p.pw_uid == 0:
            if os.path.isdir(p.pw_dir):
                out.append(p.pw_dir)
    return sorted(set(out))


def fingerprint(path):
    """-> (sha, size, mtime, text|None) или None."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if os.path.islink(path):
        target = os.readlink(path)
        return ("link:" + target, 0, st.st_mtime, f"→ {target}")
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_TEXT + 1)
            h = hashlib.sha256(data)
            if st.st_size > len(data):
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
    except OSError:
        return None
    text = None
    if len(data) <= MAX_TEXT and b"\x00" not in data[:4096]:
        text = data.decode("utf-8", errors="replace")
    return (h.hexdigest(), st.st_size, st.st_mtime, text)


def updating():
    """Идёт ли сейчас обновление пакетов (тогда изменения в /etc ожидаемы)."""
    try:
        if time.time() - os.stat("/var/log/dpkg.log").st_mtime < 180:
            return True
    except OSError:
        pass
    for pid in os.listdir("/proc"):
        if pid.isdigit():
            try:
                with open(f"/proc/{pid}/comm") as f:
                    comm = f.read().strip()
                if comm in UPDATERS:
                    return True
                if comm == "unattended-upgr":     # сама установка, а не фоновый -shutdown
                    with open(f"/proc/{pid}/cmdline", "rb") as f:
                        if b"shutdown" not in f.read():
                            return True
            except OSError:
                pass
    return False


class PersistMonitor:
    def __init__(self, engine, interval=30):
        self.e = engine
        self.interval = interval
        self.store = engine.store
        self.state = {r["path"]: r for r in self.store.q("SELECT * FROM persist")}
        self.first = not self.state
        self.last_scan = None
        self.counts = {}
        threading.Thread(target=self._loop, daemon=True, name="persist").start()

    def _targets(self):
        hs = homes()
        out = {}
        for cat, level, desc, pats in CATEGORIES:
            for pat in pats:
                for p in ([pat.format(home=h) for h in hs] if "{home}" in pat else [pat]):
                    for f in glob.glob(p, recursive=True):
                        if os.path.isdir(f) and not os.path.islink(f):
                            continue
                        out[f] = (cat, level)
        return out

    def _loop(self):
        while True:
            try:
                self.scan()
            except Exception as ex:
                print(f"! ошибка проверки автозапуска: {ex!r}", flush=True)
            time.sleep(self.interval)

    def scan(self):
        targets = self._targets()
        counts = {}
        for cat, _ in targets.values():
            counts[cat] = counts.get(cat, 0) + 1
        self.counts = counts
        upd = None
        seen = set()
        for path, (cat, level) in targets.items():
            seen.add(path)
            old = self.state.get(path)
            if old and old["mtime"] == self._mtime(path) and not old["sha"].startswith("link:"):
                continue
            fp = fingerprint(path)
            if not fp:
                continue
            sha, size, mtime, text = fp
            if old and old["sha"] == sha:
                if old["mtime"] != mtime:
                    self._save(path, cat, sha, size, mtime, text, old.get("content"))
                continue
            if upd is None:
                upd = updating()
            self._change(path, cat, level, "added" if not old else "modified",
                         old.get("content") if old else None, text, sha, upd)
            self._save(path, cat, sha, size, mtime, text, text)
        for path in [p for p in self.state if p not in seen]:
            old = self.state.pop(path)
            if upd is None:
                upd = updating()
            level = next((l for c, l, _, _ in CATEGORIES if c == old["category"]), "warning")
            self._change(path, old["category"], level, "removed", old.get("content"), None, None, upd)
            self.store.x("DELETE FROM persist WHERE path=?", (path,))
        self.first = False
        self.last_scan = time.time()

    @staticmethod
    def _mtime(path):
        try:
            return os.lstat(path).st_mtime
        except OSError:
            return None

    def _save(self, path, cat, sha, size, mtime, text, content):
        row = {"path": path, "category": cat, "sha": sha, "size": size, "mtime": mtime,
               "content": content}
        self.state[path] = row
        self.store.x("""INSERT INTO persist(path, category, sha, size, mtime, content, updated)
                        VALUES(?,?,?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET category=excluded.category,
                        sha=excluded.sha, size=excluded.size, mtime=excluded.mtime,
                        content=excluded.content, updated=excluded.updated""",
                     (path, cat, sha, size, mtime, content, time.time()))

    def _change(self, path, cat, level, change, old_text, new_text, sha, during_update):
        if self.first:
            return              # первый проход — просто запоминаем исходное состояние
        notes = []
        name = os.path.basename(path)
        if cat == "Команды в PATH" and change != "removed":
            shadow = [d for d in SYSTEM_BIN if os.path.exists(os.path.join(d, name))]
            if shadow and not path.startswith(("/usr/local/",)):
                level = "critical"
                notes.append(("critical", f"Файл называется так же, как системная команда "
                                          f"{os.path.join(shadow[0], name)}. Если папка стоит в PATH "
                                          "раньше системных, вместо настоящей команды будет "
                                          "запускаться этот файл (так крадут пароль sudo)."))
            elif level == "warning":
                level = "info"      # просто установили новую утилиту
        if name.startswith(("snap-", "snap.")) or "/snap" in path:
            level, notes = "info", notes + [("info", "Изменение от snapd (обновление snap-пакетов).")]
        if during_update and level != "critical":
            notes.append(("info", "Во время обновления пакетов (apt/dpkg) — скорее всего, это оно."))
            level = "info"
        if self.e.mode() == "learn" and level != "critical":
            level = "info"
        diff = ""
        if old_text is not None or new_text is not None:
            diff = "".join(difflib.unified_diff(
                (old_text or "").splitlines(True), (new_text or "").splitlines(True),
                fromfile="было", tofile="стало", n=1))[:6000]
        elif change != "removed":
            diff = f"двоичный файл, sha256 {sha[:16]}…"
        what = {"added": "Новый файл", "modified": "Изменён", "removed": "Удалён"}[change]
        aid = None
        if level in ("critical", "serious", "warning"):
            reasons = [("serious" if level != "warning" else "warning",
                        f"{what}: {path}. Категория «{cat}».")] + notes
            reasons.append(("info", "Если это сделали вы (установили программу, правили "
                                    "настройки) — отметьте просмотренным. Посмотрите вкладку "
                                    "«Запуски» за это время: кто мог это сделать."))
            if diff:
                reasons.append(("diff", diff))
            sev = "critical" if level in ("critical", "serious") else "warning"
            aid = self.e.alert(sev, "persist", path, f"persist:{path}|{sha}|{change}",
                               f"Изменение автозапуска: {cat}", f"{what}: {path}", reasons, [])
        self.store.x("""INSERT INTO persist_changes(ts, path, category, change, diff, level,
                        during_update, notes, alert_id) VALUES(?,?,?,?,?,?,?,?,?)""",
                     (time.time(), path, cat, change, diff, level, int(bool(during_update)),
                      "\n".join(t for _, t in notes), aid))
