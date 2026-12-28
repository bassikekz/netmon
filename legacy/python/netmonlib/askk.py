"""Режим «спрашивать» в ядре: соединение новой программы не начинается вовсе.

Пробы (collect.ask_text) стоят на connect()/sendto(): для программ, чей файл принадлежит не
root или доступен на запись группе/всем (скачанное, собранное, ~/…, /tmp, AppImage), и которых
нет в карте @ask_ok, системный вызов возвращает EPERM до отправки первого пакета, а в netmon
приходит строка D. Программы из пакетов (файлы root) так не блокируются — для них остаётся
обычный режим (cgroup).

Карты bpftrace меняются через bpftool: @ask_on[0] — включено, @ask_ok[ключ] — разрешено.
Ключ: (s_dev ядра << 40) ^ inode файла. После обновления программы (новый inode) первое
соединение отклоняется, netmon видит D, узнаёт программу из профиля и сразу разрешает новый
inode — программа повторяет попытку.
"""
import glob
import json
import os
import shutil
import subprocess
import threading


def kdev(st_dev):
    return (os.major(st_dev) << 20) | os.minor(st_dev)


def key_of(path):
    st = os.stat(path)
    return ((kdev(st.st_dev) << 40) ^ st.st_ino) & 0xffffffffffffffff


def untrusted(path):
    try:
        st = os.stat(path)
    except OSError:
        return False
    return st.st_uid != 0 or bool(st.st_mode & 0o022)


def _hex8(v):
    return [f"{b:02x}" for b in int(v & 0xffffffffffffffff).to_bytes(8, "little")]


class AskKernel:
    def __init__(self, engine):
        self.e = engine
        self.lock = threading.Lock()
        self.maps = {}           # имя -> id
        self.error = None
        self.on = False
        self.allowed = set()
        self.keys = engine.state.setdefault("ask_keys", {})     # exe -> [ключи из строк D]

    # ------------------------------------------------------------ карты
    def find_maps(self, pid=None):
        if not shutil.which("bpftool"):
            self.error = "нет bpftool (sudo apt install linux-tools-common)"
            return False
        try:
            out = subprocess.run(["bpftool", "-j", "map", "show"], capture_output=True,
                                 text=True, timeout=10).stdout
            maps = json.loads(out or "[]")
        except (OSError, ValueError, subprocess.SubprocessError) as ex:
            self.error = f"bpftool: {ex}"
            return False
        if pid is None and getattr(self.e, "bpf", None) is not None and \
                getattr(self.e.bpf, "proc", None) is not None:
            pid = self.e.bpf.proc.pid
        found = {}
        for m in maps:
            n = m.get("name", "")
            owners = {p.get("pid") for p in m.get("pids") or []}
            if pid and owners and pid not in owners:
                continue
            for want in ("ask_on", "ask_ok"):
                if n in (want, "AT_" + want) and m.get("id", 0) > found.get(want, 0):
                    found[want] = m["id"]
        if len(found) < 2:
            self.error = "карты @ask_on/@ask_ok не найдены (пробы не загружены?)"
            return False
        self.maps, self.error = found, None
        return True

    def _update(self, name, key, val):
        mid = self.maps.get(name)
        if not mid:
            return False
        r = subprocess.run(["bpftool", "map", "update", "id", str(mid), "key", "hex", *_hex8(key),
                            "value", "hex", *_hex8(val)], capture_output=True, text=True, timeout=5)
        if r.returncode != 0:
            # карта могла смениться (перезапуск проб) — найти заново и повторить один раз
            if self.find_maps():
                r = subprocess.run(["bpftool", "map", "update", "id", str(self.maps[name]), "key",
                                    "hex", *_hex8(key), "value", "hex", *_hex8(val)],
                                   capture_output=True, text=True, timeout=5)
            if r.returncode != 0:
                self.error = (r.stderr or "bpftool map update").strip()[:200]
                return False
        return True

    # ------------------------------------------------------------ управление
    def apply(self):
        """Включить/выключить по настройке ask_new; при включении — разрешить все программы
        профиля, которые лежат не в системных файлах."""
        want = self.e.settings.get("ask_new", "off") != "off" and self.e.source == "bpftrace"
        with self.lock:
            if not self.find_maps():
                self.on = False
                return
            if want:
                for exe in list(self.e.profile):
                    self.allow_exe(exe)
            if self._update("ask_on", 0, 1 if want else 0):
                self.on = want

    def allow_exe(self, exe):
        """Разрешить все текущие файлы программы (профильный ключ может содержать *)."""
        path = exe.split(" ")[0]
        paths = glob.glob(path) if "*" in path else [path]
        n = 0
        for p in paths:
            try:
                real = os.path.realpath(p)
                if os.path.isfile(real) and untrusted(real):
                    k = key_of(real)
                    if k not in self.allowed and self._update("ask_ok", k, 1):
                        self.allowed.add(k)
                    n += 1
            except OSError:
                continue
        for k in self.keys.get(exe, []):
            if k not in self.allowed and self._update("ask_ok", k, 1):
                self.allowed.add(k)
                n += 1
        return n

    def allow_key(self, k):
        if k not in self.allowed and self._update("ask_ok", k, 1):
            self.allowed.add(k)

    def note(self, exe, k):
        lst = self.keys.setdefault(exe, [])
        if k not in lst:
            lst.append(k)
            del lst[:-5]

    def status(self):
        return {"on": self.on, "error": self.error, "allowed": len(self.allowed),
                "available": bool(self.maps)}
