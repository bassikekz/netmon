"""Кто читает секреты: ключи SSH, пароли и cookies браузеров, облачные токены, связку ключей,
Telegram, /etc/shadow. Механизм ядра fanotify (нужен root): ядро сообщает pid того, кто открыл
файл, ещё до того, как данные куда-то уйдут.

Профиль profile_files.yaml: категория -> программы, которым это можно.
"""
import ctypes
import ctypes.util
import glob
import os
import pwd
import struct
import threading
import time
from pathlib import Path

import yaml

FAN_CLOEXEC = 0x1
FAN_CLASS_NOTIF = 0x0
FAN_UNLIMITED_QUEUE = 0x10
FAN_MARK_ADD = 0x1
FAN_OPEN = 0x20
FAN_EVENT_ON_CHILD = 0x08000000
FAN_Q_OVERFLOW = 0x4000
O_RDONLY, O_LARGEFILE, O_CLOEXEC = 0, 0o100000, 0o2000000
AT_FDCWD = -100
META = struct.Struct("<IBBHQii")

BROWSER_NAMES = {"brave", "chrome", "chromium", "google-chrome", "firefox", "firefox-bin",
                 "msedge", "opera", "vivaldi", "yandex_browser", "chrome_crashpad_handler",
                 "crashpad_handler"}

# категория: (название, уровень, пояснение, шаблоны путей от домашней папки или абсолютные,
#             кому можно по умолчанию — короткие имена)
CATEGORIES = {
    "ssh": ("Ключи SSH", "critical",
            "Приватные ключи дают вход на ваши серверы и в GitHub без пароля.",
            ["~/.ssh"],
            {"ssh", "ssh-add", "ssh-agent", "ssh-keygen", "scp", "sftp", "sshd", "sshd-session",
             "sshd-auth", "git", "gnome-keyring-daemon", "seahorse", "ssh-keyscan", "rsync",
             "mosh-client", "gcr-ssh-agent"}),
    "browser": ("Пароли и cookies браузера", "critical",
                "Сохранённые пароли, cookies сессий (вход на сайты без пароля), автозаполнение.",
                ["~/.config/BraveSoftware/Brave-Browser/*", "~/.config/BraveSoftware/Brave-Browser/*/Network",
                 "~/snap/brave/*/.config/BraveSoftware/Brave-Browser/*",
                 "~/snap/brave/*/.config/BraveSoftware/Brave-Browser/*/Network",
                 "~/.config/google-chrome/*", "~/.config/google-chrome/*/Network",
                 "~/.config/chromium/*", "~/.config/chromium/*/Network",
                 "~/snap/chromium/common/chromium/*", "~/snap/chromium/common/chromium/*/Network",
                 "~/.config/microsoft-edge/*", "~/.config/vivaldi/*", "~/.config/opera",
                 "~/.mozilla/firefox/*", "~/snap/firefox/common/.mozilla/firefox/*"],
                BROWSER_NAMES),
    "cloud": ("Облачные и рабочие токены", "critical",
              "Ключи AWS/GCP/Azure, kubeconfig, Docker, GitHub CLI, git-credentials, npm/PyPI, Claude.",
              ["~/.aws", "~/.kube", "~/.config/gcloud", "~/.azure", "~/.docker/config.json",
               "~/.config/gh/hosts.yml", "~/.git-credentials", "~/.netrc", "~/.npmrc", "~/.pypirc",
               "~/.claude/.credentials.json", "~/.config/hub", "~/.terraform.d/credentials.tfrc.json",
               "~/.vault-token"],
              {"aws", "kubectl", "helm", "k9s", "gcloud", "az", "docker", "docker-credential-desktop",
               "gh", "git", "git-remote-https", "git-credential-libsecret", "npm", "node", "pip",
               "pip3", "twine", "terraform", "vault", "claude", "minikube", "kind", "lens",
               "dockerd", "containerd", "curl"}),
    "keyring": ("Связка ключей и GPG", "critical",
                "Хранилище паролей рабочего стола (Wi-Fi, почта, браузеры) и ключи GPG.",
                ["~/.local/share/keyrings", "~/.gnupg", "~/.gnupg/private-keys-v1.d"],
                {"gnome-keyring-daemon", "gpg", "gpg-agent", "gpgsm", "seahorse", "scdaemon",
                 "keyboxd", "dirmngr", "kwalletd5", "kwalletd6", "pass", "gpg2", "git",
                 "secret-tool", "gcr-viewer", "gpgconf"}),
    "messenger": ("Сессии мессенджеров", "critical",
                  "Файлы сессии Telegram: с ними вход в ваш аккаунт без кода.",
                  ["~/.local/share/TelegramDesktop/tdata",
                   "~/snap/telegram-desktop/*/.local/share/TelegramDesktop/tdata",
                   "~/.var/app/org.telegram.desktop/data/TelegramDesktop/tdata"],
                  {"telegram-desktop", "Telegram", "telegram", "Updater"}),
    "system": ("Пароли системы", "critical",
               "Хеши паролей пользователей: их подбирают, чтобы получить вход и root.",
               ["/etc/shadow", "/etc/gshadow", "/etc/security/opasswd"],
               {"unix_chkpwd", "sudo", "su", "login", "passwd", "sshd", "sshd-session", "sshd-auth",
                "gdm-session-worker", "polkit-agent-helper-1", "chpasswd", "usermod", "useradd",
                "userdel", "chage", "pwck", "grpck", "gpasswd", "groupadd", "groupdel", "cron",
                "systemd-homed", "accounts-daemon", "lightdm", "sddm-helper", "chfn", "chsh",
                "newgrp", "vipw", "pkexec", "pam_timestamp_check", "run0", "systemd-run",
                "dpkg", "unattended-upgr", "kscreenlocker_greet", "gnome-shell", "cockpit-session"}),
    "camera": ("Камера", "critical",
               "Кто включает веб-камеру. Шпионские программы снимают без вашего ведома.",
               ["/dev/video*"],
               BROWSER_NAMES | {"pipewire", "wireplumber", "zoom", "ZoomWebviewHost", "teams",
                                "teams-for-linux", "telegram-desktop", "Telegram", "obs", "cheese",
                                "snapshot", "guvcview", "kamoso", "v4l2-ctl", "v4l_id", "systemd-udevd",
                                "skypeforlinux", "slack", "discord", "Discord", "gnome-shell",
                                "xdg-desktop-portal", "upowerd", "fwupd", "howdy"}),
    "input": ("Клавиатура и мышь", "critical",
              "Чтение устройств ввода напрямую — так работают кейлоггеры: видят каждое нажатие, "
              "включая пароли.",
              ["/dev/input/event*"],
              {"systemd-logind", "Xorg", "Xwayland", "gnome-shell", "mutter", "kwin_wayland",
               "kwin_x11", "sway", "weston", "Hyprland", "acpid", "upowerd", "thermald",
               "iio-sensor-proxy", "systemd-udevd", "keyd", "input-remapper-service", "kanata",
               "fwupd", "gdm-wayland-session", "gdm-x-session", "gsd-media-keys", "gsd-power",
               "inputplumber", "steam", "libinput", "libinput-debug-events", "evtest",
               "touchegg", "fusuma", "ydotoold", "gnome-remote-desktop-daemon", "sddm-greeter",
               "plasmashell", "kded6", "kded5", "power-profiles-daemon", "tlp", "hid-sensor-hub",
               "brltty", "orca", "ibus-daemon", "fcitx5", "solaar", "piper", "ratbagd",
               "openrgb", "polychromatic", "gamemoded", "upower"}),
    "mic": ("Микрофон", "critical",
            "Кто записывает звук (по данным PipeWire).",
            [],
            BROWSER_NAMES | {"zoom", "ZoomWebviewHost", "teams", "teams-for-linux",
                             "telegram-desktop", "Telegram", "obs", "discord", "Discord", "slack",
                             "skypeforlinux", "audacity", "pavucontrol", "gnome-control-center",
                             "gnome-shell", "plasmashell", "kmix", "easyeffects", "pwvucontrol",
                             "helvum", "qpwgraph", "gnome-sound-recorder", "signal-desktop",
                             "Signal", "whatsapp", "element-desktop", "speech-dispatcher",
                             "pipewire", "wireplumber", "pipewire-pulse", "ardour", "mumble"}),
    "screen": ("Запись экрана или камеры", "critical",
               "Видеопоток через PipeWire: демонстрация экрана, запись экрана или камера через портал.",
               [],
               BROWSER_NAMES | {"gnome-shell", "xdg-desktop-portal", "xdg-desktop-portal-gnome",
                                "xdg-desktop-portal-kde", "obs", "zoom", "ZoomWebviewHost", "teams",
                                "teams-for-linux", "telegram-desktop", "Telegram", "discord",
                                "Discord", "slack", "kooha", "spectacle", "simplescreenrecorder",
                                "vokoscreenNG", "krfb", "gnome-remote-desktop-daemon", "wireplumber",
                                "pipewire", "snapshot", "cheese", "peek", "gpu-screen-recorder"}),
    "honey": ("Приманка", "critical",
              "Фальшивый секрет, созданный netmon. Обычным программам он не нужен: кто его "
              "открыл — ищет пароли и ключи.",
              [],
              {"gnome-keyring-daemon", "gcr-ssh-agent"}),
}
ALERT_TITLE = {"camera": "Включена камера", "input": "Чтение клавиатуры (кейлоггер?)",
               "mic": "Запись с микрофона", "screen": "Запись экрана или камеры",
               "honey": "Тронута приманка"}
# индексаторы и резервное копирование читают всё подряд
ALWAYS_OK = {"tracker-miner-fs-3", "tracker-extract-3", "baloo_file", "baloo_file_extractor",
             "deja-dup", "duplicity", "borg", "restic", "rsnapshot", "timeshift", "updatedb",
             "clamscan", "clamd", "freshclam", "rkhunter", "chkrootkit", "aide", "netmon"}
# в браузерных папках ловим только эти файлы
BROWSER_FILES = {"Login Data", "Login Data For Account", "Cookies", "Web Data", "Local State",
                 "logins.json", "key4.db", "cookies.sqlite", "signons.sqlite", "formhistory.sqlite",
                 "Login Data-journal", "Cookies-journal"}
TELEGRAM_SKIP = ("user_data", "emoji", "tdummy")


def homes():
    out = []
    for p in pwd.getpwall():
        if p.pw_uid >= 1000 and p.pw_uid < 65000 and os.path.isdir(p.pw_dir):
            out.append(p.pw_dir)
    if os.path.isdir("/root"):
        out.append("/root")
    return out


def expand(pattern):
    if pattern.startswith("~/"):
        res = []
        for h in homes():
            res += glob.glob(os.path.join(h, pattern[2:]))
        return res
    return glob.glob(pattern)


class FileMonitor:
    def __init__(self, engine, profile_path):
        self.e = engine
        self.path = Path(profile_path)
        self.prof = (yaml.safe_load(self.path.read_text()) or {}) if self.path.exists() else {}
        for c in CATEGORIES:
            self.prof.setdefault(c, [])
        self.dirty = False
        self.fd = None
        self.error = None
        self.marked = {}           # path -> категория
        self.honey = set()         # пути приманок (заполняет honey.Honey)
        self.last = {}             # (exe, path) -> ts — не спамить
        self.lib = None
        self.mypid = os.getpid()
        self.events = 0

    # -- запуск -----------------------------------------------------------------
    def start(self):
        if not self.e.root:
            self.error = "нужен root"
            return
        try:
            self.lib = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
            self.lib.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
            self.lib.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64,
                                               ctypes.c_int, ctypes.c_char_p]
            fd = self.lib.fanotify_init(FAN_CLOEXEC | FAN_CLASS_NOTIF | FAN_UNLIMITED_QUEUE,
                                        O_RDONLY | O_LARGEFILE | O_CLOEXEC)
            if fd < 0:
                raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
            self.fd = fd
        except (OSError, AttributeError) as ex:
            self.error = f"fanotify недоступен: {ex}"
            print(f"! {self.error}", flush=True)
            return
        self._mark_all()
        threading.Thread(target=self._reader, daemon=True, name="fanotify").start()
        threading.Thread(target=self._remark_loop, daemon=True, name="fanotify-mark").start()

    def _mark(self, path, cat):
        if path in self.marked:
            return
        mask = FAN_OPEN | (FAN_EVENT_ON_CHILD if os.path.isdir(path) else 0)
        r = self.lib.fanotify_mark(self.fd, FAN_MARK_ADD, mask, AT_FDCWD, path.encode())
        if r == 0:
            self.marked[path] = cat

    def _mark_all(self):
        for cat, (_, _, _, pats, _) in CATEGORIES.items():
            for pat in pats:
                for p in expand(pat):
                    if cat == "browser" and os.path.isdir(p) and not (
                            os.path.basename(p) in ("Default", "Network", "opera") or
                            os.path.basename(p).startswith("Profile ") or
                            os.path.exists(os.path.join(p, "logins.json")) or
                            os.path.exists(os.path.join(p, "cookies.sqlite"))):
                        continue
                    self._mark(p, cat)

    def _remark_loop(self):
        while True:
            time.sleep(300)          # новые профили браузера, появившиеся ~/.aws и т.п.
            try:
                self._mark_all()
            except Exception:
                pass
            if self.dirty and self.e.mode() == "monitor":
                self.save()

    # -- события --------------------------------------------------------------------
    def _reader(self):
        while True:
            try:
                buf = os.read(self.fd, 64 * 1024)
            except InterruptedError:
                continue
            except OSError as ex:
                self.error = str(ex)
                return
            off = 0
            while off + META.size <= len(buf):
                ev_len, _, _, _, mask, fd, pid = META.unpack_from(buf, off)
                off += ev_len if ev_len else META.size
                path = None
                if fd >= 0:
                    try:
                        path = os.readlink(f"/proc/self/fd/{fd}")
                    except OSError:
                        pass
                    finally:
                        os.close(fd)
                if mask & FAN_Q_OVERFLOW or not path or pid == self.mypid:
                    continue
                self.events += 1
                try:
                    self._handle(pid, path)
                except Exception as ex:
                    print(f"! filemon: {ex!r}", flush=True)

    def _category(self, path):
        if path in self.honey:
            return "honey"
        cat = self.marked.get(path) or self.marked.get(os.path.dirname(path))
        if not cat:
            return None
        base = os.path.basename(path)
        if cat == "browser" and base not in BROWSER_FILES:
            return None
        if cat == "messenger" and any(s in path for s in TELEGRAM_SKIP):
            return None
        if cat == "ssh" and (base.endswith(".pub") or base in (
                "known_hosts", "known_hosts.old", "config", "environment", "authorized_keys",
                "authorized_keys2", "rc")):
            return None          # не секреты; изменения authorized_keys ловит «Автозапуск»
        return cat

    def mark_path(self, path, cat):
        """Для приманок: поставить метку на файл (если fanotify работает)."""
        if self.fd is not None and self.lib is not None:
            self.marked.pop(path, None)
            self._mark(path, cat)

    def _handle(self, pid, path):
        cat = self._category(path)
        if not cat:
            return
        self.access(cat, pid, path)

    def access(self, cat, pid, path, info=None):
        """Решение по доступу: можно / выучить / тревога. Зовут fanotify и PipeWire."""
        info = info or self.e.procs.info(pid)
        exe = info["exe"]
        name = os.path.basename((info.get("real") or exe).split(" ")[0])
        comm = info.get("comm") or name
        allowed = CATEGORIES[cat][4]
        if (comm in ALWAYS_OK or name in ALWAYS_OK) and cat not in ("camera", "mic", "screen", "input"):
            return
        ok = (name in allowed or comm in allowed or exe in self.prof.setdefault(cat, [])
              or (cat == "browser" and self._own_browser(name, path)))
        now = time.time()
        k = (exe, path)
        if now - self.last.get(k, 0) < 600:
            return
        self.last[k] = now
        if len(self.last) > 5000:
            self.last.clear()
        learn = self.e.mode() == "learn" and cat != "honey"     # приманки не выучиваются
        if not ok and learn:
            self.prof[cat] = sorted(set(self.prof[cat]) | {exe})
            self.dirty = True
            ok = True
        aid = None
        if not ok:
            aid = self._alert(cat, info, exe, name, path, pid)
        self.e.store.add_file_access({"ts": now, "exe": exe, "pid": pid, "comm": comm,
                                      "user": info.get("user"), "path": path, "category": cat,
                                      "allowed": int(ok), "tty": int(bool(info.get("tty"))),
                                      "parent": info.get("parent"), "alert_id": aid})

    @staticmethod
    def _own_browser(name, path):
        p = path.lower()
        return (("brave" in p and "brave" in name) or ("chrom" in p and "chrom" in name) or
                ("firefox" in p and "firefox" in name) or ("vivaldi" in p and "vivaldi" in name) or
                ("opera" in p and "opera" in name) or ("edge" in p and "msedge" in name))

    def _alert(self, cat, info, exe, name, path, pid):
        title, level, why, _, _ = CATEGORIES[cat]
        tty = bool(info.get("tty"))
        sev = "warning" if tty and cat not in ("honey", "input") else level
        from .execmon import ancestors
        chain = " ← ".join(c["name"] for c in ancestors(pid, 5))
        verb = {"mic": "записывает", "screen": "получает видеопоток:"}.get(cat, "открыл")
        reasons = [("critical" if sev == "critical" else "warning",
                    f"{name} {verb} {path}. {why}"),
                   ("info", f"Кто запустил: {chain or info.get('parent') or '?'}."),
                   ("info", f"Командная строка: {(info.get('cmdline') or '')[:300]}.")]
        if tty:
            reasons.append(("info", "Запущено из терминала — возможно, это вы сами "
                                    "(cat, cp, grep, редактор, evtest)."))
        elif cat in ("camera", "mic", "screen"):
            reasons.append(("serious", "Если вы сейчас не в звонке и не записываете — "
                                       "программа следит за вами. Завершите её и проверьте, "
                                       "откуда она запущена."))
        elif cat == "input":
            reasons.append(("serious", "Обычным программам клавиатуру напрямую читать не нужно — "
                                       "нажатия им передаёт рабочий стол."))
        else:
            reasons.append(("serious", "Так начинают воры паролей и ключей: читают эти файлы, "
                                       "затем отправляют их на свой сервер. Проверьте вкладки "
                                       "«Данные» и «Лента» по этой программе."))
        allow_label = {"honey": f"Разрешить {name} читать приманки (например, ваш бэкап)"}.get(
            cat, f"Разрешить {name} доступ: {title.lower()}")
        return self.e.alert(sev, "file", exe, f"file:{exe}|{cat}",
                            ALERT_TITLE.get(cat, f"Чтение секретов: {title}"),
                            f"{name} (pid {pid}) → {path}", reasons,
                            [{"label": allow_label, "type": "file_allow", "category": cat}],
                            ctx={"pid": pid})

    def allow(self, cat, exe):
        if cat in self.prof:
            self.prof[cat] = sorted(set(self.prof[cat]) | {exe})
            self.save()

    def save(self):
        header = ("# Кому можно читать секреты (netmon). Категории: "
                  + ", ".join(CATEGORIES) + "\n")
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(header + yaml.safe_dump(self.prof, allow_unicode=True, sort_keys=True))
        tmp.replace(self.path)
        self.dirty = False

    def status(self):
        per = {}
        for p, c in self.marked.items():
            per.setdefault(c, []).append(p)
        return {"active": self.fd is not None and not self.error, "error": self.error,
                "events": self.events,
                "categories": [{"id": c, "name": v[0], "desc": v[2], "watched": sorted(per.get(c, [])),
                                "allowed": sorted(v[4]), "learned": self.prof.get(c, [])}
                               for c, v in CATEGORIES.items()]}
