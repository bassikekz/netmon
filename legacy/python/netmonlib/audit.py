"""Проверка настроек безопасности компьютера: что открыто, что не включено, как исправить.

Каждая проверка → {id, group, title, status: ok|warn|bad|info, detail, fix, why}.
Запускается при старте, раз в сутки и по кнопке; результат хранится в памяти.
Ничего не меняет — только смотрит и подсказывает команду.
"""
import base64
import glob
import grp
import os
import pwd
import re
import shutil
import subprocess
import threading
import time


def _run(cmd, timeout=15, user=None):
    try:
        if user is not None and os.geteuid() == 0:
            pw = pwd.getpwnam(user)
            cmd = ["setpriv", f"--reuid={pw.pw_uid}", f"--regid={pw.pw_gid}", "--init-groups",
                   "env", f"HOME={pw.pw_dir}", f"XDG_RUNTIME_DIR=/run/user/{pw.pw_uid}",
                   f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{pw.pw_uid}/bus"] + cmd
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.SubprocessError) as ex:
        return -1, "", str(ex)


def _read(path, limit=1 << 20):
    try:
        with open(path, errors="replace") as f:
            return f.read(limit)
    except OSError:
        return None


def human_users():
    out = []
    for p in pwd.getpwall():
        if 1000 <= p.pw_uid < 65000 and not p.pw_shell.endswith(("nologin", "false")):
            out.append(p)
    return out


def ssh_key_encrypted(path):
    """True/False — зашифрован ли приватный ключ; None — не ключ."""
    t = _read(path, 65536)
    if not t or "PRIVATE KEY" not in t:
        return None
    if "BEGIN OPENSSH PRIVATE KEY" in t:
        try:
            body = "".join(l for l in t.splitlines() if l and "-----" not in l)
            raw = base64.b64decode(body)
            assert raw.startswith(b"openssh-key-v1\0")
            n = int.from_bytes(raw[15:19], "big")
            return raw[19:19 + n] != b"none"
        except Exception:
            return None
    if "ENCRYPTED" in t:            # PEM: Proc-Type: 4,ENCRYPTED или ENCRYPTED PRIVATE KEY
        return True
    return False


class Audit:
    def __init__(self, engine):
        self.e = engine
        self.results = []
        self.ts = None
        self.running = False
        self.lock = threading.Lock()

    def start(self):
        threading.Thread(target=self._loop, daemon=True, name="audit").start()

    def _loop(self):
        time.sleep(60)
        while True:
            self.run()
            time.sleep(86400)

    def run_async(self):
        if not self.running:
            threading.Thread(target=self.run, daemon=True, name="audit-now").start()

    def run(self):
        with self.lock:
            if self.running:
                return self.results
            self.running = True
        out = []
        try:
            for fn in (self.firewall, self.listening, self.docker, self.ssh_server, self.ssh_keys,
                       self.cloud_creds, self.updates, self.reboot, self.sudo, self.kernel,
                       self.secure_boot, self.disk, self.screen_lock, self.autologin,
                       self.kdeconnect, self.browser_ext_hint, self.pentest_isolation,
                       self.netmon_self):
                try:
                    r = fn()
                    out.extend(r if isinstance(r, list) else [r] if r else [])
                except Exception as ex:
                    out.append(self._r(fn.__name__, "Прочее", fn.__name__, "info",
                                       f"проверка не удалась: {ex!r}"))
        finally:
            with self.lock:
                self.results, self.ts, self.running = out, time.time(), False
        return out

    @staticmethod
    def _r(id_, group, title, status, detail, fix=None, why=None):
        return {"id": id_, "group": group, "title": title, "status": status, "detail": detail,
                "fix": fix, "why": why}

    def status(self):
        with self.lock:
            res = list(self.results)
        n = {s: sum(1 for r in res if r["status"] == s) for s in ("ok", "warn", "bad", "info")}
        return {"ts": self.ts, "running": self.running, "results": res, "counts": n}

    # ------------------------------------------------------------ сеть
    def firewall(self):
        rc, out, _ = _run(["nft", "list", "ruleset"])
        if rc != 0:
            return self._r("fw", "Сеть", "Файрвол на входящие", "info",
                           "не удалось прочитать правила nftables")
        drop_input = False
        for m in re.finditer(r"chain (\S+) \{\s*type filter hook input priority [^;]+; "
                             r"policy (\w+);", out):
            if m.group(2) == "drop":
                drop_input = True
        ufw = _read("/etc/ufw/ufw.conf") or ""
        ufw_on = "ENABLED=yes" in ufw
        if drop_input or ufw_on:
            return self._r("fw", "Сеть", "Файрвол на входящие", "ok",
                           "входящие соединения по умолчанию запрещены" +
                           (" (ufw)" if ufw_on else ""))
        return self._r("fw", "Сеть", "Файрвол на входящие", "bad",
                       "входящие не фильтруются: любой порт, открытый программой на 0.0.0.0, "
                       "доступен всем в той же сети (кафе, гостиница, офис)",
                       "sudo ufw default deny incoming && sudo ufw default allow outgoing && "
                       "sudo ufw enable",
                       "Docker публикует порты в обход ufw — для него см. отдельную проверку.")

    def listening(self):
        rc, out, _ = _run(["ss", "-Htlnup"])
        if rc != 0:
            return None
        exposed = []
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 5:
                continue
            local = parts[4]
            host, _, port = local.rpartition(":")
            host = host.strip("[]").split("%")[0]
            if host in ("0.0.0.0", "*", "::"):
                m = re.search(r'users:\(\("([^"]+)"', line)
                exposed.append(f"{parts[0]}/{port} ({m.group(1) if m else '?'})")
        exposed = sorted(set(exposed))
        if not exposed:
            return self._r("listen", "Сеть", "Порты, открытые в сеть", "ok",
                           "все службы слушают только этот компьютер")
        return self._r("listen", "Сеть", "Порты, открытые в сеть",
                       "warn" if len(exposed) < 6 else "bad",
                       "доступны с других устройств сети: " + ", ".join(exposed[:20]),
                       "закройте ненужные службы (sudo systemctl disable --now ИМЯ) или "
                       "привяжите их к 127.0.0.1",
                       "Каждый открытый порт — дверь, через которую атакуют без вашего участия.")

    def docker(self):
        out = []
        members = []
        try:
            members = grp.getgrnam("docker").gr_mem
        except KeyError:
            pass
        if members:
            out.append(self._r("docker_group", "Docker", "Группа docker", "warn",
                               f"в группе docker: {', '.join(members)} — это равносильно root: "
                               "любая программа под этим пользователем может смонтировать "
                               "весь диск в контейнер",
                               f"sudo gpasswd -d {members[0]} docker   # и запускать через sudo "
                               "docker, или rootless Docker / Podman"))
        if shutil.which("docker"):
            rc, ps, _ = _run(["docker", "ps", "--format", "{{.Names}}\t{{.Ports}}"])
            pub = []
            for line in ps.splitlines():
                name, _, ports = line.partition("\t")
                for m in re.finditer(r"(0\.0\.0\.0|\[::\]|:::):(\d+)->", ports):
                    pub.append(f"{name}:{m.group(2)}")
            if pub:
                out.append(self._r("docker_ports", "Docker", "Порты контейнеров", "bad",
                                   "опубликованы на все интерфейсы (в обход ufw!): " +
                                   ", ".join(sorted(set(pub))[:15]),
                                   "в docker run / compose пишите -p 127.0.0.1:ПОРТ:ПОРТ",
                                   "Docker сам добавляет правила iptables раньше ufw, поэтому "
                                   "файрвол эти порты не закрывает."))
            elif rc == 0:
                out.append(self._r("docker_ports", "Docker", "Порты контейнеров", "ok",
                                   "запущенные контейнеры не публикуют порты наружу"))
        return out

    def ssh_server(self):
        rc, out, _ = _run(["systemctl", "is-active", "ssh"])
        active = out.strip() == "active"
        if not active:
            rc2, out2, _ = _run(["systemctl", "is-active", "ssh.socket"])
            active = out2.strip() == "active"
        if not active:
            return self._r("sshd", "Доступ", "SSH-сервер", "ok", "не запущен")
        rc, cfg, _ = _run(["sshd", "-T"])
        pw = re.search(r"^passwordauthentication (\w+)", cfg, re.M)
        root = re.search(r"^permitrootlogin (\S+)", cfg, re.M)
        bad = []
        if pw and pw.group(1) == "yes":
            bad.append("вход по паролю разрешён")
        if root and root.group(1) == "yes":
            bad.append("root может входить")
        if bad:
            return self._r("sshd", "Доступ", "SSH-сервер", "bad", "запущен; " + ", ".join(bad),
                           "в /etc/ssh/sshd_config.d/hardening.conf: PasswordAuthentication no, "
                           "PermitRootLogin no; затем sudo systemctl reload ssh. Не нужен — "
                           "sudo systemctl disable --now ssh")
        return self._r("sshd", "Доступ", "SSH-сервер", "warn",
                       "запущен (только ключи). Если не заходите на этот компьютер по SSH — "
                       "выключите", "sudo systemctl disable --now ssh")

    def ssh_keys(self):
        plain, enc = [], []
        for u in human_users():
            for p in glob.glob(os.path.join(u.pw_dir, ".ssh", "*")):
                if p.endswith((".pub", "known_hosts", "known_hosts.old", "config",
                               "authorized_keys")) or not os.path.isfile(p):
                    continue
                if p in (self.e.state.get("honey") or {}) or self.e.honey.find_in(
                        (_read(p, 65536) or "").encode()):
                    continue                       # приманка
                r = ssh_key_encrypted(p)
                if r is True:
                    enc.append(p)
                elif r is False:
                    plain.append(p)
        if plain:
            return self._r("sshkeys", "Секреты", "SSH-ключи без пароля", "bad",
                           "ключ без пароля: " + ", ".join(plain) +
                           ". Украденный файл сразу даёт вход на ваши серверы и в GitHub",
                           f"ssh-keygen -p -f {plain[0]}   # задать пароль; ssh-agent "
                           "запомнит его на сессию. Ещё лучше — ключ на YubiKey: "
                           "ssh-keygen -t ed25519-sk")
        if enc:
            return self._r("sshkeys", "Секреты", "SSH-ключи", "ok",
                           f"все {len(enc)} ключей защищены паролем")
        return self._r("sshkeys", "Секреты", "SSH-ключи", "info", "приватных ключей не найдено")

    def cloud_creds(self):
        found = []
        for u in human_users():
            for rel, what in ((".aws/credentials", "AWS"), (".kube/config", "Kubernetes"),
                              (".config/gcloud/credentials.db", "Google Cloud"),
                              (".azure/msal_token_cache.json", "Azure"),
                              (".docker/config.json", "Docker registry"),
                              (".git-credentials", "git (пароли/токены открытым текстом)"),
                              (".npmrc", "npm-токен"), (".pypirc", "PyPI-токен"),
                              (".config/gh/hosts.yml", "GitHub CLI")):
                p = os.path.join(u.pw_dir, rel)
                if not os.path.isfile(p):
                    continue
                if rel == ".docker/config.json" and '"auth"' not in (_read(p) or ""):
                    continue
                if rel in (".npmrc", ".pypirc") and not re.search(
                        r"(_authToken|password)", _read(p) or ""):
                    continue
                found.append(f"{what}: ~/{rel}")
        if not found:
            return self._r("creds", "Секреты", "Токены облаков в файлах", "ok",
                           "открытых токенов в стандартных местах нет")
        return self._r("creds", "Секреты", "Токены облаков в файлах", "warn",
                       "лежат открытым текстом: " + "; ".join(found) +
                       ". Любая программа под вашим пользователем может их прочитать "
                       "(netmon сообщит, если это не та программа)",
                       "AWS: aws-vault; git: git config --global credential.helper libsecret; "
                       "kube: короткоживущие токены (oidc). Ненужные — удалить")

    # ------------------------------------------------------------ система
    def updates(self):
        out = []
        auto = " ".join(_read(p) or "" for p in glob.glob("/etc/apt/apt.conf.d/*"))
        if re.search(r'APT::Periodic::Unattended-Upgrade\s+"1"', auto):
            out.append(self._r("autoupd", "Система", "Автоматические обновления безопасности",
                               "ok", "unattended-upgrades включён"))
        else:
            out.append(self._r("autoupd", "Система", "Автоматические обновления безопасности",
                               "bad", "не включены — исправления уязвимостей ставятся только "
                               "вручную", "sudo apt install unattended-upgrades && "
                               "sudo dpkg-reconfigure -plow unattended-upgrades"))
        rc, lst, _ = _run(["apt", "list", "--upgradable"], timeout=60)
        if rc == 0:
            pk = [l for l in lst.splitlines() if "/" in l]
            sec = [l for l in pk if "-security" in l]
            st = "bad" if len(sec) > 5 else "warn" if pk else "ok"
            out.append(self._r("pending", "Система", "Ожидающие обновления", st,
                               f"доступно {len(pk)} обновлений, из них безопасности: {len(sec)}"
                               if pk else "система обновлена",
                               "sudo apt update && sudo apt full-upgrade" if pk else None))
        if shutil.which("snap"):
            rc, s, _ = _run(["snap", "refresh", "--list"], timeout=30)
            n = max(0, len([l for l in s.splitlines() if l.strip()]) - 1)
            if n:
                out.append(self._r("snaps", "Система", "Обновления snap", "info",
                                   f"ожидают обновления: {n}", "sudo snap refresh"))
        return out

    def reboot(self):
        if os.path.exists("/var/run/reboot-required"):
            pk = (_read("/var/run/reboot-required.pkgs") or "").split()
            return self._r("reboot", "Система", "Нужна перезагрузка", "warn",
                           "обновления ядра/библиотек не вступили в силу" +
                           (f": {', '.join(pk[:6])}" if pk else ""),
                           "перезагрузите компьютер, когда удобно")
        return None

    def sudo(self):
        nopw = []
        for p in ["/etc/sudoers"] + glob.glob("/etc/sudoers.d/*"):
            for line in (_read(p) or "").splitlines():
                l = line.split("#", 1)[0].strip()
                if "NOPASSWD" in l:
                    nopw.append(f"{os.path.basename(p)}: {l[:80]}")
        cfg = " ".join(_read(p) or "" for p in ["/etc/sudoers"] + glob.glob("/etc/sudoers.d/*"))
        out = []
        if nopw:
            out.append(self._r("sudo_nopw", "Доступ", "sudo без пароля", "bad",
                               "; ".join(nopw[:5]) + ". Любая программа под этим "
                               "пользователем сразу получает root",
                               "sudo visudo -f ФАЙЛ   # убрать NOPASSWD"))
        else:
            out.append(self._r("sudo_nopw", "Доступ", "sudo без пароля", "ok",
                               "sudo всегда спрашивает пароль"))
        m = re.search(r"timestamp_timeout\s*=\s*(-?\d+)", cfg)
        if m and (int(m.group(1)) < 0 or int(m.group(1)) > 15):
            out.append(self._r("sudo_ts", "Доступ", "Пароль sudo запоминается", "warn",
                               f"timestamp_timeout={m.group(1)} мин — долго",
                               "Defaults timestamp_timeout=5"))
        return out

    def kernel(self):
        want = {
            "kernel/yama/ptrace_scope": (1, "чужие процессы нельзя читать через ptrace "
                                            "(кража паролей из памяти браузера)"),
            "kernel/kptr_restrict": (1, "адреса ядра скрыты (мешает эксплойтам)"),
            "kernel/dmesg_restrict": (1, "журнал ядра только для root"),
            "kernel/unprivileged_bpf_disabled": (1, "eBPF только для root"),
            "fs/protected_symlinks": (1, "защита от подмены ссылок в /tmp"),
            "fs/protected_hardlinks": (1, ""),
            "fs/protected_regular": (1, ""),
            "net/ipv4/conf/all/rp_filter": (1, "защита от подделки адресов"),
            "net/ipv4/conf/all/accept_redirects": (0, "не принимать ICMP-перенаправления "
                                                      "(подмена маршрута в чужой сети)"),
            "net/ipv6/conf/all/accept_redirects": (0, ""),
            "kernel/kexec_load_disabled": (None, ""),
        }
        bad, ok = [], 0
        for k, (v, why) in want.items():
            cur = _read("/proc/sys/" + k)
            if cur is None or v is None:
                continue
            try:
                c = int(cur.split()[0])
            except (ValueError, IndexError):
                continue
            good = c >= v if v else c == 0
            if k.endswith("rp_filter"):
                good = c in (1, 2)
            if good:
                ok += 1
            else:
                bad.append((k.replace("/", "."), v, why))
        if not bad:
            return self._r("sysctl", "Система", "Защитные настройки ядра", "ok",
                           f"все {ok} проверенных параметров в безопасном значении")
        return self._r("sysctl", "Система", "Защитные настройки ядра", "warn",
                       "; ".join(f"{k} (нужно {v}{' — ' + w if w else ''})" for k, v, w in bad),
                       "printf '" + "\\n".join(f"{k} = {v}" for k, v, _ in bad) +
                       "\\n' | sudo tee /etc/sysctl.d/90-hardening.conf && sudo sysctl --system")

    def secure_boot(self):
        files = glob.glob("/sys/firmware/efi/efivars/SecureBoot-*")
        if not os.path.isdir("/sys/firmware/efi"):
            return self._r("sb", "Загрузка", "Secure Boot", "info", "загрузка не через UEFI")
        if files:
            try:
                with open(files[0], "rb") as f:
                    on = f.read()[-1] == 1
            except OSError:
                on = None
            if on:
                return self._r("sb", "Загрузка", "Secure Boot", "ok", "включён")
            if on is False:
                return self._r("sb", "Загрузка", "Secure Boot", "warn",
                               "выключен: загрузчик и ядро могут быть подменены (буткит)",
                               "включите Secure Boot в настройках UEFI (BIOS)")
        return self._r("sb", "Загрузка", "Secure Boot", "info", "состояние неизвестно")

    def disk(self):
        rc, out, _ = _run(["lsblk", "-rno", "NAME,TYPE,MOUNTPOINT"])
        crypt = [l for l in out.splitlines() if " crypt " in f" {l} "]
        rc2, root, _ = _run(["findmnt", "-no", "SOURCE", "/"])
        root = root.strip()
        rc3, deps, _ = _run(["lsblk", "-sno", "TYPE", root]) if root else (1, "", "")
        if "crypt" in deps.split():
            return self._r("luks", "Загрузка", "Шифрование диска", "ok",
                           "системный раздел зашифрован (LUKS)")
        return self._r("luks", "Загрузка", "Шифрование диска",
                       "warn" if not crypt else "info",
                       "системный раздел не зашифрован: при краже ноутбука или выносе диска "
                       "все файлы, ключи и сессии браузера читаются без пароля",
                       "только переустановкой с шифрованием (Ubuntu: «Advanced features → "
                       "LVM and encryption») — сначала резервная копия")

    def screen_lock(self):
        out = []
        for u in human_users():
            rc, v, _ = _run(["gsettings", "get", "org.gnome.desktop.screensaver",
                             "lock-enabled"], user=u.pw_name)
            if rc != 0:
                continue
            rc2, d, _ = _run(["gsettings", "get", "org.gnome.desktop.session", "idle-delay"],
                             user=u.pw_name)
            delay = int(re.sub(r"\D", "", d) or 0)
            if v.strip() != "true":
                out.append(self._r("lock", "Доступ", f"Блокировка экрана ({u.pw_name})", "bad",
                                   "экран не блокируется", "Настройки → Конфиденциальность → "
                                   "Блокировка экрана → включить"))
            elif delay == 0 or delay > 600:
                out.append(self._r("lock", "Доступ", f"Блокировка экрана ({u.pw_name})", "warn",
                                   f"гаснет через {delay // 60 if delay else '∞'} мин",
                                   "gsettings set org.gnome.desktop.session idle-delay 300"))
            else:
                out.append(self._r("lock", "Доступ", f"Блокировка экрана ({u.pw_name})", "ok",
                                   f"через {delay // 60} мин"))
        return out

    def autologin(self):
        t = _read("/etc/gdm3/custom.conf") or ""
        if re.search(r"^\s*AutomaticLoginEnable\s*=\s*true", t, re.M | re.I):
            return self._r("autologin", "Доступ", "Автовход", "bad",
                           "вход без пароля при включении", "в /etc/gdm3/custom.conf: "
                           "AutomaticLoginEnable=false")
        return self._r("autologin", "Доступ", "Автовход", "ok", "выключен")

    def kdeconnect(self):
        rc, out, _ = _run(["ss", "-Htlnp", "sport", "=", ":1716"])
        if out.strip():
            return self._r("kdeconnect", "Сеть", "KDE Connect / GSConnect", "warn",
                           "слушает порт 1716 во всей сети: связь с телефоном. Если не "
                           "пользуетесь — отключите", "отключите расширение GSConnect или "
                           "sudo apt remove kdeconnect")
        return None

    def browser_ext_hint(self):
        n, names = 0, []
        for u in human_users():
            for prof in glob.glob(os.path.join(u.pw_dir, "snap/brave/current/.config/"
                                               "BraveSoftware/Brave-Browser/*/Extensions")) + \
                    glob.glob(os.path.join(u.pw_dir, ".config/BraveSoftware/Brave-Browser/*/"
                                           "Extensions")) + \
                    glob.glob(os.path.join(u.pw_dir, ".config/google-chrome/*/Extensions")):
                for ext in glob.glob(os.path.join(prof, "*")):
                    if os.path.basename(ext) == "Temp":
                        continue
                    n += 1
                    for man in glob.glob(os.path.join(ext, "*", "manifest.json"))[:1]:
                        m = re.search(r'"name"\s*:\s*"([^"]+)"', _read(man, 65536) or "")
                        if m and not m.group(1).startswith("__MSG_"):
                            names.append(m.group(1))
        if not n:
            return None
        return self._r("ext", "Браузер", "Расширения браузера", "warn" if n > 8 else "info",
                       f"установлено {n}" + (f": {', '.join(sorted(set(names))[:12])}"
                                             if names else "") +
                       ". Расширение видит все страницы и пароли, которые вы вводите; "
                       "популярные расширения покупают и превращают во вредоносные",
                       "оставьте только нужные (brave://extensions)")

    def pentest_isolation(self):
        tools = [t for t in ("nuclei", "subfinder", "httpx", "ffuf", "sqlmap", "msfconsole",
                             "nmap", "hydra", "gobuster", "feroxbuster", "katana", "naabu")
                 if shutil.which(t)]
        cloned = []
        for u in human_users():
            for d in ("tools", "exploits", "git", "src", "pentest", "opt"):
                p = os.path.join(u.pw_dir, d)
                if os.path.isdir(p):
                    cloned += [x for x in os.listdir(p) if os.path.isdir(os.path.join(p, x, ".git"))]
        if not tools and not cloned:
            return None
        return self._r("isolate", "Работа", "Инструменты пентеста на основной системе", "warn",
                       "найдены: " + ", ".join((tools + cloned)[:15]) + ". Инструмент или "
                       "эксплойт с бэкдором получит ваши ключи, браузер и Telegram",
                       "держите их в отдельной виртуалке или distrobox: "
                       "distrobox create -n pt -i kalilinux/kali-rolling && distrobox enter pt "
                       "(дом можно не пробрасывать: --home ~/pt-home)")

    def netmon_self(self):
        here = os.path.realpath(__file__)
        st = os.stat(os.path.dirname(here))
        if not here.startswith("/opt/") or st.st_uid != 0 or st.st_mode & 0o022:
            return self._r("self", "netmon", "Код netmon защищён от изменений", "bad",
                           f"служба работает из {os.path.dirname(os.path.dirname(here))}, "
                           "которую может менять обычный пользователь",
                           "sudo ./install.sh")
        return self._r("self", "netmon", "Код netmon защищён от изменений", "ok",
                       "/opt/netmon, владелец root")
