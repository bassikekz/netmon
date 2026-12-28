"""Входы и права: SSH, sudo, su, pkexec, новые пользователи и группы — из журнала systemd.

journalctl -f -o json по нужным программам; каждое событие — строка в auth_events,
важные — тревога:
  * вход по SSH (по паролю — критично), серия неудачных попыток;
  * неверный пароль sudo/su 3+ раз за 10 минут; попытка sudo от пользователя без прав;
  * новый пользователь, добавление в группы sudo/adm/docker/lxd/libvirt, смена пароля.
"""
import json
import re
import subprocess
import threading
import time
from collections import defaultdict, deque

IDENTS = ["sshd", "sshd-session", "sudo", "su", "pkexec", "polkitd", "useradd", "userdel",
          "usermod", "groupadd", "gpasswd", "passwd", "chpasswd", "adduser", "chage"]
POWER_GROUPS = {"sudo", "adm", "docker", "lxd", "libvirt", "wheel", "root", "shadow", "disk"}

RX = [
    ("ssh_ok", re.compile(r"Accepted (\S+) for (\S+) from (\S+) port (\d+)")),
    ("ssh_fail", re.compile(r"Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)")),
    ("ssh_invalid", re.compile(r"Invalid user (\S*) from (\S+)")),
    ("sudo_cmd", re.compile(r"^\s*(\S+) : (?:.*?; )?TTY=(\S+) ; PWD=(\S+) ; USER=(\S+) ; "
                            r"COMMAND=(.*)$")),
    ("sudo_fail", re.compile(r"^\s*(\S+) : (\d+) incorrect password attempts?")),
    ("sudo_notallowed", re.compile(r"^\s*(\S+) : (?:user NOT in sudoers|command not allowed)")),
    ("auth_fail", re.compile(r"pam_unix\((\w+)(?:-l)?:auth\): authentication failure;.*?"
                             r"(?:ruser=(\S*))?.*?user=(\S+)")),
    ("su_ok", re.compile(r"\(to (\S+)\) (\S+) on")),
    ("user_new", re.compile(r"new user: name=([^,]+)")),
    ("user_del", re.compile(r"delete user '([^']+)'")),
    ("group_add", re.compile(r"add '([^']+)' to (?:shadow )?group '([^']+)'")),
    ("group_add2", re.compile(r"user (\S+) added by \S+ to group (\S+)")),
    ("group_new", re.compile(r"new group: name=([^,]+)")),
    ("passwd", re.compile(r"password changed for (\S+)")),
    ("pkexec", re.compile(r"(\S+): Executing command \[USER=(\S+)\] \[TTY=\S*\] \[CWD=\S*\] "
                          r"\[COMMAND=(.*)\]")),
]


class AuthWatch:
    def __init__(self, engine):
        self.e = engine
        self.fails = defaultdict(deque)     # (kind, who) -> ts
        self.active = False
        self.error = None

    def start(self):
        threading.Thread(target=self._loop, daemon=True, name="auth").start()

    def _loop(self):
        cmd = ["journalctl", "-f", "-n", "0", "-o", "json"]
        for i, ident in enumerate(IDENTS):
            if i:
                cmd.append("+")
            cmd.append(f"SYSLOG_IDENTIFIER={ident}")
        while True:
            try:
                p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     text=True, errors="replace")
                self.active = True
                for line in p.stdout:
                    try:
                        obj = json.loads(line)
                    except ValueError:
                        continue
                    msg = obj.get("MESSAGE")
                    if isinstance(msg, list):
                        msg = bytes(msg).decode("utf-8", "replace")
                    if msg:
                        try:
                            self.handle(obj.get("SYSLOG_IDENTIFIER") or "", msg,
                                        int(obj.get("_PID") or 0))
                        except Exception as ex:
                            print(f"! authwatch: {ex!r}", flush=True)
                p.wait()
                self.active = False
            except OSError as ex:
                self.error = str(ex)
                return
            time.sleep(10)

    def _rec(self, kind, user, src, detail, aid=None):
        self.e.store.add_auth({"ts": time.time(), "kind": kind, "user": user, "src": src,
                               "detail": detail[:500], "alert_id": aid})

    def _burst(self, key, n, window=600):
        now = time.time()
        q = self.fails[key]
        q.append(now)
        while q and now - q[0] > window:
            q.popleft()
        return len(q) >= n

    def handle(self, ident, msg, pid):
        for kind, rx in RX:
            m = rx.search(msg)
            if not m:
                continue
            getattr(self, "_" + kind)(ident, m, msg, pid)
            return

    # ------------------------------------------------------------ SSH
    def _ssh_ok(self, ident, m, msg, pid):
        method, user, ip, port = m.groups()
        sev = "critical" if method in ("password", "keyboard-interactive/pam") else "warning"
        aid = self.e.alert(sev, "auth", "(вход)", f"ssh_ok:{user}|{ip}|{int(time.time() // 3600)}",
                           "Вход по SSH", f"{user} с {ip} ({method})",
                           [("critical" if sev == "critical" else "serious",
                             f"На этот компьютер вошли по SSH под пользователем {user} с адреса "
                             f"{ip}, способ: {method}."),
                            ("info", "Если это не вы — сразу смените пароль, проверьте "
                                     "~/.ssh/authorized_keys и выключите SSH-сервер: "
                                     "sudo systemctl disable --now ssh")],
                           [], ctx={"ip": ip})
        self._rec("ssh_ok", user, ip, msg, aid)

    def _ssh_fail(self, ident, m, msg, pid):
        method, user, ip, port = m.groups()
        self._rec("ssh_fail", user, ip, msg)
        if self._burst(("ssh", ip), 5):
            self.e.alert("warning", "auth", "(вход)", f"ssh_brute:{ip}|{int(time.time() // 3600)}",
                         "Подбор пароля SSH", f"с {ip}: 5+ неудачных входов за 10 минут",
                         [("serious", f"С адреса {ip} пробуют войти по SSH (последний раз — как "
                                      f"{user})."),
                          ("info", "Если SSH-сервер не нужен — выключите его; если нужен — "
                                   "только ключи (PasswordAuthentication no).")],
                         [], ctx={"ip": ip})

    def _ssh_invalid(self, ident, m, msg, pid):
        user, ip = m.groups()
        self._rec("ssh_fail", user, ip, msg)
        if self._burst(("ssh", ip), 5):
            self._ssh_fail(ident, re.match(r"(\S+) (\S+) (\S+) (\d+)", f"none {user} {ip} 0"),
                           msg, pid)

    # ------------------------------------------------------------ sudo / su
    def _sudo_cmd(self, ident, m, msg, pid):
        user, tty, pwd, as_user, command = m.groups()
        if ident == "sudo":
            self._rec("sudo", user, tty, f"{as_user}: {command}")

    def _sudo_fail(self, ident, m, msg, pid):
        user, n = m.groups()
        self._rec("sudo_fail", user, "", msg)
        if int(n) >= 3:
            self._fail_alert(user, f"{n} неверных пароля sudo подряд")

    def _sudo_notallowed(self, ident, m, msg, pid):
        user = m.group(1)
        if user == "nobody" and "COMMAND=/usr/bin/true" in msg:
            return                          # selftest netmon
        aid = self.e.alert("critical", "auth", "(вход)", f"sudo_denied:{user}",
                           "Попытка sudo без прав", f"{user}: {msg.split(';')[-1].strip()[:150]}",
                           [("critical", f"Пользователь {user} не имеет права на sudo, но "
                                         "попробовал. Так выглядит попытка повысить права от имени "
                                         "служебного пользователя (веб-сервер, взломанная служба)."),
                            ("info", msg[:300])], [])
        self._rec("sudo_denied", user, "", msg, aid)

    def _auth_fail(self, ident, m, msg, pid):
        svc, ruser, user = m.groups()
        who = ruser or user
        self._rec(f"{svc}_fail", who, "", msg)
        if svc in ("sudo", "su", "polkit-1", "pkexec") and self._burst((svc, who), 3):
            self._fail_alert(who, f"неверный пароль ({svc}) 3+ раз за 10 минут")

    def _fail_alert(self, user, what):
        self.e.alert("warning", "auth", "(вход)", f"sudo_fail:{user}|{int(time.time() // 3600)}",
                     "Неверный пароль sudo", f"{user}: {what}",
                     [("serious", "Несколько неверных паролей подряд. Если это не вы ошиблись — "
                                  "какая-то программа подбирает ваш пароль, чтобы получить root."),
                      ("info", "Посмотрите «Запуски» за эти минуты: кто вызывал sudo.")], [])

    def _su_ok(self, ident, m, msg, pid):
        if ident == "su":
            self._rec("su", m.group(2), "", msg)

    def _pkexec(self, ident, m, msg, pid):
        self._rec("pkexec", m.group(1), "", f"{m.group(2)}: {m.group(3)}")

    # ------------------------------------------------------------ пользователи
    def _user_new(self, ident, m, msg, pid):
        user = m.group(1)
        aid = self.e.alert("critical", "auth", "(вход)", f"user_new:{user}", "Создан пользователь",
                           user, [("critical", f"В системе появился пользователь {user}. "
                                               "Создание скрытого пользователя — способ "
                                               "закрепиться после взлома."),
                                  ("info", msg[:300]),
                                  ("info", "Пакеты при установке тоже создают служебных "
                                           "пользователей (без пароля и оболочки) — это норма.")],
                           [])
        self._rec("user_new", user, "", msg, aid)

    def _user_del(self, ident, m, msg, pid):
        self._rec("user_del", m.group(1), "", msg)

    def _group_add(self, ident, m, msg, pid):
        user, group = m.groups()
        power = group in POWER_GROUPS
        aid = None
        if power:
            aid = self.e.alert("critical", "auth", "(вход)", f"group:{user}|{group}",
                               "Пользователю дали права", f"{user} → группа {group}",
                               [("critical", f"{user} добавлен в группу {group} — это права "
                                             f"администратора или равносильные им."),
                                ("info", msg[:300])], [])
        self._rec("group_add", user, group, msg, aid)

    def _group_add2(self, ident, m, msg, pid):
        self._group_add(ident, m, msg, pid)

    def _group_new(self, ident, m, msg, pid):
        self._rec("group_new", m.group(1), "", msg)

    def _passwd(self, ident, m, msg, pid):
        user = m.group(1)
        aid = self.e.alert("warning", "auth", "(вход)", f"passwd:{user}|{int(time.time() // 60)}",
                           "Сменён пароль", user,
                           [("serious", f"Пароль пользователя {user} изменён. Если это не вы — "
                                        "кто-то получил root.")], [])
        self._rec("passwd", user, "", msg, aid)

    def status(self):
        return {"active": self.active, "error": self.error}
