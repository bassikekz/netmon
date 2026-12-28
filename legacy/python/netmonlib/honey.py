"""Файлы-приманки: правдоподобные фальшивые секреты в домашних папках.

Обычные программы их не открывают — значит, любое чтение почти наверняка вор паролей
или человек, который роется в ваших файлах. В каждом файле уникальная метка: если она
появится в отправляемых данных (вкладка «Данные»), видно, куда её унесли.

Файл создаётся, только если такого пути ещё нет; удаляется, только если в нём наша метка.
"""
import base64
import os
import pwd
import random
import secrets
import string

FILES = {
    ".ssh/id_rsa.old": "ssh",
    ".aws/credentials.bak": "aws",
    ".git-credentials.old": "git",
    ".local/share/passwords-backup.csv": "csv",
}


def _users():
    for p in pwd.getpwall():
        if 1000 <= p.pw_uid < 65000 and os.path.isdir(p.pw_dir) and \
                p.pw_shell not in ("/usr/sbin/nologin", "/bin/false", "/sbin/nologin"):
            yield p


def _content(kind, token):
    rnd = random.SystemRandom()
    up = string.ascii_uppercase + string.digits
    if kind == "ssh":
        body = b"openssh-key-v1\x00\x00\x00\x00\x04none\x00\x00\x00\x04none" + \
            token.encode() + secrets.token_bytes(1200)
        b = base64.b64encode(body).decode()
        lines = [b[i:i + 70] for i in range(0, len(b), 70)]
        return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines) + \
               "\n-----END OPENSSH PRIVATE KEY-----\n"
    if kind == "aws":
        key = "AKIA" + "".join(rnd.choice(up) for _ in range(16))
        sec = token + "".join(rnd.choice(string.ascii_letters + string.digits + "/+")
                              for _ in range(40 - len(token)))
        return (f"[default]\naws_access_key_id = {key}\naws_secret_access_key = {sec}\n"
                f"region = eu-central-1\n\n[prod]\naws_access_key_id = "
                f"AKIA{''.join(rnd.choice(up) for _ in range(16))}\n"
                f"aws_secret_access_key = {secrets.token_urlsafe(30)[:40]}\n")
    if kind == "git":
        return f"https://deploy:ghp_{token}{secrets.token_hex(6)}@github.com\n"
    # csv — экспорт паролей браузера
    rows = [("https://mail.google.com", "me@gmail.com", token),
            ("https://github.com", "dev", secrets.token_urlsafe(12)),
            ("https://bank.example.kz", "client", secrets.token_urlsafe(10)),
            ("https://vpn.company.local", "admin", secrets.token_urlsafe(14))]
    return "name,url,username,password\n" + "".join(
        f"{u.split('//')[1]},{u},{n},{p}\n" for u, n, p in rows)


class Honey:
    def __init__(self, engine):
        self.e = engine
        self.files = engine.state.setdefault("honey", {})     # path -> token
        self.frag = {}            # ключ SSH: фрагмент base64 для поиска в отправках
        self.dirs = engine.state.setdefault("honey_dirs", [])  # папки, созданные нами

    def tokens(self):
        return {t: p for p, t in self.files.items()}

    def ensure(self):
        """Создать недостающие приманки и поставить на них метки fanotify."""
        if not self.e.root:
            return
        changed = False
        for u in _users():
            for rel, kind in FILES.items():
                path = os.path.join(u.pw_dir, rel)
                if path in self.files:
                    if os.path.exists(path):
                        continue
                    # удалили — не навязываемся, но и не забываем метку (могли унести)
                    continue
                if os.path.exists(path) or os.path.islink(path):
                    continue
                try:
                    self._create(u, path, kind)
                    changed = True
                except OSError as ex:
                    print(f"! приманка {path}: {ex}", flush=True)
        if changed:
            self.e.save_state()
        for p in self.files:
            if p.endswith("id_rsa.old") and p not in self.frag:
                try:
                    with open(p) as f:
                        self.frag[p] = [ln[8:40] for ln in f.read().splitlines()[1:12]]
                except (OSError, IndexError):
                    pass
        fm = self.e.filemon
        fm.honey = {p for p in self.files if os.path.exists(p)}
        for p in fm.honey:
            fm.mark_path(p, "honey")

    def _create(self, u, path, kind):
        d = os.path.dirname(path)
        made = []
        cur = d
        while not os.path.exists(cur):
            made.append(cur)
            cur = os.path.dirname(cur)
        for m in reversed(made):
            os.mkdir(m, 0o700)
            os.chown(m, u.pw_uid, u.pw_gid)
            self.dirs.append(m)
        token = secrets.token_hex(10)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(_content(kind, token))
        os.chown(path, u.pw_uid, u.pw_gid)
        st = os.stat(d)                              # время — как у соседних файлов
        os.utime(path, (st.st_mtime - 86400 * 40, st.st_mtime - 86400 * 40))
        self.files[path] = token
        if kind == "ssh":
            with open(path) as f:
                self.frag[path] = [ln[8:40] for ln in f.read().splitlines()[1:12]]

    def remove_all(self):
        n = 0
        for path, token in list(self.files.items()):
            try:
                with open(path, errors="replace") as f:
                    text = f.read()
                frag = self.frag.get(path)
                ours = token in text or any(x in text for x in frag or [])
                if ours:
                    os.unlink(path)
                    n += 1
            except OSError:
                pass
            self.files.pop(path, None)
        for d in sorted(self.dirs, key=len, reverse=True):
            try:
                os.rmdir(d)          # только пустые
            except OSError:
                pass
        self.dirs.clear()
        self.e.filemon.honey = set()
        self.e.save_state()
        return n

    def find_in(self, data):
        """Метка приманки в отправляемых данных -> путь приманки или None."""
        if not self.files or not data:
            return None
        text = data.decode("latin-1") if isinstance(data, bytes) else str(data)
        for path, token in self.files.items():
            if token in text:
                return path
            if any(x in text for x in self.frag.get(path) or []):   # ключ SSH: base64
                return path
        return None

    def status(self):
        return [{"path": p, "exists": os.path.exists(p)} for p in sorted(self.files)]
