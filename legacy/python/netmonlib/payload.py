"""Содержимое отправляемых данных: склейка кусков из eBPF, разбор HTTP,
поиск утечек секретов и скрытие паролей/токенов перед сохранением."""
import re
import threading
import time

from .collect import CHUNK, TCP_CHUNKS, TLS_CHUNKS

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"PATCH ", b"DELETE ", b"HEAD ", b"OPTIONS ",
                b"CONNECT ")
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
LIB_LABEL = {"ssl": "TLS (OpenSSL)", "gnutls": "TLS (GnuTLS)", "node": "TLS (Node.js)",
             "go": "TLS (Go)", "tcp": "без шифрования"}

# --- поиск секретов (по исходным байтам, до скрытия) ------------------------
SECRETS = [
    ("critical", "private_key",
     re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
     "Отправляется приватный ключ (SSH/TLS) — классическая кража ключей."),
    ("critical", "shadow", re.compile(rb"root:\$[0-9a-z]{1,2}\$"),
     "Похоже на содержимое /etc/shadow (хеши паролей)."),
    ("serious", "passwd", re.compile(rb"root:x:0:0:"),
     "Похоже на содержимое /etc/passwd (список пользователей)."),
    ("serious", "aws_key", re.compile(rb"AKIA[0-9A-Z]{16}"), "В данных есть ключ доступа AWS."),
    ("serious", "browser_db", re.compile(rb"SQLite format 3\x00"),
     "Отправляется файл базы SQLite — так крадут пароли и cookies браузеров."),
    ("warning", "env_dump", re.compile(rb"(?:\b(?:HOME|PATH|USER|SHELL)=[^\x00\n]{1,80}[\x00\n]){3}"),
     "Отправляются переменные окружения процесса."),
]

# --- скрытие ------------------------------------------------------------------
SENSITIVE_HEADER = re.compile(
    r"(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token|api-key|"
    r"x-goog-api-key|private-token|x-amz-security-token|x-csrf-token)(\s*:\s*)(.+)$")
SENSITIVE_PARAM = re.compile(
    r"(?i)(\b(?:pass(?:word|wd)?|pwd|passphrase|token|access_token|refresh_token|id_token|"
    r"secret|client_secret|api_?key|apikey|auth|session|sessionid|otp|pin)\b[\"']?\s*[=:]\s*[\"']?)"
    r"([^&\"'\s,}<]{1,})")
PRIVATE_KEY_BODY = re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)")
HIDDEN = "•••скрыто•••"


def redact(text):
    text = SENSITIVE_HEADER.sub(lambda m: m.group(1) + m.group(2) + HIDDEN, text)
    text = SENSITIVE_PARAM.sub(lambda m: m.group(1) + HIDDEN, text)
    text = PRIVATE_KEY_BODY.sub(lambda m: m.group(1) + "\n" + HIDDEN + "\n" + (m.group(2) or ""), text)
    return text


def is_tls_record(data):
    return len(data) >= 3 and data[0] in (0x14, 0x15, 0x16, 0x17) and data[1] == 0x03


def to_text(data):
    """Байты -> (текст, двоичное ли). Двоичное показываем hex-дампом."""
    if not data:
        return "", False
    text = data.decode("utf-8", errors="replace")
    good = sum(1 for c in text if (c.isprintable() and c != "\ufffd") or c in "\t\r\n")
    if good / len(text) >= 0.85:
        return text, False
    lines = []
    for i in range(0, min(len(data), 512), 16):
        row = data[i:i + 16]
        lines.append(f"{i:04x}  {row.hex(' '):<47}  " +
                     "".join(chr(b) if 32 <= b < 127 else "." for b in row))
    return "\n".join(lines), True


def parse_http(data, h2_conn=False):
    """-> dict(proto, method, target, host, headers) или None."""
    if data.startswith(HTTP_METHODS):
        head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="replace")
        lines = head.split("\r\n")
        parts = lines[0].split(" ")
        headers = {}
        for l in lines[1:]:
            if ":" in l:
                k, v = l.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        return {"proto": "HTTP/1.1", "method": parts[0],
                "target": parts[1] if len(parts) > 1 else "", "host": headers.get("host"),
                "headers": headers}
    if data.startswith(H2_PREFACE) or h2_conn:
        return {"proto": "HTTP/2", "method": None, "target": None, "host": None, "headers": {}}
    return None


def h2_frames_text(data):
    """Из кадров HTTP/2 достаём содержимое DATA; заголовки сжаты HPACK — их не видно."""
    if data.startswith(H2_PREFACE):
        data = data[len(H2_PREFACE):]
    out, pos = [], 0
    names = {0: "DATA", 1: "HEADERS", 3: "RST_STREAM", 4: "SETTINGS", 6: "PING", 7: "GOAWAY",
             8: "WINDOW_UPDATE"}
    while pos + 9 <= len(data):
        ln = int.from_bytes(data[pos:pos + 3], "big")
        typ = data[pos + 3]
        body = data[pos + 9:pos + 9 + ln]
        if typ == 0 and body:
            out.append(body)
        elif typ == 1:
            out.append(f"[заголовки HTTP/2: {ln} байт, сжаты HPACK]\n".encode())
        elif typ not in names:
            break
        pos += 9 + ln
    return b"".join(out) if out else None


def analyze(data, lib, h2_conn=False):
    """Флаги риска по исходным байтам: [(level, id, текст)]."""
    flags = []
    for level, fid, rx, text in SECRETS:
        if rx.search(data):
            flags.append((level, fid, text))
    if lib == "tcp":
        if re.search(rb"(?im)^authorization:\s*basic", data) or \
                re.search(rb"(?i)\b(pass(word|wd)?|pwd)=[^&\s]{2,}", data):
            flags.append(("serious", "plain_password",
                          "Пароль передаётся БЕЗ шифрования — его может прочитать любой в "
                          "той же сети (Wi-Fi, провайдер)."))
    return flags


class Assembler:
    """Собирает куски одной отправки (до TLS_CHUNKS/TCP_CHUNKS по CHUNK байт) и
    привязывает TLS-отправку к адресу по строке K (tcp_sendmsg в том же потоке)."""

    def __init__(self, on_message):
        self.on_message = on_message
        self.lock = threading.Lock()
        self.pending = {}       # key -> msg
        self.dest = {}          # (pid, handle) -> (addr, rport, lport)
        self.recent = {}        # (tid, handle) -> адрес из строки K (может прийти раньше куска)
        self.h2 = set()         # (pid, handle) — соединение HTTP/2
        threading.Thread(target=self._sweep, daemon=True, name="payload").start()

    def chunk(self, ev):
        key = (ev["lib"], ev["pid"], ev["tid"], ev["handle"], ev["bufp"], ev["len"])
        ready = None
        with self.lock:
            m = self.pending.get(key)
            if m and ev["idx"] in m["chunks"]:     # тот же буфер переиспользован — новая отправка
                ready = self.pending.pop(key)
                m = None
            if not m:
                m = {"lib": ev["lib"], "pid": ev["pid"], "tid": ev["tid"],
                     "handle": ev["handle"], "len": ev["len"], "comm": ev["comm"],
                     "ts": time.time(), "chunks": {}, "dest": None}
                self.pending[key] = m
            m["chunks"][ev["idx"]] = ev["data"]
            if m["dest"] is None:
                m["dest"] = self.recent.get((ev["tid"], ev["handle"])) or \
                    self.dest.get((ev["pid"], ev["handle"]))
            done = self._complete(m) and m["dest"] is not None
            if done:
                self.pending.pop(key, None)
        if ready:
            self._emit(ready)
        if done:
            self._emit(m)

    def link(self, ev):
        dest = (ev["addr"], ev["rport"], ev["lport"])
        out = []
        with self.lock:
            self.recent[(ev["tid"], ev["handle"])] = dest
            if len(self.recent) > 5000:
                self.recent.clear()
            for key, m in list(self.pending.items()):
                if m["tid"] == ev["tid"] and m["handle"] == ev["handle"] and m["dest"] is None:
                    m["dest"] = dest
                    self.dest[(m["pid"], m["handle"])] = dest
                    if self._complete(m):
                        out.append(self.pending.pop(key))
            if len(self.dest) > 5000:
                self.dest.clear()
        for m in out:
            self._emit(m)

    @staticmethod
    def _complete(m):
        maxc = TCP_CHUNKS if m["lib"] == "tcp" else TLS_CHUNKS
        need = min(maxc, (m["len"] + CHUNK - 1) // CHUNK)
        return all(i in m["chunks"] for i in range(need))

    def _sweep(self):
        while True:
            time.sleep(0.5)
            now, out = time.time(), []
            with self.lock:
                for key, m in list(self.pending.items()):
                    if now - m["ts"] > 1.5:
                        out.append(self.pending.pop(key))
            for m in out:
                if 0 in m["chunks"]:        # без начала — обрывок, выбрасываем
                    self._emit(m)

    def _emit(self, m):
        data = b"".join(m["chunks"][i] for i in sorted(m["chunks"]))
        if m["lib"] != "tcp" and m["dest"] is None:
            m["dest"] = self.dest.get((m["pid"], m["handle"]))
        hk = (m["pid"], m["handle"])
        if data.startswith(H2_PREFACE):
            self.h2.add(hk)
            if len(self.h2) > 5000:
                self.h2.clear()
        m["h2"] = hk in self.h2
        m["data"] = data
        try:
            self.on_message(m)
        except Exception as e:
            print(f"! ошибка обработки содержимого: {e!r}", flush=True)
