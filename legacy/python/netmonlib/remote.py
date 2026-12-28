"""Уведомления на телефон: Telegram-бот и/или ntfy. Отправляются из отдельного потока,
не чаще 20 в минуту. Токены хранятся в data/state.json (доступ только root).
"""
import json
import queue
import threading
import time
import urllib.parse
import urllib.request

UA = "netmon (local network monitor)"


def _post_json(url, obj, headers=None, timeout=15):
    data = json.dumps(obj, ensure_ascii=False).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json",
                                                          "User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


class Remote:
    def __init__(self, engine):
        self.e = engine
        self.q = queue.Queue(maxsize=200)
        self.sent = []
        self.last_error = None
        threading.Thread(target=self._worker, daemon=True, name="remote").start()

    def configured(self):
        s = self.e.settings
        return bool((s.get("tg_token") and s.get("tg_chat")) or s.get("ntfy_url"))

    def maybe_send(self, severity, title, body):
        s = self.e.settings
        level = s.get("remote", "critical")
        if not self.configured() or level == "off":
            return
        if level == "critical" and severity != "critical":
            return
        try:
            self.q.put_nowait((severity, title, body))
        except queue.Full:
            pass

    def _worker(self):
        while True:
            sev, title, body = self.q.get()
            now = time.time()
            self.sent = [t for t in self.sent if now - t < 60]
            if len(self.sent) >= 20:
                continue
            self.sent.append(now)
            try:
                self.send(sev, title, body)
                self.last_error = None
            except Exception as ex:
                self.last_error = f"{time.strftime('%H:%M')}: {ex}"[:300]

    def send(self, sev, title, body):
        s = self.e.settings
        mark = "🔴" if sev == "critical" else "🟡" if sev == "warning" else "ℹ️"
        if s.get("tg_token") and s.get("tg_chat"):
            r = _post_json(f"https://api.telegram.org/bot{s['tg_token']}/sendMessage",
                           {"chat_id": s["tg_chat"], "text": f"{mark} netmon: {title}\n{body}",
                            "disable_web_page_preview": True})
            if not r.get("ok"):
                raise RuntimeError(f"Telegram: {r.get('description')}")
        if s.get("ntfy_url"):
            u = urllib.parse.urlparse(s["ntfy_url"])
            topic = u.path.strip("/")
            if not topic:
                raise ValueError("в адресе ntfy нет темы: нужен вид https://ntfy.sh/моя-тема")
            base = f"{u.scheme}://{u.netloc}/"
            headers = {}
            if s.get("ntfy_token"):
                headers["Authorization"] = f"Bearer {s['ntfy_token']}"
            _post_json(base, {"topic": topic, "title": f"netmon: {title}", "message": body,
                              "priority": 5 if sev == "critical" else 3,
                              "tags": ["rotating_light" if sev == "critical" else "warning"]},
                       headers)

    def tg_chats(self):
        """Найти chat_id: пользователь пишет боту /start, мы читаем getUpdates."""
        tok = self.e.settings.get("tg_token")
        if not tok:
            raise ValueError("сначала укажите токен бота")
        req = urllib.request.Request(f"https://api.telegram.org/bot{tok}/getUpdates",
                                     headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read())
        if not data.get("ok"):
            raise RuntimeError(data.get("description") or "Telegram вернул ошибку")
        chats = {}
        for u in data.get("result", []):
            msg = u.get("message") or u.get("channel_post") or {}
            c = msg.get("chat") or {}
            if c.get("id"):
                chats[str(c["id"])] = c.get("username") or c.get("title") or c.get("first_name") or ""
        return [{"id": k, "name": v} for k, v in chats.items()]
