"""Проверка хешей программ по VirusTotal (нужен бесплатный API-ключ).

Отправляется только SHA-256 файла — не сам файл. Проверяются программы не из пакетов
(скачанные, собранные, из /tmp, ~/go/bin, AppImage): при первом появлении в сети или запуске.
Ограничения бесплатного ключа: 4 запроса в минуту, 500 в сутки — очередь соблюдает их.
"""
import json
import queue
import threading
import time
import urllib.error
import urllib.request

API = "https://www.virustotal.com/api/v3/files/"


class VirusTotal:
    def __init__(self, engine):
        self.e = engine
        self.q = queue.Queue()
        self.pending = set()
        self.day = (0, 0)               # (день, запросов)
        self.error = None

    def start(self):
        threading.Thread(target=self._loop, daemon=True, name="vt").start()

    def submit(self, exe, real, sha):
        if not sha or not self.e.settings.get("vt_key") or sha in self.pending:
            return
        if self.e.store.q("SELECT 1 FROM vt WHERE sha=? AND ts > ?", (sha, time.time() - 7 * 86400)):
            return
        self.pending.add(sha)
        self.q.put((exe, real, sha))

    def _loop(self):
        while True:
            exe, real, sha = self.q.get()
            try:
                d = int(time.time() // 86400)
                if self.day[0] != d:
                    self.day = (d, 0)
                if self.day[1] >= 480:
                    time.sleep(3600)
                    self.q.put((exe, real, sha))
                    continue
                self.day = (d, self.day[1] + 1)
                self._check(exe, real, sha)
            except Exception as ex:
                self.error = repr(ex)
            finally:
                self.pending.discard(sha)
            time.sleep(16)              # 4 в минуту

    def _check(self, exe, real, sha):
        key = self.e.settings.get("vt_key")
        if not key:
            return
        req = urllib.request.Request(API + sha, headers={"x-apikey": key,
                                                         "User-Agent": "netmon"})
        found, stats, name = 0, {}, None
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                data = json.loads(r.read())
            attr = data.get("data", {}).get("attributes", {})
            stats = attr.get("last_analysis_stats") or {}
            name = attr.get("meaningful_name") or (attr.get("names") or [None])[0]
            label = (attr.get("popular_threat_classification") or {}).get("suggested_threat_label")
            found = 1
        except urllib.error.HTTPError as ex:
            if ex.code == 404:
                label = None
            elif ex.code in (401, 403):
                self.error = "неверный API-ключ VirusTotal"
                return
            elif ex.code == 429:
                self.error = "превышен лимит запросов VirusTotal"
                time.sleep(60)
                return
            else:
                raise
        self.error = None
        mal, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        self.e.store.x("INSERT OR REPLACE INTO vt(sha, ts, found, malicious, suspicious, harmless, "
                       "undetected, name, label, exe) VALUES(?,?,?,?,?,?,?,?,?,?)",
                       (sha, time.time(), found, mal, sus, int(stats.get("harmless", 0)),
                        int(stats.get("undetected", 0)), name, label, exe))
        if mal >= 2 or (mal >= 1 and sus >= 2):
            self.e.alert("critical" if mal >= 3 else "warning", "vt", exe, f"vt:{sha}",
                         "Файл известен как вредоносный",
                         f"{real or exe}: {mal} антивирусов из "
                         f"{sum(int(v) for v in stats.values())}" + (f" — {label}" if label else ""),
                         [("critical", f"VirusTotal: {mal} антивирусов считают файл вредоносным, "
                                       f"{sus} — подозрительным." + (f" Семейство: {label}." if label else "")),
                          ("info", f"SHA-256 {sha}. Подробно: https://www.virustotal.com/gui/file/{sha}"),
                          ("info", "1–2 срабатывания бывают ложными (особенно у инструментов "
                                   "пентеста — их антивирусы тоже ловят).")],
                         [], ctx=None)

    def result(self, sha):
        r = self.e.store.q("SELECT * FROM vt WHERE sha=?", (sha,)) if sha else []
        return r[0] if r else None

    def status(self):
        return {"enabled": bool(self.e.settings.get("vt_key")), "error": self.error,
                "queue": self.q.qsize(), "today": self.day[1]}
