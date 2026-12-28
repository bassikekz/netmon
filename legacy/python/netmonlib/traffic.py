"""Объём трафика по программам и поиск «маяков» (регулярных подключений).

Объём: пробы раз в 10 с отдают байты по pid → суммы по программе за минуту в таблицу traffic.
Раз в минуту: отправлено за последний час сравнивается с профилем (max_tx_hour).

Маяк: программа подключается к одному адресу через почти равные промежутки времени
(например, каждые 60 ± 3 с) — так заражённая программа ждёт команд хозяина.
"""
import statistics
import threading
import time
from collections import defaultdict, deque

MB = 1024 * 1024
WARMUP = 86400                # первые сутки после включения — только запоминаем норму
MIN_ALERT = 50 * MB           # меньше этого за час — не тревожим никогда
UNKNOWN_ALERT = 100 * MB      # программа без нормы


def human(n):
    for unit, k in (("ГБ", 1024 ** 3), ("МБ", MB), ("КБ", 1024)):
        if n >= k:
            return f"{n / k:.1f} {unit}".replace(".0 ", " ")
    return f"{int(n)} Б"


class Traffic:
    def __init__(self, engine):
        self.e = engine
        self.lock = threading.Lock()
        self.pending = defaultdict(lambda: [0, 0])     # exe -> [tx, rx] за текущие 10 с
        self.minute = int(time.time() // 60)
        self.acc = defaultdict(lambda: [0, 0])         # exe -> за текущую минуту
        self.pid_exe = {}
        self.active = False
        st = engine.state
        if "traffic_since" not in st:
            st["traffic_since"] = time.time()
            engine.save_state()
        # маяки
        self.conn = defaultdict(lambda: deque(maxlen=60))   # (exe, dest) -> ts подключений
        self.beacons = {}                                    # (exe, dest) -> описание
        self.last_beacon_eval = 0

    # -- объём -------------------------------------------------------------------
    def on_bytes(self, direction, pid, n):
        self.active = True
        exe = self.pid_exe.get(pid)
        if exe is None:
            exe = self.e.procs.info(pid)["exe"]
            self.pid_exe[pid] = exe
            if len(self.pid_exe) > 20000:
                self.pid_exe.clear()
        with self.lock:
            self.pending[exe][0 if direction == "tx" else 1] += n
        return exe

    def flush(self):
        """Конец 10-секундной порции."""
        now = time.time()
        minute = int(now // 60)
        with self.lock:
            for exe, (tx, rx) in self.pending.items():
                a = self.acc[exe]
                a[0] += tx
                a[1] += rx
            self.pending.clear()
            if minute == self.minute:
                return
            rows = [(self.minute * 60, exe, tx, rx) for exe, (tx, rx) in self.acc.items()
                    if tx or rx]
            self.acc.clear()
            self.minute = minute
        if rows:
            self.e.store.add_traffic(rows)
        try:
            self._check_hour()
        except Exception as ex:
            print(f"! traffic: {ex!r}", flush=True)

    def _check_hour(self):
        from .engine import ANY_HOSTS, short
        now = time.time()
        rows = self.e.store.q("SELECT exe, SUM(tx) tx, SUM(rx) rx FROM traffic WHERE ts > ? "
                              "GROUP BY exe", (now - 3600,))
        learning = self.e.mode() == "learn" or now - self.e.state.get("traffic_since", now) < WARMUP
        with self.e.lock:
            for r in rows:
                exe, tx = r["exe"], r["tx"] or 0
                p = self.e.profile.get(exe)
                if learning:
                    if p is not None and tx > p.get("max_tx_hour", 0):
                        p["max_tx_hour"] = int(tx)
                        self.e.dirty = True
                    continue
                if short(exe) in ANY_HOSTS:
                    if p is not None and tx > p.get("max_tx_hour", 0):
                        p["max_tx_hour"] = int(tx)
                        self.e.dirty = True
                    continue
                mx = (p or {}).get("max_tx_hour", 0)
                limit = max(mx * 5, mx + 200 * MB, MIN_ALERT) if p is not None else UNKNOWN_ALERT
                if tx > limit:
                    self.e.alert(
                        "critical" if tx > max(limit * 3, 500 * MB) else "warning", "traffic", exe,
                        f"traffic:{exe}", "Большая отправка данных",
                        f"{short(exe)}: отправлено {human(tx)} за час, обычно до {human(mx)}",
                        [("serious", f"За последний час программа отправила {human(tx)}; "
                                     f"при обучении — не больше {human(mx)} в час."),
                         ("info", "Так выглядит резервное копирование, выгрузка файлов, "
                                  "git push или docker push — но и кража данных."),
                         ("info", "Куда — во вкладке «Трафик» и на странице программы.")],
                        [{"label": f"Это нормально: поднять предел до {human(tx * 1.5)}",
                          "type": "limit", "field": "max_tx_hour", "value": int(tx * 1.5)}])

    # -- маяки ---------------------------------------------------------------------
    def on_connect(self, exe, dest, ts, known):
        k = (exe, dest)
        self.conn[k].append((ts, known))
        if ts - self.last_beacon_eval > 60:
            self.last_beacon_eval = ts
            try:
                self._eval_beacons(ts)
            except Exception as ex:
                print(f"! beacons: {ex!r}", flush=True)

    def _eval_beacons(self, now):
        from .engine import ANY_HOSTS, short
        for k in list(self.conn):
            dq = self.conn[k]
            while dq and now - dq[0][0] > 4 * 3600:
                dq.popleft()
            if not dq:
                del self.conn[k]
                self.beacons.pop(k, None)
                continue
            # пачки подключений (< 3 с) считаем одним
            ts = []
            for t, _ in dq:
                if not ts or t - ts[-1] > 3:
                    ts.append(t)
            if len(ts) < 7:
                continue
            gaps = [b - a for a, b in zip(ts, ts[1:])]
            med = statistics.median(gaps)
            if not 15 <= med <= 3600:
                continue
            mad = statistics.median(abs(g - med) for g in gaps)
            jitter = mad / med
            if jitter > 0.1 or now - ts[-1] > 3 * med:
                if k in self.beacons and now - ts[-1] > 3 * med:
                    self.beacons.pop(k, None)
                continue
            exe, dest = k
            known = dq[-1][1]
            first = k not in self.beacons
            self.beacons[k] = {"exe": exe, "name": short(exe), "dest": dest, "interval": med,
                               "jitter": jitter, "count": len(ts), "first": ts[0], "last": ts[-1],
                               "known": known}
            if first and not known and short(exe) not in ANY_HOSTS \
                    and self.e.mode() == "monitor":
                self.e.alert(
                    "critical", "beacon", exe, f"beacon:{exe}|{dest}",
                    "Регулярные подключения к новому адресу (маяк)",
                    f"{short(exe)} → {dest} каждые {self._iv(med)}",
                    [("critical", f"Программа подключается к {dest} каждые {self._iv(med)} "
                                  f"(разброс {jitter * 100:.0f}%), уже {len(ts)} раз. Этого адреса "
                                  "нет в её профиле."),
                     ("info", "Так заражённая программа «отмечается» у сервера управления и "
                              "ждёт команд. Обычные программы делают так для проверки обновлений "
                              "или синхронизации — но на известные им адреса.")],
                    [], ctx={"ip": dest})

    @staticmethod
    def _iv(s):
        return f"{s:.0f} с" if s < 120 else f"{s / 60:.0f} мин"

    def beacon_list(self):
        return sorted(self.beacons.values(), key=lambda b: (b["known"], -b["last"]))
