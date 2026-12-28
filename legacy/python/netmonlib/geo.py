"""Страна и владелец (AS) IP-адреса — офлайн, по базе iptoasn.com (раз в неделю).

База хранится в SQLite (data/geo.db), в памяти только кэш последних запросов,
поэтому сама база памяти почти не занимает. Ваши адреса никуда не отправляются:
скачивается общий файл целиком, поиск локальный.
"""
import functools
import gzip
import ipaddress
import os
import sqlite3
import threading
import time
import urllib.request

URL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
REFRESH = 7 * 86400
UA = "netmon (local network monitor)"

COUNTRIES = {
    "RU": "Россия", "KZ": "Казахстан", "UA": "Украина", "BY": "Беларусь", "UZ": "Узбекистан",
    "KG": "Киргизия", "TJ": "Таджикистан", "TM": "Туркменистан", "AZ": "Азербайджан",
    "AM": "Армения", "GE": "Грузия", "MD": "Молдова", "LT": "Литва", "LV": "Латвия",
    "EE": "Эстония", "US": "США", "CA": "Канада", "MX": "Мексика", "BR": "Бразилия",
    "AR": "Аргентина", "GB": "Великобритания", "IE": "Ирландия", "DE": "Германия",
    "FR": "Франция", "NL": "Нидерланды", "BE": "Бельгия", "LU": "Люксембург", "CH": "Швейцария",
    "AT": "Австрия", "IT": "Италия", "ES": "Испания", "PT": "Португалия", "PL": "Польша",
    "CZ": "Чехия", "SK": "Словакия", "HU": "Венгрия", "RO": "Румыния", "BG": "Болгария",
    "RS": "Сербия", "HR": "Хорватия", "SI": "Словения", "GR": "Греция", "TR": "Турция",
    "CY": "Кипр", "SE": "Швеция", "NO": "Норвегия", "FI": "Финляндия", "DK": "Дания",
    "IS": "Исландия", "IL": "Израиль", "AE": "ОАЭ", "SA": "Саудовская Аравия", "IR": "Иран",
    "IQ": "Ирак", "IN": "Индия", "PK": "Пакистан", "CN": "Китай", "HK": "Гонконг",
    "TW": "Тайвань", "JP": "Япония", "KR": "Южная Корея", "KP": "КНДР", "SG": "Сингапур",
    "MY": "Малайзия", "TH": "Таиланд", "VN": "Вьетнам", "ID": "Индонезия", "PH": "Филиппины",
    "AU": "Австралия", "NZ": "Новая Зеландия", "ZA": "ЮАР", "EG": "Египет", "NG": "Нигерия",
    "SC": "Сейшелы", "PA": "Панама", "BZ": "Белиз", "VG": "Брит. Виргинские о-ва", "MN": "Монголия",
}


def country_name(cc):
    return COUNTRIES.get(cc, cc) if cc else None


def flag(cc):
    if not cc or len(cc) != 2 or not cc.isalpha():
        return ""
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc.upper())


def _key(ip):
    """Единый ключ для v4 и v6: 32 hex-символа (v4 — как ::ffff:a.b.c.d)."""
    a = ipaddress.ip_address(ip)
    if a.version == 4:
        a = ipaddress.IPv6Address("::ffff:" + str(a))
    return f"{int(a):032x}"


class Geo:
    def __init__(self, data_dir, enabled=lambda: True):
        self.path = os.path.join(str(data_dir), "geo.db")
        self.enabled = enabled
        self.lock = threading.Lock()
        self.db = None
        self.updated = None
        self.error = None
        if os.path.exists(self.path):
            self._open()

    def _open(self):
        db = sqlite3.connect(self.path, check_same_thread=False)
        try:
            row = db.execute("SELECT v FROM meta WHERE k='updated'").fetchone()
            self.updated = float(row[0]) if row else None
        except sqlite3.Error:
            db.close()
            return
        with self.lock:
            old, self.db = self.db, db
        self.lookup.cache_clear()
        if old:
            old.close()

    def start(self):
        threading.Thread(target=self._loop, daemon=True, name="geo").start()

    def _loop(self):
        time.sleep(20)
        while True:
            if self.enabled() and (not self.updated or time.time() - self.updated > REFRESH):
                try:
                    self.update()
                    self.error = None
                except Exception as e:          # сеть, формат — попробуем позже
                    self.error = str(e)[:200]
            time.sleep(3600)

    def update(self):
        tmp = self.path + ".tmp"
        gz = self.path + ".gz"
        req = urllib.request.Request(URL, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=120) as r, open(gz, "wb") as f:
            while chunk := r.read(1 << 16):
                f.write(chunk)
        if os.path.exists(tmp):
            os.unlink(tmp)
        db = sqlite3.connect(tmp)
        db.execute("PRAGMA journal_mode=OFF")
        db.execute("CREATE TABLE r(start TEXT PRIMARY KEY, end TEXT, asn INT, cc TEXT, name TEXT)"
                   " WITHOUT ROWID")
        db.execute("CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT)")
        n = 0
        with gzip.open(gz, "rt", encoding="utf-8", errors="replace") as f:
            batch = []
            for line in f:
                p = line.rstrip("\n").split("\t")
                if len(p) < 5 or p[2] == "0":
                    continue
                try:
                    batch.append((_key(p[0]), _key(p[1]), int(p[2]), p[3], p[4][:80]))
                except ValueError:
                    continue
                if len(batch) >= 5000:
                    db.executemany("INSERT OR REPLACE INTO r VALUES(?,?,?,?,?)", batch)
                    n += len(batch)
                    batch = []
            db.executemany("INSERT OR REPLACE INTO r VALUES(?,?,?,?,?)", batch)
            n += len(batch)
        if n < 1000:
            db.close()
            raise ValueError(f"в файле слишком мало записей ({n})")
        db.execute("INSERT INTO meta VALUES('updated', ?)", (str(time.time()),))
        db.commit()
        db.close()
        os.replace(tmp, self.path)
        os.unlink(gz)
        self._open()

    @functools.lru_cache(maxsize=8192)
    def lookup(self, ip):
        """{'cc','country','flag','asn','as'} или None."""
        with self.lock:
            db = self.db
            if db is None:
                return None
            try:
                k = _key(ip)
                row = db.execute("SELECT start, end, asn, cc, name FROM r WHERE start <= ? "
                                 "ORDER BY start DESC LIMIT 1", (k,)).fetchone()
            except (ValueError, sqlite3.Error):
                return None
        if not row or row[1] < k:
            return None
        cc = row[3] if row[3] not in ("None", "") else None
        name = row[4] if row[4] != "Not routed" else None
        return {"cc": cc, "country": country_name(cc), "flag": flag(cc), "asn": row[2],
                "as": name}

    def status(self):
        return {"enabled": self.enabled(), "updated": self.updated, "error": self.error,
                "ready": self.db is not None}
