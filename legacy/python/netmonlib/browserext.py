"""Расширения браузеров: новые и получившие новые права.

Chromium-семейство (Brave, Chrome, Chromium, Edge, Vivaldi, Opera; обычные и snap/flatpak)
— каталоги Extensions/<id>/<версия>/manifest.json. Firefox — extensions.json профиля.
Опрос раз в 10 минут. При первом запуске всё найденное считается известным.
"""
import glob
import json
import os
import pwd
import threading
import time

CHROMIUM = [
    ("Brave", [".config/BraveSoftware/Brave-Browser", "snap/brave/current/.config/BraveSoftware/Brave-Browser",
               ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"]),
    ("Chrome", [".config/google-chrome", ".var/app/com.google.Chrome/config/google-chrome"]),
    ("Chromium", [".config/chromium", "snap/chromium/common/chromium",
                  ".var/app/org.chromium.Chromium/config/chromium"]),
    ("Edge", [".config/microsoft-edge"]), ("Vivaldi", [".config/vivaldi"]),
    ("Opera", [".config/opera"]),
]
FIREFOX = [".mozilla/firefox", "snap/firefox/common/.mozilla/firefox",
           ".var/app/org.mozilla.firefox/.mozilla/firefox"]
DANGER = {
    "<all_urls>": "видит и меняет все сайты", "*://*/*": "видит и меняет все сайты",
    "http://*/*": "все сайты (http)", "https://*/*": "все сайты (https)",
    "cookies": "читает cookie (сессии входа)", "webRequest": "видит все запросы",
    "webRequestBlocking": "может менять запросы", "declarativeNetRequest": "меняет запросы",
    "nativeMessaging": "запускает программы на компьютере", "debugger": "отладчик страниц — полный доступ",
    "proxy": "направляет трафик через прокси", "clipboardRead": "читает буфер обмена",
    "history": "история посещений", "tabs": "адреса всех вкладок", "management": "управляет другими расширениями",
    "downloads": "скачивает файлы", "privacy": "меняет настройки приватности",
    "scripting": "внедряет скрипты в страницы", "webNavigation": "следит за переходами",
    "desktopCapture": "запись экрана", "identity": "вход в аккаунты",
}
IGNORE_IDS = {"nmmhkkegccagdldgiimedpiccmgmieda", "ghbmnnjooekpmoecnnnilnnbdlolhkhi",  # Chrome Web Store payments, Docs offline
              "mhjfbmdgcfjbbpaeojofohoefgiehjai", "neajdppkdcdipfabeoofebfddakdcjhd"}   # PDF, Google network speech


def _load(path):
    try:
        with open(path, encoding="utf-8-sig") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _msg(ext_dir, s, default_locale):
    if not isinstance(s, str) or not s.startswith("__MSG_"):
        return s
    key = s[6:-2]
    for loc in (default_locale, "en", "en_US", "ru"):
        if not loc:
            continue
        m = _load(os.path.join(ext_dir, "_locales", loc, "messages.json")) or {}
        for k, v in m.items():
            if k.lower() == key.lower():
                return v.get("message", s)
    return s


def scan():
    out = {}
    for u in pwd.getpwall():
        if not (1000 <= u.pw_uid < 65000):
            continue
        for browser, rels in CHROMIUM:
            for rel in rels:
                for prof in glob.glob(os.path.join(u.pw_dir, rel, "*", "Extensions")):
                    pname = os.path.basename(os.path.dirname(prof))
                    for ext in glob.glob(os.path.join(prof, "*")):
                        eid = os.path.basename(ext)
                        if eid in IGNORE_IDS or eid == "Temp":
                            continue
                        vers = sorted(glob.glob(os.path.join(ext, "*", "manifest.json")))
                        if not vers:
                            continue
                        man = _load(vers[-1]) or {}
                        d = os.path.dirname(vers[-1])
                        perms = [p for p in (man.get("permissions") or []) if isinstance(p, str)]
                        perms += [p for p in (man.get("host_permissions") or []) if isinstance(p, str)]
                        perms += [p for p in (man.get("optional_permissions") or [])
                                  if isinstance(p, str) and False]
                        for cs in man.get("content_scripts") or []:
                            perms += [m for m in cs.get("matches") or [] if isinstance(m, str)]
                        key = f"{u.pw_name}|{browser}|{pname}|{eid}"
                        out[key] = {"key": key, "user": u.pw_name, "browser": browser,
                                    "profile": pname, "id": eid,
                                    "name": _msg(d, man.get("name"), man.get("default_locale")) or eid,
                                    "version": man.get("version"), "perms": sorted(set(perms)),
                                    "path": d}
        for rel in FIREFOX:
            for js in glob.glob(os.path.join(u.pw_dir, rel, "*", "extensions.json")):
                pname = os.path.basename(os.path.dirname(js))
                data = _load(js) or {}
                for a in data.get("addons") or []:
                    if a.get("type") != "extension" or a.get("location") != "app-profile":
                        continue
                    up = a.get("userPermissions") or {}
                    perms = list(up.get("permissions") or []) + list(up.get("origins") or [])
                    key = f"{u.pw_name}|Firefox|{pname}|{a.get('id')}"
                    out[key] = {"key": key, "user": u.pw_name, "browser": "Firefox",
                                "profile": pname, "id": a.get("id"),
                                "name": (a.get("defaultLocale") or {}).get("name") or a.get("id"),
                                "version": a.get("version"), "perms": sorted(set(perms)),
                                "active": a.get("active"), "path": a.get("path")}
    return out


def risk(perms):
    out = []
    for p in perms:
        if p in DANGER:
            out.append(DANGER[p])
        elif p.endswith("/*") and ("*://*" in p or p.startswith("<all")):
            out.append(DANGER["<all_urls>"])
    return sorted(set(out))


class BrowserExt:
    def __init__(self, engine):
        self.e = engine
        self.known = engine.state.setdefault("ext_known", {})
        self.current = {}
        self.error = None

    def start(self):
        threading.Thread(target=self._loop, daemon=True, name="browserext").start()

    def _loop(self):
        time.sleep(30)
        while True:
            try:
                self.check()
            except Exception as ex:
                self.error = repr(ex)
            time.sleep(600)

    def check(self):
        now = scan()
        first = not self.e.state.get("ext_init")
        self.e.state["ext_init"] = True
        changed = False
        for k, x in now.items():
            old = self.known.get(k)
            if old is None:
                self.known[k] = {"name": x["name"], "version": x["version"], "perms": x["perms"],
                                 "ts": time.time()}
                changed = True
                if not first:
                    self._alert_new(x)
            elif set(x["perms"]) - set(old.get("perms") or []):
                added = sorted(set(x["perms"]) - set(old.get("perms") or []))
                self._alert_perms(x, old, added)
                old.update(version=x["version"], perms=x["perms"])
                changed = True
            elif old.get("version") != x["version"]:
                old["version"] = x["version"]
                changed = True
        self.current = now
        if changed or first:
            self.e.save_state()

    def _alert_new(self, x):
        r = risk(x["perms"])
        self.e.alert("warning", "ext", f"({x['browser']})", f"ext:{x['key']}",
                     "Установлено расширение браузера",
                     f"{x['browser']}: {x['name']} {x['version'] or ''}",
                     [("serious" if r else "info",
                       "Права: " + (", ".join(r) if r else "без опасных прав") + "."),
                      ("info", f"ID {x['id']}, профиль {x['profile']}, пользователь {x['user']}."),
                      ("info", "Если ставили не вы — удалите его в настройках браузера. "
                               "Расширения ставят и вредоносные программы, и «бесплатные» "
                               "VPN/загрузчики.")], [])

    def _alert_perms(self, x, old, added):
        r = risk(added)
        self.e.alert("critical" if r else "warning", "ext", f"({x['browser']})",
                     f"extperm:{x['key']}|{x['version']}",
                     "Расширение получило новые права",
                     f"{x['browser']}: {x['name']} {old.get('version')} → {x['version']}",
                     [("critical" if r else "serious",
                       "После обновления расширение запросило: " + ", ".join(added[:12]) +
                       (f" ({'; '.join(r)})" if r else "") + "."),
                      ("serious", "Так выглядит перекупленное расширение: новый владелец "
                                  "выпускает «обновление» со сбором данных или рекламой."),
                      ("info", "Браузер мог отключить его до подтверждения новых прав — проверьте.")],
                     [])

    def status(self):
        rows = []
        for k, x in sorted(self.current.items(), key=lambda kv: (kv[1]["browser"], kv[1]["name"] or "")):
            rows.append({**x, "risk": risk(x["perms"]),
                         "since": (self.known.get(k) or {}).get("ts")})
        return {"extensions": rows, "error": self.error}
