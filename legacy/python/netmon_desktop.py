#!/usr/bin/env python3
"""netmon на рабочем столе: значок у часов и уведомления с кнопками.

Окно — нативное приложение netmon-gpui (Rust/GPUI, папка desktop-gpui); веб-интерфейса нет.
Значок меняет цвет по состоянию, уведомления приходят с кнопками «Разрешить» /
«Отключить сеть» / «Подробнее» (открывает окно на нужной тревоге).
Работает от обычного пользователя (без root), говорит со службой через локальный API;
токен служба кладёт в /run/netmon/token (читает только этот пользователь).
Пока значок на связи, служба не шлёт свои уведомления — их показывает он.

  netmon_desktop.py              значок у часов (так запускается при входе в систему)
  netmon_desktop.py --open [#…]  открыть окно (например: --open alerts)
  netmon_desktop.py --quit       закрыть значок
  netmon_desktop.py --install    добавить в меню приложений и автозапуск
  netmon_desktop.py --uninstall  убрать оттуда
"""
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

URL = os.environ.get("NETMON_URL", "http://127.0.0.1:8787")
TOKEN_FILE = os.environ.get("NETMON_TOKEN_FILE", "/run/netmon/token")
HOME = os.path.expanduser("~")
XDG_DATA = os.environ.get("XDG_DATA_HOME") or os.path.join(HOME, ".local/share")
DATA = os.path.join(XDG_DATA, "netmon")
ICONS = os.path.join(DATA, "icons")
APPS = os.path.join(XDG_DATA, "applications")
AUTOSTART = os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.join(HOME, ".config"), "autostart")
SELF = os.path.abspath(__file__)
APP_ID = "io.netmon.Netmon"
GPUI = os.path.join(os.path.dirname(SELF), "netmon-gpui")   # нативное окно (desktop-gpui)

COLORS = {"ok": "#2e9d57", "warn": "#e0a100", "bad": "#d93636", "off": "#8a8a8a", "learn": "#3478c6"}
SHIELD = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
          '<path d="M32 4 8 13v17c0 15 10 26 24 30 14-4 24-15 24-30V13z" fill="{c}"/>'
          '<path d="M32 10 14 17v13c0 11 7.5 20 18 23.5C42.5 50 50 41 50 30V17z" fill="#fff" fill-opacity=".18"/>'
          '{mark}</svg>')
EXCL = '<rect x="29" y="17" width="6" height="20" rx="3" fill="#fff"/><circle cx="32" cy="45" r="3.6" fill="#fff"/>'
MARKS = {
    "ok": '<path d="M22 32l7 7 14-15" stroke="#fff" stroke-width="6" fill="none" stroke-linecap="round" stroke-linejoin="round"/>',
    "warn": EXCL, "bad": EXCL,
    "off": '<path d="M24 24l16 16M40 24 24 40" stroke="#fff" stroke-width="6" stroke-linecap="round"/>',
    "learn": '<circle cx="32" cy="32" r="9" fill="none" stroke="#fff" stroke-width="5"/><circle cx="32" cy="32" r="3" fill="#fff"/>',
}
NOTIFY_LABEL = [("all", "Все"), ("critical", "Только критичные"), ("off", "Выключены")]
ASK_LABEL = [("off", "Нет"), ("unpackaged", "Скачанные и собранные"), ("all", "Все новые")]
SEV = {"critical": "▲", "warning": "●", "info": "·"}


def write_icons():
    os.makedirs(ICONS, exist_ok=True)
    for name, color in COLORS.items():
        svg = SHIELD.format(c=color, mark=MARKS[name])
        path = os.path.join(ICONS, f"netmon-{name}.svg")
        try:
            with open(path) as f:
                if f.read() == svg:
                    continue
        except OSError:
            pass
        with open(path, "w") as f:
            f.write(svg)
    return os.path.join(ICONS, "netmon-ok.svg")


# ---------------------------------------------------------------- установка
def install():
    icon = write_icons()
    py = sys.executable or "/usr/bin/python3"
    # пункт меню открывает нативное окно, если оно собрано
    opener = GPUI
    os.makedirs(APPS, exist_ok=True)
    os.makedirs(AUTOSTART, exist_ok=True)
    for old in ("netmon.desktop",):
        try:
            os.unlink(os.path.join(APPS, old))
        except FileNotFoundError:
            pass
    common = (f"Icon={icon}\nTerminal=false\nCategories=System;Security;Network;Monitor;\n"
              f"StartupWMClass={APP_ID}\n")
    with open(os.path.join(APPS, APP_ID + ".desktop"), "w") as f:
        f.write("[Desktop Entry]\nType=Application\nName=netmon\n"
                "Comment=Какие программы куда выходят в сеть, тревоги, защита\n"
                "Keywords=firewall;network;security;сеть;тревоги;\n"
                f"Exec={opener}\n" + common + "StartupNotify=true\n"
                "Actions=Alerts;Quit;\n\n"
                f"[Desktop Action Alerts]\nName=Тревоги\nExec={opener} alerts\n\n"
                f"[Desktop Action Quit]\nName=Закрыть netmon\nExec={py} {SELF} --quit\n")
    with open(os.path.join(AUTOSTART, "netmon-desktop.desktop"), "w") as f:
        f.write("[Desktop Entry]\nType=Application\nName=netmon (значок у часов)\n"
                f"Exec={py} {SELF}\n" + common + "NoDisplay=true\nX-GNOME-Autostart-enabled=true\n"
                "X-GNOME-Autostart-Delay=5\n")
    subprocess.run(["update-desktop-database", APPS], capture_output=True)
    print("Добавлено: netmon в меню приложений, значок у часов запускается при входе.")


def uninstall():
    for p in (os.path.join(APPS, APP_ID + ".desktop"), os.path.join(APPS, "netmon.desktop"),
              os.path.join(AUTOSTART, "netmon-desktop.desktop")):
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass
    print("Убрано из меню приложений и автозапуска.")


# ---------------------------------------------------------------- связь со службой
class Api:
    def __init__(self):
        self.token = None

    def _req(self, path, data=None, timeout=4):
        if not self.token:
            self.get_token()
        req = urllib.request.Request(URL + path, method="POST" if data is not None else "GET",
                                     data=json.dumps(data).encode() if data is not None else None,
                                     headers={"Content-Type": "application/json",
                                              "X-Netmon-Token": self.token or ""})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())

    def get_token(self):
        try:
            with open(TOKEN_FILE) as f:
                self.token = f.read().strip() or None
        except OSError:
            self.token = None

    def _retry(self, path, data=None):
        try:
            return self._req(path, data)
        except urllib.error.HTTPError as ex:
            if ex.code != 403:
                raise
            self.get_token()            # служба перезапустилась — новый токен
            return self._req(path, data)

    def get(self, path):
        return self._retry(path)

    def post(self, path, data):
        return self._retry(path, data)


# ---------------------------------------------------------------- приложение
def run_app(argv):
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gio, GLib, Gtk
    try:
        gi.require_version("AyatanaAppIndicator3", "0.1")
        from gi.repository import AyatanaAppIndicator3 as AI
    except (ValueError, ImportError):
        AI = None

    GLib.set_prgname(APP_ID)
    GLib.set_application_name("netmon")
    api = Api()

    class App(Gtk.Application):
        def __init__(self):
            super().__init__(application_id=APP_ID,
                             flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
            self.state = None
            self.alerts = []
            self.sig = None
            self.since = None
            self.alive = False
            self.down_since = None
            self.down_told = False
            self.dnd_until = 0
            self.updating = False
            self.notes = {}             # id уведомления -> id тревоги
            self.zoom = 1.0
            self.ind = None

        # ------------------------------------------------ запуск
        def do_startup(self):
            Gtk.Application.do_startup(self)
            write_icons()
            self.hold()                 # жить без окон — значок у часов
            if AI is not None:
                self.ind = AI.Indicator.new_with_path("netmon", "netmon-off",
                                                      AI.IndicatorCategory.SYSTEM_SERVICES, ICONS)
                self.ind.set_status(AI.IndicatorStatus.ACTIVE)
                self.ind.set_title("netmon")
            self.bus = Gio.DBusProxy.new_for_bus_sync(
                Gio.BusType.SESSION, Gio.DBusProxyFlags.NONE, None,
                "org.freedesktop.Notifications", "/org/freedesktop/Notifications",
                "org.freedesktop.Notifications", None)
            self.bus.connect("g-signal", self.on_dbus)
            self.build_menu()
            threading.Thread(target=self.loop, daemon=True).start()

        def do_command_line(self, cl):
            args = cl.get_arguments()[1:]
            if args[:1] == ["--quit"]:
                self.quit()
            elif args[:1] == ["--open"]:
                self.show_window(args[1] if len(args) > 1 else "")
            elif AI is None:
                self.show_window("")    # без значка у часов — хотя бы окно
            return 0

        def show_window(self, frag=""):
            # окно — netmon-gpui; оно само следит, чтобы было одно, и переключает вкладку
            try:
                subprocess.Popen([GPUI, "--open", frag or "overview"], start_new_session=True,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except OSError:
                self.popup("netmon: окно не установлено",
                           "Соберите его: cd …/monitoring && sudo ./install.sh", 1, None, [])

        # ------------------------------------------------ опрос службы
        def loop(self):
            last_alerts = 0
            while True:
                try:
                    if self.since is None:
                        self.since = api.post("/api/tray", {"since": 1 << 60})["seq"]
                    t = api.post("/api/tray", {"since": self.since})
                    s = api.get("/api/summary")
                    if s["alerts_new"] != (self.state or {}).get("alerts_new") or \
                            time.time() - last_alerts > 30 or t["items"]:
                        self.alerts = api.get("/api/alerts?status=new")[:6]
                        last_alerts = time.time()
                    if t["items"]:
                        self.since = max(i["seq"] for i in t["items"])
                    GLib.idle_add(self.on_state, s, t["items"])
                except Exception as ex:
                    if os.environ.get("NETMON_DEBUG"):
                        print(f"опрос: {ex!r}", file=sys.stderr, flush=True)
                    GLib.idle_add(self.on_down, repr(ex))
                time.sleep(3)

        def on_down(self, err):
            now = time.time()
            self.alive = False
            if self.down_since is None:
                self.down_since = now
            self.since = None
            if now - self.down_since > 15:
                if self.state is not None and not self.down_told:
                    self.popup("netmon не отвечает",
                               "Служба мониторинга не отвечает больше 15 секунд. Если вы её не "
                               "останавливали — проверьте: systemctl status netmon", 2, None, [])
                    self.down_told = True
                self.state = None
                self.alerts = []
                self.refresh()
            return False

        def on_state(self, s, items):
            if self.down_told:
                self.popup("netmon снова работает", "Служба отвечает.", 1, None, [])
            self.down_since, self.down_told, self.alive = None, False, True
            self.state = s
            for i in items:
                self.show_item(i)
            self.refresh()
            return False

        # ------------------------------------------------ значок и меню
        @staticmethod
        def problems(s):
            out = []
            if s.get("source") != "bpftrace":
                out.append("eBPF не работает: " + (s.get("bpf_error") or str(s.get("source"))))
            for g, st in (s.get("bpf_groups") or {}).items():
                if g != "ask" and not st.get("ok"):
                    out.append(f"пробы «{g}» не загрузились")
            return out

        def refresh(self):
            s = self.state
            if s is None:
                icon, status = "off", "Служба не отвечает"
            else:
                sev = s.get("alerts_by_severity") or {}
                probs = self.problems(s)
                n = s.get("alerts_new", 0)
                icon = "bad" if probs or sev.get("critical") else "warn" if n else \
                    "learn" if s.get("mode") == "learn" else "ok"
                mode = "Обучение" if s.get("mode") == "learn" else "Наблюдение"
                if s.get("mode") == "learn" and s.get("until"):
                    mode += " до " + time.strftime("%H:%M", time.localtime(s["until"]))
                status = f"{mode} · " + (f"новых тревог: {n}" + (f", критичных {sev['critical']}"
                                                                if sev.get("critical") else "")
                                         if n else "тревог нет")
                if probs:
                    status = "⚠ " + probs[0] + "\n" + status
            if self.ind:
                self.ind.set_icon_full(f"netmon-{icon}", status)
            st = (s or {}).get("settings", {})
            sig = (status, icon, tuple((a["id"], a["title"]) for a in self.alerts),
                   st.get("notify"), st.get("ask_new"), self.dnd_until > time.time())
            if sig != self.sig:
                self.sig = sig
                self.build_menu(status)

        def build_menu(self, status="Подключение к службе…"):
            if not self.ind:
                return
            self.updating = True
            m = Gtk.Menu()

            def item(label, cb=None):
                it = Gtk.MenuItem(label=label)
                it.set_sensitive(cb is not None)
                if cb:
                    it.connect("activate", lambda *_: cb())
                m.append(it)
                return it
            for line in status.split("\n"):
                item(line)
            m.append(Gtk.SeparatorMenuItem())
            s = self.state
            if s is not None:
                for a in self.alerts[:5]:
                    t = f"{SEV.get(a['severity'], '·')} {a['title']} — {a.get('name') or ''}"
                    item(t[:70] + ("…" if len(t) > 70 else ""),
                         lambda aid=a["id"]: self.show_window(f"alert-{aid}"))
                if s.get("alerts_new", 0) > 5:
                    item(f"Все тревоги ({s['alerts_new']})…", lambda: self.show_window("alerts"))
                if self.alerts:
                    item("Отметить всё просмотренным", self.ack_all)
                    m.append(Gtk.SeparatorMenuItem())
            item("Открыть netmon", lambda: self.show_window(""))
            if s is not None:
                for label, frag in (("Куда ходят программы", "dests"), ("Устройства", "devices"),
                                    ("Проверка системы", "audit"), ("ИИ-разбор", "ai"),
                                    ("Настройки", "settings")):
                    item("   " + label, lambda f=frag: self.show_window(f))
                m.append(Gtk.SeparatorMenuItem())
                st = s.get("settings", {})
                m.append(self.radio_menu("Уведомления", NOTIFY_LABEL, st.get("notify", "all"),
                                         lambda v: self.set_setting("notify", v)))
                m.append(self.radio_menu("Спрашивать о новых программах", ASK_LABEL,
                                         st.get("ask_new", "off"),
                                         lambda v: self.set_setting("ask_new", v)))
                dnd = Gtk.CheckMenuItem(label="Не беспокоить 1 час (кроме критичных)")
                dnd.set_active(self.dnd_until > time.time())
                dnd.connect("toggled", self.on_dnd)
                m.append(dnd)
            m.append(Gtk.SeparatorMenuItem())
            item("Закрыть netmon (служба продолжит работу)", self.quit)
            m.show_all()
            self.ind.set_menu(m)
            self.updating = False

        def radio_menu(self, title, options, cur, cb):
            top = Gtk.MenuItem(label=title)
            sub = Gtk.Menu()
            group = None
            for val, label in options:
                r = Gtk.RadioMenuItem.new_with_label_from_widget(group, label)
                group = group or r
                r.set_active(val == cur)
                r.connect("toggled", lambda w, v=val: (not self.updating and w.get_active()
                                                       and cb(v)))
                sub.append(r)
            top.set_submenu(sub)
            return top

        def on_dnd(self, w):
            if self.updating:
                return
            self.dnd_until = time.time() + 3600 if w.get_active() else 0
            self.refresh()

        def bg(self, fn, done=None):
            def run():
                try:
                    r = fn()
                    if done:
                        GLib.idle_add(done, r)
                except Exception as ex:
                    GLib.idle_add(self.popup, "netmon: не получилось", str(ex)[:200], 1, None, [])
            threading.Thread(target=run, daemon=True).start()

        def set_setting(self, k, v):
            self.bg(lambda: api.post("/api/settings", {k: v}))

        def ack_all(self):
            self.bg(lambda: api.post("/api/ack_all", {}))

        # ------------------------------------------------ уведомления
        def show_item(self, i):
            crit = i.get("urgency") == "critical"
            if self.dnd_until > time.time() and not crit:
                return
            acts = []
            allow = i.get("actions") or []
            prim = next((n for n, a in enumerate(allow)
                         if a["type"] not in ("ack", "mute", "kill", "ask_keep")
                         and not a["type"].startswith("block")), None)
            danger = next((n for n, a in enumerate(allow)
                           if a["type"].startswith("block") or a["type"] in ("kill", "ask_keep")), None)
            if i.get("id") is not None:
                for n in (prim, danger):
                    if n is not None:
                        acts.append((f"r:{i['id']}:{n}", allow[n]["label"]))
                acts.append((f"o:alert-{i['id']}", "Подробнее"))
            elif i.get("frag"):                  # тревога с другого компьютера (сервер netmon)
                acts.append((f"o:{i['frag']}", "Подробнее"))
            self.popup(i["title"], i.get("detail") or "",
                       2 if crit else (0 if i.get("urgency") == "low" else 1), i.get("id"), acts)

        def popup(self, title, body, urgency, aid, acts):
            actions = ["default", "Открыть"]
            for k, label in acts:
                actions += [k, re.sub(r"^[^\w«(]+", "", label)[:40]]
            hints = {"urgency": GLib.Variant("y", urgency),
                     "desktop-entry": GLib.Variant("s", APP_ID)}
            icon = os.path.join(ICONS, "netmon-bad.svg" if urgency == 2 else
                                "netmon-warn.svg" if urgency == 1 else "netmon-ok.svg")
            try:
                nid = self.bus.call_sync(
                    "Notify", GLib.Variant("(susssasa{sv}i)", (
                        "netmon", 0, icon, title, GLib.markup_escape_text(body[:600]),
                        actions, hints, -1 if urgency < 2 else 0)),
                    Gio.DBusCallFlags.NONE, 3000, None).unpack()[0]
                self.notes[nid] = (aid, acts)
                if len(self.notes) > 200:
                    self.notes.pop(next(iter(self.notes)))
            except GLib.Error as ex:
                print(f"уведомление: {ex.message}", file=sys.stderr)
            return False

        def on_dbus(self, proxy, sender, signal, params):
            if signal == "NotificationClosed":
                self.notes.pop(params.unpack()[0], None)
                return
            if signal != "ActionInvoked":
                return
            nid, key = params.unpack()
            if nid not in self.notes:
                return
            aid, acts = self.notes.pop(nid)
            if key == "default":
                frag = next((k[2:] for k, _l in acts if k.startswith("o:")), "")
                self.show_window(f"alert-{aid}" if aid is not None else frag)
            elif key.startswith("o:"):
                self.show_window(key[2:])
            elif key.startswith("f:"):
                subprocess.Popen(["nautilus", "--select", key[2:]], stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True)
            elif key.startswith("r:"):
                _, a, n = key.split(":")
                self.bg(lambda: api.post("/api/resolve", {"id": int(a), "action": int(n)}),
                        lambda r: self.popup("netmon: готово", {
                            "allowed": "Разрешено и добавлено в профиль.",
                            "blocked": "Заблокировано. Снять — во вкладке «Блокировки».",
                        }.get(r.get("status"), "Выполнено."), 0, None, []))
            try:
                self.bus.call_sync("CloseNotification", GLib.Variant("(u)", (nid,)),
                                   Gio.DBusCallFlags.NONE, 2000, None)
            except GLib.Error:
                pass

    app = App()
    GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, 2, app.quit)
    GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, 15, app.quit)
    return app.run([sys.argv[0]] + argv)


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["--install"]:
        install()
    elif args[:1] == ["--uninstall"]:
        uninstall()
    elif args[:1] in (["-h"], ["--help"]):
        print(__doc__)
    else:
        sys.exit(run_app(args))
