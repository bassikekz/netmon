"""USB: новые устройства, BadUSB (флешка/кабель, который притворяется клавиатурой), сетевые
USB-адаптеры. Опрос /sys/bus/usb/devices раз в 2 с.

При первом запуске все подключённые устройства считаются своими. Режим защиты (usb_guard):
новая клавиатура сразу отключается (authorized = 0) до разрешения в тревоге — до того, как
успеет «напечатать» команды.
"""
import glob
import os
import threading
import time

BASE = "/sys/bus/usb/devices"
CLASS = {"01": "звук", "02": "сеть (CDC)", "03": "ввод (HID)", "06": "камера/фото",
         "07": "принтер", "08": "накопитель", "09": "хаб", "0a": "данные (CDC)",
         "0b": "смарт-карта", "0e": "видео", "e0": "беспроводной адаптер", "ef": "составное",
         "fe": "служебное", "ff": "своё (vendor)", "0d": "безопасность", "dc": "диагностика"}
NET_DRIVERS = {"cdc_ether", "rndis_host", "cdc_ncm", "ax88179_178a", "r8152", "asix", "cdc_mbim",
               "qmi_wwan", "ipheth", "usbnet", "mt7601u", "rtl8xxxu", "rt2800usb", "ath9k_htc",
               "mt76x0u", "mt76x2u", "rtw88_8822bu", "rtw88_8821cu", "88XXau", "8812au"}


def _r(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


def scan():
    out = {}
    for d in glob.glob(os.path.join(BASE, "*")):
        name = os.path.basename(d)
        if ":" in name or not os.path.exists(os.path.join(d, "idVendor")):
            continue
        vid, pid = _r(d + "/idVendor"), _r(d + "/idProduct")
        serial = _r(d + "/serial")
        ifs, drivers, kbd = [], set(), False
        for i in glob.glob(d + "/" + name + ":*"):
            c = _r(i + "/bInterfaceClass")
            ifs.append(c)
            if c == "03" and _r(i + "/bInterfaceProtocol") == "01":
                kbd = True
            drv = os.path.join(i, "driver")
            if os.path.islink(drv):
                drivers.add(os.path.basename(os.readlink(drv)))
        if _r(d + "/bDeviceClass") == "09":
            continue                       # хабы
        key = f"{vid}:{pid}:{serial or name}"
        out[key] = {"key": key, "port": name, "vid": vid, "pid": pid, "serial": serial,
                    "maker": _r(d + "/manufacturer"), "product": _r(d + "/product"),
                    "classes": sorted(set(ifs)), "drivers": sorted(drivers), "keyboard": kbd,
                    "authorized": _r(d + "/authorized") != "0"}
    return out


def describe(dev):
    return ", ".join(CLASS.get(c, c) for c in dev["classes"]) or "?"


class UsbWatch:
    def __init__(self, engine):
        self.e = engine
        self.known = engine.state.setdefault("usb_known", {})
        self.present = {}
        self.error = None
        self.active = False

    def start(self):
        if not os.path.isdir(BASE):
            self.error = "нет /sys/bus/usb"
            return
        threading.Thread(target=self._loop, daemon=True, name="usb").start()

    def _loop(self):
        first = not self.known
        while True:
            try:
                now = scan()
                self.active = True
                for k, d in now.items():
                    if k not in self.present:
                        self._new(d, first)
                for k in set(self.present) - set(now):
                    self.e.store.add_usb({"ts": time.time(), "key": k, "event": "removed",
                                          "name": self._name(self.present[k]), "classes": "",
                                          "alert_id": None})
                self.present = now
                if first:
                    first = False
                    self.e.save_state()
            except Exception as ex:
                self.error = repr(ex)
            time.sleep(2)

    @staticmethod
    def _name(d):
        return " ".join(x for x in (d["maker"], d["product"]) if x) or f"{d['vid']}:{d['pid']}"

    def _new(self, d, silent):
        name = self._name(d)
        known = d["key"] in self.known
        aid = None
        if silent or known:
            if not known:
                self.known[d["key"]] = {"name": name, "classes": d["classes"], "ts": time.time()}
        else:
            aid = self._alert(d, name)
        self.e.store.add_usb({"ts": time.time(), "key": d["key"], "event": "added", "name": name,
                              "classes": describe(d), "alert_id": aid})

    def _alert(self, d, name):
        net = bool(set(d["drivers"]) & NET_DRIVERS) or "e0" in d["classes"] or \
            ("02" in d["classes"] and "0a" in d["classes"])
        hid = "03" in d["classes"]
        other = [c for c in d["classes"] if c not in ("03",)]
        reasons, sev = [], "warning"
        blocked = False
        if hid and d["keyboard"]:
            title = "Подключена новая клавиатура"
            reasons.append(("serious", "Компьютер доверяет любой клавиатуре: устройство BadUSB "
                                       "(флешка, кабель зарядки, «мышь») может за секунду "
                                       "напечатать и выполнить команды."))
            if other:
                sev = "critical"
                title = "Устройство притворяется клавиатурой (BadUSB?)"
                reasons.insert(0, ("critical", f"Одно устройство — и клавиатура, и "
                                               f"{', '.join(CLASS.get(c, c) for c in other)}. "
                                               "Обычные клавиатуры так не делают."))
            if self.e.settings.get("usb_guard"):
                blocked = self.set_authorized(d["port"], False)
                if blocked:
                    reasons.insert(0, ("serious", "Защита USB включена: устройство отключено до "
                                                  "вашего решения — оно ничего не напечатает."))
        elif net:
            title = "Подключён сетевой USB-адаптер"
            reasons.append(("serious", "Трафик может пойти через этот адаптер в обход Wi-Fi. "
                                       "Атакующие используют такие «флешки» (LAN Turtle, Bash Bunny), "
                                       "чтобы перехватить трафик или открыть доступ в вашу сеть."))
            reasons.append(("info", "Телефон в режиме USB-модема выглядит так же."))
        elif "08" in d["classes"]:
            title = "Подключён USB-накопитель"
            sev = "info"
            reasons.append(("info", "Файлы с флешки могут быть заражены; не запускайте с неё "
                                    "программы и не открывайте документы с макросами."))
        else:
            title = "Подключено новое USB-устройство"
            sev = "info"
        reasons.append(("info", f"{name} ({d['vid']}:{d['pid']}{', серийный ' + d['serial'] if d['serial'] else ''}) — "
                                f"{describe(d)}; драйверы: {', '.join(d['drivers']) or '—'}; "
                                f"порт {d['port']}."))
        if sev == "info":
            self.known[d["key"]] = {"name": name, "classes": d["classes"], "ts": time.time()}
            self.e.save_state()
            return None
        acts = [{"label": "✅ Это моё устройство (разрешить)", "type": "usb_allow", "key": d["key"],
                 "port": d["port"]}]
        if not blocked:
            acts.append({"label": "⛔ Отключить устройство", "type": "usb_block", "key": d["key"],
                         "port": d["port"]})
        return self.e.alert(sev, "usb", "(USB)", f"usb:{d['key']}", title, name, reasons, acts)

    @staticmethod
    def set_authorized(port, on):
        if "/" in port or ".." in port:
            return False
        try:
            with open(os.path.join(BASE, port, "authorized"), "w") as f:
                f.write("1" if on else "0")
            return True
        except OSError:
            return False

    def allow(self, act):
        d = self.present.get(act["key"]) or {}
        self.known[act["key"]] = {"name": self._name(d) if d else act["key"],
                                  "classes": d.get("classes", []), "ts": time.time()}
        self.e.save_state()
        self.set_authorized(act["port"], True)

    def block(self, act):
        if not self.set_authorized(act["port"], False):
            raise RuntimeError("не удалось отключить устройство (нужен root)")

    def status(self):
        devs = []
        for k, d in sorted(self.present.items(), key=lambda kv: kv[1]["port"]):
            devs.append({**d, "name": self._name(d), "what": describe(d), "known": k in self.known})
        return {"active": self.active, "error": self.error, "devices": devs,
                "guard": bool(self.e.settings.get("usb_guard"))}
