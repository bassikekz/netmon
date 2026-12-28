"""Локальная сеть: подмена шлюза (ARP), смена DHCP-сервера, устройства в сети, сканирование
портов этого компьютера.

* Раз в 15 с: шлюз по умолчанию и его MAC (ip route / ip neigh). Сеть узнаётся по имени
  подключения NetworkManager + IP шлюза. MAC шлюза сменился в той же сети, или другой адрес
  получил MAC шлюза — подмена (arpspoof, bettercap).
* DHCP-сервер (nmcli) сменился в той же сети — чужой DHCP раздаёт свой шлюз/DNS.
* Устройства: всё, что видно в таблице соседей, по сетям — список с «впервые».
* Сканирование: пакетный сокет с фильтром в ядре получает только входящие TCP SYN; один
  источник стучится в 20+ разных портов за минуту — тревога (видно даже то, что режет файрвол).
"""
import ctypes
import ipaddress
import json
import socket
import struct
import subprocess
import threading
import time
from collections import defaultdict

SCAN_PORTS = 20


def _run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def syn_filter():
    """cBPF: входящие (PACKET_HOST) TCP SYN без ACK, IPv4/IPv6, не lo."""
    SKF = -0x1000
    P = []

    def op(c, k=0, jt=0, jf=0):
        P.append([c, jt, jf, k])
    # 0 pkttype==HOST(0)
    op(0x20, SKF + 4); op(0x15, 0, 0, 0)          # 1: jeq 0 → next, else drop
    op(0x20, SKF + 8); op(0x15, 1, 0, 0)          # 3: ifindex==1 → drop
    op(0x20, SKF + 0)                             # 4: protocol
    op(0x15, 0x0800, 0, 0)                        # 5: v4?
    op(0x15, 0x86dd, 0, 0)                        # 6: v6?
    # v4 (7)
    op(0x30, 9); op(0x15, 6, 0, 0)                # 7,8 proto tcp
    op(0x28, 6); op(0x45, 0x1fff, 0, 0)           # 9,10 fragment → drop
    op(0xb1, 0)                                   # 11 X = ihl
    op(0x50, 13)                                  # 12 flags
    op(0x54, 0x12); op(0x15, 2, 0, 0)             # 13,14 SYN без ACK → accept
    op(0x06, 0)                                   # 15 drop (заглушка, поправим)
    # v6 (16)
    op(0x30, 6); op(0x15, 6, 0, 0)                # 16,17
    op(0x30, 40 + 13); op(0x54, 0x12); op(0x15, 2, 0, 0)   # 18,19,20
    op(0x06, 0)                                   # 21 drop
    op(0x06, 0x80)                                # 22 accept (заголовки хватит)
    ACC, DROP = 22, 21
    # прописать переходы
    def j(i, t, f):
        P[i][1] = t - i - 1
        P[i][2] = f - i - 1
    j(1, 2, DROP); j(3, DROP, 4); j(5, 7, 6); j(6, 16, DROP)
    j(8, 9, DROP); j(10, DROP, 11); j(14, ACC, DROP)
    j(17, 18, DROP); j(20, ACC, DROP)
    P[15] = [0x06, 0, 0, 0]
    return [(c, t, f, k & 0xffffffff) for c, t, f, k in P]


class LanWatch:
    def __init__(self, engine):
        self.e = engine
        self.nets = engine.state.setdefault("lan", {})       # netkey -> {...}
        self.cur = None
        self.syns = defaultdict(dict)       # src -> {port: ts}
        self.scan_alerted = {}
        self.scan_active = False
        self.error = None
        self.scans = []                     # последние сканирования

    def start(self):
        threading.Thread(target=self._loop, daemon=True, name="lan").start()
        threading.Thread(target=self._syn_loop, daemon=True, name="lan-syn").start()

    # ------------------------------------------------------------ шлюз и устройства
    def _loop(self):
        while True:
            try:
                self.poll()
            except Exception as ex:
                self.error = repr(ex)
            time.sleep(15)

    def poll(self):
        try:
            routes = json.loads(_run(["ip", "-j", "route", "show", "default"]) or "[]")
        except ValueError:
            routes = []
        routes = [r for r in routes if r.get("gateway")]
        if not routes:
            self.cur = None
            return
        r = min(routes, key=lambda x: x.get("metric", 0))
        gw, dev = r["gateway"], r.get("dev")
        conn = ""
        for line in _run(["nmcli", "-t", "-f", "NAME,DEVICE", "con", "show", "--active"]).splitlines():
            name, _, d = line.rpartition(":")
            if d == dev:
                conn = name.replace("\\:", ":")
        key = f"{conn or dev}|{gw}"
        try:
            neigh = json.loads(_run(["ip", "-j", "neigh", "show", "dev", dev]) or "[]")
        except ValueError:
            neigh = []
        macs = {}
        for n in neigh:
            if n.get("lladdr") and n.get("state") and "FAILED" not in n["state"]:
                macs[n["dst"]] = n["lladdr"].lower()
        gwmac = macs.get(gw)
        dhcp = None
        for line in _run(["nmcli", "-t", "-f", "DHCP4", "dev", "show", dev]).splitlines():
            if "dhcp_server_identifier" in line:
                dhcp = line.split("=", 1)[-1].strip()
        now = time.time()
        net = self.nets.get(key)
        first = net is None
        if first:
            net = self.nets[key] = {"name": conn or dev, "gw": gw, "gw_mac": gwmac, "dhcp": dhcp,
                                    "first": now, "devices": {}}
        net["last"] = now
        self.cur = key
        if gwmac and net.get("gw_mac") and gwmac != net["gw_mac"]:
            twins = [ip for ip, m in macs.items() if m == gwmac and ip != gw]
            self._gw_alert(net, gwmac, twins)
            net["gw_mac_prev"], net["gw_mac"] = net["gw_mac"], gwmac
        elif gwmac and not net.get("gw_mac"):
            net["gw_mac"] = gwmac
        if gwmac:
            twins = [ip for ip, m in macs.items() if m == gwmac and ip != gw and
                     not ipaddress.ip_address(ip).version != ipaddress.ip_address(gw).version]
            if twins:
                self._twin_alert(net, gwmac, twins)
        if dhcp and net.get("dhcp") and dhcp != net["dhcp"]:
            self.e.alert("warning", "lan", "(сеть)", f"dhcp:{key}|{dhcp}", "Сменился DHCP-сервер",
                         f"сеть «{net['name']}»: был {net['dhcp']}, стал {dhcp}",
                         [("serious", "Адрес, шлюз и DNS компьютеру выдаёт другой сервер. Чужой "
                                      "DHCP-сервер в сети — способ направить весь ваш трафик "
                                      "через себя."),
                          ("info", "Бывает и при замене роутера.")], [])
            net["dhcp"] = dhcp
        elif dhcp and not net.get("dhcp"):
            net["dhcp"] = dhcp
        devs = net["devices"]
        for ip, mac in macs.items():
            d = devs.get(mac)
            if not d:
                devs[mac] = {"ips": [ip], "first": now, "last": now, "new": not first}
            else:
                d["last"] = now
                if ip not in d["ips"]:
                    d["ips"] = (d["ips"] + [ip])[-4:]
        if len(devs) > 1000:
            for mac in sorted(devs, key=lambda m: devs[m]["last"])[:200]:
                del devs[mac]

    def _gw_alert(self, net, newmac, twins):
        sev = "critical" if twins else "warning"
        self.e.alert(sev, "lan", "(сеть)", f"gw:{net['gw']}|{newmac}",
                     "Подмена шлюза (ARP)" if twins else "Сменился MAC-адрес роутера",
                     f"сеть «{net['name']}», шлюз {net['gw']}: {net['gw_mac']} → {newmac}",
                     [("critical" if twins else "serious",
                       "Компьютер теперь отправляет весь трафик на другое устройство под видом "
                       "роутера." + (f" Тот же MAC у {', '.join(twins)} — классическая "
                                     "ARP-подмена (arpspoof, bettercap)." if twins else "")),
                      ("info", "Если роутер не меняли — отключитесь от этой сети, используйте "
                               "VPN. Сайты с HTTPS защищены, но DNS и незашифрованный трафик — нет.")],
                     [])

    def _twin_alert(self, net, mac, twins):
        self.e.alert("critical", "lan", "(сеть)", f"twin:{net['gw']}|{mac}|{twins[0]}",
                     "Подмена шлюза (ARP)", f"MAC роутера {mac} также у {', '.join(twins)}",
                     [("critical", f"Устройство {', '.join(twins)} отвечает тем же MAC, что и "
                                   f"шлюз {net['gw']}: оно выдаёт себя за роутер, чтобы трафик "
                                   "шёл через него."),
                      ("info", "Иногда так выглядит сам роутер с несколькими адресами — сверьте "
                               "с его настройками.")], [])

    # ------------------------------------------------------------ сканирование
    def _syn_loop(self):
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0003))
            prog = syn_filter()
            arr = (ctypes.c_ubyte * (8 * len(prog)))()
            buf = b"".join(struct.pack("HBBI", *p) for p in prog)
            ctypes.memmove(arr, buf, len(buf))
            s.setsockopt(1, 26, struct.pack("HL", len(prog), ctypes.addressof(arr)))
            s.setblocking(False)
            try:
                while True:
                    s.recv(2048)
            except BlockingIOError:
                pass
            s.setblocking(True)
        except Exception as ex:
            self.error = f"сканирование: {ex}"
            return
        self.scan_active = True
        while True:
            try:
                data = s.recv(256)
                v = data[0] >> 4
                if v == 4:
                    src = str(ipaddress.IPv4Address(data[12:16]))
                    l4 = data[(data[0] & 0xf) * 4:]
                else:
                    src = str(ipaddress.IPv6Address(data[8:24]))
                    l4 = data[40:]
                dport = struct.unpack(">H", l4[2:4])[0]
                self._syn(src, dport)
            except Exception:
                time.sleep(0.01)

    def _syn(self, src, dport):
        now = time.time()
        d = self.syns[src]
        d[dport] = now
        if len(d) < SCAN_PORTS:
            if len(self.syns) > 5000:
                self.syns.clear()
            return
        recent = {p for p, t in d.items() if now - t < 60}
        self.syns[src] = {p: d[p] for p in recent}
        if len(recent) < SCAN_PORTS or now - self.scan_alerted.get(src, 0) < 3600:
            return
        self.scan_alerted[src] = now
        a = ipaddress.ip_address(src)
        where = "из локальной сети" if a.is_private or a.is_link_local else "из интернета"
        ports = sorted(recent)
        self.scans = ([{"ts": now, "src": src, "ports": len(ports), "where": where}] + self.scans)[:50]
        self.e.alert("warning" if not a.is_private else "critical", "lan", "(сеть)",
                     f"scan:{src}", "Сканирование портов этого компьютера",
                     f"{src} ({where}): {len(ports)} портов за минуту",
                     [("serious", f"{src} перебирает порты компьютера ({', '.join(map(str, ports[:15]))}"
                                  f"{'…' if len(ports) > 15 else ''}), ищет открытые службы."),
                      ("info", "В локальной сети это значит, что рядом кто-то ищет цели (или "
                               "сканирует ваш же сканер/NAS). Из интернета — обычный фон, если "
                               "компьютер доступен напрямую.")],
                     [], ctx={"ip": src})

    # ------------------------------------------------------------ выдача
    def status(self):
        net = self.nets.get(self.cur) if self.cur else None
        devs = []
        if net:
            for mac, d in sorted(net["devices"].items(), key=lambda kv: -kv[1]["last"]):
                devs.append({"mac": mac, **d, "gateway": mac == net.get("gw_mac")})
        return {"current": {k: v for k, v in (net or {}).items() if k != "devices"} if net else None,
                "devices": devs[:300], "networks": len(self.nets), "scan_active": self.scan_active,
                "scans": self.scans, "error": self.error}
