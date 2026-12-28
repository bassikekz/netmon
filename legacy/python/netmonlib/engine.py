"""Ядро: события -> история, профиль (обучение) и тревоги (мониторинг)."""
import ipaddress
import json
import os
import pwd
import shutil
import subprocess
import threading
import time
import collections
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import yaml

from . import explain, payload
from .block import Blocker
from .collect import (UNKNOWN, BpfSource, Procs, all_text, base_text, exe_hash, is_loopback,
                      listen_spec, payload_probes, ss_sockets)
from .dns import Dns
from .dnswatch import DnsWatch
from .execmon import ExecMonitor
from .filemon import FileMonitor
from .geo import Geo
from .guard import Guard
from .honey import Honey
from .intel import NAMES as INTEL_NAMES, Intel
from .kernel import KernelWatch
from .persist import PersistMonitor
from .pwwatch import PipeWireWatch
from .remote import Remote
from .store import Store
from .sni import SniWatch
from .dests import Dests
from .audit import Audit
from .ai import AiAnalyst
from .askk import AskKernel
from .authwatch import AuthWatch
from .browserext import BrowserExt
from .lanwatch import LanWatch
from .revshell import RevShell
from .usbwatch import UsbWatch
from .vt import VirusTotal
import heapq
from .traffic import Traffic, human
from . import standard

DEFAULT_SETTINGS = {"notify": "all", "redact": True, "store_payloads": True, "quiet_tty": True,
                    "muted": [], "intel": True, "geo": True, "remote": "critical",
                    "tg_token": "", "tg_chat": "", "ntfy_url": "", "ntfy_token": "",
                    "daily_report": True, "honey": True, "heartbeat_url": "",
                    "ask_new": "off", "vt_key": "", "usb_guard": False, "retention_days": 30,
                    "show_standard": False, "server_on": False, "server_port": 8788,
                    "join_code": "", "upstream_control": False}
RETENTION = (7, 14, 30, 90, 180, 365)
SECRET_SETTINGS = ("tg_token", "ntfy_token", "vt_key", "ai_key", "server_key", "join_code")
BOOL_SETTINGS = ("redact", "store_payloads", "quiet_tty", "intel", "geo", "daily_report", "honey",
                 "usb_guard", "show_standard", "upstream_control")
TEXT_SETTINGS = ("tg_token", "tg_chat", "ntfy_url", "ntfy_token", "heartbeat_url", "vt_key",
                 "ai_key")
ASK_MODES = ("off", "unpackaged", "all")
TLS_PORTS = {443, 8443, 853, 993, 995, 465, 5223, 2083, 2087, 8883}

# браузеры и IDE ходят на тысячи адресов — адреса у них не проверяем
# (порты в интернет проверяем; у браузеров ещё и любые порты в локальной сети — WebRTC, Chromecast)
BROWSERS = {"brave", "chrome", "chromium", "google-chrome", "firefox", "firefox-bin", "msedge",
            "opera", "vivaldi", "yandex_browser"}
ANY_HOSTS = BROWSERS | {"code", "idea", "openidea", "pycharm", "webstorm", "goland", "clion",
                        "rider", "cursor", "zed", "sublime_text", "snapd", "telegram-desktop"}
# облака/хостинги: совпадение по ним одного «базового» домена ничего не значит
SHARED_BASES = {"amazonaws.com", "cloudfront.net", "azure.com", "cloudapp.net", "azurewebsites.net",
                "googleusercontent.com", "appspot.com", "web.app", "firebaseio.com", "herokuapp.com",
                "github.io", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "workers.dev",
                "pages.dev", "vercel.app", "netlify.app", "duckdns.org", "no-ip.org", "ddns.net",
                "1e100.net", "akamaitechnologies.com", "akamaiedge.net", "linodeusercontent.com",
                "digitaloceanspaces.com", "onion", "repl.co", "glitch.me", "pastebin.com"}


def base_domain(d):
    parts = d.lower().rstrip(".").lstrip("*.").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "gov", "edu", "ac"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])

HOSTS_ANY_THRESHOLD = 25
SEV_ORDER = {"critical": 0, "serious": 1, "warning": 2, "info": 3}


def load_profile(path):
    path = Path(path)
    return (yaml.safe_load(path.read_text()) or {}) if path.exists() else {}


def save_profile(path, prof):
    header = ("# Профиль сетевого поведения программ (netmon). Можно править вручную.\n"
              "# hosts: any — любые хосты; в hosts можно писать IP, домен, *.домен, подсеть.\n")
    path = Path(path)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(header + yaml.safe_dump(prof, allow_unicode=True, sort_keys=True))
    tmp.replace(path)


def host_known(p, ip, domain):
    hosts = p.get("hosts", [])
    if hosts == "any":
        return True
    for h in hosts:
        h = str(h)
        if h == ip or (domain and h == domain):
            return True
        if domain and h.startswith("*.") and (domain == h[2:] or domain.endswith(h[1:])):
            return True
        if "/" in h:
            try:
                if ipaddress.ip_address(ip) in ipaddress.ip_network(h, strict=False):
                    return True
            except ValueError:
                pass
    # поддомен уже известного домена (кроме общих облаков/хостингов)
    if domain:
        bd = base_domain(domain)
        if bd not in SHARED_BASES and any(
                any(c.isalpha() for c in str(h)) and base_domain(str(h)) == bd for h in hosts):
            return True
    return False


def short(exe):
    """Короткое имя: /snap/brave/*/.../brave -> brave, .../claude/versions/* -> claude."""
    if " " in exe:                     # интерпретатор + скрипт
        interp, script = exe.split(" ", 1)
        return f"{short(interp)} {os.path.basename(script.split(' ')[-1]) or script}"
    parts = [c for c in exe.split("/") if c and c != "*"]
    while len(parts) > 1 and parts[-1] in ("versions", "bin", "current", "latest"):
        parts.pop()
    return parts[-1] if parts else exe


def in_container(pid):
    """Процесс в другом сетевом пространстве имён (контейнер), чем сам netmon."""
    try:
        return bool(pid) and os.readlink(f"/proc/{int(pid)}/ns/net") != os.readlink("/proc/self/ns/net")
    except (OSError, ValueError):
        return False


class Engine:
    def __init__(self, profile_path, data_dir, notify_user=None, use_bpf=True,
                 ui_url=None, cooldown=600, log_path=None, capture_payload=True):
        self.lock = threading.RLock()
        self.profile_path = Path(profile_path)
        self.profile = load_profile(self.profile_path)
        self.profile_mtime = self.profile_path.stat().st_mtime if self.profile_path.exists() else 0
        self.dirty = False
        data_dir = Path(data_dir)
        data_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(data_dir, 0o700)     # там содержимое запросов — только для root
        self.state_path = data_dir / "state.json"
        self.state = json.loads(self.state_path.read_text()) if self.state_path.exists() \
            else {"mode": "learn" if not self.profile else "monitor", "until": None}
        self.settings = {**DEFAULT_SETTINGS, **self.state.get("settings", {})}
        self.capture_payload = capture_payload
        self.payload_libs = []
        self.store = Store(data_dir / "netmon.db")
        self.store.days = int(self.settings.get("retention_days") or 30)
        self.log_path = Path(log_path) if log_path else data_dir / "alerts.log"
        self.dns = Dns()
        self.dns.listeners.append(self.store.set_domain)
        self.procs = Procs()
        self.notify_user = notify_user
        self.ui_url = ui_url
        self.cooldown = cooldown
        self.use_bpf = use_bpf
        self.source = "ss"
        self.bpf = None
        self.bpf_error = None
        self.root = os.geteuid() == 0
        self.last_alert = {}
        self.known_pids = {}
        self.rate = defaultdict(int)
        self.rate_minute = int(time.time() // 60)
        self.prev_listen = set()
        self.prev_conns = set()
        self.started = time.time()
        self.assembler = payload.Assembler(self.handle_payload)
        self.execmon = ExecMonitor(self)
        self.persist = None
        self.bpf_groups = {}          # имя группы проб -> {"ok", "error"}
        self.ask_error = None
        self._tl = threading.local()  # контекст текущей проверки (ip, pid) для кнопок блокировки
        base = self.profile_path.parent
        self.geo = Geo(data_dir, enabled=lambda: self.settings.get("geo", True))
        explain.GEO = self.geo
        self.intel = Intel(data_dir, enabled=lambda: self.settings.get("intel", True))
        self.dnswatch = DnsWatch(self)
        self.blocker = Blocker(self)
        self.filemon = FileMonitor(self, base / "profile_files.yaml")
        self.kernel = KernelWatch(self, base / "profile_kernel.yaml")
        self.traffic = Traffic(self)
        self.remote = Remote(self)
        self.intel_seen = {}          # (exe, ip) -> ts
        self.honey = Honey(self)
        self.pw = PipeWireWatch(self)
        self.guard = Guard(self, Path(__file__).resolve().parent.parent)
        self.bpfs = []
        self.sni = SniWatch(self._on_sni)
        self.dests = Dests(self)
        self.audit = Audit(self)
        self.delayed = []             # heap (when, seq, fn) — проверка ждёт имя из SNI
        self.delay_cv = threading.Condition()
        self.delay_seq = 0
        self.tray_seen = 0
        self.tray_seq = 0
        self.tray_q = collections.deque(maxlen=50)
        self.tray_lock = threading.Lock()
        self.revshell = RevShell(self)
        self.usb = UsbWatch(self)
        self.auth = AuthWatch(self)
        self.lan = LanWatch(self)
        self.ext = BrowserExt(self)
        self.vt = VirusTotal(self)
        self.askk = AskKernel(self)
        self.ai = AiAnalyst(self)
        from .fleet import Fleet
        self.fleet = Fleet(self)

    # ------------------------------------------------------------------ запуск
    def save_state(self):
        with self.lock:
            self.state["settings"] = self.settings
            tmp = self.state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.state, ensure_ascii=False))
            os.chmod(tmp, 0o600)
            tmp.replace(self.state_path)

    def _make_group(self, name):
        if os.environ.get("NETMON_BPF_CMD"):
            return BpfSource(self.handle_event)
        if name in ("all", "all-noask"):
            text, self.payload_libs = all_text(ask=name == "all")
            return BpfSource(self.handle_event, text, name)
        if name == "base":
            return BpfSource(self.handle_event, base_text(), name)
        ptext, self.payload_libs = payload_probes()
        return BpfSource(self.handle_event, 'BEGIN { printf("READY\\n"); }\n' + ptext, name)

    def restart_group(self, name):
        """Перезапуск упавшей/убитой группы проб (зовёт guard)."""
        src = self._make_group(name)
        src.start()
        self.bpfs = [(n, s_) for n, s_ in self.bpfs if n != name] + [(name, src)]
        src.ready.wait(90)
        ok = not src.error and src.ready.is_set()
        self.bpf_groups[name] = {"ok": ok, "error": None if ok else src.error}
        if name in ("base", "all", "all-noask") and ok:
            self.bpf = src
            threading.Thread(target=self.askk.apply, daemon=True).start()

    def start(self):
        self.dns.listeners.append(self.blocker.on_dns)
        self.dns.query_listeners.append(self._on_dns_query)
        self.dns.start()
        if self.root:
            self.sni.start()
        threading.Thread(target=self._delay_loop, daemon=True, name="delay").start()
        self.audit.start()
        self.usb.start()
        self.ext.start()
        self.vt.start()
        if self.root:
            self.auth.start()
            self.lan.start()
        self.bpfs = []
        if self.use_bpf:
            if not self.root and not os.environ.get("NETMON_BPF_CMD"):
                self.bpf_error = "нужен root (sudo) — работаю через опрос ss"
            elif not shutil.which("bpftrace") and not os.environ.get("NETMON_BPF_CMD"):
                self.bpf_error = "bpftrace не установлен — работаю через опрос ss"
            else:
                # сначала всё одним процессом bpftrace (каждый держит LLVM, ~150 МБ);
                # не вышло — основные и содержимое отдельно, чтобы ошибка одних
                # не отключала другие
                fake = bool(os.environ.get("NETMON_BPF_CMD"))
                plans = [["base"]] if fake or not self.capture_payload else \
                    [["all"], ["all-noask"], ["base", "payload"]]
                for plan in plans:
                    self.bpfs = []
                    for name in plan:
                        src = self._make_group(name)
                        src.start()
                        self.bpfs.append((name, src))
                    for name, src in self.bpfs:
                        src.ready.wait(90)
                        ok = not src.error and src.ready.is_set()
                        err = None if ok else (src.error or "не запустился за 90 с")
                        self.bpf_groups[name] = {"ok": ok, "error": err}
                        if not ok:
                            src.stop()
                            print(f"! eBPF-пробы «{name}» не загрузились: {err}", flush=True)
                    if plan[0].startswith("all"):
                        g0 = plan[0]
                        if self.bpf_groups[g0]["ok"]:
                            for g in ("base", "payload", "extra"):
                                self.bpf_groups[g] = {"ok": True, "error": None}
                            if g0 == "all-noask":
                                self.bpf_groups["ask"] = {"ok": False,
                                                          "error": self.ask_error}
                            else:
                                self.bpf_groups["ask"] = {"ok": True, "error": None}
                            break
                        if g0 == "all":
                            self.ask_error = self.bpf_groups["all"]["error"]
                        del self.bpf_groups[g0]
                        continue
                    self.bpf_groups["extra"] = self.bpf_groups["base"]
                    break
                main = next((n for n in ("all", "all-noask") if n in dict(self.bpfs)), "base")
                if self.bpf_groups.get(main, {}).get("ok"):
                    self.bpf = dict(self.bpfs)[main]
                    self.source = "bpftrace"
                else:
                    self.bpf_error = self.bpf_groups.get("base", {}).get("error")
                if not self.bpf_groups.get("payload", {}).get("ok"):
                    self.payload_libs = []
        if self.bpf_error:
            print(f"! eBPF недоступен: {self.bpf_error}", flush=True)
        if self.source == "bpftrace":
            threading.Thread(target=self.askk.apply, daemon=True).start()
        threading.Thread(target=self._snapshot_loop, daemon=True, name="ss").start()
        self.persist = PersistMonitor(self)
        self.geo.start()
        self.intel.start()
        self.filemon.start()
        if self.settings.get("honey", True):
            try:
                self.honey.ensure()
            except Exception as ex:
                print(f"! приманки: {ex!r}", flush=True)
        self.pw.start()
        self.guard.start()
        threading.Thread(target=self.blocker.apply, daemon=True, name="block").start()
        threading.Thread(target=self._daily_loop, daemon=True, name="daily").start()
        threading.Thread(target=self._prune_loop, daemon=True, name="prune").start()
        threading.Thread(target=self._std_backfill, daemon=True, name="std").start()
        self.fleet.start()

    def _std_backfill(self):
        """Разобрать старые тревоги и запуски на «стандартное поведение» (после обновления)."""
        time.sleep(5)
        try:
            n = standard.backfill(self.store, 200000)
            if n:
                print(f"netmon: разобрано на «стандартное поведение»: {n}", flush=True)
        except Exception as ex:
            print(f"! разбор стандартного: {ex!r}", flush=True)

    def stop(self):
        try:
            self.fleet.stop()
        except Exception as ex:
            print(f"! fleet: {ex!r}", flush=True)
        try:
            self.guard.on_stop()
        except Exception as ex:
            print(f"! guard: {ex!r}", flush=True)
        for _, src in getattr(self, "bpfs", []):
            src.stop()
        if self.execmon.dirty:
            self.execmon.save()
        if self.filemon.dirty:
            self.filemon.save()
        if self.kernel.dirty:
            self.kernel.save()
        with self.lock:
            if self.dirty:
                save_profile(self.profile_path, self.profile)

    # ------------------------------------------------------------------ режим
    def mode(self):
        st = self.state
        if st["mode"] == "learn" and st.get("until") and time.time() > st["until"]:
            self.set_mode("monitor")
            print("Обучение завершено по таймеру — включён мониторинг", flush=True)
        return self.state["mode"]

    def set_mode(self, mode, hours=None):
        with self.lock:
            self.state["mode"] = mode
            self.state["until"] = time.time() + hours * 3600 if mode == "learn" and hours else None
            self.save_state()
            if mode == "monitor" and self.dirty:
                save_profile(self.profile_path, self.profile)
                self.profile_mtime = self.profile_path.stat().st_mtime
                self.dirty = False
            if mode == "monitor" and self.execmon.dirty:
                self.execmon.save()
            if mode == "monitor" and self.filemon.dirty:
                self.filemon.save()
            if mode == "monitor" and self.kernel.dirty:
                self.kernel.save()

    def set_settings(self, **kw):
        with self.lock:
            if "notify" in kw and kw["notify"] in ("all", "critical", "off"):
                self.settings["notify"] = kw["notify"]
            for k in BOOL_SETTINGS:
                if k in kw:
                    self.settings[k] = bool(kw[k])
            for k in TEXT_SETTINGS:
                if k in kw and isinstance(kw[k], str):
                    self.settings[k] = kw[k].strip()[:300]
            if kw.get("ask_new") in ASK_MODES:
                self.settings["ask_new"] = kw["ask_new"]
                threading.Thread(target=self.askk.apply, daemon=True).start()
            if "retention_days" in kw and int(kw["retention_days"]) in RETENTION:
                self.settings["retention_days"] = self.store.days = int(kw["retention_days"])
                threading.Thread(target=self.store.prune, daemon=True).start()
            if kw.get("remote") in ("all", "critical", "off"):
                self.settings["remote"] = kw["remote"]
            muted = set(self.settings.get("muted") or [])
            if kw.get("mute"):
                muted.add(str(kw["mute"]))
            if kw.get("unmute"):
                muted.discard(str(kw["unmute"]))
            self.settings["muted"] = sorted(muted)
        self.save_state()
        if "honey" in kw:
            if kw["honey"]:
                threading.Thread(target=self.honey.ensure, daemon=True).start()
            else:
                self.honey.remove_all()

    def public_settings(self):
        """Настройки для интерфейса — без токенов."""
        out = {k: v for k, v in self.settings.items() if k not in SECRET_SETTINGS}
        for k in SECRET_SETTINGS:
            out[k + "_set"] = bool(self.settings.get(k))
        return out

    # ------------------------------------------------------------------ события
    def handle_event(self, ev):
        """ev: kind(out|in|listen|exec), proto, pid, ppid, uid, addr, rport, lport, comm."""
        k = ev["kind"]
        if k == "exec":
            self.procs.note_exec(ev["pid"], ev["addr"], ev["comm"], ev["ppid"], ev["uid"])
            self.execmon.submit(ev)
            self.revshell.on_exec(ev["pid"], ev["comm"], ev["addr"])
            if self.blocker.exes:
                self.blocker.on_exec(ev["pid"], self.procs.info(ev["pid"], ev["comm"])["exe"])
            return
        if k == "traffic":
            exe = self.traffic.on_bytes(ev["dir"], ev["pid"], ev["bytes"])
            if "addr" in ev:
                self.dests.on_bytes(ev["dir"], ev["pid"], ev["addr"], ev["rport"], ev["bytes"],
                                    exe)
            return
        if k == "tflush":
            self.traffic.flush()
            try:
                self.dests.flush()
            except Exception as ex:
                print(f"! dests: {ex!r}", flush=True)
            return
        if k == "close":
            self.dests.on_close(ev)
            return
        if k == "deny":
            self._on_deny(ev)
            return
        if k == "dnsq":
            self._on_dns_ebpf(ev)
            return
        if k in ("module", "root", "ptrace"):
            self.kernel.handle(ev)
            return
        if ev["kind"] == "pchunk":
            self.assembler.chunk(ev)
            return
        if ev["kind"] == "plink":
            self.assembler.link(ev)
            return
        ev["ts"] = time.time()
        if ev.get("pid"):
            info = self.procs.info(ev["pid"], ev.get("comm"), ev.get("ppid"), ev.get("uid"))
        else:
            info = {"exe": UNKNOWN, "real": None, "comm": ev.get("comm") or "?", "pid": None,
                    "cmdline": "", "parent": "", "user": "?", "deleted": False}
        exe = info["exe"]
        spec = None
        if ev["kind"] == "listen":
            spec = listen_spec(ev["proto"], ev["lport"], ev["addr"])
            _, port, scope = spec.split("/")
            ev.update(raddr=scope, rport=0, lport=port)
        elif ev["kind"] == "in":
            ev.update(raddr=ev["addr"], rport=0)
        else:
            ev.update(raddr=ev["addr"], sport=ev.get("lport") or 0, lport=0)
        local = ev["kind"] != "listen" and is_loopback(ev["raddr"])
        domain, dsrc = (None, None) if local or ev["kind"] == "listen" \
            else self.dns.lookup(ev["raddr"])

        with self.lock:
            self._seen_proc(info)
            self.store.add_flow(ev, exe, domain, dsrc)
            if ev["kind"] != "listen" and not local:
                self.rate[exe] += 1
            if local:
                return
            if ev["kind"] != "listen":
                self._intel_check(exe, info, ev, domain)
            if ev["kind"] == "out" and ev["proto"] == "tcp":
                p = self.profile.get(exe)
                known = p is not None and host_known(p, ev["raddr"], domain)
                self.traffic.on_connect(exe, domain if dsrc == "dns" and domain else ev["raddr"],
                                        ev["ts"], known)
                self.dests.on_connect(ev, exe, domain)
            if ev["kind"] == "out" and ev.get("pid"):
                self.revshell.on_connect(ev["pid"], ev.get("comm"))
        # TLS/QUIC без имени из DNS: подождать ClientHello (SNI) — имя придёт через RTT
        if ev["kind"] == "out" and self.sni.active and dsrc != "dns" and \
                (ev["rport"] in TLS_PORTS) and ev.get("sport"):
            self._later(0.8, lambda: self._judge(exe, info, ev, spec, domain, dsrc, True))
            return
        self._judge(exe, info, ev, spec, domain, dsrc)

    def _judge(self, exe, info, ev, spec, domain, dsrc, wait_sni=False):
        if wait_sni:
            r = self.sni.get(ev["proto"], ev["sport"], ev["raddr"], ev["rport"])
            if r:
                domain, dsrc = r[0], "sni"
        with self.lock:
            self._tl.ctx = {"ip": ev["raddr"] if ev["kind"] != "listen" else None,
                            "pid": ev.get("pid"), "sport": ev.get("sport"),
                            "rport": ev.get("rport"), "proto": ev.get("proto"),
                            "kind": ev["kind"]}
            try:
                if self.mode() == "learn":
                    self._learn(exe, ev, spec, domain, dsrc)
                else:
                    self._check(exe, info, ev, spec, domain, dsrc)
            finally:
                self._tl.ctx = None

    def _later(self, delay, fn):
        with self.delay_cv:
            self.delay_seq += 1
            heapq.heappush(self.delayed, (time.time() + delay, self.delay_seq, fn))
            self.delay_cv.notify()

    def _delay_loop(self):
        while True:
            with self.delay_cv:
                while not self.delayed or self.delayed[0][0] > time.time():
                    self.delay_cv.wait(None if not self.delayed else
                                       max(0.01, self.delayed[0][0] - time.time()))
                _, _, fn = heapq.heappop(self.delayed)
            try:
                fn()
            except Exception as ex:
                print(f"! отложенная проверка: {ex!r}", flush=True)

    # ------------------------------------------------------------------ SNI и DNS
    def _on_sni(self, proto, lport, raddr, rport, sni, alpn):
        self.dns.learn(raddr, sni, "sni")
        self.dests.on_sni(lport, raddr, rport, sni)
        try:
            self.store.set_flow_sni(raddr, rport, sni)
        except Exception:
            pass

    def _on_dns_ebpf(self, ev):
        info = self.procs.info(ev["pid"], ev.get("comm"), None, ev.get("uid"))
        exe = info["exe"]
        if ev["pid"] == os.getpid():
            return
        self.dests.on_query(exe, ev["pid"], ev["qname"], ev["qtype"])

    # ------------------------------------------------------------------ угрозы
    def _intel_check(self, exe, info, ev, domain):
        """Адрес/домен из списков вредоносных — тревога в любом режиме, даже при обучении."""
        if not self.settings.get("intel", True):
            return
        hit = self.intel.check_ip(ev["raddr"])
        what = ev["raddr"]
        if not hit and domain:
            h = self.intel.check_domain(domain)
            if h:
                hit, what = (h[0], h[1]), h[2]
        if not hit:
            return
        src, level = hit
        now = time.time()
        k = (exe, what)
        if now - self.intel_seen.get(k, 0) < 3600:
            return
        self.intel_seen[k] = now
        dest = explain.dest_info(ev["raddr"], domain)
        direction = "от" if ev["kind"] == "in" else "к"
        self.alert("critical" if level == "critical" else "warning", "intel", exe,
                   f"intel:{exe}|{what}", "Адрес из списка вредоносных",
                   f"{short(exe)} (pid {ev.get('pid') or '?'}) {direction} "
                   f"{self._dest_text(dest)}:{ev['rport'] or ev['lport']}",
                   [("critical", f"{what} есть в списке: {INTEL_NAMES.get(src, src)}."),
                    ("info", "Списки обновляются раз в сутки и иногда ошибаются (особенно "
                             "IPsum на общих хостингах). Но соединение программы с таким "
                             "адресом — повод проверить её прямо сейчас."),
                    ("info", "Если это ваш сканер или исследование — «Отметить просмотренным».")],
                   [], ctx={"ip": ev["raddr"], "pid": ev.get("pid"),
                            "domain": what if what != ev["raddr"] else None})

    def _on_dns_query(self, qname, qtype, rcode):
        self.dnswatch.on_query(qname, qtype, rcode)
        if self.settings.get("intel", True) and qname:
            h = self.intel.check_domain(qname)
            if h:
                who, wpid = self.dests.who_asked(qname)
                k = (who or "(DNS)", h[2])
                now = time.time()
                if now - self.intel_seen.get(k, 0) < 3600:
                    return
                self.intel_seen[k] = now
                self.alert("critical" if h[1] == "critical" else "warning", "intel",
                           who or "(DNS)", f"intel:dns|{h[2]}", "DNS-запрос к вредоносному домену",
                           (f"{short(who)} (pid {wpid}) спросил " if who else "") +
                           f"{qname} — в списке {INTEL_NAMES.get(h[0], h[0])}",
                           [("critical", f"Кто-то на компьютере спросил адрес {qname}; домен "
                                         f"{h[2]} есть в списке: {INTEL_NAMES.get(h[0], h[0])}."),
                            ("info", "Какая программа — видно, если она затем подключится: "
                                     "смотрите «Ленту». Браузер мог открыть ссылку из письма "
                                     "или рекламы.")],
                           [], ctx={"domain": h[2], "pid": wpid})

    def handle_payload(self, m):
        """Собранная отправка (до ~512 байт): разбор, флаги, скрытие, сохранение."""
        if not self.settings.get("store_payloads", True):
            return
        data, dest = m["data"], m["dest"]
        if not data:
            return
        if m["lib"] == "tcp":
            if payload.is_tls_record(data):
                return
            # ответ сервера своему клиенту — не исходящий запрос
            if any(pid == m["pid"] and port == dest[2] for pid, _, port, _ in self.prev_listen):
                return
        if dest and is_loopback(dest[0]):
            return
        info = self.procs.info(m["pid"], m["comm"])
        exe = info["exe"]
        http = payload.parse_http(data, m.get("h2"))
        shown = data
        if http and http["proto"] == "HTTP/2":
            shown = payload.h2_frames_text(data) or data
        flags = payload.analyze(data, m["lib"])
        hp = self.honey.find_in(data)
        if hp:
            flags.append(("critical", "honey", f"Отправляется содержимое приманки {hp} — "
                                               "кто-то украл фальшивый секрет и уносит его."))
        text, binary = payload.to_text(shown)
        redacted = bool(self.settings.get("redact", True) and not binary)
        if redacted:
            text = payload.redact(text)
        target = ((http or {}).get("target") or "")[:500]
        if redacted or (binary and self.settings.get("redact", True)):
            target = payload.redact(target)
        domain = (http or {}).get("host")
        domain = domain.split(":")[0] if domain else None
        if not domain and dest:
            domain = self.dns.lookup(dest[0])[0]
        self.store.add_payload({
            "ts": time.time(), "exe": exe, "pid": m["pid"], "comm": m["comm"], "lib": m["lib"],
            "raddr": dest[0] if dest else None, "rport": dest[1] if dest else None,
            "domain": domain, "proto": (http or {}).get("proto"), "method": (http or {}).get("method"),
            "target": target, "size": m["len"],
            "captured": len(data), "binary": int(binary), "text": text,
            "flags": json.dumps([{"level": l, "id": i, "text": t} for l, i, t in flags],
                                ensure_ascii=False),
            "redacted": int(redacted)})
        bad = [f for f in flags if f[0] in ("critical", "serious")]
        if bad and self.mode() == "monitor":
            where = f"{domain or (dest[0] if dest else '?')}:{dest[1] if dest else '?'}"
            req = f"{http['method']} {target}" if http and http.get("method") else \
                payload.LIB_LABEL.get(m["lib"], m["lib"])
            self.alert("critical" if any(f[0] == "critical" for f in bad) else "warning",
                       "secret", exe, f"secret:{exe}|{','.join(sorted(f[1] for f in bad))}|{where}",
                       "Отправка чувствительных данных", f"{short(exe)} → {where}: {req}",
                       [(l, t) for l, _, t in bad] +
                       [("info", f"Куда: {where}; как: {payload.LIB_LABEL.get(m['lib'])}; "
                                 f"размер отправки {m['len']} байт."),
                        ("info", "Содержимое — во вкладке «Данные».")],
                       [])

    def _seen_proc(self, info):
        pid, exe = info.get("pid"), info["exe"]
        if pid and self.known_pids.get(pid) == exe:
            return
        if pid:
            self.known_pids[pid] = exe
            if len(self.known_pids) > 20000:
                self.known_pids.clear()
        real = info.get("real")
        package = explain.package_of(real)
        sha = exe_hash(real) if real else None
        self.store.upsert_proc(info, package, sha)
        if not package and sha:
            self.vt.submit(exe, real, sha)
        p = self.profile.get(exe)
        if self.mode() == "learn":
            if p is not None and real and sha:
                p["exe"], p["sha256"] = real, sha
                self.dirty = True
        elif p and sha and p.get("sha256") and real == p.get("exe") and sha != p["sha256"] \
                and explain.dpkg_verified(real):
            p["sha256"] = sha           # файл совпадает с пакетом — это обновление
            self.dirty = True
        elif p and sha and p.get("sha256") and real == p.get("exe") and sha != p["sha256"]:
            self.alert("critical", "hash", exe, f"hash:{exe}:{sha}",
                       "Исполняемый файл изменён", f"{real}: sha256 не совпадает с профилем",
                       [("critical", f"Файл {real} отличается от того, что был при обучении."),
                        ("info", "Если программа только что обновилась — это нормально, "
                                 "разрешите. Если обновлений не было — файл могли подменить.")]
                       + explain.program_flags(info, package),
                       [{"label": "Принять новую версию", "type": "hash", "sha256": sha,
                         "real": real}])

    @staticmethod
    def _blank():
        return {"listen": [], "remote_ports": [], "hosts": [], "max_conns": 0, "max_per_min": 0}

    def _learn(self, exe, ev, spec, domain, dsrc):
        if exe not in self.profile:
            self.profile[exe] = self._blank()
            row = self.store.q("SELECT real, sha256 FROM procs WHERE exe=?", (exe,))
            if row and row[0]["sha256"]:
                self.profile[exe].update(exe=row[0]["real"], sha256=row[0]["sha256"])
            self.dirty = True
        p = self.profile[exe]
        changed = False
        if spec and spec not in p.setdefault("listen", []):
            p["listen"] = sorted(p["listen"] + [spec])
            changed = True
        if ev["kind"] == "out":
            port = f'{ev["proto"]}/{ev["rport"]}'
            if port not in p.setdefault("remote_ports", []):
                p["remote_ports"] = sorted(p["remote_ports"] + [port])
                changed = True
            if not host_known(p, ev["raddr"], domain):
                host = domain if dsrc == "dns" else ev["raddr"]
                hosts = p.get("hosts") or []
                hosts = sorted(set(hosts) | {host})
                p["hosts"] = "any" if len(hosts) > HOSTS_ANY_THRESHOLD else hosts
                changed = True
        if changed:
            self.dirty = True

    # ------------------------------------------------------------------ проверки
    def _check(self, exe, info, ev, spec, domain, dsrc):
        package = explain.package_of(info.get("real"))
        pflags = explain.program_flags(info, package)
        if in_container(ev.get("pid")):
            pflags = pflags + [("info", "Программа " + standard.CONTAINER_MARK +
                                " (отдельная сеть Docker/Podman).")]
        dest = explain.dest_info(ev["raddr"], domain, dsrc) if ev["kind"] != "listen" else None
        port_num = ev["rport"] if ev["kind"] == "out" else ev["lport"]
        try:
            port_num = int(port_num)
        except (TypeError, ValueError):
            pass
        port = explain.port_info(ev["proto"], port_num)
        where = self._describe(ev, dest, port)
        who = f"{short(exe)} (pid {ev.get('pid') or '?'})"
        p = self.profile.get(exe)
        if dest and dest["scope"] == "multicast":
            return                       # DHCPv6, mDNS, SSDP — служебные рассылки
        if ev.get("pid") and int(ev["pid"]) == os.getpid():
            return                       # сам netmon (локальный API)
        if p is None and info.get("script") and " " in exe \
                and exe.split(" ", 1)[0] in self.profile:
            # интерпретатор уже был в профиле до того, как скрипты стали различаться:
            # продолжаем молча изучать конкретный скрипт
            self._learn(exe, ev, spec, domain, dsrc)
            return
        if ev["kind"] == "out" and not info.get("tty"):
            hit = self.dnswatch.check_flow(exe, short(exe), info, ev, domain)
            if hit:
                sev, key, title, detail, reasons = hit
                self.alert(sev, "dns", exe, key, title, detail, reasons,
                           [{"label": "Разрешить (добавить порт в профиль)", "type": "port",
                             "port": f"{ev['proto']}/{ev['rport']}"}] if p is not None else [])
        if info.get("tty") and self.settings.get("quiet_tty", True):
            # запущено вручную из терминала: дообучаемся молча (запуски и автозапуск
            # проверяются отдельно и без этой поблажки)
            self._learn(exe, ev, spec, domain, dsrc)
            return

        if p is None:
            reasons = [("serious", "Этой программы не было среди тех, что выходили в сеть "
                                   "во время обучения."),
                       ("info", f"Первое действие: {where}.")]
            reasons += explain.flow_flags(dest, port, ev["kind"]) if dest else []
            if not dest and port.get("suspicious"):
                reasons.append(("serious", f"Порт {port_num}: {port['suspicious']}."))
            asked = self._ask_block(exe, info, ev)
            if asked == "already":
                return                   # уже без сети — ждёт решения в тревоге
            if asked:
                reasons.insert(0, ("serious", "Режим «спрашивать»: сеть программе отключена до "
                                              "вашего решения." + (" Первое соединение "
                                              "оборвано." if asked == "cut" else "")))
                acts = [{"label": "✅ Разрешить сеть и начать изучать", "type": "ask_allow"},
                        {"label": "Оставить без сети", "type": "ask_keep"}]
            else:
                acts = [{"label": "Доверять программе (начать изучать)", "type": "program"}]
            self.alert("critical", "new_program", exe, f"new:{exe}",
                       "Новая программа в сети" + (" — сеть отключена" if asked else ""),
                       f"{who}: {where}", reasons + pflags, acts)
            return

        if ev["kind"] == "listen":
            if spec.startswith("udp/eph/") or spec in p.get("listen", []):
                return
            sev = "critical" if spec.endswith("/any") else "warning"
            known = ", ".join(p.get("listen", [])) or "ни одного"
            reasons = [("serious" if sev == "critical" else "warning",
                        f"Программа открыла порт для входящих подключений: {where}."),
                       ("info", f"При обучении она слушала: {known}.")]
            if spec.endswith("/any"):
                reasons.append(("warning", "Порт доступен с других компьютеров сети — так "
                                           "работают серверы, но и бэкдоры тоже."))
            if port.get("suspicious"):
                reasons.append(("serious", f"Порт {port_num}: {port['suspicious']}."))
            self.alert(sev, "new_listen", exe, f"listen:{exe}|{spec}", "Новый слушающий порт",
                       f"{who} слушает {spec}", reasons + pflags,
                       [{"label": f"Разрешить порт {spec}", "type": "listen", "spec": spec}])
            return

        if ev["kind"] == "in":
            if dest["scope"] == "internet" and not p.get("inbound_internet"):
                self.alert("warning", "inbound", exe, f"in:{exe}|{ev['raddr']}",
                           "Входящее подключение из интернета", f"{who}: {where}",
                           [("warning", f"К программе подключились извне: {where}."),
                            ("info", "Для домашнего компьютера это необычно, если вы не "
                                     "держите на нём сервер.")] + pflags,
                           [{"label": "Разрешить входящие из интернета",
                             "type": "inbound_internet"}])
            return

        # исходящее
        pport = f'{ev["proto"]}/{ev["rport"]}'
        name = short(exe)
        lan_ok = name in BROWSERS and dest["scope"] == "lan"
        if pport not in p.get("remote_ports", []) and name in ANY_HOSTS:
            p["remote_ports"] = sorted(set(p.get("remote_ports", [])) | {pport})
            self.dirty = True
        elif pport not in p.get("remote_ports", []) and not lan_ok:
            usual = ", ".join(p.get("remote_ports", [])) or "никакие"
            pdesc = port["text"] if port["name"] == "?" else f"{port['name']} — {port['text']}"
            reasons = [("serious", f"Программа раньше никогда не подключалась к порту "
                                   f"{pport} ({pdesc})."),
                       ("info", f"При обучении она использовала порты: {usual}."),
                       ("info", f"Куда: {self._dest_text(dest)}.")]
            reasons += explain.flow_flags(dest, port, "out")
            self.alert("critical", "new_port", exe, f"port:{exe}|{pport}", "Необычный порт",
                       f"{who} → {self._dest_text(dest)}:{ev['rport']}", reasons + pflags,
                       [{"label": f"Разрешить порт {pport}", "type": "port", "port": pport}])
        elif name not in ANY_HOSTS and not exe.startswith("/usr/lib/apt/methods/") \
                and not lan_ok and not host_known(p, ev["raddr"], domain):
            hosts = p.get("hosts") or []
            sample = ", ".join(map(str, hosts[:6])) + (" …" if len(hosts) > 6 else "")
            reasons = [("warning", f"Порт обычный ({port['name']}), но такого адреса у "
                                   f"программы раньше не было: {self._dest_text(dest)}."),
                       ("info", f"Известные адреса программы: {sample or 'нет'}.")]
            reasons += explain.flow_flags(dest, port, "out")
            allow_host = domain if dsrc == "dns" else ev["raddr"]
            allows = [{"label": f"Разрешить {allow_host}", "type": "host", "host": allow_host}]
            if domain and "." in domain:
                base = ".".join(domain.split(".")[-2:])
                allows.append({"label": f"Разрешить *.{base}", "type": "host",
                               "host": f"*.{base}"})
            allows.append({"label": "Разрешить любые адреса", "type": "hosts_any"})
            self.alert("warning", "new_host", exe, f"host:{exe}|{ev['raddr']}", "Новый адрес",
                       f"{who} → {self._dest_text(dest)}:{ev['rport']}", reasons + pflags,
                       allows)

    @staticmethod
    def _dest_text(dest):
        if not dest:
            return "?"
        s = dest["domain"] or dest["ip"]
        if dest["domain"]:
            s += f" ({dest['ip']})"
        if dest.get("org"):
            s += f", {dest['org']}"
        pur = dest.get("purpose") or {}
        if pur.get("cat") not in (None, "unknown", "lan"):
            s += f" [{pur['label'].lower()}]"
        g = dest.get("geo")
        if g:
            s += ", " + " ".join(x for x in (g.get("country"), f"AS{g['asn']}" if g.get("asn") else "",
                                             (g.get("as") or "")[:40]) if x)
        if dest["scope"] != "internet":
            s += f" — {dest['scope_text']}"
        return s

    def _describe(self, ev, dest, port):
        pn = f"{port['name']}" if port["name"] not in ("?", "случайный") else "нестандартный"
        if ev["kind"] == "listen":
            where = "все интерфейсы" if ev["raddr"] == "any" else "только этот компьютер"
            return f"{ev['proto'].upper()} порт {ev['lport']} ({pn}), доступен: {where}"
        arrow = "от" if ev["kind"] == "in" else "к"
        p = ev["lport"] if ev["kind"] == "in" else ev["rport"]
        return f"{'входящее ' if ev['kind'] == 'in' else ''}подключение {arrow} " \
               f"{self._dest_text(dest)}, порт {ev['proto']}/{p} ({pn})"

    # ------------------------------------------------------------------ тревоги
    def _on_deny(self, ev):
        """Ядро не дало программе соединиться (режим «спрашивать» в ядре)."""
        info = self.procs.info(ev["pid"], ev.get("comm"), None, ev.get("uid"))
        exe = info["exe"]
        self.askk.note(exe, ev["key"])
        if exe in self.profile or self.mode() == "learn":
            self.askk.allow_key(ev["key"])      # известная программа (обновилась) — пропустить
            return
        if exe in self.blocker.exes:
            return
        with self.lock:
            self._seen_proc(info)
            package = explain.package_of(info.get("real"))
            reasons = [("serious", "Режим «спрашивать»: программы нет в профиле, и её файл не из "
                                   "системы (принадлежит пользователю или доступен на запись). "
                                   "Ядро отклонило соединение ещё до первого пакета."),
                       ("info", f"Кто запустил: {info.get('parent') or '?'}; команда: "
                                f"{(info.get('cmdline') or '')[:200]}")]
            self.alert("critical", "new_program", exe, f"new:{exe}",
                       "Новая программа в сети — соединение не допущено",
                       f"{short(exe)} (pid {ev['pid']}) пыталась выйти в сеть",
                       reasons + explain.program_flags(info, package),
                       [{"label": "✅ Разрешить сеть и начать изучать", "type": "ask_allow"},
                        {"label": "Оставить без сети", "type": "ask_keep"}],
                       ctx={"pid": ev["pid"]})

    def _ask_block(self, exe, info, ev):
        """Режим «спрашивать»: новой программе сразу отключить сеть. None — не применялся."""
        mode = self.settings.get("ask_new", "off")
        if mode == "off" or not exe.startswith("/") or exe == UNKNOWN or ev["kind"] == "listen":
            return None
        if exe in self.blocker.exes:
            return "already"
        if mode == "unpackaged" and explain.package_of(info.get("real") or exe.split(" ")[0]):
            return None
        try:
            self.blocker.block_exe(exe, "режим «спрашивать»: новая программа")
        except (ValueError, RuntimeError) as ex:
            print(f"! спрашивать: {ex}", flush=True)
            return None
        if ev.get("pid"):
            self.blocker.move_pid(ev["pid"])
        if ev["kind"] == "out" and ev["proto"] == "tcp" and ev.get("sport"):
            self.blocker.cut_conn(ev["sport"], ev["raddr"], ev["rport"])
            return "cut"
        return "blocked"

    def _block_actions(self, exe, ctx):
        acts = []
        ctx = ctx or {}
        ip = ctx.get("ip")
        if ip:
            try:
                a = ipaddress.ip_address(ip)
                if a.is_global:
                    acts.append({"label": f"⛔ Заблокировать {ip}", "type": "block_ip", "ip": ip})
            except ValueError:
                if "." in ip:
                    ctx.setdefault("domain", ip)
        if ctx.get("domain"):
            acts.append({"label": f"⛔ Заблокировать домен {ctx['domain']}", "type": "block_domain",
                         "domain": ctx["domain"]})
        if exe and exe not in (UNKNOWN, "(DNS)") and exe.startswith("/") and \
                os.path.basename(exe.split(" ")[0]) not in ("netmon.py",):
            acts.append({"label": "⛔ Отключить программе сеть", "type": "block_exe"})
        if ctx.get("pid"):
            acts.append({"label": f"Завершить процесс {ctx['pid']}", "type": "kill",
                         "pid": int(ctx["pid"])})
        return acts

    def alert(self, severity, kind, exe, key, title, detail, reasons, allows, ctx=None, std=None):
        now = time.time()
        if ctx is None:
            ctx = getattr(self._tl, "ctx", None)
        if self.store.q("SELECT 1 FROM alerts WHERE key=? AND status='new' LIMIT 1", (key,)):
            return None
        if now - self.last_alert.get(key, 0) < self.cooldown:
            return None
        self.last_alert[key] = now
        reasons = sorted(reasons, key=lambda r: SEV_ORDER.get(r[0], 9))
        full = allows + [x for x in self._block_actions(exe, ctx)
                         if not (x["type"] == "block_exe" and any(
                             y["type"] == "ask_allow" for y in allows))] + \
            [{"label": "Отметить просмотренным", "type": "ack"},
             {"label": "Не присылать уведомления об этой программе", "type": "mute"}]
        rs = [{"level": l, "text": t} for l, t in reasons]
        if std is None:
            try:
                std = standard.alert_reason({"kind": kind, "exe": exe, "title": title,
                                             "detail": detail, "reasons": rs})
            except Exception as ex:
                print(f"! разбор «стандартного»: {ex!r}", flush=True)
                std = ""
        aid = self.store.add_alert(severity, kind, exe, key, title, detail, rs, full, std)
        stamp = datetime.now().isoformat(timespec="seconds")
        print(f"[{stamp}] {severity.upper()}: {title} — {detail}", flush=True)
        with open(self.log_path, "a") as f:
            f.write(json.dumps({"time": stamp, "severity": severity, "title": title,
                                "detail": detail, "exe": exe}, ensure_ascii=False) + "\n")
        body = detail
        level = self.settings.get("notify", "all")
        if exe in (self.settings.get("muted") or []):
            level = "off"
        if std and not self.settings.get("show_standard"):
            return aid                   # стандартное поведение: в историю, без уведомлений
        if level == "all" or (level == "critical" and severity == "critical"):
            self.notify(title, body, "critical" if severity == "critical" else "normal",
                        aid=aid, severity=severity, detail=detail, exe=exe,
                        actions=[{"label": a.get("label"), "type": a.get("type")} for a in full])
        if exe not in (self.settings.get("muted") or []):
            self.remote.maybe_send(severity, title, detail)
        return aid

    def tray_alive(self):
        return time.time() - self.tray_seen < 20

    def tray_poll(self, since):
        """Приложение у часов забирает уведомления; пока оно на связи, служба сама не шлёт."""
        self.tray_seen = time.time()
        with self.tray_lock:
            return {"seq": self.tray_seq, "items": [i for i in self.tray_q if i["seq"] > since]}

    def notify(self, title, body, urgency, aid=None, severity=None, detail=None, exe=None,
               actions=None, frag=None):
        if self.tray_alive():
            with self.tray_lock:
                self.tray_seq += 1
                self.tray_q.append({"seq": self.tray_seq, "ts": time.time(), "id": aid, "title": title,
                                "detail": detail if detail is not None else body,
                                "urgency": urgency, "severity": severity, "exe": exe,
                                "actions": actions or [], "frag": frag})
            return
        if not shutil.which("notify-send"):
            return
        cmd = ["notify-send", "-a", "netmon", "-u", urgency, "-i", "network-error",
               f"netmon: {title}", body]
        user = self.notify_user
        if self.root and user:
            try:
                uid = pwd.getpwnam(user).pw_uid
            except KeyError:
                return
            cmd = ["runuser", "-u", user, "--", "env",
                   f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"] + cmd
        elif self.root:
            return
        subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def ack_all(self, kind=None, exe=None):
        sql, args = "UPDATE alerts SET status='ack' WHERE status='new'", []
        if kind:
            sql += " AND kind=?"
            args.append(kind)
        if exe:
            sql += " AND exe=?"
            args.append(exe)
        return self.store.x(sql, args).rowcount

    def resolve_alert(self, aid, idx):
        rows = self.store.q("SELECT * FROM alerts WHERE id=?", (aid,))
        if not rows:
            raise KeyError("нет такой тревоги")
        a = rows[0]
        allows = json.loads(a["allow"] or "[]")
        if not 0 <= idx < len(allows):
            raise ValueError("нет такого действия")
        act = allows[idx]
        exe = a["exe"]
        if act["type"] == "mute":
            self.set_settings(mute=exe)
            act = {"type": "ack"}
        if act["type"] == "ask_keep":
            self.store.x("UPDATE alerts SET status='blocked' WHERE id=?", (aid,))
            return "blocked"
        if act["type"] == "ask_allow":
            if exe in self.blocker.exes:
                self.blocker.unblock("exe", exe)
            self.askk.allow_exe(exe)
            self.save_state()
            act = {"type": "program"}
        if act["type"] in ("usb_allow", "usb_block"):
            (self.usb.allow if act["type"] == "usb_allow" else self.usb.block)(act)
            st = "allowed" if act["type"] == "usb_allow" else "blocked"
            self.store.x("UPDATE alerts SET status=? WHERE id=?", (st, aid))
            return st
        t = act["type"]
        if t in ("block_ip", "block_domain", "block_exe", "kill"):
            note = f"{a['title']}: {a['detail']}"[:200]
            if t == "block_ip":
                self.blocker.block_ip(act["ip"], note)
            elif t == "block_domain":
                self.blocker.block_domain(act["domain"], note)
            elif t == "block_exe":
                self.blocker.block_exe(exe, note)
            else:
                self.blocker.kill(act["pid"], exe)
            if self.blocker.error and t != "kill":
                raise RuntimeError(self.blocker.error)
            self.store.x("UPDATE alerts SET status='blocked' WHERE id=?", (aid,))
            return "blocked"
        if t == "file_allow":
            self.filemon.allow(act["category"], exe)
            self.store.x("UPDATE alerts SET status='allowed' WHERE id=?", (aid,))
            return "allowed"
        if t.startswith("kernel_"):
            self.kernel.allow(act, exe)
            self.store.x("UPDATE alerts SET status='allowed' WHERE id=?", (aid,))
            return "allowed"
        with self.lock:
            if act["type"].startswith("exec_"):
                self.execmon.allow(act)
            elif act["type"] != "ack":
                p = self.profile.setdefault(exe, self._blank())
                t = act["type"]
                if t == "program":
                    self._learn_from_history(exe)
                elif t == "listen":
                    p["listen"] = sorted(set(p.get("listen", [])) | {act["spec"]})
                elif t == "port":
                    p["remote_ports"] = sorted(set(p.get("remote_ports", [])) | {act["port"]})
                elif t == "host":
                    if p.get("hosts") != "any":
                        p["hosts"] = sorted(set(p.get("hosts") or []) | {act["host"]})
                elif t == "hosts_any":
                    p["hosts"] = "any"
                elif t == "inbound_internet":
                    p["inbound_internet"] = True
                elif t == "limit":
                    p[act["field"]] = max(int(act["value"]), p.get(act["field"], 0))
                elif t == "hash":
                    p["exe"], p["sha256"] = act["real"], act["sha256"]
                save_profile(self.profile_path, self.profile)
                self.profile_mtime = self.profile_path.stat().st_mtime
                self.dirty = False
            status = "ack" if act["type"] == "ack" else "allowed"
            self.store.x("UPDATE alerts SET status=? WHERE id=?", (status, aid))
            if status == "allowed" and not act["type"].startswith("exec_"):
                # другие открытые тревоги этой программы, которые профиль теперь покрывает
                self._recheck_open(exe)
        return status

    def _learn_from_history(self, exe):
        for f in self.store.q("SELECT * FROM flows WHERE exe=?", (exe,)):
            if f["kind"] == "listen":
                spec = f"{f['proto']}/{f['lport']}/{f['raddr']}"
                ev = {"kind": "listen", "proto": f["proto"], "raddr": f["raddr"]}
            elif is_loopback(f["raddr"]):
                continue
            else:
                spec = None
                ev = {"kind": f["kind"], "proto": f["proto"], "raddr": f["raddr"],
                      "rport": f["rport"]}
            self._learn(exe, ev, spec, f["domain"], f["domain_src"])

    def _recheck_open(self, exe):
        p = self.profile.get(exe, {})
        for a in self.store.q("SELECT * FROM alerts WHERE exe=? AND status='new'", (exe,)):
            ok = False
            k = a["key"]
            if a["kind"] == "new_program":
                ok = True
            elif a["kind"] == "new_listen":
                ok = k.rsplit("|", 1)[1] in p.get("listen", [])
            elif a["kind"] == "new_port":
                ok = k.rsplit("|", 1)[1] in p.get("remote_ports", [])
            elif a["kind"] == "new_host":
                ip = k.rsplit("|", 1)[1]
                ok = host_known(p, ip, self.dns.lookup(ip)[0])
            elif a["kind"] == "inbound":
                ok = bool(p.get("inbound_internet"))
            if ok:
                self.store.x("UPDATE alerts SET status='allowed' WHERE id=?", (a["id"],))

    # ------------------------------------------------------------------ сводка за день
    def day_summary(self, day_start):
        end = day_start + 86400
        q = self.store.q
        al = q("SELECT severity, COUNT(*) n FROM alerts WHERE ts BETWEEN ? AND ? "
               "AND (std IS NULL OR std = '') GROUP BY severity",
               (day_start, end))
        sev = {r["severity"]: r["n"] for r in al}
        newp = q("SELECT COUNT(*) n FROM procs WHERE first_seen BETWEEN ? AND ?",
                 (day_start, end))[0]["n"]
        tx = q("SELECT SUM(tx) tx, SUM(rx) rx FROM traffic WHERE ts BETWEEN ? AND ?",
               (day_start, end))[0]
        top = q("SELECT exe, SUM(tx) tx FROM traffic WHERE ts BETWEEN ? AND ? GROUP BY exe "
                "ORDER BY tx DESC LIMIT 3", (day_start, end))
        files = q("SELECT COUNT(*) n FROM file_access WHERE allowed=0 AND ts BETWEEN ? AND ?",
                  (day_start, end))[0]["n"]
        return sev, newp, tx, top, files

    def _prune_loop(self):
        """Раз в час удалять историю старше срока хранения (по умолчанию 30 дней)."""
        time.sleep(60)
        while True:
            try:
                n = self.store.prune() + self.fleet.prune()
                if n:
                    print(f"netmon: удалено старых записей: {n} (храню {self.store.days} дн.)", flush=True)
            except Exception as ex:
                print(f"! очистка истории: {ex!r}", flush=True)
            time.sleep(3600)

    def _daily_loop(self):
        last = self.state.get("daily_sent", "")
        while True:
            time.sleep(300)
            now = datetime.now()
            today = now.strftime("%Y-%m-%d")
            if now.hour < 21 or last == today or not self.settings.get("daily_report", True):
                continue
            last = today
            self.state["daily_sent"] = today
            self.save_state()
            try:
                start = datetime(now.year, now.month, now.day).timestamp()
                sev, newp, tx, top, files = self.day_summary(start)
                tops = ", ".join(f"{short(r['exe'])} {human(r['tx'] or 0)}" for r in top)
                text = (f"Тревог: {sum(sev.values())} (критичных {sev.get('critical', 0)}). "
                        f"Новых программ: {newp}. Отправлено {human(tx['tx'] or 0)}, "
                        f"получено {human(tx['rx'] or 0)}" + (f"; больше всех: {tops}" if tops else "")
                        + (f". Чтений секретов чужими программами: {files}" if files else "") + ".")
                if self.remote.configured() and self.settings.get("remote") != "off":
                    self.remote.q.put_nowait(("info", "сводка за день", text))
                if self.settings.get("notify") == "all":
                    self.notify("Сводка за день", text, "low")
            except Exception as ex:
                print(f"! сводка: {ex!r}", flush=True)

    # ------------------------------------------------------------------ опрос ss
    def _snapshot_loop(self):
        while True:
            try:
                self._snapshot()
            except Exception as e:
                print(f"! ошибка снимка: {e!r}", flush=True)
            time.sleep(1 if self.source == "ss" else 2)

    def _snapshot(self):
        socks = ss_sockets()
        listen_now, conns_now = set(), set()
        listen_ports = defaultdict(set)
        for s in socks:
            if s["listening"]:
                for pid in s["pids"] or [None]:
                    listen_now.add((pid, s["proto"], s["lport"], s["lhost"]))
                    for p in s["pids"]:
                        listen_ports[p].add((s["proto"], s["lport"]))
        conc = defaultdict(int)
        for s in socks:
            if s["listening"] or s["pport"] is None:
                continue
            for pid in s["pids"]:
                inbound = (s["proto"], s["lport"]) in listen_ports[pid]
                key = (pid, s["proto"], "in" if inbound else "out", s["phost"],
                       0 if inbound else s["pport"], s["lport"] if inbound else 0)
                conns_now.add(key)
                if not is_loopback(s["phost"]):
                    conc[pid] += 1
        for pid, proto, port, host in listen_now - self.prev_listen:
            self.handle_event({"kind": "listen", "proto": proto, "pid": pid, "ppid": None,
                               "uid": None, "addr": host, "rport": 0, "lport": port,
                               "comm": None})
        if self.source == "ss":
            for pid, proto, kind, host, rport, lport in conns_now - self.prev_conns:
                self.handle_event({"kind": kind, "proto": proto, "pid": pid, "ppid": None,
                                   "uid": None, "addr": host, "rport": rport, "lport": lport,
                                   "comm": None})
        self.prev_listen, self.prev_conns = listen_now, conns_now

        with self.lock:
            # одновременные соединения по программам
            by_exe = defaultdict(int)
            for pid, n in conc.items():
                by_exe[self.procs.info(pid)["exe"]] += n
            learning = self.mode() == "learn"
            for exe, n in by_exe.items():
                p = self.profile.get(exe)
                if learning and p is not None:
                    if n > p.get("max_conns", 0):
                        p["max_conns"] = n
                        self.dirty = True
                elif p is not None:
                    mx = p.get("max_conns", 0)
                    if n > max(mx * 3, mx + 30) and short(exe) in ANY_HOSTS:
                        p["max_conns"] = n
                        self.dirty = True
                    elif n > max(mx * 3, mx + 30):
                        self.alert("critical", "spike", exe, f"spike:{exe}", "Всплеск соединений",
                                   f"{short(exe)}: {n} соединений одновременно, обычно до {mx}",
                                   [("serious", f"Сейчас {n} соединений, при обучении было "
                                                f"не больше {mx}."),
                                    ("info", "Так выглядят скачивание/выгрузка большого "
                                             "объёма, сканирование сети или DDoS-бот.")],
                                   [{"label": f"Это нормально: поднять предел до {n}",
                                     "type": "limit", "field": "max_conns", "value": n}])
            # частота новых соединений за минуту
            minute = int(time.time() // 60)
            if minute != self.rate_minute:
                for exe, n in self.rate.items():
                    p = self.profile.get(exe)
                    if p is None:
                        continue
                    mx = p.get("max_per_min", 0)
                    if learning:
                        if n > mx:
                            p["max_per_min"] = n
                            self.dirty = True
                    elif mx and n > max(mx * 3, mx + 30) and short(exe) in ANY_HOSTS:
                        p["max_per_min"] = n
                        self.dirty = True
                    elif mx and n > max(mx * 3, mx + 30):
                        self.alert("critical", "rate", exe, f"rate:{exe}",
                                   "Слишком много новых соединений",
                                   f"{short(exe)}: {n} за минуту, обычно до {mx}",
                                   [("serious", f"За минуту {n} новых соединений, при обучении "
                                                f"было не больше {mx}."),
                                    ("info", "Похоже на сканирование, рассылку или "
                                             "массовую выгрузку.")],
                                   [{"label": f"Это нормально: поднять предел до {n}",
                                     "type": "limit", "field": "max_per_min", "value": n}])
                self.rate.clear()
                self.rate_minute = minute
            # профиль: сохранить изменения / перечитать, если правили руками
            mt = self.profile_path.stat().st_mtime if self.profile_path.exists() else 0
            if mt != self.profile_mtime:
                self.profile = load_profile(self.profile_path)
                self.profile_mtime = mt
                print("Профиль перечитан", flush=True)
            elif self.dirty and int(time.time()) % 10 < 2:
                save_profile(self.profile_path, self.profile)
                self.profile_mtime = self.profile_path.stat().st_mtime
                self.dirty = False
