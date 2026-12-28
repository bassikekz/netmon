"""Блокировка: адреса и домены — через nftables, программы — через отдельную cgroup.

  table inet netmon      — своя таблица, остальной файрвол не трогаем;
  set ip4/ip6            — заблокированные адреса (в обе стороны);
  cgroup netmon.blocked  — процессы заблокированных программ: любые их новые соединения
                           отбрасываются (socket cgroupv2). Дети наследуют cgroup.

Список блокировок хранится в state.json и восстанавливается при запуске.
Снять всё вручную: sudo nft delete table inet netmon
"""
import ipaddress
import os
import shutil
import signal
import subprocess
import threading
import time

CG_ROOT = "/sys/fs/cgroup"
CG_NAME = "netmon.blocked"
CG = os.path.join(CG_ROOT, CG_NAME)
PROTECTED = {"systemd", "init", "sshd", "Xorg", "Xwayland", "gnome-shell", "netmon",
             "systemd-resolved", "NetworkManager", "dbus-daemon", "gdm", "gdm3", "kwin_wayland",
             "kwin_x11", "plasmashell", "sddm", "polkitd"}


class Blocker:
    def __init__(self, engine):
        self.e = engine
        self.lock = threading.Lock()
        st = engine.state.setdefault("blocks", {})
        self.ips = st.setdefault("ips", {})        # ip/cidr -> {note, ts}
        self.domains = st.setdefault("domains", {})  # domain -> {note, ts, ips: []}
        self.exes = st.setdefault("exes", {})      # exe -> {note, ts}
        self.orig_cg = {}                          # pid -> исходная cgroup
        self.error = None
        self.available = bool(shutil.which("nft")) and engine.root
        self.cgroup_ok = False

    # -- nftables ---------------------------------------------------------------
    def _nft(self, script):
        r = subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True,
                           timeout=10)
        if r.returncode:
            raise RuntimeError(r.stderr.strip()[:300] or f"nft код {r.returncode}")

    def apply(self):
        """Полностью пересобрать таблицу по текущему списку."""
        if not self.available:
            self.error = "нужны root и nftables (nft)"
            return
        try:
            if not os.path.isdir(CG):
                os.mkdir(CG)
            self.cgroup_ok = True
        except OSError as ex:
            self.cgroup_ok = False
            self.error = f"cgroup: {ex}"
        v4, v6 = [], []
        for a in list(self.ips) + [ip for d in self.domains.values() for ip in d.get("ips", [])]:
            try:
                n = ipaddress.ip_network(a, strict=False)
            except ValueError:
                continue
            (v4 if n.version == 4 else v6).append(str(n))
        el4 = f"elements = {{ {', '.join(sorted(set(v4)))} }}" if v4 else ""
        el6 = f"elements = {{ {', '.join(sorted(set(v6)))} }}" if v6 else ""
        cg = f'socket cgroupv2 level 1 "{CG_NAME}" counter drop' if self.cgroup_ok else ""
        script = f"""
table inet netmon
delete table inet netmon
table inet netmon {{
  set blk4 {{ type ipv4_addr; flags interval; auto-merge; {el4} }}
  set blk6 {{ type ipv6_addr; flags interval; auto-merge; {el6} }}
  chain out {{
    type filter hook output priority -5; policy accept;
    ip daddr @blk4 counter reject
    ip6 daddr @blk6 counter reject
    {cg}
  }}
  chain inp {{
    type filter hook input priority -5; policy accept;
    ip saddr @blk4 counter drop
    ip6 saddr @blk6 counter drop
  }}
}}
"""
        try:
            self._nft(script)
            if not self.error or not self.error.startswith("cgroup"):
                self.error = None
        except (RuntimeError, OSError, subprocess.SubprocessError) as ex:
            self.error = str(ex)
            print(f"! блокировка: {ex}", flush=True)
        # процессы заблокированных программ — в cgroup
        if self.exes:
            self._sweep()

    def _save(self):
        self.e.save_state()

    # -- программы ----------------------------------------------------------------
    def move_pid(self, pid):
        if not self.cgroup_ok:
            return False
        try:
            # запомнить исходную cgroup (scope сессии), чтобы вернуть при разблокировке
            with open(f"/proc/{pid}/cgroup") as f:
                cur = next((l.split("::", 1)[1].strip() for l in f if l.startswith("0::")), "")
            if cur and not cur.startswith("/netmon.blocked"):
                self.orig_cg[int(pid)] = cur
                if len(self.orig_cg) > 5000:
                    self.orig_cg.clear()
        except OSError:
            pass
        try:
            with open(os.path.join(CG, "cgroup.procs"), "w") as f:
                f.write(str(pid))
            return True
        except OSError:
            return False

    def _sweep(self):
        for d in os.listdir("/proc"):
            if not d.isdigit():
                continue
            pid = int(d)
            try:
                info = self.e.procs.info(pid)
            except Exception:
                continue
            if info.get("exe") in self.exes:
                self.move_pid(pid)

    def on_exec(self, pid, exe):
        if exe in self.exes:
            self.move_pid(pid)

    def cut_conn(self, lport, raddr, rport):
        """Оборвать уже открытое TCP-соединение (ss -K): cgroup действует только на новые
        сокеты, а первое соединение новой программы уже успело начаться."""
        try:
            subprocess.run(["ss", "-K", "dst", raddr, "dport", "=", str(rport),
                            "sport", "=", str(lport)], capture_output=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            pass

    def check_exe_allowed(self, exe, comm):
        name = os.path.basename(exe.split(" ")[0])
        if name in PROTECTED or comm in PROTECTED:
            raise ValueError(f"{name} — системная программа, её блокировка сломает систему")

    # -- API ---------------------------------------------------------------------
    def _need(self):
        if not self.available:
            raise RuntimeError("блокировка недоступна: нужны root и nftables (nft)")

    def block_ip(self, ip, note=""):
        self._need()
        n = ipaddress.ip_network(ip, strict=False)
        if not n.is_global and n.prefixlen < 32 and n.version == 4:
            raise ValueError("локальные сети целиком не блокируются")
        with self.lock:
            self.ips[str(n) if n.num_addresses > 1 else str(n.network_address)] = \
                {"note": note, "ts": time.time()}
            self._save()
            self.apply()

    def block_domain(self, domain, note=""):
        self._need()
        domain = domain.lower().strip(".")
        if "." not in domain:
            raise ValueError("нужен домен вида example.com")
        ips = [ip for ip, (name, _) in list(self.e.dns.names.items())
               if name == domain or name.endswith("." + domain)]
        with self.lock:
            self.domains[domain] = {"note": note, "ts": time.time(), "ips": ips}
            self._save()
            self.apply()

    def on_dns(self, ip, name, _src=None):
        """Новые ответы DNS для заблокированного домена — добавить IP."""
        if not self.domains:
            return
        for d, v in self.domains.items():
            if name == d or name.endswith("." + d):
                if ip not in v.setdefault("ips", []):
                    with self.lock:
                        v["ips"].append(ip)
                        self._save()
                        self.apply()
                return

    def block_exe(self, exe, note=""):
        self._need()
        self.check_exe_allowed(exe, "")
        with self.lock:
            self.exes[exe] = {"note": note, "ts": time.time()}
            self._save()
            self.apply()

    def unblock(self, kind, key):
        with self.lock:
            {"ip": self.ips, "domain": self.domains, "exe": self.exes}[kind].pop(key, None)
            self._save()
            self.apply()
            if kind == "exe" and self.cgroup_ok:
                # вернуть процессы в корневую cgroup (сеть снова заработает для новых сокетов)
                try:
                    pids = open(os.path.join(CG, "cgroup.procs")).read().split()
                except OSError:
                    pids = []
                for pid in pids:
                    try:
                        if self.e.procs.info(int(pid)).get("exe") != key:
                            continue
                        orig = self.orig_cg.pop(int(pid), None)
                        dests = ([os.path.join(CG_ROOT, orig.lstrip("/"), "cgroup.procs")]
                                 if orig else []) + [os.path.join(CG_ROOT, "cgroup.procs")]
                        for d in dests:
                            try:
                                with open(d, "w") as f:
                                    f.write(pid)
                                break
                            except OSError:
                                continue
                    except (OSError, ValueError):
                        pass

    def kill(self, pid, exe):
        pid = int(pid)
        info = self.e.procs.info(pid)
        if info.get("exe") != exe:
            raise ValueError("процесс уже завершился или это другая программа")
        self.check_exe_allowed(exe, info.get("comm") or "")
        if pid in (1, os.getpid()):
            raise ValueError("этот процесс завершать нельзя")
        os.kill(pid, signal.SIGKILL)

    def counters(self):
        if not self.available:
            return {}
        try:
            out = subprocess.run(["nft", "list", "table", "inet", "netmon"], capture_output=True,
                                 text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            return {}
        res = {}
        for line in out.splitlines():
            line = line.strip()
            if "counter packets" in line:
                key = "ip4" if "@blk4" in line else "ip6" if "@blk6" in line else \
                    "exe" if "cgroupv2" in line else None
                if key:
                    try:
                        res[key] = res.get(key, 0) + int(line.split("packets")[1].split()[0])
                    except (IndexError, ValueError):
                        pass
        return res

    def status(self):
        return {"available": self.available, "error": self.error, "cgroup": self.cgroup_ok,
                "ips": self.ips, "domains": self.domains, "exes": self.exes,
                "dropped": self.counters()}
