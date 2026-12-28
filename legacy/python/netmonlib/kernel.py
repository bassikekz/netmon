"""Ядро и права: загрузка модулей ядра, получение root в обход sudo, вмешательство в чужие процессы.

  модуль   — тревога, если модуль не из дерева ядра или не подписан (так ставят руткиты);
             обычные модули (USB, Wi-Fi…) просто записываются;
  root     — процесс без root стал root, а его файл не setuid-программа из пакета
             (sudo, su, pkexec… — норма; эксплойт ядра — нет);
  ptrace   — программа подключилась к памяти другой (gdb, strace — норма из терминала;
             так же воруют пароли из памяти браузера или внедряют код).
"""
import os
import stat
import threading
import time
from pathlib import Path

import yaml

from . import explain

TRACERS = {"gdb", "strace", "ltrace", "lldb", "lldb-server", "perf", "criu", "rr", "valgrind",
           "gdbserver", "py-spy", "dotnet-dump", "crashpad_handler", "chrome_crashpad_handler",
           "apport", "systemd-coredump", "sysdig", "bpftrace", "frida", "frida-server", "pwndbg",
           "edb", "radare2", "r2", "x64dbg", "rizin", "cutter", "ghidra", "java", "jcmd", "jstack",
           "code", "node", "electron", "kdeinit5", "drkonqi", "gnome-shell", "sudo", "pkexec"}


class KernelWatch:
    def __init__(self, engine, profile_path):
        self.e = engine
        self.path = Path(profile_path)
        self.prof = (yaml.safe_load(self.path.read_text()) or {}) if self.path.exists() else {}
        self.prof.setdefault("modules", [])
        self.prof.setdefault("tracers", [])
        self.prof.setdefault("root_ok", [])
        self.dirty = False
        self.seen_modules = set(self.prof["modules"])
        self.lock = threading.Lock()

    def handle(self, ev):
        k = ev["kind"]
        try:
            if k == "module":
                self._module(ev)
            elif k == "root":
                threading.Timer(0.3, self._root, args=(ev,)).start()   # дождаться конца exec
            elif k == "ptrace":
                self._ptrace(ev)
        except Exception as ex:
            print(f"! kernel: {ex!r}", flush=True)

    def _row(self, typ, ev, info, detail, flags, aid=None):
        self.e.store.add_kernel({"ts": time.time(), "type": typ, "pid": ev["pid"],
                                 "uid": ev.get("uid"), "exe": info.get("exe"),
                                 "comm": ev.get("comm"), "detail": detail,
                                 "flags": flags, "alert_id": aid})

    # -- модули ------------------------------------------------------------------
    def _module(self, ev):
        name = ev["name"]
        info = self.e.procs.info(ev["pid"], ev.get("comm"))
        taint = ""
        for _ in range(10):               # sysfs появляется после загрузки
            try:
                taint = Path(f"/sys/module/{name}/taint").read_text().strip()
                break
            except OSError:
                time.sleep(0.1)
        bad = [t for t in taint if t in "OEP"]
        notes = {"O": "собран вне ядра (out-of-tree)", "E": "не подписан",
                 "P": "проприетарный"}
        legit = name.startswith(("nvidia", "vbox", "vmw", "v4l2loopback", "zfs", "wl"))
        level = None
        if any(t in "OE" for t in bad) and not legit and self.e.mode() == "monitor" \
                and name not in self.seen_modules:
            level = "critical" if "E" in bad else "warning"
        aid = None
        if level:
            aid = self.e.alert(
                level, "kernel", info["exe"], f"module:{name}",
                "Загружен посторонний модуль ядра", f"{name}: {', '.join(notes[t] for t in bad)}",
                [("critical" if level == "critical" else "warning",
                  f"Модуль {name} {', '.join(notes[t] for t in bad)}. Модуль ядра может всё: "
                  "прятать файлы и процессы, перехватывать нажатия клавиш. Так ставят руткиты."),
                 ("info", f"Загрузил: {info.get('comm')} (pid {ev['pid']}), "
                          f"родитель {info.get('parent') or '?'}."),
                 ("info", "Драйверы NVIDIA/VirtualBox/VMware/DKMS тоже так выглядят — "
                          "если вы их ставили, разрешите.")],
                [{"label": f"Разрешить модуль {name}", "type": "kernel_module", "name": name}],
                ctx={"pid": ev["pid"]})
        if name not in self.seen_modules:
            self.seen_modules.add(name)
            if self.e.mode() == "learn" or not bad:
                self.prof["modules"] = sorted(self.seen_modules)
                self.dirty = True
        self._row("module", ev, info, name + (f" [{taint}]" if taint else ""),
                  ",".join(notes[t] for t in bad), aid)

    # -- root ---------------------------------------------------------------------
    def _root(self, ev):
        pid = ev["pid"]
        info = self.e.procs.info(pid, ev.get("comm"))
        real = info.get("real")
        setuid_pkg = False
        if real:
            try:
                st = os.stat(real)
                setuid_pkg = bool(st.st_mode & stat.S_ISUID) and st.st_uid == 0 and \
                    (explain.package_of(real) or "").startswith(("deb:", "snap:"))
            except OSError:
                pass
        exe = info["exe"]
        ok = setuid_pkg or exe in self.prof["root_ok"] or not real
        aid = None
        if not ok:
            if self.e.mode() == "learn":
                self.prof["root_ok"] = sorted(set(self.prof["root_ok"]) | {exe})
                self.dirty = True
            else:
                from .execmon import ancestors
                chain = " ← ".join(c["name"] for c in ancestors(pid, 5))
                aid = self.e.alert(
                    "critical", "kernel", exe, f"root:{exe}", "Получение root в обход sudo",
                    f"{info.get('comm')} (pid {pid}, был uid {ev['uid']}) стал root",
                    [("critical", f"Процесс {real} работал от обычного пользователя и получил "
                                  "права root, но это не sudo/su/pkexec и не другая "
                                  "setuid-программа из пакета."),
                     ("serious", "Так работают эксплойты ядра и бэкдоры с подменённым "
                                 "setuid-файлом."),
                     ("info", f"Цепочка: {chain or '?'}.")],
                    [{"label": "Это нормально для этой программы", "type": "kernel_root"}],
                    ctx={"pid": pid})
        self._row("root", ev, info, f"uid {ev['uid']} → 0: {real or ev.get('comm')}",
                  "" if ok else "не setuid из пакета", aid)

    # -- ptrace -------------------------------------------------------------------
    def _ptrace(self, ev):
        info = self.e.procs.info(ev["pid"], ev.get("comm"))
        target = self.e.procs.info(ev["target"])
        name = os.path.basename((info.get("real") or info["exe"]).split(" ")[0])
        comm = ev.get("comm") or name
        how = {16: "ptrace attach", 0x4206: "ptrace seize", 1: "запись в память (process_vm_writev)"}\
            .get(ev["request"], str(ev["request"]))
        ok = name in TRACERS or comm in TRACERS or info["exe"] in self.prof["tracers"]
        aid = None
        if not ok:
            if self.e.mode() == "learn":
                self.prof["tracers"] = sorted(set(self.prof["tracers"]) | {info["exe"]})
                self.dirty = True
            else:
                tty = bool(info.get("tty"))
                tname = os.path.basename((target.get("real") or target["exe"]).split(" ")[0])
                aid = self.e.alert(
                    "warning" if tty else "critical", "kernel", info["exe"],
                    f"ptrace:{info['exe']}|{tname}", "Вмешательство в чужой процесс",
                    f"{comm} (pid {ev['pid']}) → {tname} (pid {ev['target']}): {how}",
                    [("critical" if not tty else "warning",
                      f"{comm} подключился к процессу {tname}: может читать его память "
                      "(пароли, ключи, cookies) и внедрять код."),
                     ("info", "Отладчики (gdb, strace) делают так же — если вы их запускали, "
                              "это вы.")],
                    [{"label": f"Разрешить {comm} отлаживать программы", "type": "kernel_tracer"}],
                    ctx={"pid": ev["pid"]})
        self._row("ptrace", ev, info, f"{how} → pid {ev['target']} "
                                      f"({target.get('comm') or '?'})", "" if ok else "чужой", aid)

    # -- разрешения ------------------------------------------------------------------
    def allow(self, act, exe):
        t = act["type"]
        if t == "kernel_module":
            self.seen_modules.add(act["name"])
            self.prof["modules"] = sorted(self.seen_modules)
        elif t == "kernel_root":
            self.prof["root_ok"] = sorted(set(self.prof["root_ok"]) | {exe})
        elif t == "kernel_tracer":
            self.prof["tracers"] = sorted(set(self.prof["tracers"]) | {exe})
        self.save()

    def save(self):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text("# Ядро и права (netmon): известные модули, отладчики, кому можно root\n"
                       + yaml.safe_dump(self.prof, allow_unicode=True, sort_keys=True))
        tmp.replace(self.path)
        self.dirty = False
