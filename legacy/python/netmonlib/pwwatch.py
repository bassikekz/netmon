"""Микрофон и запись экрана: раз в 5 с читаем граф PipeWire пользователя (pw-dump)
и смотрим потоки записи — Stream/Input/Audio (микрофон) и Stream/Input/Video (экран/камера).
У каждого потока PipeWire знает программу и её pid.
"""
import json
import os
import pwd
import shutil
import subprocess
import threading
import time


class PipeWireWatch:
    def __init__(self, engine):
        self.e = engine
        self.active = {}          # node id -> описание (для интерфейса)
        self.error = None
        self.running = False

    def start(self):
        if not shutil.which("pw-dump"):
            self.error = "pw-dump не установлен"
            return
        threading.Thread(target=self._loop, daemon=True, name="pipewire").start()

    def _users(self):
        """Пользователи с живой сессией PipeWire."""
        out = []
        for d in os.listdir("/run/user") if os.path.isdir("/run/user") else []:
            if d.isdigit() and os.path.exists(f"/run/user/{d}/pipewire-0"):
                try:
                    out.append(pwd.getpwuid(int(d)))
                except KeyError:
                    pass
        return out

    def _dump(self, u):
        env = {"XDG_RUNTIME_DIR": f"/run/user/{u.pw_uid}", "PATH": "/usr/bin:/bin"}
        cmd = ["pw-dump", "--no-colors"]
        if os.geteuid() == 0 and u.pw_uid != 0:
            cmd = ["setpriv", f"--reuid={u.pw_uid}", f"--regid={u.pw_gid}", "--init-groups",
                   "--"] + cmd
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10, env=env)
        if r.returncode:
            raise RuntimeError((r.stderr or "pw-dump").strip()[:200])
        return json.loads(r.stdout or "[]")

    def _loop(self):
        self.running = True
        while True:
            seen = {}
            try:
                for u in self._users():
                    objs = self._dump(u)
                    clients = {o.get("id"): (o.get("info") or {}).get("props") or {}
                               for o in objs if o.get("type") == "PipeWire:Interface:Client"}
                    for o in objs:
                        if o.get("type") != "PipeWire:Interface:Node":
                            continue
                        props = dict((o.get("info") or {}).get("props") or {})
                        cl = clients.get(props.get("client.id")) or {}
                        for k in ("application.process.id", "application.process.binary",
                                  "application.name"):
                            if not props.get(k) and cl.get(k):
                                props[k] = cl[k]
                        cls = props.get("media.class") or ""
                        if cls not in ("Stream/Input/Audio", "Stream/Input/Video"):
                            continue
                        state = (o.get("info") or {}).get("state")
                        if state not in ("running", "idle", None):
                            continue
                        key = f"{u.pw_uid}:{o.get('id')}"
                        seen[key] = {
                            "cat": "mic" if cls.endswith("Audio") else "screen",
                            "pid": props.get("application.process.id"),
                            "binary": props.get("application.process.binary"),
                            "app": props.get("application.name") or props.get("node.name"),
                            "node": props.get("node.name") or props.get("media.name"),
                            "user": u.pw_name, "since": self.active.get(key, {}).get("since",
                                                                                   time.time()),
                            "state": state}
                self.error = None
            except Exception as ex:
                self.error = str(ex)[:200]
            for key, s in seen.items():
                if key not in self.active:
                    self._report(s)
            self.active = seen
            time.sleep(5)

    def _report(self, s):
        try:
            pid = int(s["pid"]) if s.get("pid") else None
        except ValueError:
            pid = None
        info = None
        if pid:
            info = self.e.procs.info(pid)
            if info.get("exe") in (None, "<unknown>") and s.get("binary"):
                info = None
        if info is None:            # flatpak/другое пространство pid — берём имя из PipeWire
            b = s.get("binary") or s.get("app") or "?"
            info = {"exe": f"(pipewire) {b}", "real": b, "comm": b, "tty": 0,
                    "cmdline": "", "parent": "?", "user": s.get("user")}
        what = "микрофон" if s["cat"] == "mic" else "видеопоток"
        path = f"{what}: {s.get('app') or '?'} ({s.get('node') or '?'})"
        self.e.filemon.access(s["cat"], pid or 0, path, info)

    def status(self):
        return {"error": self.error, "running": self.running,
                "active": list(self.active.values())}
