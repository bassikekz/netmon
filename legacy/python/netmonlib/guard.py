"""Самозащита: вредоносная программа с root первым делом выключит мониторинг.

  - перерыв в работе: при запуске видно, что netmon не останавливали штатно (убит / выключено питание);
  - остановка службы — сообщение на телефон (кроме выключения компьютера);
  - изменение файлов netmon и файла службы;
  - убитые процессы bpftrace — тревога и перезапуск;
  - снятая не через netmon таблица блокировок — тревога и восстановление;
  - «пульс» на внешний сервис (healthchecks.io и т.п.): если пульс пропал, сервис сам
    сообщит вам — даже если компьютер выключен или netmon убит через kill -9.
"""
import hashlib
import os
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

UA = "netmon (local network monitor)"
UNIT = Path("/etc/systemd/system/netmon.service")


def _boot_time():
    try:
        for line in open("/proc/stat"):
            if line.startswith("btime "):
                return float(line.split()[1])
    except OSError:
        pass
    return 0.0


def _sha(path):
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None


def shutting_down():
    try:
        r = subprocess.run(["systemctl", "is-system-running"], capture_output=True, text=True,
                           timeout=3)
        return r.stdout.strip() == "stopping"
    except (OSError, subprocess.SubprocessError):
        return False


class Guard:
    def __init__(self, engine, base_dir):
        self.e = engine
        self.base = Path(base_dir)
        self.hashes = {}
        self.last_ping = 0
        self.ping_error = None
        self.events = []          # для интерфейса

    def code_files(self):
        files = [self.base / "netmon.py"]
        lib = self.base / "netmonlib"
        files += sorted(lib.glob("*.py")) + sorted(lib.glob("*.bt"))
        if UNIT.exists():
            files.append(UNIT)
        return files

    def start(self):
        st = self.e.state
        prev_alive, clean = st.get("alive"), st.get("clean_stop", True)
        boot = _boot_time()
        if prev_alive and not clean:
            gap = time.time() - prev_alive
            if prev_alive < boot:
                self._alert("warning", "guard:crash", "Компьютер выключился аварийно",
                            f"последний признак жизни netmon: {time.ctime(prev_alive)}",
                            [("warning", "Компьютер был выключен без штатного завершения "
                                         "(питание, зависание, kill -9 перед перезагрузкой)."),
                             ("info", "Если вы не выключали его кнопкой и не было сбоя — "
                                      "проверьте «Сводку» за то время.")])
            elif gap > 90:
                self._alert("critical", "guard:killed", "Мониторинг был прерван",
                            f"netmon не работал {int(gap // 60)} мин с {time.ctime(prev_alive)}",
                            [("critical", "netmon был завершён не штатно, пока компьютер "
                                          "работал (kill -9 или сбой). Так делают вредоносные "
                                          "программы, чтобы их не заметили."),
                             ("info", "Если вы сами перезапускали или обновляли netmon — "
                                      "это вы.")])
        st["clean_stop"] = False
        st["alive"] = time.time()
        st["started"] = time.time()
        self.e.save_state()
        self.hashes = {str(f): _sha(f) for f in self.code_files()}
        threading.Thread(target=self._loop, daemon=True, name="guard").start()

    def _alert(self, sev, key, title, detail, reasons):
        self.events.append({"ts": time.time(), "title": title, "detail": detail})
        self.events = self.events[-50:]
        return self.e.alert(sev, "guard", "netmon", key, title, detail, reasons, [])

    def _loop(self):
        n = 0
        while True:
            time.sleep(30)
            n += 1
            try:
                self.e.state["alive"] = time.time()
                if n % 2 == 0:
                    self.e.save_state()
                self._check_files()
                self._check_probes()
                self._check_blocks()
                self._ping()
            except Exception as ex:
                print(f"! guard: {ex!r}", flush=True)

    def _check_files(self):
        for f in self.code_files():
            k = str(f)
            h = _sha(f)
            old = self.hashes.get(k)
            if k not in self.hashes:
                self.hashes[k] = h
                continue
            if h != old:
                self.hashes[k] = h
                self._alert("critical", f"guard:file:{k}:{h}", "Изменены файлы netmon",
                            f"{k} {'удалён' if h is None else 'изменён'}",
                            [("critical", f"Файл {k} изменился, пока netmon работал. Так "
                                          "отключают или подменяют мониторинг."),
                             ("info", "Если вы обновляли netmon — перезапустите службу, тревога "
                                      "больше не повторится.")])

    def _check_probes(self):
        for name, src in list(getattr(self.e, "bpfs", [])):
            if not self.e.bpf_groups.get(name, {}).get("ok"):
                continue
            if src.proc and src.proc.poll() is not None:
                self._alert("critical", f"guard:bpf:{name}:{int(time.time() // 600)}",
                            "Остановлены пробы eBPF",
                            f"процесс bpftrace группы «{name}» завершился (код {src.proc.returncode})",
                            [("critical", "Процесс, который следит за ядром, кто-то завершил или "
                                          "он упал. Пока он не работает, соединения и запуски не "
                                          "видны."),
                             ("info", "netmon перезапускает его автоматически.")])
                self.e.restart_group(name)

    def _check_blocks(self):
        b = self.e.blocker
        if not b.available or not (b.ips or b.domains or b.exes):
            return
        r = subprocess.run(["nft", "list", "table", "inet", "netmon"], capture_output=True,
                           text=True, timeout=5)
        if r.returncode:
            self._alert("critical", f"guard:nft:{int(time.time() // 3600)}",
                        "Блокировки сняты в обход netmon",
                        "таблица nftables «inet netmon» удалена",
                        [("critical", "Кто-то удалил правила блокировки напрямую через nft. "
                                      "Если это не вы — заблокированная программа пытается "
                                      "вернуть себе сеть."),
                         ("info", "netmon восстановил блокировки.")])
            b.apply()

    def _ping(self):
        url = self.e.settings.get("heartbeat_url")
        if not url or time.time() - self.last_ping < 300:
            return
        self.last_ping = time.time()
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            urllib.request.urlopen(req, timeout=10).read(100)
            self.ping_error = None
        except Exception as ex:
            self.ping_error = str(ex)[:200]

    def on_stop(self):
        """Штатная остановка: отметить и, если это не выключение компьютера, сообщить."""
        st = self.e.state
        st["clean_stop"] = True
        st["alive"] = time.time()
        self.e.save_state()
        if shutting_down():
            return
        url = self.e.settings.get("heartbeat_url")
        if url:      # healthchecks.io: /fail сразу сообщает о проблеме
            try:
                fail = url.rstrip("/") + "/fail" if "hc-ping" in url else None
                if fail:
                    urllib.request.urlopen(urllib.request.Request(
                        fail, headers={"User-Agent": UA}), timeout=5).read(100)
            except Exception:
                pass
        if self.e.remote.configured() and self.e.settings.get("remote", "critical") != "off":
            try:
                self.e.remote.send("critical", "мониторинг остановлен",
                                   "Служба netmon остановлена (не выключение компьютера). "
                                   "Если это не вы — кто-то отключает защиту.")
            except Exception:
                pass

    def status(self):
        return {"heartbeat": bool(self.e.settings.get("heartbeat_url")),
                "last_ping": self.last_ping or None, "ping_error": self.ping_error,
                "files": len(self.hashes), "events": self.events[-10:],
                "started": self.e.state.get("started")}
