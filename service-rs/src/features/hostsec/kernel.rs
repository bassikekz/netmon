//! Ядро и права: загрузка модулей ядра, получение root в обход sudo, вмешательство в чужие процессы.
//!
//!   модуль — тревога, если модуль не из дерева ядра или не подписан (так ставят руткиты);
//!            обычные модули (USB, Wi-Fi…) просто записываются;
//!   root   — процесс от root, предок которого — процесс обычного пользователя, а между ними
//!            нет setuid-программы из пакета (sudo, su, pkexec… — норма; эксплойт ядра — нет);
//!   ptrace — программа подключилась к памяти другой (gdb, strace — норма из терминала;
//!            так же воруют пароли из памяти браузера или внедряют код).
//!
//! Без eBPF (в Python были пробы bpftrace: module_load, commit_creds, sys_enter_ptrace,
//! process_vm_writev) источники такие:
//!   модули — опрос /proc/modules раз в 5 с + /sys/module/*/taint; кто загрузил — по недавнему
//!            запуску modprobe/insmod из истории запусков (иначе «?»);
//!   root   — сразу при запуске программы (proc connector) и опрос /proc раз в 5 с;
//!            процесс, получивший root без exec и завершившийся быстрее 5 с, не виден;
//!   ptrace — опрос TracerPid в /proc/*/status раз в 5 с: видно подключение, которое длится
//!            дольше нескольких секунд (gdb, strace, внедрение с ожиданием); короткое
//!            подключение и process_vm_writev без eBPF/audit не видны.
//! Windows: новые драйверы (EnumDeviceDrivers) только записываются, без тревог.
use crate::l10n::tl;

use crate::engine::Engine;
use crate::profile::{load_yaml, save_yaml};
use crate::store::{now, p, Row};
use crate::sys::SourceStatus;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const TRACERS: &[&str] = &["gdb", "strace", "ltrace", "lldb", "lldb-server", "perf", "criu", "rr", "valgrind", "gdbserver",
    "py-spy", "dotnet-dump", "crashpad_handler", "chrome_crashpad_handler", "apport", "systemd-coredump", "sysdig",
    "bpftrace", "frida", "frida-server", "pwndbg", "edb", "radare2", "r2", "x64dbg", "rizin", "cutter", "ghidra", "java",
    "jcmd", "jstack", "code", "node", "electron", "kdeinit5", "drkonqi", "gnome-shell", "sudo", "pkexec"];

struct KProf {
    path: PathBuf,
    v: Map<String, Value>,
    dirty: bool,
}

impl KProf {
    fn list(&self, k: &str) -> Vec<String> {
        self.v.get(k).and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn has(&self, k: &str, x: &str) -> bool {
        self.v.get(k).and_then(|v| v.as_array()).is_some_and(|a| a.iter().any(|y| y == x))
    }

    fn add(&mut self, k: &str, x: &str) {
        let mut l = self.list(k);
        if !l.iter().any(|y| y == x) {
            l.push(x.into());
            l.sort();
            self.v.insert(k.into(), json!(l));
            self.dirty = true;
        }
    }

    fn save(&mut self) {
        save_yaml(&self.path, "# Ядро и права (netmon): известные модули, отладчики, кому можно root\n", &self.v);
        self.dirty = false;
    }
}

pub struct Kernel {
    prof: Mutex<KProf>,
    seen_modules: Mutex<HashSet<String>>,
    /// pid -> starttime: уже проверенные процессы root.
    #[allow(dead_code)]
    judged: Mutex<HashMap<u32, u64>>,
    /// (кто, кого, starttime цели) — уже записанные подключения ptrace.
    #[allow(dead_code)]
    traced: Mutex<HashSet<(u32, u32, u64)>>,
}

#[allow(clippy::too_many_arguments)]
fn row(e: &Engine, typ: &str, pid: u32, uid: Option<u32>, exe: &str, comm: &str, detail: &str, flags: &str, aid: Option<i64>) {
    let r: Row = json!({"ts": now(), "type": typ, "pid": pid, "uid": uid, "exe": exe, "comm": comm, "detail": detail,
        "flags": flags, "alert_id": aid}).as_object().cloned().unwrap_or_default();
    e.store.insert("kernel_events", &r);
}

impl Kernel {
    pub fn new(path: PathBuf) -> Self {
        let mut v = load_yaml(&path);
        for k in ["modules", "tracers", "root_ok"] {
            if !v.get(k).is_some_and(|x| x.is_array()) {
                v.insert(k.into(), json!([]));
            }
        }
        let p = KProf { path, v, dirty: false };
        let seen = p.list("modules").into_iter().collect();
        Kernel { prof: Mutex::new(p), seen_modules: Mutex::new(seen), judged: Mutex::new(HashMap::new()),
            traced: Mutex::new(HashSet::new()) }
    }

    pub fn start(self: &Arc<Self>, e: &Arc<Engine>) -> SourceStatus {
        let (me, e2) = (self.clone(), e.clone());
        let r = std::thread::Builder::new().name("kernel".into()).spawn(move || me.run(&e2));
        SourceStatus { name: "kernel", ok: r.is_ok(), error: r.err().map(|x| tr!("ядро и права: {}", x)) }
    }

    pub fn tick(&self) {
        let mut p = self.prof.lock().unwrap();
        if p.dirty {
            p.save();
        }
    }

    pub fn allow(&self, act: &Value, exe: &str) -> Result<(), String> {
        let mut p = self.prof.lock().unwrap();
        match act["type"].as_str().unwrap_or("") {
            "kernel_module" => {
                let name = act["name"].as_str().ok_or(tl("нет имени модуля"))?;
                let mut seen = self.seen_modules.lock().unwrap();
                seen.insert(name.into());
                let mut l: Vec<String> = seen.iter().cloned().collect();
                l.sort();
                p.v.insert("modules".into(), json!(l));
            }
            "kernel_root" => p.add("root_ok", exe),
            "kernel_tracer" => p.add("tracers", exe),
            t => return Err(tr!("неизвестное действие {}", t)),
        }
        p.save();
        Ok(())
    }

    // ------------------------------------------------------------------ модули
    /// Новый модуль ядра (после первого обхода).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn module(&self, e: &Engine, name: &str, taint: &str) {
        let bad: Vec<char> = taint.chars().filter(|c| "OEP".contains(*c)).collect();
        let note = |c: char| match c {
            'O' => tl("собран вне ядра (out-of-tree)"),
            'E' => tl("не подписан"),
            _ => tl("проприетарный"),
        };
        let notes: Vec<&str> = bad.iter().map(|c| note(*c)).collect();
        let legit = ["nvidia", "vbox", "vmw", "v4l2loopback", "zfs", "wl"].iter().any(|p| name.starts_with(p));
        // кто загрузил: недавний modprobe/insmod
        let loader = e.store.q("SELECT pid, uid, exe, real, chain FROM execs WHERE ts > ? AND (real LIKE '%/kmod' OR \
            real LIKE '%/modprobe' OR real LIKE '%/insmod') ORDER BY id DESC LIMIT 1", &[p(now() - 30.0)]).into_iter().next();
        let (pid, uid, exe, comm, parent) = match &loader {
            Some(r) => {
                let real = r["real"].as_str().unwrap_or("");
                let parent = serde_json::from_str::<Value>(r["chain"].as_str().unwrap_or("[]")).ok()
                    .and_then(|c| c.get(0).and_then(|x| x["name"].as_str().map(String::from)));
                (r["pid"].as_u64().unwrap_or(0) as u32, r["uid"].as_u64().map(|u| u as u32),
                    r["exe"].as_str().unwrap_or(real).to_string(), crate::sys::basename(real).to_string(), parent)
            }
            None => (0, None, crate::sys::UNKNOWN.to_string(), "?".to_string(), None),
        };
        let unseen = !self.seen_modules.lock().unwrap().contains(name);
        let learning = e.learning();
        let mut level = None;
        if bad.iter().any(|c| *c == 'O' || *c == 'E') && !legit && !learning && unseen {
            level = Some(if bad.contains(&'E') { "critical" } else { "warning" });
        }
        let mut aid = None;
        if let Some(lv) = level {
            aid = e.raise(lv, "kernel", &exe, &format!("module:{name}"), tl("Загружен посторонний модуль ядра"),
                &format!("{name}: {}", notes.join(", ")),
                vec![(if lv == "critical" { "critical" } else { "warning" }, tr!("Модуль {} {}. Модуль ядра может \
                    всё: прятать файлы и процессы, перехватывать нажатия клавиш. Так ставят руткиты.", name, notes.join(", "))),
                    ("info", if pid > 0 {
                        tr!("Загрузил: {} (pid {}), родитель {}.", comm, pid, parent.as_deref().unwrap_or("?"))
                    } else {
                        tl("Кто загрузил — не видно (без eBPF виден только сам факт загрузки).").into()
                    }),
                    ("info", tl("Драйверы NVIDIA/VirtualBox/VMware/DKMS тоже так выглядят — если вы их ставили, разрешите.").into())],
                vec![json!({"label": tr!("Разрешить модуль {}", name), "type": "kernel_module", "name": name})],
                (pid > 0).then_some(pid), None);
        }
        if unseen {
            let mut seen = self.seen_modules.lock().unwrap();
            seen.insert(name.into());
            if learning || bad.is_empty() {
                let mut l: Vec<String> = seen.iter().cloned().collect();
                l.sort();
                let mut p = self.prof.lock().unwrap();
                p.v.insert("modules".into(), json!(l));
                p.dirty = true;
            }
        }
        let detail = if taint.is_empty() { name.to_string() } else { format!("{name} [{taint}]") };
        row(e, "module", pid, uid, &exe, &comm, &detail, &notes.join(","), aid);
    }

    // ------------------------------------------------------------------ запуск: root?
    #[allow(unused_variables)]
    pub fn on_exec(&self, e: &Engine, pid: u32) {
        #[cfg(target_os = "linux")]
        {
            let Some(st) = lx::status(pid) else { return };
            if st.euid != 0 {
                return;
            }
            let start = lx::starttime(pid).unwrap_or(0);
            if self.judged.lock().unwrap().insert(pid, start) == Some(start) {
                return;
            }
            self.root(e, pid);
        }
    }

    #[cfg(target_os = "linux")]
    fn root(&self, e: &Engine, pid: u32) {
        let root_ok = self.prof.lock().unwrap().list("root_ok");
        let Some(v) = lx::judge_root(pid, &root_ok) else { return };
        let info = crate::sys::proc_info(pid);
        let exe = info.exe.clone();
        let real = info.real.clone();
        let mut aid = None;
        if !v.ok {
            if e.learning() {
                self.prof.lock().unwrap().add("root_ok", &exe);
            } else {
                let chain = super::util::ancestors_text(pid, 5);
                aid = e.raise("critical", "kernel", &exe, &format!("root:{exe}"), tl("Получение root в обход sudo"),
                    &tr!("{} (pid {}, был uid {}) стал root", info.comm, pid, v.from_uid),
                    vec![("critical", tr!("Процесс {} работал от обычного пользователя и получил права root, но это \
                        не sudo/su/pkexec и не другая setuid-программа из пакета.", real.as_deref().unwrap_or(&info.comm))),
                        ("serious", tl("Так работают эксплойты ядра и бэкдоры с подменённым setuid-файлом.").into()),
                        ("info", tr!("Цепочка: {}.", if chain.is_empty() { "?" } else { &chain }))],
                    vec![json!({"label": tl("Это нормально для этой программы"), "type": "kernel_root"})], Some(pid), None);
            }
        }
        row(e, "root", pid, Some(v.from_uid), &exe, &info.comm,
            &format!("uid {} → 0: {}", v.from_uid, real.as_deref().unwrap_or(&info.comm)),
            if v.ok { "" } else { tl("не setuid из пакета") }, aid);
    }

    // ------------------------------------------------------------------ ptrace
    #[cfg(target_os = "linux")]
    fn ptrace(&self, e: &Engine, tracer: u32, target: u32) {
        let info = crate::sys::proc_info(tracer);
        let tinfo = crate::sys::proc_info(target);
        let name = super::filemon::short_name(&info);
        let comm = if info.comm.is_empty() || info.comm == "?" { name.clone() } else { info.comm.clone() };
        let how = "ptrace attach";
        let ok = TRACERS.contains(&name.as_str()) || TRACERS.contains(&comm.as_str())
            || self.prof.lock().unwrap().has("tracers", &info.exe);
        let mut aid = None;
        if !ok {
            if e.learning() {
                self.prof.lock().unwrap().add("tracers", &info.exe);
            } else {
                let tty = info.tty;
                let tname = super::filemon::short_name(&tinfo);
                aid = e.raise(if tty { "warning" } else { "critical" }, "kernel", &info.exe,
                    &format!("ptrace:{}|{tname}", info.exe), tl("Вмешательство в чужой процесс"),
                    &format!("{comm} (pid {tracer}) → {tname} (pid {target}): {how}"),
                    vec![(if tty { "warning" } else { "critical" }, tr!("{} подключился к процессу {}: может \
                        читать его память (пароли, ключи, cookies) и внедрять код.", comm, tname)),
                        ("info", tl("Отладчики (gdb, strace) делают так же — если вы их запускали, это вы.").into())],
                    vec![json!({"label": tr!("Разрешить {} отлаживать программы", comm), "type": "kernel_tracer"})],
                    Some(tracer), None);
            }
        }
        row(e, "ptrace", tracer, Some(info.uid), &info.exe, &comm,
            &format!("{how} → pid {target} ({})", if tinfo.comm.is_empty() { "?" } else { &tinfo.comm }),
            if ok { "" } else { tl("чужой") }, aid);
    }

    // ------------------------------------------------------------------ опрос
    #[cfg(target_os = "linux")]
    fn run(&self, e: &Engine) {
        let mut mods = lx::modules();
        let mut first = true;
        loop {
            // модули
            let now_mods = lx::modules();
            for m in now_mods.difference(&mods) {
                let taint = lx::taint(m);
                self.module(e, m, &taint);
            }
            mods = now_mods;
            // процессы: root и TracerPid
            let mut alive = HashSet::new();
            let mut traced_now = HashSet::new();
            let root_ok_check: Vec<u32> = {
                let mut out = Vec::new();
                let mut judged = self.judged.lock().unwrap();
                for (pid, st) in lx::all_status() {
                    let start = lx::starttime(pid).unwrap_or(0);
                    alive.insert(pid);
                    if st.tracer != 0 {
                        traced_now.insert((st.tracer, pid, start));
                    }
                    if st.euid == 0 && judged.insert(pid, start) != Some(start) && !first {
                        out.push(pid);
                    }
                }
                judged.retain(|p, _| alive.contains(p));
                out
            };
            for pid in root_ok_check {
                self.root(e, pid);
            }
            let new: Vec<(u32, u32, u64)> = {
                let mut t = self.traced.lock().unwrap();
                let new = traced_now.difference(&t).cloned().collect();
                *t = traced_now;
                new
            };
            if !first {
                for (tracer, target, _) in new {
                    self.ptrace(e, tracer, target);
                }
            }
            first = false;
            std::thread::sleep(std::time::Duration::from_secs(5));
        }
    }

    #[cfg(windows)]
    fn run(&self, e: &Engine) {
        let mut known = super::winreg::drivers();
        loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
            let now_d = super::winreg::drivers();
            for (name, file) in &now_d {
                if !known.contains_key(name) {
                    row(e, "module", 0, None, file, name, &tr!("драйвер {}: {}", name, file), "", None);
                    let mut seen = self.seen_modules.lock().unwrap();
                    if seen.insert(name.clone()) && e.learning() {
                        let mut l: Vec<String> = seen.iter().cloned().collect();
                        l.sort();
                        let mut p = self.prof.lock().unwrap();
                        p.v.insert("modules".into(), json!(l));
                        p.dirty = true;
                    }
                }
            }
            known = now_d;
        }
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    fn run(&self, _e: &Engine) {}
}

#[cfg(target_os = "linux")]
pub mod lx {
    //! Сведения ядра из /proc и /sys.
    use std::collections::{HashMap, HashSet};
    use std::sync::{Mutex, OnceLock};

    #[derive(Debug, Clone, Default, PartialEq)]
    pub struct Status {
        pub ruid: u32,
        pub euid: u32,
        pub ppid: u32,
        pub tracer: u32,
        pub name: String,
    }

    pub fn parse_status(text: &str) -> Option<Status> {
        let mut s = Status::default();
        let mut have_uid = false;
        for l in text.lines() {
            let (k, v) = l.split_once(':')?;
            let v = v.trim();
            match k {
                "Name" => s.name = v.into(),
                "Uid" => {
                    let mut it = v.split_whitespace();
                    s.ruid = it.next()?.parse().ok()?;
                    s.euid = it.next()?.parse().ok()?;
                    have_uid = true;
                }
                "PPid" => s.ppid = v.parse().unwrap_or(0),
                "TracerPid" => s.tracer = v.parse().unwrap_or(0),
                _ => {}
            }
        }
        have_uid.then_some(s)
    }

    pub fn status(pid: u32) -> Option<Status> {
        parse_status(&std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?)
    }

    pub fn all_status() -> Vec<(u32, Status)> {
        std::fs::read_dir("/proc").into_iter().flatten().flatten()
            .filter_map(|d| d.file_name().to_str()?.parse::<u32>().ok())
            .filter_map(|pid| Some((pid, status(pid)?)))
            .collect()
    }

    /// Время запуска процесса (поле 22 /proc/pid/stat) — чтобы отличать переиспользованный pid.
    pub fn starttime(pid: u32) -> Option<u64> {
        let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        s.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()
    }

    pub fn parse_modules(text: &str) -> HashSet<String> {
        text.lines().filter_map(|l| l.split_whitespace().next().map(String::from)).collect()
    }

    pub fn modules() -> HashSet<String> {
        parse_modules(&std::fs::read_to_string("/proc/modules").unwrap_or_default())
    }

    /// Флаги порчи модуля (sysfs появляется чуть позже загрузки).
    pub fn taint(name: &str) -> String {
        for _ in 0..10 {
            if let Ok(t) = std::fs::read_to_string(format!("/sys/module/{name}/taint")) {
                return t.trim().to_string();
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        String::new()
    }

    /// setuid-программа root из пакета (sudo, su, pkexec, passwd, fusermount …).
    pub fn setuid_pkg(real: &str) -> bool {
        use std::os::unix::fs::MetadataExt;
        static CACHE: OnceLock<Mutex<HashMap<(String, i64), bool>>> = OnceLock::new();
        let Ok(m) = std::fs::metadata(real) else { return false };
        let key = (real.to_string(), m.mtime());
        let c = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Some(v) = c.lock().unwrap().get(&key) {
            return *v;
        }
        let v = m.mode() & libc::S_ISUID != 0 && m.uid() == 0
            && crate::sys::package_of(real).is_some_and(|p| p.starts_with("deb:") || p.starts_with("snap:"));
        let mut g = c.lock().unwrap();
        if g.len() > 2000 {
            g.clear();
        }
        g.insert(key, v);
        v
    }

    pub struct Verdict {
        pub ok: bool,
        /// uid обычного пользователя, от которого пришли к root.
        pub from_uid: u32,
    }

    /// Звено цепочки: настоящий файл (None — не прочитать), статус.
    pub struct Link {
        pub real: Option<String>,
        pub st: Status,
    }

    fn link(pid: u32) -> Option<Link> {
        let st = status(pid)?;
        let real = std::fs::read_link(format!("/proc/{pid}/exe")).ok()
            .map(|p| p.to_string_lossy().trim_end_matches(" (deleted)").to_string());
        Some(Link { real, st })
    }

    /// Логика проверки по цепочке (от процесса к предкам). None — не переход от пользователя к root
    /// (служба от root, поток ядра) или не можем судить.
    pub fn judge_chain(chain: &[Link], ok_file: &dyn Fn(&str) -> bool) -> Option<Verdict> {
        let first = chain.first()?;
        if first.st.euid != 0 {
            return None;
        }
        let mut justified = false;
        for (i, l) in chain.iter().enumerate() {
            if l.st.euid != 0 {
                // root появился ниже обычного процесса
                if !justified && (l.st.name == "systemd" || l.st.ppid == 0) {
                    return None; // сирота, подобранный systemd --user: родителя уже нет — не судим
                }
                return Some(Verdict { ok: justified, from_uid: l.st.ruid });
            }
            let Some(real) = &l.real else {
                // поток ядра (нет файла) или нет прав прочитать — не судим
                return None;
            };
            if !justified && ok_file(real) {
                justified = true;
            }
            if l.st.ppid <= 1 || i > 12 {
                return None; // дошли до init: вся цепочка от root
            }
        }
        None
    }

    pub fn judge_root(pid: u32, root_ok: &[String]) -> Option<Verdict> {
        let mut chain = Vec::new();
        let mut cur = pid;
        for _ in 0..14 {
            let Some(l) = link(cur) else { break };
            let ppid = l.st.ppid;
            chain.push(l);
            if ppid <= 1 {
                break;
            }
            cur = ppid;
        }
        let ok = |real: &str| setuid_pkg(real) || root_ok.iter().any(|x| x == &crate::sys::norm_exe(real));
        judge_chain(&chain, &ok)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_allow() {
        let dir = std::env::temp_dir().join(format!("hostsec-k-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profile_kernel.yaml");
        let k = Kernel::new(path.clone());
        k.allow(&json!({"type": "kernel_module", "name": "evil"}), "x").unwrap();
        k.allow(&json!({"type": "kernel_tracer"}), "/usr/bin/foo").unwrap();
        k.allow(&json!({"type": "kernel_root"}), "/usr/bin/bar").unwrap();
        assert!(k.allow(&json!({"type": "kernel_x"}), "x").is_err());
        let k2 = Kernel::new(path);
        assert!(k2.seen_modules.lock().unwrap().contains("evil"));
        assert!(k2.prof.lock().unwrap().has("tracers", "/usr/bin/foo"));
        assert!(k2.prof.lock().unwrap().has("root_ok", "/usr/bin/bar"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn status_and_modules() {
        use lx::*;
        let s = parse_status("Name:\tbash\nUmask:\t0022\nPPid:\t42\nTracerPid:\t7\nUid:\t1000\t0\t0\t0\n").unwrap();
        assert_eq!(s, Status { ruid: 1000, euid: 0, ppid: 42, tracer: 7, name: "bash".into() });
        assert!(parse_status("Name:\tx\n").is_none());
        let m = parse_modules("snd 1 2 - Live 0x0\nnvidia 3 0 - Live 0x0 (POE)\n");
        assert!(m.contains("snd") && m.contains("nvidia"));
        // свой процесс читается без root
        let me = status(std::process::id()).unwrap();
        assert!(me.ppid > 0);
        assert!(starttime(std::process::id()).is_some());
        assert!(!modules().is_empty() || !std::path::Path::new("/proc/modules").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn root_chain_logic() {
        use lx::*;
        let l = |name: &str, ruid: u32, euid: u32, ppid: u32, real: Option<&str>| Link {
            real: real.map(String::from), st: Status { ruid, euid, ppid, tracer: 0, name: name.into() } };
        let ok = |r: &str| r == "/usr/bin/sudo";
        // bash от root ← sudo (setuid) ← bash пользователя: норма
        let c = [l("bash", 0, 0, 10, Some("/usr/bin/bash")), l("sudo", 0, 0, 9, Some("/usr/bin/sudo")),
            l("bash", 1000, 1000, 5, Some("/usr/bin/bash"))];
        let v = judge_chain(&c, &ok).unwrap();
        assert!(v.ok);
        assert_eq!(v.from_uid, 1000);
        // sh от root ← эксплойт (уже root) ← bash пользователя: тревога
        let c = [l("sh", 0, 0, 10, Some("/usr/bin/dash")), l("exploit", 0, 0, 9, Some("/tmp/x")),
            l("bash", 1000, 1000, 5, Some("/usr/bin/bash"))];
        assert!(!judge_chain(&c, &ok).unwrap().ok);
        // служба: вся цепочка от root до init
        let c = [l("cron", 0, 0, 1, Some("/usr/sbin/cron"))];
        assert!(judge_chain(&c, &ok).is_none());
        // не root
        let c = [l("bash", 1000, 1000, 5, Some("/usr/bin/bash"))];
        assert!(judge_chain(&c, &ok).is_none());
        // файл не прочитать (нет прав) — не судим
        let c = [l("x", 0, 0, 9, None), l("bash", 1000, 1000, 5, Some("/usr/bin/bash"))];
        assert!(judge_chain(&c, &ok).is_none());
        // сирота у systemd --user
        let c = [l("openvpn", 0, 0, 9, Some("/usr/sbin/openvpn")), l("systemd", 1000, 1000, 1, Some("/usr/lib/systemd/systemd"))];
        assert!(judge_chain(&c, &ok).is_none());
    }
}
