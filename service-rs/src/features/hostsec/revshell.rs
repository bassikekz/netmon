//! Обратная оболочка и подгрузка чужих библиотек (дополняет execcheck.rs, который смотрит
//! только командную строку).
//!
//! * Обратная оболочка: у оболочки или интерпретатора стандартный ввод/вывод — сетевой сокет
//!   (bash -i >& /dev/tcp/…, nc -e, socat exec:…), или оболочка на pty, которым управляет
//!   интерпретатор с открытым соединением в интернет (python -c 'pty.spawn…').
//!   Проверка — после запуска оболочки/интерпретатора и после его исходящего соединения.
//! * LD_PRELOAD в окружении процесса, указывающий на библиотеку не от root или во временной
//!   папке (подмена функций — кейлоггеры, руткиты пользовательского уровня).
use crate::l10n::tl;

use super::util;
use crate::engine::Engine;
use crate::store::now;
use crate::sys::{self, basename, SourceStatus};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

const SHELLS: &[&str] = &["bash", "sh", "dash", "zsh", "fish", "ksh", "mksh", "tcsh", "csh", "ash", "busybox"];
const INTERP: &[&str] = &["python", "python2", "python3", "perl", "ruby", "php", "node", "lua", "awk", "gawk", "nc", "ncat",
    "netcat", "nc.openbsd", "nc.traditional", "socat", "telnet", "openssl", "java", "pwsh", "script", "expect", "tclsh",
    "bun", "deno"];
const TMP: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/"];

pub fn base(comm: &str) -> String {
    let b = basename(comm);
    if b.starts_with("python") { "python3".into() } else { b.to_string() }
}

fn watched(b: &str) -> bool {
    SHELLS.contains(&b) || INTERP.contains(&b)
}

/// Сокеты и /dev/ptmx среди дескрипторов: inode -> fd; "ptmx" отдельно.
pub fn sock_inodes(pid: u32, fds: Option<&[&str]>) -> (HashMap<u64, String>, bool) {
    let mut out = HashMap::new();
    let mut ptmx = false;
    let names: Vec<String> = match fds {
        Some(f) => f.iter().map(|s| s.to_string()).collect(),
        None => std::fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten()
            .map(|d| d.file_name().to_string_lossy().into_owned()).collect(),
    };
    for fd in names {
        let Ok(t) = std::fs::read_link(format!("/proc/{pid}/fd/{fd}")) else { continue };
        let t = t.to_string_lossy();
        if let Some(n) = t.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']')) {
            if let Ok(i) = n.parse() {
                out.insert(i, fd);
            }
        } else if t == "/dev/ptmx" {
            ptmx = true;
        }
    }
    (out, ptmx)
}

/// Адрес из /proc/net/tcp: «0100007F:1F90» -> (127.0.0.1, 8080).
pub fn hex_addr(h: &str) -> Option<(IpAddr, u16)> {
    let (ip, port) = h.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let b: Vec<u8> = (0..ip.len()).step_by(2).filter_map(|i| u8::from_str_radix(ip.get(i..i + 2)?, 16).ok()).collect();
    let a = match b.len() {
        4 => IpAddr::V4(Ipv4Addr::new(b[3], b[2], b[1], b[0])),
        16 => {
            let mut o = [0u8; 16];
            for w in 0..4 {
                for k in 0..4 {
                    o[w * 4 + k] = b[w * 4 + 3 - k];
                }
            }
            let v6 = Ipv6Addr::from(o);
            match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            }
        }
        _ => return None,
    };
    Some((a, port))
}

/// Установленные TCP-соединения не с этим компьютером: inode -> (адрес, порт).
pub fn parse_tcp(text: &str, inodes: &dyn Fn(u64) -> bool) -> Vec<(u64, String, u16)> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() < 10 || p[3] != "01" {
            continue;
        }
        let Ok(ino) = p[9].parse::<u64>() else { continue };
        if !inodes(ino) {
            continue;
        }
        if let Some((a, port)) = hex_addr(p[2]) {
            if !a.is_loopback() {
                out.push((ino, a.to_string(), port));
            }
        }
    }
    out
}

fn tcp_peers(pid: u32, inodes: &dyn Fn(u64) -> bool) -> Vec<(u64, String, u16)> {
    let mut out = Vec::new();
    for f in ["tcp", "tcp6"] {
        if let Ok(t) = std::fs::read_to_string(format!("/proc/{pid}/net/{f}")) {
            out.extend(parse_tcp(&t, inodes));
        }
    }
    out
}

fn ppid(pid: u32) -> Option<u32> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    s.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok()
}

/// Загрузчик сам подставляет $LIB, $PLATFORM, $ORIGIN (snap пишет так в LD_PRELOAD).
pub fn expand_ld(lib: &str, origin: Option<&str>) -> String {
    if !lib.contains('$') {
        return lib.to_string();
    }
    let arch = std::env::consts::ARCH;
    let multi = match arch {
        "x86_64" => "x86_64-linux-gnu",
        "aarch64" => "aarch64-linux-gnu",
        a => a,
    };
    let mut out = lib.to_string();
    for (k, v) in [("LIB", format!("lib/{multi}")), ("PLATFORM", arch.to_string())] {
        out = out.replace(&format!("${{{k}}}"), &v).replace(&format!("${k}"), &v);
    }
    if out.contains("$ORIGIN") || out.contains("${ORIGIN}") {
        let o = origin.unwrap_or("/");
        out = out.replace("${ORIGIN}", o).replace("$ORIGIN", o);
    }
    if !std::path::Path::new(&out).exists() && out.contains("/lib/") {
        // старые snap: $LIB = lib/<multiarch>
        let alt = out.replace(&format!("lib/{multi}"), "lib");
        if std::path::Path::new(&alt).exists() {
            return alt;
        }
    }
    out
}

fn mapped(pid: u32, name: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/maps")).map(|m| {
        m.lines().any(|l| {
            let l = l.trim_end();
            l.ends_with(&format!("/{name}")) || l.ends_with(&format!("{name} (deleted)"))
        })
    }).unwrap_or(false)
}

/// Библиотеки из LD_PRELOAD в окружении процесса.
pub fn preload_libs(environ: &[u8]) -> Option<Vec<String>> {
    environ.split(|b| *b == 0).find_map(|item| item.strip_prefix(b"LD_PRELOAD=")).map(|v| {
        String::from_utf8_lossy(v).replace(':', " ").split_whitespace().map(String::from).collect()
    })
}

/// Подозрительно ли: (uid владельца, права, путь).
pub fn bad_lib(uid: u32, mode: u32, real: &str) -> bool {
    uid != 0 || mode & 0o022 != 0 || TMP.iter().any(|t| real.starts_with(t)) || real.starts_with("/home/")
}

#[derive(Debug, Clone, Copy)]
enum Job {
    Shell(u32),
    Preload(u32),
}

#[derive(Default)]
struct Queue {
    heap: BinaryHeap<Reverse<(Instant, u64, u32, bool)>>,
    seq: u64,
}

pub struct RevShell {
    e: OnceLock<Arc<Engine>>,
    q: Mutex<Queue>,
    cv: Condvar,
    done: Mutex<HashMap<u32, f64>>,
}

impl RevShell {
    pub fn new() -> Self {
        RevShell { e: OnceLock::new(), q: Mutex::new(Queue::default()), cv: Condvar::new(), done: Mutex::new(HashMap::new()) }
    }

    pub fn start(self: &Arc<Self>, e: &Arc<Engine>) -> SourceStatus {
        let _ = self.e.set(e.clone());
        let me = self.clone();
        let r = std::thread::Builder::new().name("revshell".into()).spawn(move || me.worker());
        SourceStatus { name: "revshell", ok: r.is_ok(), error: r.err().map(|x| tr!("обратная оболочка: {}", x)) }
    }

    fn later(&self, secs: f64, job: Job) {
        let mut q = self.q.lock().unwrap();
        if q.heap.len() > 20000 {
            return; // поток запусков слишком плотный — пропускаем
        }
        q.seq += 1;
        let (pid, shell) = match job {
            Job::Shell(p) => (p, true),
            Job::Preload(p) => (p, false),
        };
        let s = q.seq;
        q.heap.push(Reverse((Instant::now() + Duration::from_secs_f64(secs), s, pid, shell)));
        self.cv.notify_one();
    }

    fn worker(&self) {
        loop {
            let job = {
                let mut q = self.q.lock().unwrap();
                loop {
                    match q.heap.peek() {
                        Some(Reverse((t, ..))) if *t <= Instant::now() => {
                            let Reverse((_, _, pid, shell)) = q.heap.pop().unwrap();
                            break if shell { Job::Shell(pid) } else { Job::Preload(pid) };
                        }
                        Some(Reverse((t, ..))) => {
                            let d = t.saturating_duration_since(Instant::now());
                            q = self.cv.wait_timeout(q, d).unwrap().0;
                        }
                        None => q = self.cv.wait(q).unwrap(),
                    }
                }
            };
            let Some(e) = self.e.get() else { continue };
            match job {
                Job::Shell(pid) => self.check(e, pid),
                Job::Preload(pid) => self.check_preload(e, pid),
            }
        }
    }

    pub fn on_exec(&self, pid: u32, comm: &str) {
        let b = base(comm);
        let pc = base(std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default().trim());
        if watched(&b) || watched(&pc) {
            self.later(0.5, Job::Shell(pid));
            self.later(3.0, Job::Shell(pid));
        }
        self.later(0.3, Job::Preload(pid));
    }

    pub fn on_connect(&self, pid: u32, comm: &str) {
        if pid != 0 && watched(&base(comm)) {
            self.later(0.7, Job::Shell(pid));
        }
    }

    // ------------------------------------------------------------ оболочка
    fn check(&self, e: &Engine, pid: u32) {
        if self.done.lock().unwrap().contains_key(&pid) || pid == std::process::id() {
            return;
        }
        let (socks, _) = sock_inodes(pid, Some(&["0", "1", "2"]));
        if !socks.is_empty() {
            let peers = tcp_peers(pid, &|i| socks.contains_key(&i));
            if let Some((_, addr, port)) = peers.first() {
                let info = sys::proc_info(pid);
                let comm = info.comm.clone();
                let shell = SHELLS.contains(&base(&comm).as_str());
                self.alert(e, pid, &info, addr, *port,
                    if shell { tl("Обратная оболочка") } else { tl("Ввод-вывод программы подключён к сети") },
                    &tr!("{} {} (pid {}) получает команды и отправляет вывод через соединение с {}:{}.", if shell { tl("Оболочка") } else { tl("Программа") }, comm, pid, addr, port),
                    tl("Так выглядит удалённое управление компьютером: атакующий печатает команды у себя, они выполняются здесь."));
                return;
            }
        }
        // pty: ввод — терминал, которым управляет родитель-интерпретатор с соединением наружу
        let Ok(tty) = std::fs::read_link(format!("/proc/{pid}/fd/0")) else { return };
        if !tty.to_string_lossy().starts_with("/dev/pts/") {
            return;
        }
        let info = sys::proc_info(pid);
        if !SHELLS.contains(&base(&info.comm).as_str()) {
            return;
        }
        let Some(pp) = ppid(pid).filter(|p| *p > 1) else { return };
        let pinfo = sys::proc_info(pp);
        if !INTERP.contains(&base(&pinfo.comm).as_str()) {
            return;
        }
        let (pfds, ptmx) = sock_inodes(pp, None);
        if !ptmx {
            return;
        }
        let peers = tcp_peers(pp, &|i| pfds.contains_key(&i));
        let Some((_, addr, port)) = peers.first() else { return };
        self.alert(e, pid, &info, addr, *port, tl("Обратная оболочка (через терминал)"),
            &tr!("Оболочка {} (pid {}) работает в терминале, которым управляет {} (pid {}) — у него соединение с \
                {}:{}.", info.comm, pid, pinfo.comm, pp, addr, port),
            tl("Типичный приём после взлома: python -c 'import pty; pty.spawn(\"/bin/bash\")' делает из простой обратной \
            оболочки полноценный терминал."));
    }

    #[allow(clippy::too_many_arguments)]
    fn alert(&self, e: &Engine, pid: u32, info: &sys::ProcInfo, addr: &str, port: u16, title: &str, what: &str, why: &str) {
        let t = now();
        {
            let mut d = self.done.lock().unwrap();
            d.insert(pid, t);
            if d.len() > 5000 {
                d.retain(|_, v| t - *v < 3600.0);
            }
        }
        let exe = if info.exe.is_empty() { "?".to_string() } else { info.exe.clone() };
        let parent = if info.parent.is_empty() { "?" } else { &info.parent };
        e.raise("critical", "revshell", &exe, &format!("revshell:{exe}|{addr}"), title,
            &format!("{} (pid {pid}) ↔ {addr}:{port}", basename(&exe)),
            vec![("critical", what.into()), ("serious", why.into()),
                ("info", tr!("Кто запустил: {}; команда: {}", parent, util::cut(&info.cmdline, 200))),
                ("info", tl("Если это вы на учебном стенде или CTF — «Отметить просмотренным». Иначе: «Завершить процесс», \
                    затем заблокируйте адрес и посмотрите «Хронологию» — откуда это запустилось.").into())],
            vec![], Some(pid), None);
    }

    // ------------------------------------------------------------ LD_PRELOAD
    /// Библиотека из LD_PRELOAD не от root, во временной/домашней папке или пропавшая.
    fn check_preload(&self, e: &Engine, pid: u32) {
        let Ok(env) = std::fs::read(format!("/proc/{pid}/environ")) else { return };
        let env = &env[..env.len().min(1 << 16)];
        let Some(libs) = preload_libs(env) else { return };
        let origin = std::fs::read_link(format!("/proc/{pid}/exe")).ok()
            .and_then(|p| p.parent().map(|d| d.to_string_lossy().into_owned()));
        let mut bad = Vec::new();
        let mut raw: Vec<String> = Vec::new(); // пути без пояснений — для ключа повторов
        for lib in &libs {
            let real = expand_ld(lib, origin.as_deref());
            // путь смотрим глазами процесса: у snap и контейнеров свои файлы
            let mut st = None;
            if real.starts_with('/') {
                st = std::fs::metadata(format!("/proc/{pid}/root{real}")).ok();
            }
            if st.is_none() {
                st = std::fs::metadata(&real).ok();
            }
            match st {
                Some(m) => {
                    if bad_lib(m.uid(), m.mode(), &real) {
                        bad.push(lib.clone());
                        raw.push(lib.clone());
                    }
                }
                None => {
                    if (lib.starts_with('/') || lib.starts_with('.')) && mapped(pid, basename(&real)) {
                        bad.push(tr!("{} (файл удалён после загрузки)", lib));
                        raw.push(lib.clone());
                    }
                    // файла нет и в памяти процесса его нет — загрузчик его пропустил, это безвредно
                }
            }
        }
        if bad.is_empty() {
            return;
        }
        let info = sys::proc_info(pid);
        let exe = if info.exe.is_empty() { "?".to_string() } else { info.exe.clone() };
        let parent = if info.parent.is_empty() { "?" } else { &info.parent };
        e.raise("critical", "preload", &exe, &format!("preload:{exe}|{}", raw[0]), tl("Подмена функций через LD_PRELOAD"),
            &tr!("{} (pid {}) загружает {}", basename(&exe), pid, util::cut(&bad.join(", "), 200)),
            vec![("critical", tl("Библиотека из LD_PRELOAD загружается раньше системных и может перехватывать что угодно: \
                    ввод паролей, сетевые функции, список процессов (руткиты пользовательского уровня).").into()),
                ("serious", tl("Файл библиотеки принадлежит не root или лежит во временной/домашней папке — его мог подложить \
                    кто угодно.").into()),
                ("info", tr!("Кто запустил: {}", parent))],
            vec![], Some(pid), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(hex_addr("0100007F:1F90"), Some(("127.0.0.1".parse().unwrap(), 8080)));
        assert_eq!(hex_addr("0201A8C0:0050"), Some(("192.168.1.2".parse().unwrap(), 80)));
        // ::ffff:10.0.0.5 в /proc/net/tcp6
        assert_eq!(hex_addr("0000000000000000FFFF00000500000A:01BB"), Some(("10.0.0.5".parse().unwrap(), 443)));
        // 2001:db8::1
        assert_eq!(hex_addr("B80D0120000000000000000001000000:0016"), Some(("2001:db8::1".parse().unwrap(), 22)));
        assert_eq!(hex_addr("zz"), None);
    }

    #[test]
    fn tcp_table() {
        let t = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
            0: 0100007F:9C40 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 111 1 0\n\
            1: 0201A8C0:9C41 0808080B:115C 01 00000000:00000000 00:00000000 00000000  1000        0 222 1 0\n\
            2: 0201A8C0:9C42 0808080B:115C 0A 00000000:00000000 00:00000000 00000000  1000        0 333 1 0\n\
            3: 0201A8C0:9C43 0808080B:115C 01 00000000:00000000 00:00000000 00000000  1000        0 444 1 0\n";
        let peers = parse_tcp(t, &|i| i == 111 || i == 222 || i == 333);
        assert_eq!(peers, vec![(222, "11.8.8.8".to_string(), 4444)]);
    }

    #[test]
    fn preload() {
        assert_eq!(preload_libs(b"A=1\0LD_PRELOAD=/tmp/x.so:/usr/lib/y.so\0B=2\0"),
            Some(vec!["/tmp/x.so".to_string(), "/usr/lib/y.so".to_string()]));
        assert_eq!(preload_libs(b"A=1\0"), None);
        assert!(bad_lib(1000, 0o644, "/usr/lib/x.so"));
        assert!(bad_lib(0, 0o666, "/usr/lib/x.so"));
        assert!(bad_lib(0, 0o644, "/tmp/x.so"));
        assert!(bad_lib(0, 0o644, "/home/u/x.so"));
        assert!(!bad_lib(0, 0o644, "/usr/lib/x86_64-linux-gnu/libgtk3-nocsd.so.0"));
        let e = expand_ld("/snap/core/$LIB/x.so", None);
        assert!(!e.contains('$'));
        assert_eq!(expand_ld("$ORIGIN/x.so", Some("/opt/app")), "/opt/app/x.so");
        assert_eq!(expand_ld("/plain.so", None), "/plain.so");
    }

    #[test]
    fn names() {
        assert_eq!(base("/usr/bin/python3.12"), "python3");
        assert!(watched("bash") && watched("nc") && !watched("firefox"));
    }

    #[test]
    fn own_fds() {
        // свой процесс: сокет на stdin не стоит; функция не падает
        let (s, _) = sock_inodes(std::process::id(), Some(&["0", "1", "2"]));
        let _ = s.len();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (all, _) = sock_inodes(std::process::id(), None);
        assert!(!all.is_empty());
        drop(l);
    }
}
