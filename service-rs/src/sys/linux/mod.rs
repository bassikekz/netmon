//! Linux: только то, что уже есть в ядре и в системе — без bpftrace, Python и ss.
//! Запуски — proc connector (netlink), соединения — sock_diag (netlink),
//! DNS — пакетный сокет с классическим BPF-фильтром, процессы — /proc.

pub mod dns;
pub mod netlink;
mod pkg;
mod proccon;
pub mod service;
pub mod sockdiag;

use super::*;
use std::collections::HashMap;
use std::fs;
use std::sync::{Mutex, OnceLock};

pub use pkg::{package_of, package_verified};

pub const OS: &str = "linux";

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

pub fn my_pid() -> u32 {
    std::process::id()
}

/// Запустить все источники; каждый работает в своём потоке.
pub fn start(tx: EventTx) -> Vec<SourceStatus> {
    let mut st = Vec::new();
    st.push(match proccon::start(tx.clone()) {
        Ok(()) => SourceStatus { name: "exec", ok: true, error: None },
        Err(e) => SourceStatus { name: "exec", ok: false, error: Some(tr!("запуски: {}", e)) },
    });
    st.push(match sockdiag::start(tx.clone()) {
        Ok(()) => SourceStatus { name: "conn", ok: true, error: None },
        Err(e) => SourceStatus { name: "conn", ok: false, error: Some(tr!("соединения: {}", e)) },
    });
    st.push(match dns::start(tx) {
        Ok(()) => SourceStatus { name: "dns", ok: true, error: None },
        Err(e) => SourceStatus { name: "dns", ok: false, error: Some(format!("DNS: {e}")) },
    });
    st
}

pub(crate) fn read(path: &str) -> String {
    fs::read(path).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}

fn status_field(status: &str, key: &str) -> Option<u32> {
    status.lines().find_map(|l| {
        l.strip_prefix(key)?.trim_start_matches(':').split_whitespace().next()?.parse().ok()
    })
}

/// (comm, ppid, tty) из /proc/PID/stat.
fn stat_of(pid: u32) -> Option<(String, u32, bool)> {
    let s = read(&format!("/proc/{pid}/stat"));
    let (l, r) = (s.find('(')?, s.rfind(')')?);
    let comm = s[l + 1..r].to_string();
    let rest: Vec<&str> = s[r + 2..].split_whitespace().collect();
    let ppid = rest.get(1)?.parse().ok()?;
    let tty = rest.get(4).and_then(|t| t.parse::<i64>().ok()).unwrap_or(0) != 0;
    Some((comm, ppid, tty))
}

fn ns(pid: u32, which: &str) -> Option<std::path::PathBuf> {
    fs::read_link(format!("/proc/{pid}/ns/{which}")).ok()
}

struct ExecNote {
    filename: String,
    comm: String,
    ppid: u32,
    uid: u32,
}

fn exec_notes() -> &'static Mutex<HashMap<u32, ExecNote>> {
    static N: OnceLock<Mutex<HashMap<u32, ExecNote>>> = OnceLock::new();
    N.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Запомнить запуск: если процесс быстро завершится, путь останется известен.
pub fn note_exec(pid: u32, filename: &str, comm: &str, ppid: u32, uid: u32) {
    let mut n = exec_notes().lock().unwrap();
    if n.len() > 20000 {
        n.clear();
    }
    n.insert(pid, ExecNote { filename: filename.into(), comm: comm.into(), ppid, uid });
}

pub fn proc_info(pid: u32) -> ProcInfo {
    let link = fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().into_owned());
    let deleted = link.as_deref().is_some_and(|l| l.ends_with(" (deleted)"));
    let mut real = link.map(|l| l.trim_end_matches(" (deleted)").to_string());
    let raw = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let args: Vec<String> = raw
        .split(|b| *b == 0)
        .filter(|a| !a.is_empty())
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    let status = read(&format!("/proc/{pid}/status"));
    let (mut comm, mut ppid, tty) = stat_of(pid).unwrap_or_default();
    let mut uid = status_field(&status, "Uid").unwrap_or(u32::MAX);
    if let Some(p) = status_field(&status, "PPid") {
        ppid = p;
    }
    if let Some(n) = exec_notes().lock().unwrap().get(&pid) {
        if real.is_none() {
            real = Some(if n.filename.starts_with('/') { normpath(&n.filename) } else { n.filename.clone() });
            if comm.is_empty() {
                comm = n.comm.clone();
            }
            if ppid == 0 {
                ppid = n.ppid;
            }
            if uid == u32::MAX {
                uid = n.uid;
            }
        }
    }
    let parent = stat_of(ppid).map(|s| s.0).unwrap_or_else(|| {
        exec_notes().lock().unwrap().get(&ppid).map(|n| n.comm.clone()).unwrap_or_default()
    });
    let real = real.filter(|r| r.starts_with('/'));
    let mut exe = match &real {
        Some(r) => norm_exe(r),
        None if !comm.is_empty() => format!("<{comm}>"),
        None => UNKNOWN.to_string(),
    };
    let mut script = None;
    if let Some(r) = &real {
        if is_script_host(basename(r)) && !args.is_empty() {
            let cwd = fs::read_link(format!("/proc/{pid}/cwd")).ok().map(|p| p.to_string_lossy().into_owned());
            script = script_of(&args, cwd.as_deref());
            if let Some(s) = &script {
                exe = format!("{exe} {s}");
            }
        }
    }
    let me = std::process::id();
    let other = |w: &str| matches!((ns(pid, w), ns(me, w)), (Some(a), Some(b)) if a != b);
    ProcInfo {
        pid,
        exe,
        real,
        deleted,
        comm: if comm.is_empty() { "?".into() } else { comm },
        cmdline: args.join(" ").chars().take(1000).collect(),
        ppid,
        parent,
        uid,
        user: user_name(uid),
        tty,
        script,
        other_mnt: other("mnt"),
        other_net: other("net"),
    }
}

/// Цепочка родителей от ближайшего к дальнему.
pub fn ancestors(mut pid: u32, limit: usize) -> Vec<Ancestor> {
    let mut out = Vec::new();
    while pid > 1 && out.len() < limit {
        let Some((name, ppid, _)) = stat_of(pid) else { break };
        let exe = fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| norm_exe(p.to_string_lossy().trim_end_matches(" (deleted)")));
        out.push(Ancestor { pid, name, exe });
        pid = ppid;
    }
    out
}

pub fn user_name(uid: u32) -> String {
    static USERS: OnceLock<Mutex<(u64, HashMap<u32, String>)>> = OnceLock::new();
    let m = USERS.get_or_init(|| Mutex::new((0, HashMap::new())));
    let mut g = m.lock().unwrap();
    let mtime = fs::metadata("/etc/passwd")
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if g.0 != mtime {
        g.1 = read("/etc/passwd")
            .lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                Some((f.get(2)?.parse().ok()?, f[0].to_string()))
            })
            .collect();
        g.0 = mtime;
    }
    g.1.get(&uid).cloned().unwrap_or_else(|| if uid == u32::MAX { "?".into() } else { uid.to_string() })
}

pub fn uid_of(user: &str) -> Option<u32> {
    read("/etc/passwd").lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.first() == Some(&user)).then(|| f.get(2)?.parse().ok()).flatten()
    })
}

/// Где лежит токен для окна.
pub fn token_path() -> std::path::PathBuf {
    std::env::var_os("NETMON_TOKEN_FILE").map(Into::into).unwrap_or_else(|| "/run/netmon/token".into())
}

/// Отдать файл токена владельцу рабочего стола (только он и root смогут прочитать).
/// Через открытый без перехода по ссылке дескриптор: подмена файла ссылкой не сменит права
/// чужого файла. Новые токены лучше сразу создавать с 0600 (см. api::write_token).
pub fn secure_token_file(path: &std::path::Path, owner: Option<&str>) {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let Ok(f) = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path) else { return };
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return;
    }
    let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    if let Some(uid) = owner.and_then(uid_of) {
        let _ = std::os::unix::fs::fchown(&f, Some(uid), Some(uid));
    }
}

pub fn secure_dir(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

/// Уведомление на рабочий стол пользователя (notify-send есть в любой Ubuntu/GNOME).
pub fn notify(user: Option<&str>, title: &str, body: &str, critical: bool) {
    // не больше 10 уведомлений в минуту (каждое — отдельный процесс)
    {
        static RECENT: std::sync::Mutex<std::collections::VecDeque<std::time::Instant>> =
            std::sync::Mutex::new(std::collections::VecDeque::new());
        let mut r = RECENT.lock().unwrap_or_else(|p| p.into_inner());
        while r.front().is_some_and(|t| t.elapsed().as_secs() >= 60) {
            r.pop_front();
        }
        if r.len() >= 10 {
            return;
        }
        r.push_back(std::time::Instant::now());
    }
    let urgency = if critical { "critical" } else { "normal" };
    let mut cmd;
    if is_root() {
        let Some(u) = user else { return };
        let Some(uid) = uid_of(u) else { return };
        cmd = std::process::Command::new("runuser");
        cmd.args(["-u", u, "--", "env", &format!("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"),
            "notify-send"]);
    } else {
        cmd = std::process::Command::new("notify-send");
    }
    // «--»: заголовок или текст, начинающийся с «-», — не параметр notify-send
    cmd.args(["-a", "netmon", "-u", urgency, "-i", "network-error", "--", &format!("netmon: {title}"), body]);
    let child = cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null()).spawn();
    if let Ok(mut c) = child {
        // дождаться завершения, иначе копятся зомби
        let _ = std::thread::Builder::new().name("notify-wait".into()).spawn(move || {
            let _ = c.wait();
        });
    }
}

/// Локальный диапазон случайных портов.
pub fn eph_range() -> (u16, u16) {
    let s = read("/proc/sys/net/ipv4/ip_local_port_range");
    let v: Vec<u16> = s.split_whitespace().filter_map(|x| x.parse().ok()).collect();
    if v.len() == 2 { (v[0], v[1]) } else { (32768, 60999) }
}

pub fn exe_mtime_size(path: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::metadata(path).ok()?;
    Some((m.mtime() as u64 * 1_000_000_000 + m.mtime_nsec() as u64, m.size()))
}

/// Пути, откуда обычные программы не запускаются.
pub const TMP_DIRS: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/run/shm/"];

pub fn is_tmp(p: &str) -> bool {
    TMP_DIRS.iter().any(|t| p.starts_with(t))
}

/// Завершить процесс, если это всё ещё та же программа (pid могли переиспользовать).
pub fn kill(pid: u32, exe: &str) -> Result<(), String> {
    let now = proc_info(pid);
    if now.real.is_none() {
        return Err(tr!("процесса {} уже нет", pid));
    }
    if !exe.is_empty() && now.exe != exe && now.exe.split(' ').next() != exe.split(' ').next() {
        return Err(tr!("pid {} теперь занят другой программой ({})", pid, now.exe));
    }
    if unsafe { libc::kill(pid as i32, libc::SIGKILL) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}

/// Язык пользователя рабочего стола (для настройки «как в системе»): AccountsService, затем
/// системная локаль. Служба работает от root без переменных окружения пользователя.
pub fn user_lang(user: Option<&str>) -> Option<String> {
    let pick = |text: &str, keys: &[&str]| -> Option<String> {
        text.lines().find_map(|l| {
            let (k, v) = l.split_once('=')?;
            let v = v.trim().trim_matches('"');
            (keys.contains(&k.trim()) && !v.is_empty() && v != "C" && !v.starts_with("C.") && v != "POSIX").then(|| v.to_string())
        })
    };
    if let Some(u) = user.filter(|u| !u.contains('/') && !u.is_empty()) {
        if let Some(l) = fs::read_to_string(format!("/var/lib/AccountsService/users/{u}")).ok().and_then(|t| pick(&t, &["Language"])) {
            return Some(l);
        }
    }
    for f in ["/etc/default/locale", "/etc/locale.conf"] {
        if let Some(l) = fs::read_to_string(f).ok().and_then(|t| pick(&t, &["LC_MESSAGES", "LANG"])) {
            return Some(l);
        }
    }
    None
}

// ---------------------------------------------------------------- обход процессов (aiwatch)

/// Все процессы: коротко (comm, родитель, путь, аргументы).
pub fn proc_list() -> Vec<ProcBrief> {
    let Ok(rd) = fs::read_dir("/proc") else { return Vec::new() };
    rd.flatten()
        .filter_map(|d| d.file_name().to_str().and_then(|s| s.parse::<u32>().ok()))
        .filter_map(proc_brief)
        .collect()
}

/// Один процесс коротко; None — процесса уже нет. Из cmdline читается не больше 8 КБ,
/// аргумент — не длиннее 1 КБ, не больше 64 аргументов (cmdline бывает в мегабайты).
pub fn proc_brief(pid: u32) -> Option<ProcBrief> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let (comm, ppid, _) = stat_of(pid)?;
    let mut raw = Vec::with_capacity(1024);
    if let Ok(f) = fs::File::open(format!("/proc/{pid}/cmdline")) {
        let _ = f.take(8 * 1024).read_to_end(&mut raw);
    }
    let args: Vec<String> = raw
        .split(|b| *b == 0)
        .filter(|a| !a.is_empty())
        .take(64)
        .map(|a| {
            let mut s = String::from_utf8_lossy(&a[..a.len().min(1024)]).into_owned();
            if a.len() > 1024 {
                s.push('…');
            }
            s
        })
        .collect();
    let real = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().trim_end_matches(" (deleted)").to_string());
    let uid = fs::metadata(format!("/proc/{pid}")).map(|m| m.uid()).unwrap_or(u32::MAX);
    Some(ProcBrief { pid, ppid, comm, real, args, uid })
}

fn boot_time() -> f64 {
    static B: OnceLock<f64> = OnceLock::new();
    *B.get_or_init(|| {
        read("/proc/stat").lines().find_map(|l| l.strip_prefix("btime ")?.trim().parse::<f64>().ok()).unwrap_or(0.0)
    })
}

/// Процессорное время, память и время запуска из /proc/PID/stat и statm.
pub fn proc_usage(pid: u32) -> Option<ProcUsage> {
    let s = read(&format!("/proc/{pid}/stat"));
    let r = s.rfind(')')?;
    let rest: Vec<&str> = s.get(r + 2..)?.split_whitespace().collect();
    // поле N из man proc — rest[N-3]
    let num = |i: usize| rest.get(i).and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0);
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    let hz = if hz > 0.0 { hz } else { 100.0 };
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
    let rss_pages: u64 = read(&format!("/proc/{pid}/statm")).split_whitespace().nth(1).and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let bt = boot_time();
    Some(ProcUsage {
        cpu_s: (num(11) + num(12)) / hz,
        rss: rss_pages * page,
        start: (bt > 0.0).then(|| bt + num(19) / hz),
    })
}

/// Слушающие сокеты TCP с владельцами: обход /proc/*/fd всех процессов (сначала hint), пока не
/// найдены все сокеты. Без root чужие /proc/PID/fd не читаются — у таких сокетов pid None.
pub fn tcp_listen(hint: &[u32]) -> Vec<Listener> {
    let Ok(socks) = sockdiag::tcp_listening() else { return Vec::new() };
    let mut want: std::collections::HashSet<u32> = socks.iter().map(|s| s.inode).filter(|i| *i != 0).collect();
    let mut owner: HashMap<u32, u32> = HashMap::new();
    let all: Vec<u32> = fs::read_dir("/proc")
        .map(|rd| rd.flatten().filter_map(|d| d.file_name().to_str().and_then(|s| s.parse::<u32>().ok())).collect())
        .unwrap_or_default();
    let order = hint.iter().copied().chain(all.into_iter().filter(|p| !hint.contains(p)));
    for pid in order {
        if want.is_empty() {
            break;
        }
        let Ok(rd) = fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for fd in rd.flatten() {
            let Ok(l) = fs::read_link(fd.path()) else { continue };
            let l = l.to_string_lossy();
            if let Some(ino) = l.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']')).and_then(|x| x.parse::<u32>().ok()) {
                if want.remove(&ino) {
                    owner.insert(ino, pid);
                }
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    socks
        .into_iter()
        .filter(|s| seen.insert((s.src, s.sport)))
        .map(|s| Listener { addr: s.src, port: s.sport, pid: owner.get(&s.inode).copied(), uid: s.uid })
        .collect()
}
