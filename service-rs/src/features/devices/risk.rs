//! Права и уязвимости: что даст атакующему root или доступ к компьютеру, если в программе есть
//! уязвимость. Две части:
//! - проверки для вкладки «Проверка» (группа «Права и уязвимости»): setuid и capabilities вне
//!   пакетов, файлы, которые root запускает, но может менять обычный пользователь, службы root,
//!   открытые в сеть, программы с ожидающими исправлениями безопасности, старый код в памяти
//!   после обновления, уязвимости процессора, учётные записи, группы, равные root, AppArmor;
//! - риски одной программы для её карточки (`program_risks`).
//!
//! Только смотрит: ничего не меняет, команды для исправления — подсказкой.
use crate::l10n::tl;

use super::audit::r;
use serde_json::{json, Value};

pub use linux::{checks, program_risks};

/// Имена capabilities по номеру бита (linux/capability.h).
pub const CAPS: &[&str] = &[
    "chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid", "setpcap",
    "linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner",
    "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct", "sys_admin", "sys_boot", "sys_nice",
    "sys_resource", "sys_time", "sys_tty_config", "mknod", "lease", "audit_write", "audit_control", "setfcap",
    "mac_override", "mac_admin", "syslog", "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf",
    "checkpoint_restore",
];

/// Права, с которыми программа может стать root или читать/менять любые файлы.
pub const ROOT_CAPS: &[&str] = &[
    "chown", "dac_override", "dac_read_search", "fowner", "setgid", "setuid", "setpcap", "sys_module", "sys_rawio",
    "sys_ptrace", "sys_admin", "setfcap", "mac_override", "mac_admin", "bpf",
];

/// Права на сеть: перехват и подмена трафика.
pub const NET_CAPS: &[&str] = &["net_admin", "net_raw"];

/// Маска capabilities → имена.
pub fn cap_names(mask: u64) -> Vec<&'static str> {
    (0..64).filter(|b| mask >> b & 1 == 1).map(|b| CAPS.get(b).copied().unwrap_or("?")).collect()
}

/// Разбор xattr security.capability (vfs_cap_data v2/v3): разрешённые права.
pub fn parse_file_caps(raw: &[u8]) -> Option<u64> {
    if raw.len() < 12 {
        return None;
    }
    let u = |i: usize| u32::from_le_bytes([raw[i], raw[i + 1], raw[i + 2], raw[i + 3]]);
    let ver = u(0) & 0xFF00_0000;
    let lo = u(4) as u64;
    let hi = if ver >= 0x0200_0000 && raw.len() >= 20 { u(12) as u64 } else { 0 };
    Some(lo | hi << 32)
}

/// Оценка набора прав: (уровень, текст).
pub fn caps_verdict(names: &[&str]) -> (&'static str, String) {
    let root: Vec<&str> = names.iter().copied().filter(|c| ROOT_CAPS.contains(c)).collect();
    let net: Vec<&str> = names.iter().copied().filter(|c| NET_CAPS.contains(c)).collect();
    if !root.is_empty() {
        ("bad", tr!("права уровня root: {}", root.join(", ")))
    } else if !net.is_empty() {
        ("warn", tr!("права на перехват и подмену сети: {}", net.join(", ")))
    } else {
        ("info", tr!("узкие права: {}", names.join(", ")))
    }
}

/// Строки `apt list --upgradable` из репозитория безопасности → имена пакетов.
pub fn security_pkgs(apt_out: &str) -> Vec<String> {
    apt_out
        .lines()
        .filter(|l| l.contains("-security"))
        .filter_map(|l| l.split('/').next())
        .filter(|s| !s.is_empty() && !s.contains(' '))
        .map(String::from)
        .collect()
}

fn risk(level: &str, text: impl Into<String>, fix: Option<String>) -> Value {
    json!({"level": level, "text": text.into(), "fix": fix})
}

mod linux {
    use super::super::{human_users, ls, read, run_cmd};
    use super::*;
    use crate::engine::Engine;
    use crate::sys::package_of;
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};
    use std::time::Duration;

    const G: &str = "Права и уязвимости";

    pub fn checks(_e: &Engine) -> Vec<Value> {
        let list: &[fn() -> Vec<Value>] = &[special_files, root_writable, root_net, vuln_running, restart_needed,
            cpu_vulns, accounts, root_groups, apparmor];
        let mut out = Vec::new();
        for f in list {
            if let Ok(v) = std::panic::catch_unwind(f) {
                out.extend(v);
            }
        }
        out
    }

    // ------------------------------------------------------------ общие помощники

    fn file_caps(p: &Path) -> Option<u64> {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
        let mut buf = [0u8; 32];
        // SAFETY: c — строка с нулём в конце, buf — наш буфер нужной длины
        let n = unsafe { libc::lgetxattr(c.as_ptr(), c"security.capability".as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            return None;
        }
        parse_file_caps(&buf[..n as usize]).filter(|m| *m != 0)
    }

    /// Обычный пользователь может изменить файл или подменить его (через каталог).
    fn user_writable(p: &Path) -> Option<String> {
        // по настоящему пути: у ссылок права всегда 777, а перенаправить ссылку можно только через каталог
        let real = std::fs::canonicalize(p).ok()?;
        let p = real.as_path();
        let w = |p: &Path| {
            std::fs::metadata(p).ok().is_some_and(|m| {
                m.uid() != 0 || m.mode() & 0o002 != 0 && m.mode() & 0o1000 == 0 || m.mode() & 0o020 != 0 && m.gid() != 0
            })
        };
        if w(p) {
            return Some(p.display().to_string());
        }
        let mut d = p.parent();
        while let Some(x) = d {
            if x.as_os_str().is_empty() {
                break;
            }
            if w(x) {
                return Some(tr!("{} (каталог)", x.display()));
            }
            d = x.parent();
        }
        None
    }

    fn cmd(prog: &str, args: &[&str], secs: u64) -> (i32, String) {
        let mut c = std::process::Command::new(prog);
        c.args(args).env("LC_ALL", "C");
        let (rc, out, _) = run_cmd(&mut c, Duration::from_secs(secs));
        (rc, out)
    }

    /// Пакеты с ожидающими исправлениями безопасности (кеш на 6 часов).
    fn sec_updates(refresh: bool) -> HashSet<String> {
        static C: OnceLock<Mutex<(f64, HashSet<String>)>> = OnceLock::new();
        let c = C.get_or_init(|| Mutex::new((0.0, HashSet::new())));
        let now = crate::store::now();
        let stale = now - c.lock().unwrap_or_else(|p| p.into_inner()).0 > 6.0 * 3600.0;
        if refresh || stale {
            if !refresh {
                // из карточки программы: не задерживать ответ, обновить в фоне
                std::thread::Builder::new().name("apt-sec".into()).spawn(|| { sec_updates(true); }).ok();
                c.lock().unwrap_or_else(|p| p.into_inner()).0 = now; // не запускать повторно
            } else {
                let (rc, out) = cmd("apt", &["list", "--upgradable"], 60);
                if rc == 0 {
                    *c.lock().unwrap_or_else(|p| p.into_inner()) = (now, security_pkgs(&out).into_iter().collect());
                }
            }
        }
        c.lock().unwrap_or_else(|p| p.into_inner()).1.clone()
    }

    fn deb(real: &str) -> Option<String> {
        package_of(real).and_then(|p| p.strip_prefix("deb: ").map(String::from))
    }

    struct Proc {
        pid: u32,
        exe: String,
        name: String,
        euid: u32,
        cap_eff: u64,
    }

    fn procs() -> Vec<Proc> {
        let mut out = Vec::new();
        for e in ls("/proc") {
            let Some(pid) = e.file_name().and_then(|s| s.to_str()).and_then(|s| s.parse::<u32>().ok()) else { continue };
            let Ok(exe) = std::fs::read_link(e.join("exe")) else { continue };
            let st = read(e.join("status")).unwrap_or_default();
            let field = |k: &str| st.lines().find_map(|l| l.strip_prefix(k)).map(str::trim).unwrap_or("").to_string();
            let euid = field("Uid:").split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(u32::MAX);
            let cap_eff = u64::from_str_radix(&field("CapEff:"), 16).unwrap_or(0);
            out.push(Proc { pid, exe: exe.to_string_lossy().into_owned(), name: field("Name:"), euid, cap_eff });
        }
        out
    }

    /// Слушающие сокеты: inode → (адрес открыт в сеть, "tcp/22").
    fn listen_inodes() -> HashMap<u32, (bool, String)> {
        use crate::sys::sockdiag;
        let Ok(nl) = crate::sys::netlink::Netlink::open(4, 0) else { return HashMap::new() };
        let Ok(socks) = sockdiag::snapshot(&nl) else { return HashMap::new() };
        socks
            .into_iter()
            .filter(|s| s.inode != 0 && s.sport != 0 && (s.proto == "tcp" && s.state == 10 || s.proto == "udp" && s.state == 7))
            .map(|s| (s.inode, (!s.src.is_loopback(), format!("{}/{}", s.proto, s.sport))))
            .collect()
    }

    fn sockets_of(pid: u32, listen: &HashMap<u32, (bool, String)>) -> Vec<(bool, String)> {
        let mut v: Vec<(bool, String)> = ls(format!("/proc/{pid}/fd"))
            .into_iter()
            .filter_map(|fd| std::fs::read_link(fd).ok())
            .filter_map(|l| l.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.parse::<u32>().ok())
            .filter_map(|i| listen.get(&i).cloned())
            .collect();
        v.sort();
        v.dedup();
        v
    }

    fn deleted_libs(pid: u32) -> Vec<String> {
        let maps = read(format!("/proc/{pid}/maps")).unwrap_or_default();
        let mut v: BTreeSet<String> = BTreeSet::new();
        for l in maps.lines().filter(|l| l.ends_with(" (deleted)") && l.contains(".so")) {
            if let Some(p) = l.split_whitespace().nth(5) {
                // memfd и временные файлы не считаем: это не обновлённые библиотеки
                if p.starts_with("/usr/") || p.starts_with("/lib") {
                    v.insert(super::super::fname(Path::new(p)));
                }
            }
        }
        v.into_iter().collect()
    }

    // ------------------------------------------------------------ проверки

    /// Обход каталогов (без перехода по ссылкам и в другие ФС) — setuid/setgid и capabilities.
    fn walk(root: &Path, depth: usize, budget: &mut usize, f: &mut dyn FnMut(&Path, &std::fs::Metadata)) {
        let Ok(rd) = std::fs::read_dir(root) else { return };
        let dev = std::fs::symlink_metadata(root).map(|m| m.dev()).unwrap_or(0);
        for e in rd.flatten() {
            if *budget == 0 {
                return;
            }
            *budget -= 1;
            let p = e.path();
            let Ok(m) = std::fs::symlink_metadata(&p) else { continue };
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_dir() {
                let n = super::super::fname(&p);
                if depth > 0 && m.dev() == dev && !["node_modules", ".cache", ".git", "proc", ".local/share/Trash"].contains(&n.as_str()) {
                    walk(&p, depth - 1, budget, f);
                }
            } else if m.is_file() {
                f(&p, &m);
            }
        }
    }

    fn special_files() -> Vec<Value> {
        let mut suid_pkg = 0usize;
        let mut suid_bad: Vec<String> = Vec::new();
        let mut caps_bad: Vec<String> = Vec::new();
        let mut caps_pkg: Vec<String> = Vec::new();
        let mut budget = 400_000usize;
        let mut roots: Vec<(PathBuf, usize)> = ["/usr/bin", "/usr/sbin", "/usr/local", "/usr/lib", "/usr/libexec", "/opt",
            "/tmp", "/var/tmp", "/dev/shm", "/var/www", "/srv"]
            .iter()
            .map(|p| (PathBuf::from(p), 6))
            .collect();
        roots.extend(human_users().into_iter().map(|u| (u.home, 5)));
        for (root, depth) in roots {
            walk(&root, depth, &mut budget, &mut |p, m| {
                let mode = m.mode();
                let s = p.to_string_lossy().into_owned();
                if mode & 0o6000 != 0 && mode & 0o111 != 0 {
                    let kind = if mode & 0o4000 != 0 { "setuid" } else { "setgid" };
                    if deb(&s).is_some() {
                        suid_pkg += 1;
                    } else {
                        let owner = if m.uid() == 0 { "root" } else { tl("не root") };
                        suid_bad.push(tr!("{} ({}, владелец {})", s, kind, owner));
                    }
                }
                if let Some(mask) = file_caps(p) {
                    let names = cap_names(mask);
                    let (lvl, _) = caps_verdict(&names);
                    let line = format!("{s} ({})", names.join(","));
                    if deb(&s).is_none() {
                        caps_bad.push(line);
                    } else if lvl != "info" {
                        caps_pkg.push(line);
                    }
                }
            });
        }
        let mut out = Vec::new();
        if suid_bad.is_empty() {
            out.push(r("suid", tl(G), tl("Программы с правами root при запуске (setuid)"), "ok",
                tr!("все {} — из пакетов системы, они обновляются вместе с ней", suid_pkg), None,
                Some(tl("setuid-программа работает с правами владельца у любого, кто её запустил: уязвимость в ней — путь к root."))));
        } else {
            suid_bad.truncate(15);
            out.push(r("suid", tl(G), tl("Программы с правами root при запуске (setuid)"), "bad",
                tr!("не из пакетов: {}. Из пакетов: {}", suid_bad.join("; "), suid_pkg),
                Some(tl("если не ставили сами — снимите бит: sudo chmod u-s,g-s ФАЙЛ (и разберитесь, откуда он)").into()),
                Some(tl("Чужой setuid-файл — классический бэкдор: любой процесс под вашим пользователем получает root."))));
        }
        if !caps_bad.is_empty() {
            caps_bad.truncate(15);
            out.push(r("fcaps", tl(G), tl("Особые права у файлов (capabilities)"), "bad",
                tr!("не из пакетов: {}", caps_bad.join("; ")),
                Some(tl("снять: sudo setcap -r ФАЙЛ").into()),
                Some(tl("cap_setuid, cap_dac_override, cap_sys_admin и подобные дают то же, что root, без setuid-бита — их часто не замечают."))));
        } else {
            out.push(r("fcaps", tl(G), tl("Особые права у файлов (capabilities)"), if caps_pkg.is_empty() { "ok" } else { "info" },
                if caps_pkg.is_empty() { tl("нет файлов с опасными правами").into() } else { tr!("только из пакетов: {}", caps_pkg.join("; ")) },
                None, None));
        }
        out
    }

    /// Что запускается от root (службы, cron, PATH root) и может быть изменено обычным пользователем.
    fn root_writable() -> Vec<Value> {
        let mut targets: BTreeMap<String, String> = BTreeMap::new(); // файл → откуда
        let exec_re = regex::Regex::new(r"(?m)^\s*Exec(?:Start|StartPre|StartPost|Reload|Stop)=[-@:+!]*(/\S+)").unwrap();
        let mut units: Vec<PathBuf> = Vec::new();
        for d in ["/etc/systemd/system", "/run/systemd/system"] {
            for p in ls(d) {
                if p.is_dir() {
                    units.extend(ls(&p));
                } else {
                    units.push(p);
                }
            }
        }
        for u in units.into_iter().filter(|u| u.extension().is_some_and(|x| x == "service" || x == "timer")) {
            let real = std::fs::canonicalize(&u).unwrap_or(u.clone());
            let text = read(&real).unwrap_or_default();
            if text.lines().any(|l| {
                let l = l.trim();
                l.starts_with("User=") && l != "User=root" && l != "User=0"
            }) {
                continue; // служба не от root
            }
            for c in exec_re.captures_iter(&text) {
                targets.insert(c[1].to_string(), tr!("служба {}", super::super::fname(&real)));
            }
            if real.starts_with("/etc/") || real.starts_with("/run/") {
                targets.insert(real.display().to_string(), tl("файл службы").into());
            }
        }
        let mut crontabs = vec![PathBuf::from("/etc/crontab")];
        crontabs.extend(ls("/etc/cron.d"));
        for c in &crontabs {
            targets.insert(c.display().to_string(), tl("расписание cron").into());
            for l in read(c).unwrap_or_default().lines() {
                let f: Vec<&str> = l.split_whitespace().collect();
                if f.len() > 6 && !l.trim_start().starts_with('#') && f[5] == "root" && f[6].starts_with('/') {
                    targets.insert(f[6].to_string(), format!("cron ({})", super::super::fname(c)));
                }
            }
        }
        for d in ["/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"] {
            for p in ls(d) {
                targets.insert(p.display().to_string(), format!("cron ({})", super::super::fname(Path::new(d))));
            }
        }
        for d in ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"] {
            targets.insert(d.to_string(), tl("PATH у root").into());
        }
        let mut bad: BTreeSet<String> = BTreeSet::new();
        for (t, from) in &targets {
            if !Path::new(t).exists() {
                continue;
            }
            if let Some(w) = user_writable(Path::new(t)) {
                bad.insert(format!("{w} — {from}"));
            }
        }
        if bad.is_empty() {
            return vec![r("rootwrite", tl(G), tl("Что запускает root, менять может только root"), "ok",
                tr!("проверено {} файлов служб, cron и каталогов PATH", targets.len()), None, None)];
        }
        let bad: Vec<String> = bad.into_iter().take(12).collect();
        vec![r("rootwrite", tl(G), tl("Root запускает файлы, которые может изменить обычный пользователь"), "bad", bad.join("; "),
            Some(tl("sudo chown root:root ФАЙЛ && sudo chmod go-w ФАЙЛ (и каталог)").into()),
            Some(tl("Любая программа под вашим пользователем допишет туда команду и получит root при следующем запуске службы или cron.")))]
    }

    /// Процессы root со слушающими портами, открытыми в сеть.
    fn root_net() -> Vec<Value> {
        let listen = listen_inodes();
        if listen.is_empty() {
            return vec![];
        }
        let mut found: BTreeMap<String, (BTreeSet<String>, bool)> = BTreeMap::new();
        for p in procs().into_iter().filter(|p| p.euid == 0) {
            let s = sockets_of(p.pid, &listen);
            let exposed: Vec<String> = s.into_iter().filter(|x| x.0).map(|x| x.1).collect();
            if !exposed.is_empty() {
                let e = found.entry(p.exe.clone()).or_insert_with(|| (BTreeSet::new(), deb(&p.exe).is_some() || p.exe.starts_with("/snap/")));
                e.0.extend(exposed);
            }
        }
        if found.is_empty() {
            return vec![r("rootnet", tl(G), tl("Службы root, открытые в сеть"), "ok", tl("служб с правами root, доступных из сети, нет"), None, None)];
        }
        let any_foreign = found.values().any(|v| !v.1);
        let list: Vec<String> = found.iter().take(12).map(|(exe, (ports, pkg))| {
            format!("{} {}{}", super::super::fname(Path::new(exe)), ports.iter().cloned().collect::<Vec<_>>().join(","), if *pkg { "" } else { tl(" (не из пакета)") })
        }).collect();
        vec![r("rootnet", tl(G), tl("Службы root, открытые в сеть"), if any_foreign { "bad" } else { "warn" }, list.join("; "),
            Some(tl("ненужные — выключить (sudo systemctl disable --now ИМЯ), нужные — привязать к 127.0.0.1 или закрыть файрволом").into()),
            Some(tl("Уязвимость в такой службе даёт атакующему из сети сразу права root, без вашего участия.")))]
    }

    /// Запущенные программы, для пакетов которых есть исправления безопасности.
    fn vuln_running() -> Vec<Value> {
        let sec = sec_updates(true);
        if sec.is_empty() {
            return vec![];
        }
        let listen = listen_inodes();
        let mut hit: BTreeMap<String, (String, bool, bool)> = BTreeMap::new(); // имя → (пакет, root, в сети)
        for p in procs() {
            let Some(pkg) = deb(&p.exe) else { continue };
            if !sec.contains(&pkg) {
                continue;
            }
            let net = sockets_of(p.pid, &listen).iter().any(|x| x.0);
            let e = hit.entry(p.name.clone()).or_insert((pkg, false, false));
            e.1 |= p.euid == 0;
            e.2 |= net;
        }
        if hit.is_empty() {
            return vec![r("vulnrun", tl(G), tl("Запущенные программы с известными уязвимостями"), "info",
                tr!("исправления безопасности ждут {} пакетов, но среди запущенных программ их нет", sec.len()),
                Some("sudo apt update && sudo apt full-upgrade".into()), None)];
        }
        let serious = hit.values().any(|v| v.2 || v.1);
        let list: Vec<String> = hit.iter().take(15).map(|(n, (pkg, root, net))| {
            let mut t = vec![];
            if *root { t.push("root"); }
            if *net { t.push(tl("открыта в сеть")); }
            format!("{n} [{pkg}]{}", if t.is_empty() { String::new() } else { format!(" — {}", t.join(", ")) })
        }).collect();
        vec![r("vulnrun", tl(G), tl("Запущенные программы с известными уязвимостями"), if serious { "bad" } else { "warn" }, list.join("; "),
            Some(tl("sudo apt update && sudo apt full-upgrade, затем перезапустить эти программы").into()),
            Some(tl("Для них уже вышли исправления безопасности, а значит, описание уязвимостей публично.")))]
    }

    /// После обновления в памяти остался старый (уязвимый) код: библиотеки удалены с диска, но загружены.
    fn restart_needed() -> Vec<Value> {
        let mut names: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for p in procs() {
            let libs = deleted_libs(p.pid);
            if !libs.is_empty() {
                names.entry(p.name).or_default().extend(libs);
            }
        }
        let mut out = Vec::new();
        // ядро: загружено старее установленного
        let running = read("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
        let newest = ls("/boot").into_iter().filter_map(|p| super::super::fname(&p).strip_prefix("vmlinuz-").map(String::from)).max_by(|a, b| ver_cmp(a, b));
        if let Some(n) = newest.filter(|n| !running.is_empty() && ver_cmp(n, &running) == std::cmp::Ordering::Greater) {
            out.push(r("kernel_old", tl(G), tl("Работает старое ядро"), "warn",
                tr!("загружено {}, установлено {} — исправления ядра не действуют до перезагрузки", running, n),
                Some(tl("перезагрузите компьютер").into()), None));
        }
        if names.is_empty() {
            out.push(r("restart", tl(G), tl("Старый код в памяти после обновлений"), "ok", tl("все программы используют текущие библиотеки"), None, None));
        } else {
            let list: Vec<String> = names.iter().take(15).map(|(n, l)| format!("{n} ({})", l.iter().take(3).cloned().collect::<Vec<_>>().join(", "))).collect();
            out.push(r("restart", tl(G), tl("Старый код в памяти после обновлений"), "warn",
                tr!("{} программ работают со старыми библиотеками: {}", names.len(), list.join("; ")),
                Some(if names.len() > 15 { tl("проще всего — перезагрузить компьютер").into() } else { tl("перезапустите их (для программ рабочего стола — выйдите из сеанса и войдите снова)").into() }),
                Some(tl("Обновление заменило файл на диске, но в памяти осталась старая версия с уязвимостью."))));
        }
        out
    }

    fn ver_cmp(a: &str, b: &str) -> std::cmp::Ordering {
        let k = |s: &str| s.split(|c: char| !c.is_ascii_digit()).filter(|x| !x.is_empty()).map(|x| x.parse::<u64>().unwrap_or(0)).collect::<Vec<_>>();
        k(a).cmp(&k(b))
    }

    fn cpu_vulns() -> Vec<Value> {
        let mut bad = Vec::new();
        for p in ls("/sys/devices/system/cpu/vulnerabilities") {
            let t = read(&p).unwrap_or_default();
            if t.trim_start().starts_with("Vulnerable") {
                bad.push(format!("{}: {}", super::super::fname(&p), t.trim()));
            }
        }
        if bad.is_empty() {
            return vec![r("cpuvuln", tl(G), tl("Уязвимости процессора"), "ok", tl("все известные закрыты ядром или микрокодом"), None, None)];
        }
        vec![r("cpuvuln", tl(G), tl("Уязвимости процессора"), "warn", bad.join("; "),
            Some(tl("sudo apt install intel-microcode (или amd64-microcode) и обновите BIOS; проверьте, что в загрузке нет mitigations=off").into()),
            Some(tl("Через них вредоносная программа или страница может читать чужую память.")))]
    }

    fn accounts() -> Vec<Value> {
        let mut out = Vec::new();
        let uid0: Vec<String> = read("/etc/passwd").unwrap_or_default().lines()
            .filter_map(|l| { let f: Vec<&str> = l.split(':').collect(); (f.len() > 3 && f[2] == "0" && f[0] != "root").then(|| f[0].to_string()) })
            .collect();
        if !uid0.is_empty() {
            out.push(r("uid0", tl(G), tl("Лишние учётные записи с правами root"), "bad", tr!("uid 0 у: {}", uid0.join(", ")),
                Some(tl("sudo vipw — удалите или смените uid").into()), Some(tl("Типичный след взлома: второй root под незаметным именем."))));
        }
        match read("/etc/shadow") {
            Some(sh) => {
                let empty: Vec<String> = sh.lines()
                    .filter_map(|l| { let f: Vec<&str> = l.split(':').collect(); (f.len() > 1 && f[1].is_empty()).then(|| f[0].to_string()) })
                    .collect();
                if !empty.is_empty() {
                    out.push(r("emptypw", tl(G), tl("Учётные записи без пароля"), "bad", empty.join(", "),
                        Some(tl("sudo passwd -l ИМЯ (заблокировать) или задать пароль").into()), None));
                }
            }
            None => out.push(r("emptypw", tl(G), tl("Учётные записи без пароля"), "info", tl("/etc/shadow не читается (нужен root)"), None, None)),
        }
        let mut perms = Vec::new();
        for (f, max, own0) in [("/etc/passwd", 0o644, true), ("/etc/shadow", 0o640, true), ("/etc/gshadow", 0o640, true),
            ("/etc/sudoers", 0o440, true), ("/etc/group", 0o644, true)] {
            if let Ok(m) = std::fs::metadata(f) {
                let mode = m.mode() & 0o777;
                if mode & !max != 0 || own0 && m.uid() != 0 {
                    perms.push(tr!("{} ({}, владелец uid {})", f, format!("{:o}", mode), m.uid()));
                }
            }
        }
        for d in ls("/etc/sudoers.d") {
            if let Ok(m) = std::fs::metadata(&d) {
                if m.uid() != 0 || m.mode() & 0o022 != 0 {
                    perms.push(format!("{} ({:o})", d.display(), m.mode() & 0o777));
                }
            }
        }
        out.push(if perms.is_empty() {
            r("sysperm", tl(G), tl("Права на файлы паролей и sudo"), "ok", tl("passwd, shadow, sudoers — правильные"), None, None)
        } else {
            r("sysperm", tl(G), tl("Права на файлы паролей и sudo"), "bad", perms.join("; "),
                Some(tl("sudo chown root: ФАЙЛ; shadow — chmod 640, sudoers — chmod 440, passwd/group — chmod 644").into()), None)
        });
        out
    }

    /// Члены групп, которые равны root.
    fn root_groups() -> Vec<Value> {
        let groups = read("/etc/group").unwrap_or_default();
        let humans: HashSet<String> = human_users().into_iter().map(|u| u.name).collect();
        let mut hits = Vec::new();
        for (g, why) in [("lxd", tl("контейнер с диском хоста = root")), ("incus-admin", tl("контейнер с диском хоста = root")),
            ("disk", tl("прямое чтение и запись диска")), ("libvirt", tl("виртуалка с диском хоста")), ("shadow", tl("чтение хешей паролей"))] {
            let members: Vec<String> = groups.lines().find_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                (f.len() >= 4 && f[0] == g).then(|| f[3].split(',').filter(|s| humans.contains(*s)).map(String::from).collect())
            }).unwrap_or_default();
            if !members.is_empty() {
                hits.push(format!("{g}: {} ({why})", members.join(",")));
            }
        }
        if hits.is_empty() {
            return vec![];
        }
        vec![r("rootgroups", tl(G), tl("Группы, дающие права root без пароля"), "warn", hits.join("; "),
            Some(tl("если не нужно: sudo gpasswd -d ИМЯ ГРУППА").into()),
            Some(tl("Любая программа под этим пользователем получает root без пароля sudo.")))]
    }

    fn apparmor() -> Vec<Value> {
        let on = read("/sys/module/apparmor/parameters/enabled").is_some_and(|s| s.trim() == "Y");
        if on {
            let n = read("/sys/kernel/security/apparmor/profiles").map(|s| s.lines().filter(|l| l.contains("(enforce)")).count());
            return vec![r("apparmor", tl(G), tl("AppArmor (ограничение программ)"), "ok",
                match n { Some(n) => tr!("включён, профилей в режиме защиты: {}", n), None => tl("включён").into() }, None, None)];
        }
        vec![r("apparmor", tl(G), tl("AppArmor (ограничение программ)"), "warn", tl("выключен — программы ничем не ограничены, кроме прав пользователя"),
            Some("sudo systemctl enable --now apparmor".into()), None)]
    }

    // ------------------------------------------------------------ карточка программы

    /// Риски одной программы: что получит атакующий через уязвимость в ней.
    pub fn program_risks(exe: &str) -> Vec<Value> {
        let mut out = Vec::new();
        if !exe.starts_with('/') {
            return out;
        }
        let path = Path::new(exe);
        let real = std::fs::canonicalize(path).unwrap_or(path.to_path_buf());
        let rs = real.to_string_lossy().into_owned();
        let pkg = package_of(&rs);
        let meta = std::fs::metadata(&real).ok();
        if meta.is_none() {
            out.push(risk("info", tl("файла сейчас нет на диске — права проверить нельзя"), None));
        }
        if let Some(m) = &meta {
            if m.mode() & 0o4000 != 0 {
                let owner = if m.uid() == 0 { "root".to_string() } else { format!("uid {}", m.uid()) };
                out.push(risk(if pkg.is_some() { "warn" } else { "bad" },
                    tr!("setuid {}: у любого, кто её запустил, работает с правами {}{}", owner, owner, if pkg.is_some() { "" } else { tl(". Не из пакета — похоже на бэкдор") }),
                    pkg.is_none().then(|| format!("sudo chmod u-s {rs}"))));
            } else if m.mode() & 0o2000 != 0 {
                out.push(risk("info", tl("setgid: работает с правами группы владельца файла"), None));
            }
        }
        if let Some(mask) = file_caps(&real) {
            let names = cap_names(mask);
            let (lvl, t) = caps_verdict(&names);
            out.push(risk(if pkg.is_none() && lvl != "info" { "bad" } else { lvl }, tr!("у файла особые права — {}", t),
                pkg.is_none().then(|| format!("sudo setcap -r {rs}"))));
        }
        let all = procs();
        let mine: Vec<&Proc> = all.iter().filter(|p| p.exe == exe || p.exe == rs).collect();
        let listen = if mine.is_empty() { HashMap::new() } else { listen_inodes() };
        let as_root = mine.iter().any(|p| p.euid == 0);
        let mut ports_net: BTreeSet<String> = BTreeSet::new();
        let mut ports_local: BTreeSet<String> = BTreeSet::new();
        let mut caps_user: u64 = 0;
        let mut old_libs: BTreeSet<String> = BTreeSet::new();
        for p in &mine {
            for (net, port) in sockets_of(p.pid, &listen) {
                if net { ports_net.insert(port); } else { ports_local.insert(port); }
            }
            if p.euid != 0 {
                caps_user |= p.cap_eff;
            }
            old_libs.extend(deleted_libs(p.pid));
        }
        if !mine.is_empty() {
            out.push(risk(if as_root { "warn" } else { "ok" },
                tr!("сейчас запущена (процессов: {}){}", mine.len(), if as_root { tl(", от root: уязвимость в ней = полный контроль над компьютером") } else { tl(", от обычного пользователя") }),
                None));
        }
        if !ports_net.is_empty() {
            let ports = ports_net.iter().cloned().collect::<Vec<_>>().join(", ");
            out.push(risk(if as_root { "bad" } else { "warn" },
                tr!("принимает подключения из сети ({}): атаковать её можно удалённо{}", ports, if as_root { tl(", и сразу с правами root") } else { "" }),
                Some(tl("если доступ из сети не нужен — привяжите к 127.0.0.1 или закройте порт файрволом (sudo ufw deny ПОРТ)").into())));
        } else if !ports_local.is_empty() {
            out.push(risk("info", tr!("слушает порты только для этого компьютера: {}", ports_local.iter().cloned().collect::<Vec<_>>().join(", ")), None));
        }
        if caps_user != 0 {
            let names = cap_names(caps_user);
            let (lvl, t) = caps_verdict(&names);
            out.push(risk(lvl, tr!("процесс получил особые права — {}", t), None));
        }
        if as_root || meta.as_ref().is_some_and(|m| m.mode() & 0o6000 != 0) {
            if let Some(w) = user_writable(&real) {
                out.push(risk("bad", tr!("работает с правами root, но {} может изменить обычный пользователь — подмена даст root", w),
                    Some(format!("sudo chown root:root {rs} && sudo chmod go-w {rs}"))));
            }
        }
        match &pkg {
            Some(p) if p.starts_with("deb: ") => {
                let name = &p[5..];
                if sec_updates(false).contains(name) {
                    out.push(risk(if as_root || !ports_net.is_empty() { "bad" } else { "warn" },
                        tr!("для пакета {} вышло исправление безопасности — установлена уязвимая версия", name),
                        Some(format!("sudo apt update && sudo apt install --only-upgrade {name}"))));
                } else {
                    out.push(risk("ok", tr!("из пакета {}: обновляется вместе с системой", name), None));
                }
            }
            Some(p) => out.push(risk("ok", tr!("{}: обновляется и ограничивается песочницей", p), None)),
            None if meta.is_none() => {}
            None => {
                let user_place = ["/home/", "/tmp/", "/var/tmp/", "/dev/shm/"].iter().any(|d| rs.starts_with(d));
                out.push(risk(if user_place { "warn" } else { "info" },
                    tr!("не из пакета: обновления безопасности сами не придут{}", if user_place { tl("; файл в пользовательской папке — его может подменить любая программа") } else { "" }),
                    None));
            }
        }
        if !old_libs.is_empty() {
            out.push(risk("warn", tr!("после обновления в памяти остались старые библиотеки ({}) — перезапустите программу", old_libs.iter().take(4).cloned().collect::<Vec<_>>().join(", ")), None));
        }
        if mine.iter().any(|p| p.exe.ends_with(" (deleted)")) {
            out.push(risk("warn", tl("запущенный файл удалён с диска (обновлён или спрятан)"), None));
        }
        out
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn caps() {
            // v2: magic 0x02000001, permitted lo = setuid(7)|net_bind_service(10)
            let mut raw = vec![];
            raw.extend_from_slice(&0x0200_0001u32.to_le_bytes());
            raw.extend_from_slice(&((1u32 << 7) | (1 << 10)).to_le_bytes());
            raw.extend_from_slice(&0u32.to_le_bytes());
            raw.extend_from_slice(&0u32.to_le_bytes());
            raw.extend_from_slice(&0u32.to_le_bytes());
            let m = parse_file_caps(&raw).unwrap();
            assert_eq!(cap_names(m), vec!["setuid", "net_bind_service"]);
            assert_eq!(caps_verdict(&cap_names(m)).0, "bad");
            assert_eq!(caps_verdict(&["net_raw"]).0, "warn");
            assert_eq!(caps_verdict(&["net_bind_service"]).0, "info");
        }

        #[test]
        fn apt() {
            let out = "Listing...\nopenssl/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]\n\
                vim/noble-updates 2:9.1 amd64 [upgradable from: 2:9.0]\n";
            assert_eq!(security_pkgs(out), vec!["openssl"]);
        }

        #[test]
        fn versions() {
            assert_eq!(ver_cmp("6.8.0-51-generic", "6.8.0-49-generic"), std::cmp::Ordering::Greater);
            assert_eq!(ver_cmp("6.11.0-9-generic", "6.8.0-60-generic"), std::cmp::Ordering::Greater);
        }

        #[test]
        fn risks_of_shell() {
            // /bin/sh есть всегда; проверка не падает и даёт хотя бы строку о пакете
            let v = program_risks("/bin/sh");
            assert!(!v.is_empty());
        }
    }
}
