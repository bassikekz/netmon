//! Windows: только встроенное в систему. Соединения — таблицы TCP/UDP с владельцем
//! (iphlpapi), запуски — снимки процессов (ToolHelp), служба — Планировщик заданий.
//! Следующий шаг — ETW (точные события запуска и DNS без опроса).
use crate::l10n::tl;

pub mod service;

use super::*;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, GetExtendedUdpTable};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};

pub const OS: &str = "windows";
const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const TCP_TABLE_OWNER_PID_ALL: i32 = 5;
const UDP_TABLE_OWNER_PID: i32 = 1;
const TCP_LISTEN: u32 = 2;
const TCP_SYN_SENT: u32 = 3;
const TCP_ESTAB: u32 = 5;

pub fn is_root() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

pub fn my_pid() -> u32 {
    std::process::id()
}

// ---------------------------------------------------------------- процессы

#[derive(Clone)]
struct Proc {
    ppid: u32,
    name: String,
}

fn procs() -> &'static Mutex<HashMap<u32, Proc>> {
    static P: OnceLock<Mutex<HashMap<u32, Proc>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(HashMap::new()))
}

fn wide_to_string(w: &[u16]) -> String {
    let n = w.iter().position(|c| *c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..n])
}

fn snapshot() -> HashMap<u32, Proc> {
    let mut out = HashMap::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap as isize == -1 {
            return out;
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut e) != 0 {
            loop {
                out.insert(e.th32ProcessID, Proc { ppid: e.th32ParentProcessID, name: wide_to_string(&e.szExeFile) });
                if Process32NextW(snap, &mut e) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

fn image_path(pid: u32) -> Option<String> {
    unsafe {
        let h: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut n = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n);
        CloseHandle(h);
        (ok != 0).then(|| String::from_utf16_lossy(&buf[..n as usize]))
    }
}

#[allow(dead_code)]
pub fn note_exec(_pid: u32, _filename: &str, _comm: &str, _ppid: u32, _uid: u32) {}

pub fn proc_info(pid: u32) -> ProcInfo {
    let p = procs().lock().unwrap().get(&pid).cloned();
    let real = image_path(pid);
    let comm = p.as_ref().map(|p| p.name.clone()).unwrap_or_else(|| "?".into());
    let ppid = p.as_ref().map(|p| p.ppid).unwrap_or(0);
    let parent = procs().lock().unwrap().get(&ppid).map(|p| p.name.clone()).unwrap_or_default();
    let exe = match &real {
        Some(r) => norm_exe(r),
        None => format!("<{comm}>"),
    };
    ProcInfo {
        pid,
        exe,
        cmdline: real.clone().unwrap_or_default(),
        real,
        deleted: false,
        comm,
        ppid,
        parent,
        uid: 0,
        user: "?".into(),
        tty: false,
        script: None,
        other_mnt: false,
        other_net: false,
    }
}

pub fn ancestors(mut pid: u32, limit: usize) -> Vec<Ancestor> {
    let map = procs().lock().unwrap().clone();
    let mut out = Vec::new();
    while pid > 4 && out.len() < limit {
        let Some(p) = map.get(&pid) else { break };
        out.push(Ancestor { pid, name: p.name.clone(), exe: image_path(pid).map(|r| norm_exe(&r)) });
        if p.ppid == pid {
            break;
        }
        pid = p.ppid;
    }
    out
}

#[allow(dead_code)]
pub fn user_name(_uid: u32) -> String {
    "?".into()
}

pub fn package_of(real: &str) -> Option<String> {
    let l = real.to_lowercase();
    if l.starts_with("c:\\windows\\") {
        return Some("Windows".into());
    }
    if l.starts_with("c:\\program files\\") || l.starts_with("c:\\program files (x86)\\") {
        return Some("Program Files".into());
    }
    None
}

pub fn package_verified(_real: &str) -> bool {
    false
}

pub fn is_tmp(p: &str) -> bool {
    let l = p.to_lowercase();
    l.contains("\\appdata\\local\\temp\\") || l.starts_with("c:\\windows\\temp\\") || l.contains("\\$recycle.bin\\")
}

pub fn kill(pid: u32, _exe: &str) -> Result<(), String> {
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h.is_null() {
            return Err(tr!("процесс {}: нет доступа", pid));
        }
        let ok = TerminateProcess(h, 1);
        CloseHandle(h);
        if ok == 0 { Err(std::io::Error::last_os_error().to_string()) } else { Ok(()) }
    }
}

pub fn eph_range() -> (u16, u16) {
    (49152, 65535)
}

pub fn exe_mtime_size(path: &str) -> Option<(u64, u64)> {
    let m = std::fs::metadata(path).ok()?;
    let t = m.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_nanos() as u64;
    Some((t, m.len()))
}

pub fn token_path() -> std::path::PathBuf {
    if let Some(p) = std::env::var_os("NETMON_TOKEN_FILE") {
        return p.into();
    }
    std::path::PathBuf::from(service::program_data()).join("token")
}

/// Токен читают только SYSTEM, администраторы и пользователь рабочего стола (icacls встроен в Windows).
pub fn secure_token_file(path: &std::path::Path, owner: Option<&str>) {
    let p = path.to_string_lossy().into_owned();
    let mut args = vec![p, "/inheritance:r".into(), "/grant:r".into(), "*S-1-5-18:F".into(), "/grant:r".into(),
        "*S-1-5-32-544:F".into()];
    if let Some(u) = owner {
        args.push("/grant:r".into());
        args.push(format!("{u}:R"));
    }
    let _ = std::process::Command::new("icacls").args(&args).output();
}

pub fn secure_dir(path: &std::path::Path) {
    secure_token_file(path, None);
}

/// Уведомления в Windows показывает окно netmon (через /api/tray); служба от SYSTEM на рабочий стол не пишет.
pub fn notify(_user: Option<&str>, _title: &str, _body: &str, _critical: bool) {}

// ---------------------------------------------------------------- источники

fn port(dw: u32) -> u16 {
    (((dw & 0xff) << 8) | ((dw >> 8) & 0xff)) as u16
}

fn table(tcp: bool, af: u32) -> Vec<u8> {
    let mut size = 0u32;
    let mut buf: Vec<u8> = Vec::new();
    for _ in 0..4 {
        let r = unsafe {
            if tcp {
                GetExtendedTcpTable(buf.as_mut_ptr() as *mut c_void, &mut size, 0, af, TCP_TABLE_OWNER_PID_ALL, 0)
            } else {
                GetExtendedUdpTable(buf.as_mut_ptr() as *mut c_void, &mut size, 0, af, UDP_TABLE_OWNER_PID, 0)
            }
        };
        if r == 0 {
            buf.truncate(size as usize);
            return buf;
        }
        buf = vec![0u8; size as usize + 4096];
        size = buf.len() as u32;
    }
    Vec::new()
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap())).unwrap_or(0)
}

fn v4(dw: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(dw.to_le_bytes()))
}

fn v6(b: &[u8]) -> IpAddr {
    let a: [u8; 16] = b.try_into().unwrap();
    let x = Ipv6Addr::from(a);
    x.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(x))
}

/// (proto, state, local, lport, remote, rport, pid)
type Row = (&'static str, u32, IpAddr, u16, IpAddr, u16, u32);

fn sockets() -> Vec<Row> {
    let mut out = Vec::new();
    let t4 = table(true, AF_INET);
    for i in 0..u32_at(&t4, 0) as usize {
        let o = 4 + i * 24;
        out.push(("tcp", u32_at(&t4, o), v4(u32_at(&t4, o + 4)), port(u32_at(&t4, o + 8)), v4(u32_at(&t4, o + 12)),
            port(u32_at(&t4, o + 16)), u32_at(&t4, o + 20)));
    }
    let t6 = table(true, AF_INET6);
    for i in 0..u32_at(&t6, 0) as usize {
        let o = 4 + i * 56;
        if t6.len() < o + 56 {
            break;
        }
        out.push(("tcp", u32_at(&t6, o + 48), v6(&t6[o..o + 16]), port(u32_at(&t6, o + 20)), v6(&t6[o + 24..o + 40]),
            port(u32_at(&t6, o + 44)), u32_at(&t6, o + 52)));
    }
    let any4 = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let u4 = table(false, AF_INET);
    for i in 0..u32_at(&u4, 0) as usize {
        let o = 4 + i * 12;
        out.push(("udp", 0, v4(u32_at(&u4, o)), port(u32_at(&u4, o + 4)), any4, 0, u32_at(&u4, o + 8)));
    }
    let u6 = table(false, AF_INET6);
    for i in 0..u32_at(&u6, 0) as usize {
        let o = 4 + i * 28;
        if u6.len() < o + 28 {
            break;
        }
        out.push(("udp", 0, v6(&u6[o..o + 16]), port(u32_at(&u6, o + 20)), any4, 0, u32_at(&u6, o + 24)));
    }
    out
}

pub fn start(tx: EventTx) -> Vec<SourceStatus> {
    *procs().lock().unwrap() = snapshot();
    let txp = tx.clone();
    std::thread::Builder::new().name("procs".into()).spawn(move || {
        let mut prev: HashSet<u32> = procs().lock().unwrap().keys().copied().collect();
        loop {
            std::thread::sleep(Duration::from_millis(300));
            let cur = snapshot();
            let fresh: Vec<(u32, Proc)> = cur.iter().filter(|(p, _)| !prev.contains(p)).map(|(p, x)| (*p, x.clone())).collect();
            prev = cur.keys().copied().collect();
            {
                let mut m = procs().lock().unwrap();
                for (p, x) in &fresh {
                    m.insert(*p, x.clone());
                }
                if m.len() > cur.len() + 5000 {
                    *m = cur.clone();
                }
            }
            for (pid, p) in fresh {
                let filename = image_path(pid).unwrap_or_else(|| p.name.clone());
                if txp.send(RawEvent::Exec { pid, ppid: p.ppid, uid: 0, filename, comm: p.name }).is_err() {
                    return;
                }
            }
        }
    }).ok();
    std::thread::Builder::new().name("conns".into()).spawn(move || {
        let mut prev: HashSet<Row> = HashSet::new();
        loop {
            let rows = sockets();
            let listen: HashSet<u16> = rows.iter().filter(|r| r.0 == "tcp" && r.1 == TCP_LISTEN).map(|r| r.3).collect();
            let cur: HashSet<Row> = rows.into_iter().filter(|r| r.1 == TCP_LISTEN || r.1 == TCP_ESTAB || r.1 == TCP_SYN_SENT || r.0 == "udp")
                .map(|mut r| {
                    if r.1 == TCP_SYN_SENT {
                        r.1 = TCP_ESTAB;
                    }
                    r
                })
                .collect();
            for r in cur.difference(&prev) {
                let (proto, state, local, lport, remote, rport, pid) = *r;
                let ev = if proto == "udp" || state == TCP_LISTEN {
                    RawEvent::Conn { kind: "listen", proto, pid, addr: local.to_string(), rport: 0, lport }
                } else if listen.contains(&lport) {
                    RawEvent::Conn { kind: "in", proto, pid, addr: remote.to_string(), rport, lport }
                } else {
                    RawEvent::Conn { kind: "out", proto, pid, addr: remote.to_string(), rport, lport }
                };
                if tx.send(ev).is_err() {
                    return;
                }
            }
            prev = cur;
            std::thread::sleep(Duration::from_millis(500));
        }
    }).ok();
    vec![
        SourceStatus { name: "exec", ok: true, error: None },
        SourceStatus { name: "conn", ok: true, error: None },
        SourceStatus { name: "dns", ok: false, error: Some(tl("DNS: в Windows-версии имена адресов пока не собираются").into()) },
    ]
}

/// Язык пользователя (для настройки «как в системе»): берётся язык системы.
pub fn user_lang(_user: Option<&str>) -> Option<String> {
    None
}

// ---------------------------------------------------------------- обход процессов (aiwatch)

/// Все процессы: имя, родитель, путь (аргументы командной строки чужих процессов не читаем).
pub fn proc_list() -> Vec<ProcBrief> {
    let snap = snapshot();
    *procs().lock().unwrap() = snap.clone();
    snap.into_iter()
        .map(|(pid, p)| {
            let real = image_path(pid);
            let args = vec![real.clone().unwrap_or_else(|| p.name.clone())];
            ProcBrief { pid, ppid: p.ppid, comm: p.name, real, args, uid: 0 }
        })
        .collect()
}

#[allow(dead_code)]
pub fn proc_brief(pid: u32) -> Option<ProcBrief> {
    let p = procs().lock().unwrap().get(&pid).cloned()?;
    let real = image_path(pid);
    let args = vec![real.clone().unwrap_or_else(|| p.name.clone())];
    Some(ProcBrief { pid, ppid: p.ppid, comm: p.name, real, args, uid: 0 })
}

/// Процессорное время, память (рабочий набор) и время запуска.
pub fn proc_usage(pid: u32) -> Option<ProcUsage> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows_sys::Win32::System::Threading::GetProcessTimes;
    let ft = |f: &FILETIME| ((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64;
    unsafe {
        let h: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let z = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut c, mut x, mut k, mut u) = (z, z, z, z);
        let ok = GetProcessTimes(h, &mut c, &mut x, &mut k, &mut u) != 0;
        let mut m: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        m.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let mok = K32GetProcessMemoryInfo(h, &mut m, m.cb) != 0;
        CloseHandle(h);
        if !ok {
            return None;
        }
        let created = ft(&c);
        Some(ProcUsage {
            cpu_s: (ft(&k) + ft(&u)) as f64 / 1e7,
            rss: if mok { m.WorkingSetSize as u64 } else { 0 },
            start: (created > 116_444_736_000_000_000).then(|| (created - 116_444_736_000_000_000) as f64 / 1e7),
        })
    }
}

/// Слушающие сокеты TCP с владельцем (таблица iphlpapi).
pub fn tcp_listen(_hint: &[u32]) -> Vec<Listener> {
    let mut seen = HashSet::new();
    sockets()
        .into_iter()
        .filter(|r| r.0 == "tcp" && r.1 == TCP_LISTEN)
        .filter(|r| seen.insert((r.2, r.3)))
        .map(|r| Listener { addr: r.2, port: r.3, pid: (r.6 != 0).then_some(r.6), uid: 0 })
        .collect()
}
