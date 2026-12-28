//! Запуски программ через proc connector: ядро само сообщает о каждом exec.
//! Нужен root (CAP_NET_ADMIN); ничего, кроме ядра, не требуется.

use super::netlink::{self, Netlink};
use super::{note_exec, read, EventTx, RawEvent};
use std::io;

const NETLINK_CONNECTOR: i32 = 11;
const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const PROC_CN_MCAST_LISTEN: u32 = 1;
const PROC_EVENT_EXEC: u32 = 0x2;
const CN_MSG: usize = 20;

pub fn start(tx: EventTx) -> io::Result<()> {
    let nl = Netlink::open(NETLINK_CONNECTOR, CN_IDX_PROC)?;
    let mut cn = Vec::with_capacity(CN_MSG + 4);
    cn.extend_from_slice(&CN_IDX_PROC.to_ne_bytes());
    cn.extend_from_slice(&CN_VAL_PROC.to_ne_bytes());
    cn.extend_from_slice(&0u32.to_ne_bytes()); // seq
    cn.extend_from_slice(&0u32.to_ne_bytes()); // ack
    cn.extend_from_slice(&4u16.to_ne_bytes()); // len
    cn.extend_from_slice(&0u16.to_ne_bytes()); // flags
    cn.extend_from_slice(&PROC_CN_MCAST_LISTEN.to_ne_bytes());
    nl.send(&netlink::message(NLMSG_DONE_TYPE, 0, 0, &cn))?;
    std::thread::Builder::new().name("proccon".into()).spawn(move || {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match nl.recv(&mut buf) {
                Ok(n) => n,
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => continue, // поток запусков, часть потеряна
                Err(e) => {
                    eprintln!("! proc connector: {e}");
                    return;
                }
            };
            for (_, body) in netlink::parse(&buf[..n]) {
                // cn_msg (20) + proc_event: what, cpu, timestamp(8), данные
                let ev = &body[CN_MSG.min(body.len())..];
                if netlink::u32_at(ev, 0) != PROC_EVENT_EXEC {
                    continue;
                }
                let pid = netlink::u32_at(ev, 16);
                let tgid = netlink::u32_at(ev, 20);
                if pid != tgid {
                    continue;
                }
                if let Some(e) = exec_event(pid) {
                    if tx.send(e).is_err() {
                        return;
                    }
                }
            }
        }
    })?;
    Ok(())
}

const NLMSG_DONE_TYPE: u16 = netlink::NLMSG_DONE;

/// Прочитать сведения о только что запущенном процессе, пока он жив.
fn exec_event(pid: u32) -> Option<RawEvent> {
    let filename = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().trim_end_matches(" (deleted)").to_string())
        .unwrap_or_default();
    let status = read(&format!("/proc/{pid}/status"));
    let field = |k: &str| -> u32 {
        status
            .lines()
            .find_map(|l| l.strip_prefix(k)?.trim_start_matches(':').split_whitespace().next()?.parse().ok())
            .unwrap_or(0)
    };
    let comm = read(&format!("/proc/{pid}/comm")).trim().to_string();
    if filename.is_empty() && comm.is_empty() {
        return None; // процесс уже завершился
    }
    // скрипт с #!: ядро запускает интерпретатор, а «запущенный файл» — первый аргумент
    let filename = script_path(pid).unwrap_or(filename);
    let (ppid, uid) = (field("PPid"), field("Uid"));
    note_exec(pid, &filename, &comm, ppid, uid);
    Some(RawEvent::Exec { pid, ppid, uid, filename, comm })
}

/// /proc/self/fd/N (fexecve) и скрипты: каким путём запустили на самом деле.
fn script_path(pid: u32) -> Option<String> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let args: Vec<String> = raw.split(|b| *b == 0).filter(|a| !a.is_empty())
        .map(|a| String::from_utf8_lossy(a).into_owned()).collect();
    let a0 = args.first()?;
    if a0.starts_with("/proc/self/fd/") || a0.starts_with("/dev/fd/") {
        return Some(a0.clone());
    }
    None
}
