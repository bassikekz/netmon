//! Linux: объём трафика и имена сайтов только средствами ядра.
//!
//! * TCP: sock_diag (netlink) с INET_DIAG_INFO — в tcp_info ядро ведёт счётчики
//!   bytes_acked / bytes_received для каждого сокета; опрос раз в секунду, разница — объём.
//!   С root ещё и рассылка SKNLGRP_INET*_TCP_DESTROY: последние байты закрытых сокетов.
//! * UDP (QUIC, звонки, игры): у сокетов UDP счётчиков нет — пакетный сокет AF_PACKET с
//!   фильтром cBPF (только UDP, только заголовки) считает длины пакетов по портам (нужен root).
//! * SNI: AF_PACKET + cBPF — только исходящие TLS ClientHello и QUIC v1 Initial.
//! * DNS-запросы с именем программы: AF_PACKET + cBPF на UDP :53; владелец — по порту
//!   источника через sock_diag и /proc/*/fd.
use crate::l10n::tl;

use super::parse;
use super::{Core, Sample, SockKey};
use crate::sys::netlink::{self, Netlink};
use crate::sys::SourceStatus;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;
const INET_DIAG_INFO: u16 = 2;
/// ESTABLISHED, SYN_SENT, FIN_WAIT1, FIN_WAIT2, CLOSE_WAIT, LAST_ACK, CLOSING и LISTEN (чтобы
/// отличать принятые соединения от исходящих); без TIME_WAIT и SYN_RECV — у них нет счётчиков.
const TCP_DATA_STATES: u32 = (1 << 1) | (1 << 2) | (1 << 4) | (1 << 5) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11);
/// Группы рассылки «сокет TCP уничтожен» (IPv4 = 1, IPv6 = 3) — битами.
const TCP_DESTROY_GROUPS: u32 = (1 << 0) | (1 << 2);
const PACKET_OUTGOING: u32 = 4;

// ---------------------------------------------------------------- sock_diag
fn ip_at(b: &[u8], fam: u8, o: usize) -> IpAddr {
    if fam == libc::AF_INET as u8 {
        IpAddr::V4(Ipv4Addr::new(b[o], b[o + 1], b[o + 2], b[o + 3]))
    } else {
        let a: [u8; 16] = b[o..o + 16].try_into().unwrap();
        let v6 = Ipv6Addr::from(a);
        v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6))
    }
}

/// inet_diag_msg (+ атрибуты) -> сокет со счётчиками (у UDP счётчики 0).
fn parse_diag(b: &[u8], proto: &'static str) -> Option<(Sample, IpAddr)> {
    if b.len() < 72 {
        return None;
    }
    let fam = b[0];
    let src = ip_at(b, fam, 8);
    let dst = ip_at(b, fam, 24);
    let cookie = netlink::u32_at(b, 44) as u64 | (netlink::u32_at(b, 48) as u64) << 32;
    let (mut tx, mut rx) = (0, 0);
    let mut off = 72;
    while off + 4 <= b.len() {
        let len = u16::from_ne_bytes([b[off], b[off + 1]]) as usize;
        let ty = u16::from_ne_bytes([b[off + 2], b[off + 3]]);
        if len < 4 || off + len > b.len() {
            break;
        }
        if ty == INET_DIAG_INFO && len >= 4 + 136 {
            let i = &b[off + 4..off + len];
            tx = u64::from_ne_bytes(i[120..128].try_into().unwrap()); // tcpi_bytes_acked
            rx = u64::from_ne_bytes(i[128..136].try_into().unwrap()); // tcpi_bytes_received
        }
        off += (len + 3) & !3;
    }
    let key = SockKey { proto, lport: u16::from_be_bytes([b[4], b[5]]), raddr: if dst.is_unspecified() { String::new() } else { dst.to_string() },
        rport: u16::from_be_bytes([b[6], b[7]]) };
    Some((Sample { key, inode: netlink::u32_at(b, 68), cookie, tx, rx, listen: b[1] == 10 }, src))
}

/// skip_lo — пропускать сокеты, связанные с loopback (127.0.0.1, ::1).
fn dump(nl: &Netlink, family: u8, proto: u8, states: u32, ext: u8, skip_lo: bool) -> io::Result<Vec<Sample>> {
    let mut req = vec![family, proto, ext, 0];
    req.extend_from_slice(&states.to_ne_bytes());
    req.extend_from_slice(&[0u8; 48]);
    nl.send(&netlink::message(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, 7, &req))?;
    let pname = if proto == libc::IPPROTO_TCP as u8 { "tcp" } else { "udp" };
    let euid = unsafe { libc::geteuid() };
    let mut out = Vec::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = nl.recv(&mut buf)?;
        for (ty, b) in netlink::parse(&buf[..n]) {
            if ty == netlink::NLMSG_DONE {
                return Ok(out);
            }
            if ty == netlink::NLMSG_ERROR {
                return Err(io::Error::other(tl("sock_diag: ошибка ядра")));
            }
            if let Some((mut s, src)) = parse_diag(b, pname) {
                // чужой сокет без root: /proc/PID/fd владельца всё равно не прочитать — не искать
                if euid != 0 && netlink::u32_at(b, 64) != euid {
                    s.inode = 0;
                }
                if !skip_lo || (!src.is_loopback() && !s.key.raddr.starts_with("127.") && s.key.raddr != "::1") {
                    out.push(s);
                }
            }
        }
    }
}

fn dump_both(nl: &Netlink, proto: u8, states: u32, ext: u8, skip_lo: bool) -> io::Result<Vec<Sample>> {
    let mut v = dump(nl, libc::AF_INET as u8, proto, states, ext, skip_lo)?;
    v.extend(dump(nl, libc::AF_INET6 as u8, proto, states, ext, skip_lo)?);
    Ok(v)
}

/// inode сокета -> pid. Сначала процессы-подсказки, затем полный проход по /proc/*/fd.
fn inode_owners(want: &HashSet<u32>, hint: &[u32]) -> HashMap<u32, u32> {
    let mut out = HashMap::new();
    let scan = |pid: u32, out: &mut HashMap<u32, u32>| {
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { return };
        for fd in fds.flatten() {
            let Ok(l) = std::fs::read_link(fd.path()) else { continue };
            let l = l.to_string_lossy();
            if let Some(ino) = l.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')).and_then(|n| n.parse().ok()) {
                if want.contains(&ino) {
                    out.entry(ino).or_insert(pid);
                }
            }
        }
    };
    for &pid in hint {
        scan(pid, &mut out);
    }
    if out.len() == want.len() {
        return out;
    }
    let Ok(rd) = std::fs::read_dir("/proc") else { return out };
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        if pid == std::process::id() || hint.contains(&pid) {
            continue;
        }
        scan(pid, &mut out);
        if out.len() == want.len() {
            break;
        }
    }
    out
}

fn resolve(want: &HashSet<u32>, hint: &[u32]) -> HashMap<u32, (String, u32)> {
    inode_owners(want, hint).into_iter().map(|(ino, pid)| (ino, (crate::sys::proc_info(pid).exe, pid))).collect()
}

/// Опрос sock_diag раз в секунду (без root тоже работает: tcp_info отдаётся для всех сокетов).
pub struct Poller {
    nl: Netlink,
    initial: bool,
}

impl Poller {
    pub fn new() -> io::Result<Self> {
        let nl = Netlink::open(NETLINK_SOCK_DIAG, 0)?;
        dump_both(&nl, libc::IPPROTO_TCP as u8, TCP_DATA_STATES, 1 << (INET_DIAG_INFO - 1), true)?; // ядро отвечает
        Ok(Poller { nl, initial: true })
    }

    pub fn poll(&mut self, core: &Core, now: f64) {
        let tcp = match dump_both(&self.nl, libc::IPPROTO_TCP as u8, TCP_DATA_STATES, 1 << (INET_DIAG_INFO - 1), true) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("! traffic sock_diag: {e}");
                return;
            }
        };
        let mut want = core.account_tcp(now, tcp, self.initial);
        self.initial = false;
        if core.udp_counting() {
            if let Ok(udp) = dump_both(&self.nl, libc::IPPROTO_UDP as u8, u32::MAX, 0, false) {
                want.extend(core.account_udp(now, udp));
            }
        }
        if !want.is_empty() {
            let owners = resolve(&want, &core.hint_pids());
            core.set_inode_owners(&want, owners);
        }
    }
}

// ---------------------------------------------------------------- cBPF
#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const SKF_AD_OFF: i32 = -0x1000;
const AD_PROTOCOL: u32 = (SKF_AD_OFF + 0) as u32;
const AD_PKTTYPE: u32 = (SKF_AD_OFF + 4) as u32;
const AD_IFINDEX: u32 = (SKF_AD_OFF + 8) as u32;
const LD_W_ABS: u16 = 0x20;
const LD_H_ABS: u16 = 0x28;
const LD_B_ABS: u16 = 0x30;
const LD_H_IND: u16 = 0x48;
const LD_B_IND: u16 = 0x50;
const LD_W_IND: u16 = 0x40;
const LD_MEM: u16 = 0x60;
const LDX_IMM: u16 = 0x01;
const LDX_MSH: u16 = 0xb1;
const ST: u16 = 0x02;
const JEQ: u16 = 0x15;
const JSET: u16 = 0x45;
const RSH: u16 = 0x74;
const AND: u16 = 0x54;
const ADD: u16 = 0x04;
const ADD_X: u16 = 0x0c;
const TAX: u16 = 0x07;
const RET: u16 = 0x06;

/// Маленький ассемблер cBPF с метками (переходы только вперёд).
#[derive(Default)]
struct Asm {
    prog: Vec<SockFilter>,
    labels: HashMap<&'static str, usize>,
    fix: Vec<(usize, Option<&'static str>, Option<&'static str>)>,
}

impl Asm {
    fn op(&mut self, code: u16, k: u32) {
        self.prog.push(SockFilter { code, jt: 0, jf: 0, k });
    }
    /// Условный переход: None — следующая команда.
    fn jmp(&mut self, code: u16, k: u32, t: Option<&'static str>, f: Option<&'static str>) {
        self.fix.push((self.prog.len(), t, f));
        self.op(code, k);
    }
    fn label(&mut self, n: &'static str) {
        self.labels.insert(n, self.prog.len());
    }
    fn build(mut self) -> Vec<SockFilter> {
        for (i, t, f) in std::mem::take(&mut self.fix) {
            let off = |l: Option<&str>| -> u8 {
                l.map(|l| {
                    let d = self.labels[l] - i - 1;
                    assert!(d < 256, "cBPF: слишком длинный переход");
                    d as u8
                })
                .unwrap_or(0)
            };
            self.prog[i].jt = off(t);
            self.prog[i].jf = off(f);
        }
        self.prog
    }
}

/// Исходящие TLS ClientHello (TCP, любой порт) и QUIC v1 Initial (UDP); не lo.
fn sni_filter() -> Vec<SockFilter> {
    let mut a = Asm::default();
    let tcp_tail = |a: &mut Asm| {
        // X = начало TCP-данных: 16 03 xx .. .. 01
        a.op(LD_B_IND, 0);
        a.jmp(JEQ, 0x16, None, Some("drop"));
        a.op(LD_B_IND, 1);
        a.jmp(JEQ, 3, None, Some("drop"));
        a.op(LD_B_IND, 5);
        a.jmp(JEQ, 1, Some("accept"), Some("drop"));
    };
    a.op(LD_W_ABS, AD_PKTTYPE);
    a.jmp(JEQ, PACKET_OUTGOING, None, Some("drop"));
    a.op(LD_W_ABS, AD_IFINDEX);
    a.jmp(JEQ, 1, Some("drop"), None); // lo
    a.op(LD_W_ABS, AD_PROTOCOL);
    a.jmp(JEQ, 0x0800, None, Some("v6"));
    // IPv4
    a.op(LD_H_ABS, 6);
    a.jmp(JSET, 0x1fff, Some("drop"), None); // фрагмент
    a.op(LDX_MSH, 0); // X = длина IP-заголовка
    a.op(LD_B_ABS, 9);
    a.jmp(JEQ, 17, Some("udp"), None);
    a.jmp(JEQ, 6, None, Some("drop"));
    a.op(LD_B_IND, 12); // data offset TCP
    a.op(RSH, 2);
    a.op(AND, 0x3c);
    a.op(ADD_X, 0);
    a.op(TAX, 0);
    tcp_tail(&mut a);
    // IPv6 (без заголовков расширения)
    a.label("v6");
    a.jmp(JEQ, 0x86dd, None, Some("drop"));
    a.op(LDX_IMM, 40);
    a.op(LD_B_ABS, 6);
    a.jmp(JEQ, 17, Some("udp"), None);
    a.jmp(JEQ, 6, None, Some("drop"));
    a.op(LD_B_ABS, 40 + 12);
    a.op(RSH, 2);
    a.op(AND, 0x3c);
    a.op(ADD, 40);
    a.op(TAX, 0);
    tcp_tail(&mut a);
    // UDP: X = смещение UDP-заголовка
    a.label("udp");
    a.op(LD_B_IND, 8); // первый байт QUIC
    a.op(AND, 0xb0); // long header + тип пакета
    a.jmp(JEQ, 0x80, None, Some("drop")); // 1.00 xxxx -> Initial
    a.op(LD_W_IND, 9);
    a.jmp(JEQ, 1, Some("accept"), Some("drop")); // версия 1
    a.label("accept");
    a.op(RET, 0x10000);
    a.label("drop");
    a.op(RET, 0);
    a.build()
}

/// DNS: исходящие запросы (порт назначения 53) и входящие ответы (порт источника 53), включая lo.
fn dns_filter() -> Vec<SockFilter> {
    let mut a = Asm::default();
    a.op(LD_W_ABS, AD_PROTOCOL);
    a.jmp(JEQ, 0x0800, None, Some("v6"));
    a.op(LD_B_ABS, 9);
    a.jmp(JEQ, 17, None, Some("drop"));
    a.op(LD_H_ABS, 6);
    a.jmp(JSET, 0x1fff, Some("drop"), None);
    a.op(LDX_MSH, 0);
    a.op(LD_H_IND, 0);
    a.op(ST, 0); // M[0] = порт источника
    a.op(LD_H_IND, 2); // A = порт назначения
    a.jmp(JEQ, 53, Some("query"), Some("reply"));
    a.label("v6");
    a.jmp(JEQ, 0x86dd, None, Some("drop"));
    a.op(LD_B_ABS, 6);
    a.jmp(JEQ, 17, None, Some("drop"));
    a.op(LD_H_ABS, 40);
    a.op(ST, 0);
    a.op(LD_H_ABS, 42);
    a.jmp(JEQ, 53, None, Some("reply"));
    a.label("query");
    a.op(LD_W_ABS, AD_PKTTYPE);
    a.jmp(JEQ, PACKET_OUTGOING, Some("accept"), Some("drop"));
    a.label("reply");
    a.op(LD_MEM, 0);
    a.jmp(JEQ, 53, None, Some("drop"));
    a.op(LD_W_ABS, AD_PKTTYPE);
    a.jmp(JEQ, PACKET_OUTGOING, Some("drop"), Some("accept"));
    a.label("accept");
    a.op(RET, 0x10000);
    a.label("drop");
    a.op(RET, 0);
    a.build()
}

/// Любой UDP не на lo — только первые 64 байта (заголовки).
fn udp_filter() -> Vec<SockFilter> {
    let mut a = Asm::default();
    a.op(LD_W_ABS, AD_IFINDEX);
    a.jmp(JEQ, 1, Some("drop"), None);
    a.op(LD_W_ABS, AD_PROTOCOL);
    a.jmp(JEQ, 0x0800, None, Some("v6"));
    a.op(LD_B_ABS, 9);
    a.jmp(JEQ, 17, None, Some("drop"));
    a.op(LD_H_ABS, 6);
    a.jmp(JSET, 0x1fff, Some("drop"), Some("accept"));
    a.label("v6");
    a.jmp(JEQ, 0x86dd, None, Some("drop"));
    a.op(LD_B_ABS, 6);
    a.jmp(JEQ, 17, Some("accept"), Some("drop"));
    a.label("accept");
    a.op(RET, 64);
    a.label("drop");
    a.op(RET, 0);
    a.build()
}

struct PacketSock(i32);

impl Drop for PacketSock {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

impl PacketSock {
    fn open(filter: &[SockFilter]) -> io::Result<Self> {
        let proto = (libc::ETH_P_ALL as u16).to_be() as i32;
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, proto) };
        if fd < 0 {
            let e = io::Error::last_os_error();
            return Err(if e.kind() == io::ErrorKind::PermissionDenied {
                io::Error::new(e.kind(), tr!("нужен root: {}", e))
            } else {
                e
            });
        }
        let s = PacketSock(fd);
        let prog = SockFprog { len: filter.len() as u16, filter: filter.as_ptr() };
        let r = unsafe {
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &prog as *const _ as *const _,
                std::mem::size_of::<SockFprog>() as u32)
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        // пакеты, пришедшие до установки фильтра
        let mut b = [0u8; 2048];
        while unsafe { libc::recv(fd, b.as_mut_ptr() as *mut _, b.len(), libc::MSG_DONTWAIT) } > 0 {}
        Ok(s)
    }

    /// (длина пакета или прочитанного, исходящий?)
    fn recv(&self, buf: &mut [u8], flags: i32) -> Option<(usize, bool)> {
        let mut sa: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut sl = std::mem::size_of::<libc::sockaddr_ll>() as u32;
        let n = unsafe {
            libc::recvfrom(self.0, buf.as_mut_ptr() as *mut _, buf.len(), flags, &mut sa as *mut _ as *mut libc::sockaddr,
                &mut sl)
        };
        if n <= 0 {
            return None;
        }
        Some((n as usize, sa.sll_pkttype as u32 == PACKET_OUTGOING))
    }
}

fn now() -> f64 {
    crate::store::now()
}

fn sni_loop(core: Arc<Core>, s: &PacketSock) {
    let mut buf = vec![0u8; 65536];
    let mut quic = parse::QuicAssembler::default();
    let mut last_sweep = now();
    loop {
        let Some((n, _)) = s.recv(&mut buf, 0) else {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        let pkt = &buf[..n.min(buf.len())];
        let t = now();
        if let Some(ip) = parse::parse_ip(pkt) {
            if let Some((sport, dport)) = parse::ports(ip.l4) {
                match ip.proto {
                    6 => {
                        if let (Some(sni), alpn) = parse::tcp_payload(ip.l4).map(parse::tls_record_sni).unwrap_or((None, None)) {
                            core.on_sni("tcp", sport, &ip.dst.to_string(), dport, &sni, alpn.as_deref());
                        }
                    }
                    17 => {
                        if let Some((sni, alpn)) = ip.l4.get(8..).and_then(|q| quic.push(t, q)) {
                            core.on_sni("udp", sport, &ip.dst.to_string(), dport, &sni, Some(&alpn));
                        }
                    }
                    _ => {}
                }
            }
        }
        if t - last_sweep > 30.0 {
            last_sweep = t;
            quic.sweep(t);
        }
    }
}

fn dns_loop(core: Arc<Core>, s: &PacketSock) {
    let mut buf = vec![0u8; 65536];
    let nl = Netlink::open(NETLINK_SOCK_DIAG, 0).ok();
    // недавние спрашивающие процессы — чтобы не обходить весь /proc на каждый запрос
    let mut hint: VecDeque<u32> = VecDeque::new();
    // недавние исходящие запросы: ответ без своего запроса (подделка из сети) отбрасывается
    let mut win = crate::sys::dnsmatch::QueryWindow::default();
    loop {
        let Some((n, out)) = s.recv(&mut buf, 0) else {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        let pkt = &buf[..n.min(buf.len())];
        let Some(ip) = parse::parse_ip(pkt) else { continue };
        let Some((sport, dport)) = parse::ports(ip.l4) else { continue };
        let Some(m) = ip.l4.get(8..).and_then(parse::parse_dns) else { continue };
        if m.response {
            if !out && sport == 53 && win.answer(now(), m.id, dport, ip.src, &m.qname) {
                core.on_dns_response(&m.qname, m.qtype, m.rcode);
            }
            continue;
        }
        if out && dport == 53 {
            win.query(now(), m.id, sport, ip.dst, &m.qname);
        }
        // запрос: чей сокет с этим портом источника (часто подключён к 127.0.0.53)
        let Some(nl) = &nl else { continue };
        let Ok(socks) = dump_both(nl, libc::IPPROTO_UDP as u8, u32::MAX, 0, false) else { continue };
        let found = socks.iter().find(|s| s.key.lport == sport).map(|s| s.inode);
        let Some(inode) = found.filter(|i| *i != 0) else { continue };
        let want: HashSet<u32> = [inode].into();
        let hv: Vec<u32> = hint.iter().copied().collect();
        if let Some((exe, pid)) = resolve(&want, &hv).remove(&inode) {
            if !hint.contains(&pid) {
                hint.push_back(pid);
                if hint.len() > 32 {
                    hint.pop_front();
                }
            }
            core.on_dns_query(&exe, pid, &m.qname, m.qtype);
        }
    }
}

fn udp_loop(core: Arc<Core>, s: &PacketSock) {
    const B: usize = 64;
    let mut bufs = vec![[0u8; 64]; B];
    let mut addrs: Vec<libc::sockaddr_ll> = vec![unsafe { std::mem::zeroed() }; B];
    let mut iov: Vec<libc::iovec> = Vec::with_capacity(B);
    let mut msgs: Vec<libc::mmsghdr> = Vec::with_capacity(B);
    for i in 0..B {
        iov.push(libc::iovec { iov_base: bufs[i].as_mut_ptr() as *mut _, iov_len: 64 });
    }
    for i in 0..B {
        let mut h: libc::msghdr = unsafe { std::mem::zeroed() };
        h.msg_name = &mut addrs[i] as *mut _ as *mut _;
        h.msg_namelen = std::mem::size_of::<libc::sockaddr_ll>() as u32;
        h.msg_iov = &mut iov[i];
        h.msg_iovlen = 1;
        msgs.push(libc::mmsghdr { msg_hdr: h, msg_len: 0 });
    }
    let mut local: HashMap<(bool, u16, String, u16), u64> = HashMap::new();
    let mut last = now();
    loop {
        for m in msgs.iter_mut() {
            m.msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_ll>() as u32;
        }
        let n = unsafe {
            libc::recvmmsg(s.0, msgs.as_mut_ptr(), B as u32, libc::MSG_TRUNC | libc::MSG_WAITFORONE, std::ptr::null_mut())
        };
        if n <= 0 {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        for i in 0..n as usize {
            let Some(ip) = parse::parse_ip(&bufs[i]) else { continue };
            let Some((sp, dp)) = parse::ports(ip.l4) else { continue };
            let tx = addrs[i].sll_pkttype as u32 == PACKET_OUTGOING;
            let (lport, raddr, rport) = if tx { (sp, ip.dst, dp) } else { (dp, ip.src, sp) };
            if raddr.is_loopback() || raddr.is_multicast() {
                continue;
            }
            let len = (msgs[i].msg_len as usize).max(ip.len);
            *local.entry((tx, lport, raddr.to_string(), rport)).or_default() += len as u64;
        }
        let t = now();
        if t - last >= 0.5 && !local.is_empty() {
            last = t;
            core.add_udp_counts(std::mem::take(&mut local));
        }
    }
}

fn destroy_loop(core: Arc<Core>, nl: &Netlink) {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let Ok(n) = nl.recv(&mut buf) else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        for (ty, b) in netlink::parse(&buf[..n]) {
            if ty != SOCK_DIAG_BY_FAMILY {
                continue;
            }
            if let Some((s, src)) = parse_diag(b, "tcp") {
                if !src.is_loopback() && !s.key.raddr.is_empty() && !s.key.raddr.starts_with("127.") && s.key.raddr != "::1" {
                    core.tcp_destroyed(now(), s);
                }
            }
        }
    }
}

fn spawn<F: FnOnce() + Send + 'static>(name: &str, f: F) -> io::Result<()> {
    std::thread::Builder::new().name(name.into()).spawn(f).map(|_| ())
}

/// Крутить цикл разбора; паника на чужом пакете не должна останавливать поток.
fn guarded(name: &str, mut f: impl FnMut()) {
    loop {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(&mut f)).is_ok() {
            return;
        }
        eprintln!("! {name}: ошибка разбора пакета, продолжаю");
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Запустить источники; опрос sock_diag — Poller (его крутит общий поток модуля).
pub fn start(core: &Arc<Core>) -> (Option<Poller>, Vec<SourceStatus>) {
    let mut st = Vec::new();
    let poller = match Poller::new() {
        Ok(p) => {
            st.push(SourceStatus { name: "traffic", ok: true, error: None });
            Some(p)
        }
        Err(e) => {
            st.push(SourceStatus { name: "traffic", ok: false, error: Some(tr!("объём трафика: {}", e)) });
            None
        }
    };
    if poller.is_some() {
        // последние байты закрытых сокетов (нужен CAP_NET_ADMIN — без root просто не будет)
        if let Ok(nl) = Netlink::open(NETLINK_SOCK_DIAG, TCP_DESTROY_GROUPS) {
            let c = core.clone();
            if spawn("traffic-close", move || guarded("traffic-close", || destroy_loop(c.clone(), &nl))).is_ok() {
                core.set_destroy_events(true);
            }
        }
    }
    match PacketSock::open(&udp_filter()) {
        Ok(s) => {
            let c = core.clone();
            if spawn("traffic-udp", move || guarded("traffic-udp", || udp_loop(c.clone(), &s))).is_ok() {
                core.set_udp_counting(true);
            }
        }
        Err(e) => core.set_udp_error(tr!("UDP не считается: {}", e)),
    }
    match PacketSock::open(&sni_filter()) {
        Ok(s) => {
            let c = core.clone();
            match spawn("sni", move || guarded("sni", || sni_loop(c.clone(), &s))) {
                Ok(()) => {
                    core.set_sni(true, None);
                    st.push(SourceStatus { name: "sni", ok: true, error: None });
                }
                Err(e) => core.set_sni(false, Some(e.to_string())),
            }
        }
        Err(e) => {
            core.set_sni(false, Some(e.to_string()));
            st.push(SourceStatus { name: "sni", ok: false, error: Some(tr!("имена сайтов (SNI): {}", e)) });
        }
    }
    match PacketSock::open(&dns_filter()) {
        Ok(s) => {
            let c = core.clone();
            let ok = spawn("dnsq", move || guarded("dnsq", || dns_loop(c.clone(), &s))).is_ok();
            st.push(SourceStatus { name: "dnsq", ok, error: None });
        }
        Err(e) => st.push(SourceStatus { name: "dnsq", ok: false, error: Some(tr!("DNS-запросы программ: {}", e)) }),
    }
    (poller, st)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Простой интерпретатор cBPF — проверить фильтры на пакетах без root.
    fn run(prog: &[SockFilter], pkt: &[u8], proto: u32, pkttype: u32, ifindex: u32) -> u32 {
        let (mut a, mut x, mut m) = (0u32, 0u32, [0u32; 16]);
        let mut pc = 0;
        let ld = |off: u32, n: usize| -> Option<u32> {
            match off {
                AD_PROTOCOL => Some(proto),
                AD_PKTTYPE => Some(pkttype),
                AD_IFINDEX => Some(ifindex),
                o => {
                    let b = pkt.get(o as usize..o as usize + n)?;
                    Some(b.iter().fold(0u32, |acc, v| (acc << 8) | *v as u32))
                }
            }
        };
        loop {
            let i = prog[pc];
            pc += 1;
            match i.code {
                LD_W_ABS => match ld(i.k, 4) { Some(v) => a = v, None => return 0 },
                LD_H_ABS => match ld(i.k, 2) { Some(v) => a = v, None => return 0 },
                LD_B_ABS => match ld(i.k, 1) { Some(v) => a = v, None => return 0 },
                LD_W_IND => match ld(x + i.k, 4) { Some(v) => a = v, None => return 0 },
                LD_H_IND => match ld(x + i.k, 2) { Some(v) => a = v, None => return 0 },
                LD_B_IND => match ld(x + i.k, 1) { Some(v) => a = v, None => return 0 },
                LD_MEM => a = m[i.k as usize],
                LDX_IMM => x = i.k,
                LDX_MSH => x = (pkt[i.k as usize] as u32 & 0xf) * 4,
                ST => m[i.k as usize] = a,
                RSH => a >>= i.k,
                AND => a &= i.k,
                ADD => a = a.wrapping_add(i.k),
                ADD_X => a = a.wrapping_add(x),
                TAX => x = a,
                RET => return i.k,
                JEQ => pc += if a == i.k { i.jt } else { i.jf } as usize,
                JSET => pc += if a & i.k != 0 { i.jt } else { i.jf } as usize,
                c => panic!("неизвестная команда {c:#x}"),
            }
        }
    }

    fn v4_udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 1, 1, 1, 1];
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 0]);
        p.extend_from_slice(payload);
        p
    }

    fn v4_tcp(payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 2, 1, 1, 1, 1];
        p.extend_from_slice(&[0xc0, 0x00, 0x01, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x18, 0, 0, 0, 0, 0, 0]);
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn filters() {
        let ch = [0x16, 3, 1, 2, 0, 1, 0, 1, 0xfc, 3, 3];
        let sni = sni_filter();
        assert_eq!(run(&sni, &v4_tcp(&ch), 0x800, PACKET_OUTGOING, 2), 0x10000);
        assert_eq!(run(&sni, &v4_tcp(&ch), 0x800, 0, 2), 0); // входящий
        assert_eq!(run(&sni, &v4_tcp(&ch), 0x800, PACKET_OUTGOING, 1), 0); // lo
        assert_eq!(run(&sni, &v4_tcp(b"GET / HTTP/1.1"), 0x800, PACKET_OUTGOING, 2), 0);
        let quic = [0xc3, 0, 0, 0, 1, 8];
        assert_eq!(run(&sni, &v4_udp(50000, 443, &quic), 0x800, PACKET_OUTGOING, 2), 0x10000);
        assert_eq!(run(&sni, &v4_udp(50000, 443, &[0x43, 0, 0, 0, 1]), 0x800, PACKET_OUTGOING, 2), 0);

        let dns = dns_filter();
        assert_eq!(run(&dns, &v4_udp(40000, 53, &[0; 12]), 0x800, PACKET_OUTGOING, 1), 0x10000);
        assert_eq!(run(&dns, &v4_udp(40000, 53, &[0; 12]), 0x800, 0, 1), 0); // копия на lo
        assert_eq!(run(&dns, &v4_udp(53, 40000, &[0; 12]), 0x800, 0, 2), 0x10000);
        assert_eq!(run(&dns, &v4_udp(53, 40000, &[0; 12]), 0x800, PACKET_OUTGOING, 1), 0);
        assert_eq!(run(&dns, &v4_udp(5353, 5353, &[0; 12]), 0x800, 0, 2), 0);
        let mut v6 = vec![0x60, 0, 0, 0, 0, 20, 17, 64];
        v6.extend_from_slice(&[0; 32]);
        v6.extend_from_slice(&[0x9c, 0x40, 0, 53, 0, 20, 0, 0]);
        assert_eq!(run(&dns, &v6, 0x86dd, PACKET_OUTGOING, 2), 0x10000);

        let udp = udp_filter();
        assert_eq!(run(&udp, &v4_udp(1, 2, &[]), 0x800, 0, 2), 64);
        assert_eq!(run(&udp, &v4_udp(1, 2, &[]), 0x800, 0, 1), 0);
        assert_eq!(run(&udp, &v4_tcp(&[]), 0x800, 0, 2), 0);
    }

    /// Живая проверка без root: счётчики своего же TCP-соединения через sock_diag.
    #[test]
    fn live_tcp_counters() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut srv, _) = l.accept().unwrap();
        c.write_all(&vec![7u8; 300_000]).unwrap();
        let mut got = vec![0u8; 300_000];
        srv.read_exact(&mut got).unwrap();
        let lport = c.local_addr().unwrap().port();
        let nl = Netlink::open(NETLINK_SOCK_DIAG, 0).unwrap();
        let socks = dump_both(&nl, libc::IPPROTO_TCP as u8, TCP_DATA_STATES, 1 << (INET_DIAG_INFO - 1), false).unwrap();
        let me = socks.iter().find(|s| s.key.lport == lport).expect("свой сокет в sock_diag");
        assert_eq!(me.key.rport, l.local_addr().unwrap().port());
        assert_eq!(me.key.raddr, "127.0.0.1");
        assert!(me.tx >= 300_000, "bytes_acked = {}", me.tx);
        assert!(me.inode != 0 && me.cookie != 0);
        let peer = socks.iter().find(|s| s.key.rport == lport).expect("сокет сервера");
        assert!(peer.rx >= 300_000, "bytes_received = {}", peer.rx);
        // владелец по inode — этот процесс
        let want: HashSet<u32> = [me.inode].into();
        assert_eq!(inode_owners(&want, &[std::process::id()]).get(&me.inode), Some(&std::process::id()));
    }

    #[test]
    fn diag_message() {
        let mut b = vec![0u8; 72];
        b[0] = libc::AF_INET as u8;
        b[1] = 1;
        b[4..6].copy_from_slice(&50000u16.to_be_bytes());
        b[6..8].copy_from_slice(&443u16.to_be_bytes());
        b[8..12].copy_from_slice(&[10, 0, 0, 2]);
        b[24..28].copy_from_slice(&[93, 184, 216, 34]);
        b[68..72].copy_from_slice(&777u32.to_ne_bytes());
        let mut info = vec![0u8; 232];
        info[120..128].copy_from_slice(&1000u64.to_ne_bytes());
        info[128..136].copy_from_slice(&5000u64.to_ne_bytes());
        b.extend_from_slice(&8u16.to_ne_bytes()); // INET_DIAG_PROTOCOL-подобный атрибут
        b.extend_from_slice(&8u16.to_ne_bytes());
        b.extend_from_slice(&[6, 0, 0, 0]);
        b.extend_from_slice(&((4 + info.len()) as u16).to_ne_bytes());
        b.extend_from_slice(&INET_DIAG_INFO.to_ne_bytes());
        b.extend_from_slice(&info);
        let (s, src) = parse_diag(&b, "tcp").unwrap();
        assert_eq!(src.to_string(), "10.0.0.2");
        assert_eq!((s.key.lport, s.key.raddr.as_str(), s.key.rport, s.inode, s.tx, s.rx), (50000, "93.184.216.34", 443, 777, 1000, 5000));
    }
}
