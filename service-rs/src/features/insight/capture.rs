//! Источник содержимого для НЕзашифрованного TCP: пакетный сокет (AF_PACKET) с классическим
//! BPF-фильтром в ядре, как у DNS (sys/linux/dns.rs). Ядро пропускает только ИСХОДЯЩИЕ пакеты
//! TCP с данными на порты, где обычно нет TLS (как в прежней службе: всё, кроме 443, 853, 993,
//! 995, 465, 5223, 8443), и отдаёт не больше 512 байт каждого пакета.
//!
//! Чего здесь нет и быть не может без eBPF: открытого текста TLS/HTTPS (прежняя служба брала его
//! uprobe-ами на SSL_write/gnutls_record_send до шифрования). Пакеты HTTPS зашифрованы — их
//! содержимое не видно, и такие отправки не сохраняются вовсе.

// В Windows этого источника пока нет: фильтр и разбор пакетов там не используются.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::net::IpAddr;

/// Порты, где ожидается шифрование: их не захватываем (как ENCRYPTED_PORTS в collect.py).
pub const ENCRYPTED_PORTS: [u16; 7] = [443, 853, 993, 995, 465, 5223, 8443];
/// Сколько байт данных сохраняем с одной отправки (TCP_CHUNKS * CHUNK у прежней службы).
pub const MAX_DATA: usize = 384;
/// Сколько первых отправок соединения захватывать (у прежней службы для TCP — 2).
pub const SENDS_PER_CONN: usize = 2;
/// Сколько байт пакета ядро отдаёт программе (заголовки IP/TCP + данные).
const SNAP: u32 = 512;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Переход в программе: на следующую команду или на метку.
#[derive(Clone, Copy)]
enum J {
    Next,
    To(&'static str),
}

enum Ins {
    Op(u16, u32),
    Jmp(u16, u32, J, J),
    Label(&'static str),
}

/// Сборка программы с метками вместо ручного счёта смещений.
fn assemble(prog: &[Ins]) -> Vec<SockFilter> {
    let mut pos = std::collections::HashMap::new();
    let mut n = 0usize;
    for i in prog {
        match i {
            Ins::Label(l) => {
                pos.insert(*l, n);
            }
            _ => n += 1,
        }
    }
    let mut out = Vec::new();
    for i in prog {
        let here = out.len();
        let off = |j: &J| -> u8 {
            match j {
                J::Next => 0,
                J::To(l) => {
                    let t = pos[l];
                    assert!(t > here, "переход назад в cBPF");
                    u8::try_from(t - here - 1).expect("далёкий переход")
                }
            }
        };
        match i {
            Ins::Op(code, k) => out.push(SockFilter { code: *code, jt: 0, jf: 0, k: *k }),
            Ins::Jmp(code, k, jt, jf) => out.push(SockFilter { code: *code, jt: off(jt), jf: off(jf), k: *k }),
            Ins::Label(_) => {}
        }
    }
    out
}

// коды команд классического BPF
const LD_W_ABS: u16 = 0x20;
const LD_H_ABS: u16 = 0x28;
const LD_B_ABS: u16 = 0x30;
const LD_H_IND: u16 = 0x48;
const LD_B_IND: u16 = 0x50;
const LDX_B_MSH: u16 = 0xb1;
const LDX_MEM: u16 = 0x61;
const ST: u16 = 0x02;
const JEQ: u16 = 0x15;
const JGT: u16 = 0x25;
const JSET: u16 = 0x45;
const RSH: u16 = 0x74;
const LSH: u16 = 0x64;
const ADD_X: u16 = 0x0c;
const SUB_X: u16 = 0x1c;
const RET: u16 = 0x06;
const SKF_AD_PROTOCOL: u32 = 0xfffff000;
const SKF_AD_PKTTYPE: u32 = 0xfffff004;
const PACKET_OUTGOING: u32 = 4;

/// Исходящий TCP с данными, порт назначения не из ENCRYPTED_PORTS, IPv4 (без фрагментов) и IPv6
/// (TCP сразу за основным заголовком).
pub fn filter() -> Vec<SockFilter> {
    use Ins::*;
    use J::*;
    let mut p = vec![
        Op(LD_W_ABS, SKF_AD_PKTTYPE),
        Jmp(JEQ, PACKET_OUTGOING, Next, To("drop")),
        Op(LD_H_ABS, SKF_AD_PROTOCOL),
        Jmp(JEQ, 0x0800, Next, To("v6")),
        Op(LD_B_ABS, 9),
        Jmp(JEQ, 6, Next, To("drop")),
        Op(LD_H_ABS, 6),
        Jmp(JSET, 0x1fff, To("drop"), Next),
        Op(LDX_B_MSH, 0), // X = длина заголовка IP
        Op(LD_H_IND, 2),  // порт назначения
    ];
    for port in ENCRYPTED_PORTS {
        p.push(Jmp(JEQ, port as u32, To("drop"), Next));
    }
    p.extend([
        Op(LD_B_IND, 12), // смещение данных TCP
        Op(RSH, 4),
        Op(LSH, 2),
        Op(ADD_X, 0),     // A = заголовок IP + заголовок TCP
        Op(ST, 0),
        Op(LD_H_ABS, 2),  // полная длина IPv4
        Op(LDX_MEM, 0),
        Op(SUB_X, 0),
        Jmp(JGT, 0, To("accept"), To("drop")),
        Label("v6"),
        Jmp(JEQ, 0x86dd, Next, To("drop")),
        Op(LD_B_ABS, 6),
        Jmp(JEQ, 6, Next, To("drop")),
        Op(LD_H_ABS, 42),
    ]);
    for port in ENCRYPTED_PORTS {
        p.push(Jmp(JEQ, port as u32, To("drop"), Next));
    }
    p.extend([
        Op(LD_B_ABS, 52),
        Op(RSH, 4),
        Op(LSH, 2),
        Op(ST, 0),
        Op(LD_H_ABS, 4), // длина данных IPv6
        Op(LDX_MEM, 0),
        Op(SUB_X, 0),
        Jmp(JGT, 0, To("accept"), To("drop")),
        Label("accept"),
        Op(RET, SNAP),
        Label("drop"),
        Op(RET, 0),
    ]);
    assemble(&p)
}

/// Исходящий сегмент TCP с данными.
#[derive(Debug, Clone, PartialEq)]
pub struct Seg<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    /// Полный размер данных в пакете (по заголовкам).
    pub size: usize,
    /// Сколько данных реально пришло (до SNAP).
    pub data: &'a [u8],
}

/// Пакет без канального заголовка (SOCK_DGRAM) -> сегмент TCP с данными.
pub fn parse(pkt: &[u8]) -> Option<Seg<'_>> {
    let (src, dst, l4, total) = match pkt.first()? >> 4 {
        4 => {
            let ihl = (pkt[0] & 0xf) as usize * 4;
            if pkt.len() < 20 || pkt[9] != 6 {
                return None;
            }
            let a: [u8; 4] = pkt[12..16].try_into().ok()?;
            let b: [u8; 4] = pkt[16..20].try_into().ok()?;
            let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            (IpAddr::from(a), IpAddr::from(b), ihl, total)
        }
        6 => {
            if pkt.len() < 40 || pkt[6] != 6 {
                return None;
            }
            let a: [u8; 16] = pkt[8..24].try_into().ok()?;
            let b: [u8; 16] = pkt[24..40].try_into().ok()?;
            let total = 40 + u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let v6 = |x: [u8; 16]| {
                let a = std::net::Ipv6Addr::from(x);
                a.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(a))
            };
            (v6(a), v6(b), 40, total)
        }
        _ => return None,
    };
    let tcp = pkt.get(l4..l4 + 20)?;
    let doff = (tcp[12] >> 4) as usize * 4;
    let start = l4 + doff;
    let size = total.checked_sub(start).filter(|n| *n > 0)?;
    let data = pkt.get(start..)?;
    let data = &data[..data.len().min(size)];
    if data.is_empty() {
        return None;
    }
    Some(Seg {
        src,
        dst,
        sport: u16::from_be_bytes([tcp[0], tcp[1]]),
        dport: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        size,
        data,
    })
}

#[cfg(target_os = "linux")]
pub mod os {
    use super::*;
    use crate::sys::netlink::Netlink;
    use crate::sys::sockdiag::snapshot as snapshot_socks;
    use std::collections::{HashMap, HashSet};
    use std::io;

    const SOCK_DIAG: i32 = 4; // NETLINK_SOCK_DIAG

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    /// Открыть пакетный сокет с фильтром (нужен root / CAP_NET_RAW).
    pub fn open() -> io::Result<i32> {
        let prog_v = filter();
        let proto = (libc::ETH_P_ALL as u16).to_be() as i32;
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, proto) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let prog = SockFprog { len: prog_v.len() as u16, filter: prog_v.as_ptr() };
        let r = unsafe {
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &prog as *const _ as *const _,
                std::mem::size_of::<SockFprog>() as u32)
        };
        if r < 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        Ok(fd)
    }

    pub fn recv(fd: i32, buf: &mut [u8]) -> usize {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
        if n <= 0 { 0 } else { n as usize }
    }

    /// Чей сокет: (локальный порт, адрес, порт) -> pid, плюс «это ответ сервера».
    pub struct Owners {
        nl: Option<Netlink>,
        cache: HashMap<(u16, IpAddr, u16), Option<(u32, bool)>>,
    }

    impl Owners {
        pub fn new() -> Self {
            Owners { nl: Netlink::open(SOCK_DIAG, 0).ok(), cache: HashMap::new() }
        }

        pub fn clear(&mut self) {
            self.cache.clear();
        }

        /// Some((pid, server)) — pid владельца (0 — неизвестен), server — локальный порт слушает
        /// (это ответ сервера своему клиенту, а не исходящий запрос).
        pub fn lookup(&mut self, s: &Seg) -> Option<(u32, bool)> {
            let key = (s.sport, s.dst, s.dport);
            if let Some(v) = self.cache.get(&key) {
                return *v;
            }
            let v = self.resolve(s);
            if self.cache.len() > 5000 {
                self.cache.clear();
            }
            self.cache.insert(key, v);
            v
        }

        fn resolve(&mut self, s: &Seg) -> Option<(u32, bool)> {
            let nl = self.nl.as_ref()?;
            let socks = snapshot_socks(nl).ok()?;
            let server = socks.iter().any(|x| x.proto == "tcp" && x.state == 10 && x.sport == s.sport);
            let inode = socks
                .iter()
                .find(|x| x.proto == "tcp" && x.sport == s.sport && x.dport == s.dport && x.dst == s.dst && x.inode != 0)
                .map(|x| x.inode);
            let pid = inode.and_then(|i| inode_owner(i)).unwrap_or(0);
            Some((pid, server))
        }
    }

    /// inode сокета -> pid (проход по /proc/*/fd).
    fn inode_owner(inode: u32) -> Option<u32> {
        let want = format!("socket:[{inode}]");
        for e in std::fs::read_dir("/proc").ok()?.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
            let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
            for fd in fds.flatten() {
                if std::fs::read_link(fd.path()).is_ok_and(|l| l.as_os_str() == want.as_str()) {
                    return Some(pid);
                }
            }
        }
        None
    }

    /// Первые SENDS_PER_CONN отправок каждого соединения (список сбрасывается раз в минуту,
    /// как карты @wtcp у прежней службы; повторы пакетов с тем же seq не считаются).
    #[derive(Default)]
    pub struct PerConn(HashMap<(IpAddr, u16, IpAddr, u16), HashSet<u32>>);

    impl PerConn {
        pub fn take(&mut self, s: &Seg) -> bool {
            let e = self.0.entry((s.src, s.sport, s.dst, s.dport)).or_default();
            if e.contains(&s.seq) || e.len() >= SENDS_PER_CONN {
                return false;
            }
            e.insert(s.seq);
            true
        }
        pub fn clear(&mut self) {
            self.0.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Маленький интерпретатор классического BPF — проверить фильтр без root.
    fn run(prog: &[SockFilter], pkt: &[u8], pkttype: u32, proto: u16) -> u32 {
        let (mut a, mut x, mut m) = (0u32, 0u32, [0u32; 16]);
        let ld = |off: usize, n: usize| -> Option<u32> {
            pkt.get(off..off + n).map(|b| b.iter().fold(0u32, |acc, v| (acc << 8) | *v as u32))
        };
        let mut pc = 0;
        loop {
            let i = prog[pc];
            pc += 1;
            match i.code {
                LD_W_ABS if i.k == SKF_AD_PKTTYPE => a = pkttype,
                LD_H_ABS if i.k == SKF_AD_PROTOCOL => a = proto as u32,
                LD_W_ABS => a = match ld(i.k as usize, 4) { Some(v) => v, None => return 0 },
                LD_H_ABS => a = match ld(i.k as usize, 2) { Some(v) => v, None => return 0 },
                LD_B_ABS => a = match ld(i.k as usize, 1) { Some(v) => v, None => return 0 },
                LD_H_IND => a = match ld((x + i.k) as usize, 2) { Some(v) => v, None => return 0 },
                LD_B_IND => a = match ld((x + i.k) as usize, 1) { Some(v) => v, None => return 0 },
                LDX_B_MSH => x = match ld(i.k as usize, 1) { Some(v) => (v & 0xf) * 4, None => return 0 },
                LDX_MEM => x = m[i.k as usize],
                ST => m[i.k as usize] = a,
                RSH => a >>= i.k,
                LSH => a <<= i.k,
                ADD_X => a = a.wrapping_add(x),
                SUB_X => a = a.wrapping_sub(x),
                JEQ => pc += if a == i.k { i.jt } else { i.jf } as usize,
                JGT => pc += if a > i.k { i.jt } else { i.jf } as usize,
                JSET => pc += if a & i.k != 0 { i.jt } else { i.jf } as usize,
                RET => return i.k,
                c => panic!("команда {c:#x}"),
            }
        }
    }

    fn v4(dport: u16, payload: &[u8]) -> Vec<u8> {
        let total = 20 + 20 + payload.len();
        let mut p = vec![0x45, 0, (total >> 8) as u8, total as u8, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 2, 93, 184, 216, 34];
        p.extend_from_slice(&[0xc3, 0x50, (dport >> 8) as u8, dport as u8, 0, 0, 0, 7, 0, 0, 0, 0, 0x50, 0x18, 0, 0, 0, 0, 0, 0]);
        p.extend_from_slice(payload);
        p
    }

    fn v6(dport: u16, payload: &[u8]) -> Vec<u8> {
        let plen = 20 + payload.len();
        let mut p = vec![0x60, 0, 0, 0, (plen >> 8) as u8, plen as u8, 6, 64];
        p.extend_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p.extend_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        p.extend_from_slice(&[0xc3, 0x50, (dport >> 8) as u8, dport as u8, 0, 0, 0, 9, 0, 0, 0, 0, 0x50, 0x18, 0, 0, 0, 0, 0, 0]);
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn filter_accepts_plain_outgoing_only() {
        let f = filter();
        let get = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(run(&f, &v4(80, get), 4, 0x0800), SNAP);
        assert_eq!(run(&f, &v4(80, get), 0, 0x0800), 0, "входящий");
        assert_eq!(run(&f, &v4(443, get), 4, 0x0800), 0, "HTTPS");
        assert_eq!(run(&f, &v4(8443, get), 4, 0x0800), 0);
        assert_eq!(run(&f, &v4(80, b""), 4, 0x0800), 0, "без данных (ACK)");
        let mut udp = v4(80, get);
        udp[9] = 17;
        assert_eq!(run(&f, &udp, 4, 0x0800), 0, "UDP");
        assert_eq!(run(&f, &v6(8080, get), 4, 0x86dd), SNAP);
        assert_eq!(run(&f, &v6(443, get), 4, 0x86dd), 0);
        assert_eq!(run(&f, &v6(80, b""), 4, 0x86dd), 0);
        assert_eq!(run(&f, &[0u8; 30], 4, 0x0806), 0, "ARP");
    }

    #[test]
    fn segment_parsing() {
        let get = b"GET / HTTP/1.1\r\n\r\n";
        let p = v4(80, get);
        let s = parse(&p).unwrap();
        assert_eq!((s.dst.to_string().as_str(), s.sport, s.dport, s.seq, s.size), ("93.184.216.34", 50000, 80, 7, get.len()));
        assert_eq!(s.data, get);
        // обрезанный пакет: size по заголовку, data — что пришло
        let s = parse(&p[..45]).unwrap();
        assert_eq!((s.size, s.data.len()), (get.len(), 5));
        let p6 = v6(8080, get);
        let s = parse(&p6).unwrap();
        assert_eq!((s.dst.to_string().as_str(), s.dport), ("2001:db8::2", 8080));
        assert!(parse(&v4(80, b"")).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn per_connection_limit() {
        let p = v4(80, b"abc");
        let mut s = parse(&p).unwrap();
        let mut pc = os::PerConn::default();
        assert!(pc.take(&s));
        assert!(!pc.take(&s), "повтор того же seq");
        s.seq = 100;
        assert!(pc.take(&s));
        s.seq = 200;
        assert!(!pc.take(&s), "третья отправка");
    }
}
