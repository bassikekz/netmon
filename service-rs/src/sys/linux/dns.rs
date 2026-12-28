//! Имена адресов из ответов DNS. Пакетный сокет с классическим BPF-фильтром в ядре:
//! в программу попадают только UDP-пакеты с портом 53 (источника или назначения).
//! Исходящие запросы запоминаются, ответ принимается только при совпадении с запросом
//! (txid, порт клиента, адрес резолвера, имя) — см. sys::dnsmatch.

use super::{EventTx, RawEvent};
use crate::sys::dnsmatch::QueryWindow;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

#[repr(C)]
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

const fn f(code: u16, jt: u8, jf: u8, k: u32) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// sll_pkttype: пакет отправлен с этой машины.
const PACKET_OUTGOING: u8 = 4;

/// IPv4/IPv6, UDP, порт источника или назначения 53 (без фрагментов).
static FILTER: [SockFilter; 20] = [
    f(0x28, 0, 0, 0xfffff000), // 0: ld протокол (SKF_AD_PROTOCOL)
    f(0x15, 0, 9, 0x0800),     // 1: IPv4? иначе -> 11
    f(0x30, 0, 0, 9),          // 2: ldb [9] протокол IP
    f(0x15, 0, 15, 17),        // 3: UDP? иначе -> отбросить
    f(0x28, 0, 0, 6),          // 4: ldh [6] фрагмент
    f(0x45, 13, 0, 0x1fff),    // 5: фрагмент -> отбросить
    f(0xb1, 0, 0, 0),          // 6: ldxb 4*([0]&0xf)
    f(0x48, 0, 0, 0),          // 7: ldh [x+0] порт источника
    f(0x15, 9, 0, 53),         // 8: 53 -> принять
    f(0x48, 0, 0, 2),          // 9: ldh [x+2] порт назначения
    f(0x15, 7, 8, 53),         // 10: 53 -> принять, иначе отбросить
    f(0x15, 0, 7, 0x86dd),     // 11: IPv6? иначе отбросить
    f(0x30, 0, 0, 6),          // 12: ldb [6] следующий заголовок
    f(0x15, 0, 5, 17),         // 13: UDP? иначе отбросить
    f(0x28, 0, 0, 40),         // 14: ldh [40] порт источника
    f(0x15, 2, 0, 53),         // 15: 53 -> принять
    f(0x28, 0, 0, 42),         // 16: ldh [42] порт назначения
    f(0x15, 0, 1, 53),         // 17: 53 -> принять, иначе отбросить
    f(0x06, 0, 0, 0x40000),    // 18: принять
    f(0x06, 0, 0, 0),          // 19: отбросить
];

/// UDP-датаграмма с DNS: адреса, порты, сообщение.
#[derive(Debug, PartialEq)]
pub struct Udp<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub dns: &'a [u8],
}

/// Пакет от сетевого заголовка (SOCK_DGRAM) -> UDP. Короткие пакеты — None, без паники.
pub fn parse_udp(pkt: &[u8]) -> Option<Udp<'_>> {
    let (src, dst, udp) = match pkt.first()? >> 4 {
        4 => {
            let ihl = (pkt[0] & 0xf) as usize * 4;
            if ihl < 20 || *pkt.get(9)? != 17 {
                return None;
            }
            let a: [u8; 4] = pkt.get(12..16)?.try_into().ok()?;
            let b: [u8; 4] = pkt.get(16..20)?.try_into().ok()?;
            (IpAddr::V4(Ipv4Addr::from(a)), IpAddr::V4(Ipv4Addr::from(b)), ihl)
        }
        6 => {
            if *pkt.get(6)? != 17 {
                return None;
            }
            let a: [u8; 16] = pkt.get(8..24)?.try_into().ok()?;
            let b: [u8; 16] = pkt.get(24..40)?.try_into().ok()?;
            let unmap = |v: Ipv6Addr| v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v));
            (unmap(Ipv6Addr::from(a)), unmap(Ipv6Addr::from(b)), 40)
        }
        _ => return None,
    };
    let h = pkt.get(udp..udp + 8)?;
    Some(Udp { src, dst, sport: u16::from_be_bytes([h[0], h[1]]), dport: u16::from_be_bytes([h[2], h[3]]),
        dns: pkt.get(udp + 8..)? })
}

/// Решение по одной датаграмме: запрос запоминается, ответ — только если был запрос.
/// Возвращает адреса из принятого ответа.
pub fn on_packet(win: &mut QueryWindow, now: f64, outgoing: bool, u: &Udp) -> Vec<(String, String)> {
    let Some((txid, response, qname)) = question(u.dns) else { return Vec::new() };
    if !response {
        if outgoing && u.dport == 53 {
            win.query(now, txid, u.sport, u.dst, &qname);
        }
        return Vec::new();
    }
    if outgoing || u.sport != 53 || !win.answer(now, txid, u.dport, u.src, &qname) {
        return Vec::new();
    }
    parse_answers(u.dns)
}

pub fn start(tx: EventTx) -> io::Result<()> {
    let proto = (libc::ETH_P_ALL as u16).to_be() as i32;
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, proto) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let prog = SockFprog { len: FILTER.len() as u16, filter: FILTER.as_ptr() };
    let r = unsafe {
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &prog as *const _ as *const _,
            std::mem::size_of::<SockFprog>() as u32)
    };
    if r < 0 {
        let e = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }
    std::thread::Builder::new().name("dns".into()).spawn(move || {
        let mut buf = vec![0u8; 65536];
        let mut win = QueryWindow::default();
        let t0 = Instant::now();
        loop {
            let mut sa: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            let mut sl = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            let n = unsafe {
                libc::recvfrom(fd, buf.as_mut_ptr() as *mut _, buf.len(), 0, &mut sa as *mut _ as *mut libc::sockaddr,
                    &mut sl)
            };
            if n <= 0 {
                continue;
            }
            let outgoing = sa.sll_pkttype == PACKET_OUTGOING;
            let Some(u) = parse_udp(&buf[..(n as usize).min(buf.len())]) else { continue };
            for (ip, name) in on_packet(&mut win, t0.elapsed().as_secs_f64(), outgoing, &u) {
                if tx.send(RawEvent::Dns { ip, name }).is_err() {
                    return;
                }
            }
        }
    })?;
    Ok(())
}

/// Прочитать имя (со сжатием), вернуть его и смещение после него.
fn read_name(msg: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut parts = Vec::new();
    let mut end = None;
    for _ in 0..64 {
        let len = *msg.get(off)? as usize;
        if len == 0 {
            end.get_or_insert(off + 1);
            return Some((parts.join("."), end.unwrap()));
        }
        if len & 0xc0 == 0xc0 {
            let p = ((len & 0x3f) << 8) | *msg.get(off + 1)? as usize;
            end.get_or_insert(off + 2);
            off = p;
            continue;
        }
        let label = msg.get(off + 1..off + 1 + len)?;
        parts.push(String::from_utf8_lossy(label).to_lowercase());
        off += 1 + len;
    }
    None
}

/// Заголовок и первый вопрос: (txid, ответ?, имя).
pub fn question(msg: &[u8]) -> Option<(u16, bool, String)> {
    if msg.len() < 12 || u16::from_be_bytes([msg[4], msg[5]]) == 0 {
        return None;
    }
    let (qname, _) = read_name(msg, 12)?;
    if qname.is_empty() {
        return None;
    }
    Some((u16::from_be_bytes([msg[0], msg[1]]), msg[2] & 0x80 != 0, qname))
}

/// Ответ DNS -> [(адрес, имя из запроса)].
pub fn parse_answers(msg: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if msg.len() < 12 || msg[2] & 0x80 == 0 {
        return out; // не ответ
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut off = 12;
    let mut qname = String::new();
    for i in 0..qd {
        let Some((n, o)) = read_name(msg, off) else { return out };
        if i == 0 {
            qname = n;
        }
        off = o + 4;
    }
    if qname.is_empty() {
        return out;
    }
    for _ in 0..an {
        let Some((_, o)) = read_name(msg, off) else { break };
        let Some(h) = msg.get(o..o + 10) else { break };
        let ty = u16::from_be_bytes([h[0], h[1]]);
        let rdlen = u16::from_be_bytes([h[8], h[9]]) as usize;
        let Some(rd) = msg.get(o + 10..o + 10 + rdlen) else { break };
        match (ty, rdlen) {
            (1, 4) => out.push((Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3]).to_string(), qname.clone())),
            (28, 16) => {
                let a: [u8; 16] = rd.try_into().unwrap();
                out.push((Ipv6Addr::from(a).to_string(), qname.clone()));
            }
            _ => {}
        }
        off = o + 10 + rdlen;
    }
    out
}


#[cfg(test)]
mod tests {
    use super::*;

    /// example.com A 93.184.216.34, txid 0x1234
    fn answer() -> Vec<u8> {
        vec![
            0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c',
            b'o', b'm', 0, 0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34,
        ]
    }

    fn query() -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        q
    }

    fn v4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 0]);
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn answer_with_compression() {
        assert_eq!(parse_answers(&answer()), vec![("93.184.216.34".to_string(), "example.com".to_string())]);
        assert_eq!(question(&answer()), Some((0x1234, true, "example.com".into())));
        assert_eq!(question(&query()), Some((0x1234, false, "example.com".into())));
    }

    #[test]
    fn spoofed_answer_rejected() {
        let me = [192, 168, 1, 10];
        let gw = [192, 168, 1, 1];
        let mut w = QueryWindow::default();
        let a = v4_udp(gw, me, 53, 40000, &answer());
        // ответ без запроса — отброшен
        assert!(on_packet(&mut w, 1.0, false, &parse_udp(&a).unwrap()).is_empty());
        // запрос ушёл
        let q = v4_udp(me, gw, 40000, 53, &query());
        assert!(on_packet(&mut w, 1.0, true, &parse_udp(&q).unwrap()).is_empty());
        // ответ с другого адреса или на другой порт — отброшен
        let bad = v4_udp([192, 168, 1, 66], me, 53, 40000, &answer());
        assert!(on_packet(&mut w, 1.1, false, &parse_udp(&bad).unwrap()).is_empty());
        let bad = v4_udp(gw, me, 53, 40001, &answer());
        assert!(on_packet(&mut w, 1.1, false, &parse_udp(&bad).unwrap()).is_empty());
        // исходящий «ответ» не принимается
        assert!(on_packet(&mut w, 1.1, true, &parse_udp(&a).unwrap()).is_empty());
        // настоящий — принят один раз
        assert_eq!(on_packet(&mut w, 1.2, false, &parse_udp(&a).unwrap()).len(), 1);
        assert!(on_packet(&mut w, 1.3, false, &parse_udp(&a).unwrap()).is_empty());
        // входящий запрос (нас спрашивают) не запоминается
        let mut w = QueryWindow::default();
        assert!(on_packet(&mut w, 1.0, false, &parse_udp(&q).unwrap()).is_empty());
        assert_eq!(w.len(), 0);
    }

    #[test]
    fn short_packets() {
        let a = v4_udp([1, 1, 1, 1], [2, 2, 2, 2], 53, 1000, &answer());
        for n in 0..a.len() {
            let _ = parse_udp(&a[..n]).map(|u| question(u.dns));
        }
        assert!(parse_udp(&[0x60; 30]).is_none());
        assert!(parse_udp(&[0x45; 10]).is_none());
    }

    /// Мини-интерпретатор cBPF для команд нашего фильтра.
    fn run(pkt: &[u8], proto: u32) -> u32 {
        let (mut a, mut x, mut pc) = (0u32, 0u32, 0usize);
        let ld = |o: usize, n: usize| pkt.get(o..o + n).map(|b| b.iter().fold(0u32, |s, v| (s << 8) | *v as u32));
        loop {
            let i = &FILTER[pc];
            pc += 1;
            match i.code {
                0x28 if i.k == 0xfffff000 => a = proto,
                0x28 => match ld(i.k as usize, 2) { Some(v) => a = v, None => return 0 },
                0x30 => match ld(i.k as usize, 1) { Some(v) => a = v, None => return 0 },
                0x48 => match ld((x + i.k) as usize, 2) { Some(v) => a = v, None => return 0 },
                0xb1 => x = (pkt[i.k as usize] as u32 & 0xf) * 4,
                0x15 => pc += if a == i.k { i.jt } else { i.jf } as usize,
                0x45 => pc += if a & i.k != 0 { i.jt } else { i.jf } as usize,
                0x06 => return i.k,
                c => panic!("{c:#x}"),
            }
        }
    }

    #[test]
    fn bpf_filter() {
        let q = v4_udp([10, 0, 0, 2], [1, 1, 1, 1], 40000, 53, &query());
        let a = v4_udp([1, 1, 1, 1], [10, 0, 0, 2], 53, 40000, &answer());
        let other = v4_udp([10, 0, 0, 2], [1, 1, 1, 1], 40000, 443, &[0; 20]);
        assert_ne!(run(&q, 0x800), 0);
        assert_ne!(run(&a, 0x800), 0);
        assert_eq!(run(&other, 0x800), 0);
        let mut frag = q.clone();
        frag[7] = 1;
        assert_eq!(run(&frag, 0x800), 0);
        let mut tcp = q.clone();
        tcp[9] = 6;
        assert_eq!(run(&tcp, 0x800), 0);
        // IPv6
        let v6 = |sport: u16, dport: u16, nh: u8| {
            let mut p = vec![0x60, 0, 0, 0, 0, 0, nh, 64];
            p.extend_from_slice(&[0; 32]);
            p.extend_from_slice(&sport.to_be_bytes());
            p.extend_from_slice(&dport.to_be_bytes());
            p.extend_from_slice(&[0; 4]);
            p
        };
        assert_ne!(run(&v6(53, 1000, 17), 0x86dd), 0);
        assert_ne!(run(&v6(1000, 53, 17), 0x86dd), 0);
        assert_eq!(run(&v6(1000, 54, 17), 0x86dd), 0);
        assert_eq!(run(&v6(53, 1000, 6), 0x86dd), 0);
        assert_eq!(run(&q, 0x806), 0);
    }
}
