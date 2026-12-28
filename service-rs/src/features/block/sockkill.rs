//! Оборвать TCP-соединения процесса к адресу: SOCK_DESTROY через sock_diag (netlink).
//! Нужны root (CAP_NET_ADMIN) и ядро с CONFIG_INET_DIAG_DESTROY (в Ubuntu есть).
//! Замена `ss -K` из прежней службы.

use crate::sys::netlink::{self, Netlink};
use crate::sys::sockdiag;
use std::collections::HashSet;
use std::net::IpAddr;

const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DESTROY: u16 = 21;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;

/// Сокеты процесса (номера inode из /proc/PID/fd).
fn inodes(pid: u32) -> HashSet<u32> {
    let mut s = HashSet::new();
    if let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/fd")) {
        for fd in rd.flatten() {
            if let Ok(l) = std::fs::read_link(fd.path()) {
                let l = l.to_string_lossy();
                if let Some(n) = l.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']')).and_then(|x| x.parse().ok()) {
                    s.insert(n);
                }
            }
        }
    }
    s
}

fn addr16(ip: &IpAddr, v6: bool) -> [u8; 16] {
    let mut b = [0u8; 16];
    match ip {
        IpAddr::V4(a) if !v6 => b[..4].copy_from_slice(&a.octets()),
        IpAddr::V4(a) => b = a.to_ipv6_mapped().octets(),
        IpAddr::V6(a) => b = a.octets(),
    }
    b
}

/// Тело запроса inet_diag_req_v2 для одного сокета.
pub fn destroy_req(v6: bool, src: &IpAddr, sport: u16, dst: &IpAddr, dport: u16) -> Vec<u8> {
    let fam = if v6 { libc::AF_INET6 } else { libc::AF_INET } as u8;
    let mut r = vec![fam, libc::IPPROTO_TCP as u8, 0, 0];
    r.extend_from_slice(&u32::MAX.to_ne_bytes()); // все состояния
    r.extend_from_slice(&sport.to_be_bytes());
    r.extend_from_slice(&dport.to_be_bytes());
    r.extend_from_slice(&addr16(src, v6));
    r.extend_from_slice(&addr16(dst, v6));
    r.extend_from_slice(&0u32.to_ne_bytes()); // интерфейс
    r.extend_from_slice(&[0xff; 8]); // INET_DIAG_NOCOOKIE
    r
}

/// Сколько соединений оборвано.
pub fn destroy(pid: u32, raddr: &str, rport: u16) -> usize {
    let Ok(dst) = raddr.parse::<IpAddr>() else { return 0 };
    let dst = match dst {
        IpAddr::V6(a) => a.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(a)),
        v => v,
    };
    let mine = inodes(pid);
    if mine.is_empty() {
        return 0;
    }
    let Ok(nl) = Netlink::open(NETLINK_SOCK_DIAG, 0) else { return 0 };
    let Ok(socks) = sockdiag::snapshot(&nl) else { return 0 };
    let mut n = 0;
    let mut buf = vec![0u8; 8192];
    for s in socks.iter().filter(|s| s.proto == "tcp" && s.dst == dst && s.dport == rport && mine.contains(&s.inode)) {
        // адрес IPv4 мог прийти из сокета AF_INET6 (::ffff:a.b.c.d) — пробуем оба семейства
        let fams: &[bool] = if dst.is_ipv4() { &[false, true] } else { &[true] };
        for &v6 in fams {
            let req = destroy_req(v6, &s.src, s.sport, &s.dst, s.dport);
            if nl.send(&netlink::message(SOCK_DESTROY, NLM_F_REQUEST | NLM_F_ACK, 7, &req)).is_err() {
                continue;
            }
            let Ok(len) = nl.recv(&mut buf) else { continue };
            // NLMSG_ERROR с кодом 0 — успех
            let ok = netlink::parse(&buf[..len]).iter().any(|(ty, b)| *ty == netlink::NLMSG_ERROR && netlink::u32_at(b, 0) == 0);
            if ok {
                n += 1;
                break;
            }
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;
    #[test]
    fn req_layout() {
        let r = destroy_req(false, &"10.0.0.2".parse().unwrap(), 40000, &"1.2.3.4".parse().unwrap(), 443);
        assert_eq!(r.len(), 56); // inet_diag_req_v2
        assert_eq!(r[0], libc::AF_INET as u8);
        assert_eq!(&r[8..10], &40000u16.to_be_bytes());
        assert_eq!(&r[10..12], &443u16.to_be_bytes());
        assert_eq!(&r[12..16], &[10, 0, 0, 2]);
        assert_eq!(&r[28..32], &[1, 2, 3, 4]);
        let r6 = destroy_req(true, &"10.0.0.2".parse().unwrap(), 1, &"1.2.3.4".parse().unwrap(), 2);
        assert_eq!(&r6[28..44], &"::ffff:1.2.3.4".parse::<Ipv6Addr>().unwrap().octets());
    }
}
