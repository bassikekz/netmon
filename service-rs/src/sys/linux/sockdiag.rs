//! Соединения через sock_diag (netlink): раз в полсекунды список сокетов TCP/UDP
//! с номерами inode, новые сопоставляются с процессами по /proc/*/fd.
use crate::l10n::tl;

use super::netlink::{self, Netlink};
use super::{EventTx, RawEvent};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;
const TCP_ESTABLISHED: u8 = 1;
const TCP_SYN_SENT: u8 = 2;
const TCP_LISTEN: u8 = 10;
const UDP_UNCONN: u8 = 7;

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Sock {
    pub proto: &'static str,
    pub state: u8,
    pub src: IpAddr,
    pub sport: u16,
    pub dst: IpAddr,
    pub dport: u16,
    pub inode: u32,
    pub uid: u32,
}

fn dump(nl: &Netlink, family: u8, proto: u8, states: u32, seq: u32, buf: &mut [u8]) -> io::Result<Vec<Sock>> {
    let mut req = vec![family, proto, 0, 0];
    req.extend_from_slice(&states.to_ne_bytes());
    req.extend_from_slice(&[0u8; 48]); // inet_diag_sockid: всё — 0 (любые)
    nl.send(&netlink::message(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, seq, &req))?;
    let mut out = Vec::new();
    let pname = if proto == libc::IPPROTO_TCP as u8 { "tcp" } else { "udp" };
    loop {
        let n = nl.recv(buf)?;
        for (ty, b) in netlink::parse(&buf[..n]) {
            if ty == netlink::NLMSG_DONE {
                return Ok(out);
            }
            if ty == netlink::NLMSG_ERROR {
                return Err(io::Error::other(tl("sock_diag: ошибка ядра")));
            }
            if b.len() < 72 {
                continue;
            }
            let fam = b[0];
            let state = b[1];
            let sport = u16::from_be_bytes([b[4], b[5]]);
            let dport = u16::from_be_bytes([b[6], b[7]]);
            let ip = |o: usize| -> IpAddr {
                if fam == libc::AF_INET as u8 {
                    IpAddr::V4(Ipv4Addr::new(b[o], b[o + 1], b[o + 2], b[o + 3]))
                } else {
                    let a: [u8; 16] = b[o..o + 16].try_into().unwrap();
                    let v6 = Ipv6Addr::from(a);
                    v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6))
                }
            };
            out.push(Sock {
                proto: pname,
                state,
                src: ip(8),
                sport,
                dst: ip(24),
                dport,
                uid: netlink::u32_at(b, 64),
                inode: netlink::u32_at(b, 68),
            });
        }
    }
}

/// Только слушающие сокеты TCP (IPv4 и IPv6) — отдельным коротким запросом.
pub fn tcp_listening() -> io::Result<Vec<Sock>> {
    let nl = Netlink::open(NETLINK_SOCK_DIAG, 0)?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut all = Vec::new();
    for fam in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        all.extend(dump(&nl, fam, libc::IPPROTO_TCP as u8, 1 << TCP_LISTEN, 3, &mut buf)?);
    }
    all.retain(|s| s.state == TCP_LISTEN);
    Ok(all)
}

/// Все сокеты TCP/UDP одним коротким запросом (без потока наблюдения).
#[allow(dead_code)]
pub fn inet_all() -> io::Result<Vec<Sock>> {
    let nl = Netlink::open(NETLINK_SOCK_DIAG, 0)?;
    snapshot(&nl)
}

pub fn snapshot(nl: &Netlink) -> io::Result<Vec<Sock>> {
    thread_local!(static BUF: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0u8; 256 * 1024]));
    BUF.with(|b| snapshot_with(nl, &mut b.borrow_mut()))
}

fn snapshot_with(nl: &Netlink, buf: &mut [u8]) -> io::Result<Vec<Sock>> {
    let tcp_states = (1 << TCP_ESTABLISHED) | (1 << TCP_SYN_SENT) | (1 << TCP_LISTEN);
    let mut all = Vec::new();
    for fam in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        all.extend(dump(nl, fam, libc::IPPROTO_TCP as u8, tcp_states, 1, buf)?);
        all.extend(dump(nl, fam, libc::IPPROTO_UDP as u8, u32::MAX, 2, buf)?);
    }
    Ok(all)
}

/// Кто владеет сокетами: кэш inode -> pid, который пополняется при каждом обходе /proc/*/fd
/// (запоминаются ВСЕ сокеты просмотренного процесса). Обход дорогой (сотни дескрипторов у
/// браузеров), поэтому: сначала кэш, потом «горячие» процессы, а полный обход — не чаще раза
/// в 2 с и только по процессам нужных пользователей.
struct Owners {
    cache: HashMap<u32, u32>,
    hot: Vec<u32>,
    /// сокеты, которые уже искали у «горячих» процессов
    tried: HashSet<u32>,
    last_full: std::time::Instant,
}

impl Owners {
    fn new() -> Self {
        Owners { cache: HashMap::new(), hot: Vec::new(), tried: HashSet::new(), last_full: std::time::Instant::now() - Duration::from_secs(10) }
    }

    /// Все сокеты процесса — в кэш. true, если среди них есть нужные.
    fn scan(&mut self, pid: u32, want: &HashSet<u32>) -> bool {
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { return false };
        let mut found = false;
        for fd in fds.flatten() {
            let Ok(l) = std::fs::read_link(fd.path()) else { continue };
            let l = l.to_string_lossy();
            if let Some(ino) = l.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')).and_then(|n| n.parse::<u32>().ok()) {
                self.cache.insert(ino, pid);
                found |= want.contains(&ino);
            }
        }
        found
    }

    /// Найти владельцев. Возвращает найденных; full=false — полный обход сейчас не разрешён.
    fn lookup(&mut self, want: &HashSet<u32>, uids: &HashSet<u32>) -> (HashMap<u32, u32>, bool) {
        use std::os::unix::fs::MetadataExt;
        let missing = |c: &HashMap<u32, u32>| want.iter().filter(|i| !c.contains_key(i)).count();
        let untried = want.iter().any(|i| !self.cache.contains_key(i) && !self.tried.contains(i));
        self.tried.extend(want.iter().copied());
        if untried {
            self.hot.retain(|p| std::path::Path::new(&format!("/proc/{p}")).exists());
            for pid in self.hot.clone() {
                self.scan(pid, want);
                if missing(&self.cache) == 0 {
                    break;
                }
            }
        }
        let mut full = false;
        if missing(&self.cache) > 0 && self.last_full.elapsed() >= Duration::from_secs(2) {
            full = true;
            self.last_full = std::time::Instant::now();
            let hot: HashSet<u32> = self.hot.iter().copied().collect();
            if let Ok(rd) = std::fs::read_dir("/proc") {
                for e in rd.flatten() {
                    let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
                    if hot.contains(&pid) || !e.metadata().is_ok_and(|m| uids.contains(&m.uid())) {
                        continue;
                    }
                    if self.scan(pid, want) {
                        self.hot.push(pid);
                    }
                    if missing(&self.cache) == 0 {
                        break;
                    }
                }
            }
            if self.hot.len() > 300 {
                self.hot.drain(..self.hot.len() - 300);
            }
        }
        let out = want.iter().filter_map(|i| self.cache.get(i).map(|p| (*i, *p))).collect();
        (out, full)
    }

    /// Забыть закрытые сокеты.
    fn retain(&mut self, alive: &HashSet<u32>) {
        if self.cache.len() > 4 * alive.len() + 1000 {
            self.cache.retain(|i, _| alive.contains(i));
        }
        if self.tried.len() > 4 * alive.len() + 1000 {
            self.tried.retain(|i| alive.contains(i));
        }
    }
}

fn ip_str(ip: &IpAddr) -> String {
    ip.to_string()
}

pub fn start(tx: EventTx) -> io::Result<()> {
    let nl = Netlink::open(NETLINK_SOCK_DIAG, 0)?;
    snapshot(&nl)?; // проверка, что ядро отвечает
    std::thread::Builder::new().name("sockdiag".into()).spawn(move || {
        let mut prev: HashSet<(u32, &'static str, u8)> = HashSet::new();
        let mut owners = Owners::new();
        // новые сокеты, владельца которых ещё не нашли: (сокет, когда увидели)
        let mut pending: Vec<(Sock, std::time::Instant)> = Vec::new();
        loop {
            match snapshot(&nl) {
                Ok(socks) => {
                    let listen: HashSet<(&str, u16)> = socks
                        .iter()
                        .filter(|s| s.proto == "tcp" && s.state == TCP_LISTEN)
                        .map(|s| (s.proto, s.sport))
                        .collect();
                    let alive: HashSet<u32> = socks.iter().map(|s| s.inode).collect();
                    let mut cur = HashSet::new();
                    for s in socks {
                        if s.inode == 0 {
                            continue; // TIME_WAIT и сокеты без владельца
                        }
                        // SYN_SENT -> ESTABLISHED — то же соединение
                        let st = if s.state == TCP_SYN_SENT { TCP_ESTABLISHED } else { s.state };
                        let key = (s.inode, s.proto, st);
                        if !prev.contains(&key) {
                            pending.push((s.clone(), std::time::Instant::now()));
                        }
                        cur.insert(key);
                    }
                    prev = cur;
                    owners.retain(&alive);
                    if !pending.is_empty() {
                        let want: HashSet<u32> = pending.iter().map(|(s, _)| s.inode).collect();
                        // + root: у «недампуемых» процессов (setuid, песочницы) /proc/<pid> принадлежит root
                        let uids: HashSet<u32> = pending.iter().map(|(s, _)| s.uid).chain([0]).collect();
                        let (found, full) = owners.lookup(&want, &uids);
                        let mut ready = Vec::new();
                        pending.retain(|(s, t)| {
                            // без владельца: ждём следующего полного обхода, но не дольше 3 с
                            let go = found.contains_key(&s.inode) || (full && t.elapsed() > Duration::from_millis(900))
                                || t.elapsed() > Duration::from_secs(3) || !alive.contains(&s.inode);
                            if go {
                                ready.push(s.clone());
                            }
                            !go
                        });
                        for s in ready {
                            let pid = found.get(&s.inode).copied().unwrap_or(0);
                            let ev = match (s.proto, s.state) {
                                ("tcp", TCP_LISTEN) | ("udp", UDP_UNCONN) => {
                                    if s.sport == 0 {
                                        continue;
                                    }
                                    RawEvent::Conn { kind: "listen", proto: s.proto, pid, addr: ip_str(&s.src),
                                        rport: 0, lport: s.sport }
                                }
                                ("tcp", _) if listen.contains(&("tcp", s.sport)) => RawEvent::Conn {
                                    kind: "in", proto: "tcp", pid, addr: ip_str(&s.dst), rport: s.dport, lport: s.sport },
                                (p, _) => {
                                    if s.dport == 0 {
                                        continue;
                                    }
                                    RawEvent::Conn { kind: "out", proto: p, pid, addr: ip_str(&s.dst), rport: s.dport,
                                        lport: s.sport }
                                }
                            };
                            if tx.send(ev).is_err() {
                                return;
                            }
                        }
                    }
                }
                Err(e) => eprintln!("! sock_diag: {e}"),
            }
            std::thread::sleep(Duration::from_millis(750));
        }
    })?;
    Ok(())
}
