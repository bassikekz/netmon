//! Сверка ответов DNS с запросами: ответ принимается, только если ему предшествовал
//! недавний (≤ 10 с) исходящий запрос с тем же txid, портом клиента, адресом резолвера и
//! именем. Иначе любой в локальной сети может подделать «ответ» с портом источника 53.
//!
//! Здесь же — адреса резолверов и шлюзов: их нельзя добавлять в блокировку по ответу DNS.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Сколько секунд ждать ответа на запрос.
pub const TTL: f64 = 10.0;
/// Сколько запросов помнить одновременно.
pub const MAX_PENDING: usize = 4096;

/// (txid, порт клиента, адрес резолвера, имя в нижнем регистре без точки в конце)
type Key = (u16, u16, IpAddr, String);

fn norm(q: &str) -> String {
    q.trim_end_matches('.').to_lowercase()
}

/// Окно недавних исходящих запросов.
#[derive(Default)]
pub struct QueryWindow {
    order: VecDeque<(f64, Key)>,
    pending: HashMap<Key, f64>,
}

impl QueryWindow {
    fn expire(&mut self, now: f64) {
        while let Some((t, _)) = self.order.front() {
            if now - *t <= TTL && self.order.len() <= MAX_PENDING {
                break;
            }
            let (t, k) = self.order.pop_front().unwrap();
            // в карте может быть более свежая запись того же ключа (повтор запроса)
            if self.pending.get(&k) == Some(&t) {
                self.pending.remove(&k);
            }
        }
    }

    /// Исходящий запрос: от порта клиента `cport` к резолверу `resolver`.
    pub fn query(&mut self, now: f64, txid: u16, cport: u16, resolver: IpAddr, qname: &str) {
        let k = (txid, cport, resolver, norm(qname));
        self.pending.insert(k.clone(), now);
        self.order.push_back((now, k));
        self.expire(now);
        note_resolver(resolver);
    }

    /// Входящий ответ от `resolver` на порт клиента `cport`: true — был такой запрос
    /// (он снимается: второй такой же ответ уже не примется).
    pub fn answer(&mut self, now: f64, txid: u16, cport: u16, resolver: IpAddr, qname: &str) -> bool {
        self.expire(now);
        let k = (txid, cport, resolver, norm(qname));
        match self.pending.get(&k) {
            Some(t) if now - *t <= TTL => {
                self.pending.remove(&k);
                true
            }
            _ => false,
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.pending.len()
    }
}

// ---------------------------------------------------------------- резолверы и шлюзы
/// Резолверы, к которым недавно уходили запросы (не больше 64).
static SEEN: Mutex<VecDeque<IpAddr>> = Mutex::new(VecDeque::new());
/// Кэш адресов из настроек системы: (когда прочитано, адреса).
static SYS: Mutex<Option<(Instant, Vec<IpAddr>)>> = Mutex::new(None);

fn note_resolver(ip: IpAddr) {
    let mut s = SEEN.lock().unwrap_or_else(|p| p.into_inner());
    if !s.contains(&ip) {
        s.push_back(ip);
        if s.len() > 64 {
            s.pop_front();
        }
    }
}

/// Серверы имён из resolv.conf (текст).
pub fn parse_resolv(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|r| r.split_whitespace().next())
        .filter_map(|a| a.split('%').next().and_then(|a| a.parse().ok()))
        .collect()
}

/// Шлюзы из /proc/net/route (текст): поле Gateway — 32 бита в порядке хоста (little-endian).
pub fn parse_route(text: &str) -> Vec<IpAddr> {
    text.lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().nth(2))
        .filter_map(|g| u32::from_str_radix(g, 16).ok())
        .filter(|g| *g != 0)
        .map(|g| IpAddr::V4(std::net::Ipv4Addr::from(g.to_le_bytes())))
        .collect()
}

/// Шлюзы IPv6 из /proc/net/ipv6_route: поле 5 — next hop (32 hex-символа).
pub fn parse_route6(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| l.split_whitespace().nth(4))
        .filter_map(|h| u128::from_str_radix(h, 16).ok())
        .filter(|h| *h != 0)
        .map(|h| IpAddr::V6(std::net::Ipv6Addr::from(h)))
        .collect()
}

#[cfg(target_os = "linux")]
fn system_infra() -> Vec<IpAddr> {
    let rd = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let mut v = parse_resolv(&rd("/etc/resolv.conf"));
    v.extend(parse_resolv(&rd("/run/systemd/resolve/resolv.conf")));
    v.extend(parse_route(&rd("/proc/net/route")));
    v.extend(parse_route6(&rd("/proc/net/ipv6_route")));
    v
}

/// Windows: только резолверы из недавних запросов (их запоминает QueryWindow).
#[cfg(not(target_os = "linux"))]
fn system_infra() -> Vec<IpAddr> {
    Vec::new()
}

/// Адрес резолвера или шлюза из настроек системы (кэш на минуту; в Windows — и недавние запросы).
pub fn is_infra(ip: &IpAddr) -> bool {
    // В Linux — только настройки системы: «резолвер» из замеченных запросов подделывается
    // одним `dig @<адрес> x` и выключил бы блокировку этого адреса.
    if !cfg!(target_os = "linux") && SEEN.lock().unwrap_or_else(|p| p.into_inner()).contains(ip) {
        return true;
    }
    let mut c = SYS.lock().unwrap_or_else(|p| p.into_inner());
    if c.as_ref().is_none_or(|(t, _)| t.elapsed() > Duration::from_secs(60)) {
        *c = Some((Instant::now(), system_infra()));
    }
    c.as_ref().is_some_and(|(_, v)| v.contains(ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answer_needs_matching_query() {
        let r: IpAddr = "192.168.1.1".parse().unwrap();
        let mut w = QueryWindow::default();
        // без запроса — не принимается
        assert!(!w.answer(1.0, 0x1234, 40000, r, "example.com"));
        w.query(1.0, 0x1234, 40000, r, "Example.COM.");
        // чужой txid, порт, резолвер, имя — нет
        assert!(!w.answer(1.5, 0x1235, 40000, r, "example.com"));
        assert!(!w.answer(1.5, 0x1234, 40001, r, "example.com"));
        assert!(!w.answer(1.5, 0x1234, 40000, "10.0.0.1".parse().unwrap(), "example.com"));
        assert!(!w.answer(1.5, 0x1234, 40000, r, "x.example.com"));
        // совпадение — да, но только один раз
        assert!(w.answer(2.0, 0x1234, 40000, r, "example.com"));
        assert!(!w.answer(2.1, 0x1234, 40000, r, "example.com"));
        // устаревший запрос
        w.query(10.0, 7, 5000, r, "a.org");
        assert!(!w.answer(10.0 + TTL + 0.5, 7, 5000, r, "a.org"));
        assert_eq!(w.len(), 0);
        // замеченный резолвер в Linux инфраструктурой не считается (подделывается одним запросом)
        assert_eq!(is_infra(&r), !cfg!(target_os = "linux") || system_infra().contains(&r));
    }

    #[test]
    fn window_is_bounded() {
        let r: IpAddr = "8.8.8.8".parse().unwrap();
        let mut w = QueryWindow::default();
        for i in 0..(MAX_PENDING as u32 + 500) {
            w.query(1.0, i as u16, (i >> 16) as u16 + 1, r, "a.com");
        }
        assert!(w.len() <= MAX_PENDING);
        assert!(w.order.len() <= MAX_PENDING);
        // самые старые вытеснены, свежие на месте
        assert!(!w.answer(1.0, 0, 1, r, "a.com"));
        let last = MAX_PENDING as u32 + 499;
        assert!(w.answer(1.0, last as u16, (last >> 16) as u16 + 1, r, "a.com"));
    }

    #[test]
    fn parse_system_files() {
        assert_eq!(parse_resolv("# x\nnameserver 127.0.0.53\nnameserver fe80::1%eth0\noptions edns0\n"),
            vec!["127.0.0.53".parse::<IpAddr>().unwrap(), "fe80::1".parse().unwrap()]);
        let route = "Iface\tDestination\tGateway \tFlags\nwlp1s0\t00000000\t0101A8C0\t0003\nwlp1s0\t0001A8C0\t00000000\t0001\n";
        assert_eq!(parse_route(route), vec!["192.168.1.1".parse::<IpAddr>().unwrap()]);
        let r6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 wlp1s0\n";
        assert_eq!(parse_route6(r6), vec!["fe80::1".parse::<IpAddr>().unwrap()]);
    }
}
