//! Трафик: объём по программам и «маяки», куда уходит трафик (объём по адресам, длительность
//! соединений, DNS-запросы по программам), имена сайтов из TLS/QUIC (SNI), «для чего»
//! программа ходит на адрес (справочник категорий), подозрительный DNS (DGA, туннели, DNS в
//! обход системы).
//!
//! Объём: счётчики байтов из ядра (Linux: tcp_info через sock_diag, UDP — пакетный сокет) →
//! суммы по программе за минуту в таблицу traffic, по адресам за час — в dest_hour.
//! Раз в минуту: отправлено за последний час сравнивается с профилем (max_tx_hour).
use crate::l10n::tl;

mod beacon;
pub mod dnswatch;
#[cfg(target_os = "linux")]
mod linux;
mod parse;
pub mod purpose;

use super::{ApiResult, ConnCtx, Feature, Qs};
use crate::engine::Engine;
use crate::explain::{dest_info, is_loopback, scope_of, short, Flag};
use crate::profile::{any_hosts, host_known};
use crate::store::{now, p, Row};
use crate::sys::SourceStatus;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

const MB: f64 = 1024.0 * 1024.0;
/// Первые сутки после включения — только запоминаем норму.
const WARMUP: f64 = 86400.0;
/// Меньше этого за час — не тревожим никогда.
const MIN_ALERT: f64 = 50.0 * MB;
/// Программа без нормы.
const UNKNOWN_ALERT: f64 = 100.0 * MB;
/// «Долгое» соединение, с.
const LONG_CONN: f64 = 3600.0;
/// Порты, на которых сначала ждём ClientHello (имя сайта приходит через один RTT).
const TLS_PORTS: &[u16] = &[443, 8443, 853, 993, 995, 465, 5223, 2083, 2087, 8883];
/// Сколько ждать SNI для соединения без имени из DNS.
const SNI_WAIT: Duration = Duration::from_millis(250);

pub fn human(n: f64) -> String {
    for (unit, k) in [(tl("ГБ"), 1024.0 * MB), (tl("МБ"), MB), (tl("КБ"), 1024.0)] {
        if n >= k {
            return format!("{:.1} {unit}", n / k).replace(".0 ", " ");
        }
    }
    tr!("{} Б", n as i64)
}

/// Сокет: протокол, локальный порт, удалённый адрес ("" — UDP без адреса), удалённый порт.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct SockKey {
    pub proto: &'static str,
    pub lport: u16,
    pub raddr: String,
    pub rport: u16,
}

/// Снимок сокета от ОС: счётчики байтов с рождения сокета (у UDP — 0).
#[derive(Debug, Clone)]
pub struct Sample {
    pub key: SockKey,
    pub inode: u32,
    pub cookie: u64,
    pub tx: u64,
    pub rx: u64,
    /// Слушающий сокет (TCP LISTEN): байтов нет, нужен только порт.
    pub listen: bool,
}

/// Программа и pid.
type Owner = (String, u32);
/// (исходящий?, локальный порт, удалённый адрес, удалённый порт) -> байты.
pub type UdpCounts = HashMap<(bool, u16, String, u16), u64>;

struct SockAcc {
    key: SockKey,
    inode: u32,
    last: [u64; 2],
    pend: [u64; 2],
    owner: Option<Owner>,
    born: f64,
    gen: u64,
    /// Соединение уже учтено (открытые, число соединений, маяки).
    noted: bool,
    /// Было до запуска службы.
    old: bool,
}

struct Open {
    ts: f64,
    exe: String,
    pid: u32,
    domain: Option<String>,
}

/// Предел кэшей «адрес/сокет → имя/владелец».
const CACHE_MAX: usize = 10000;

#[derive(Default)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct St {
    /// адрес -> (имя, dns|sni, когда)
    names: HashMap<String, (String, &'static str, f64)>,
    /// сокет -> (владелец, когда) — из соединений, которые записал движок
    owners: HashMap<SockKey, (Owner, f64)>,
    inode_owner: HashMap<u32, Owner>,
    inode_fail: HashMap<u32, f64>,
    recent_pids: VecDeque<u32>,
    // объём
    socks: HashMap<u64, SockAcc>,
    /// исчезнувшие из снимка сокеты: (учёт, когда)
    gone: HashMap<u64, (SockAcc, f64)>,
    destroyed: HashMap<u64, f64>,
    gen: u64,
    udp_socks: Vec<Sample>,
    listen_ports: HashSet<u16>,
    /// новые исходящие соединения для маяков: (exe, адрес, когда)
    fresh: Vec<(String, String, f64)>,
    udp_pend: HashMap<(bool, u16, String, u16), (u64, f64)>,
    acc: HashMap<String, [u64; 2]>,
    minute: i64,
    // куда
    dest_pend: HashMap<(String, String, u16), [u64; 2]>,
    open: HashMap<(u16, String, u16), Open>,
    conn_hour: HashMap<(String, String, u16), (u64, f64)>,
    dnsq: HashMap<(String, String, u16), (u64, f64, f64)>,
    who: HashMap<String, (String, u32, f64)>,
    last_dest_flush: f64,
    last_sweep: f64,
    // маяки и DNS
    beacons: beacon::Beacons,
    dnswatch: dnswatch::DnsWatch,
    dns_seen: HashMap<(String, u16), f64>,
    /// когда последний раз чистили dns_seen
    dns_seen_sweep: f64,
}

#[derive(Default)]
struct Status {
    traffic: bool,
    udp: bool,
    udp_err: Option<String>,
    destroy: bool,
    sni: bool,
    sni_err: Option<String>,
    dns_active: bool,
    dests_active: bool,
}

#[derive(Default)]
struct SniSt {
    /// (proto, lport, raddr, rport) -> (sni, alpn, когда)
    flows: HashMap<SockKey, (String, String, f64)>,
    count: u64,
}

pub struct Core {
    e: OnceLock<Arc<Engine>>,
    st: Mutex<St>,
    sni: Mutex<SniSt>,
    sni_cv: Condvar,
    udp_in: Mutex<UdpCounts>,
    status: Mutex<Status>,
}

fn add2(a: &mut [u64; 2], d: [u64; 2]) {
    a[0] += d[0];
    a[1] += d[1];
}

fn owner_of(st: &St, key: &SockKey, inode: u32) -> Option<Owner> {
    if let Some(o) = st.owners.get(key) {
        return Some(o.0.clone());
    }
    let any_rport = SockKey { rport: 0, ..key.clone() }; // принятые соединения движок пишет без порта
    if let Some(o) = st.owners.get(&any_rport) {
        return Some(o.0.clone());
    }
    (inode != 0).then(|| st.inode_owner.get(&inode).cloned()).flatten()
}

/// Записать байты на программу и адрес.
fn credit(st: &mut St, exe: &str, raddr: &str, rport: u16, d: [u64; 2]) {
    if d == [0, 0] {
        return;
    }
    add2(st.acc.entry(exe.to_string()).or_default(), d);
    add2(st.dest_pend.entry((exe.to_string(), raddr.to_string(), rport)).or_default(), d);
}

/// Недавние владельцы сокетов: их /proc/PID/fd смотрим первыми.
fn remember_pid(st: &mut St, pid: u32) {
    if let Some(i) = st.recent_pids.iter().position(|p| *p == pid) {
        st.recent_pids.remove(i);
    }
    st.recent_pids.push_back(pid);
    if st.recent_pids.len() > 64 {
        st.recent_pids.pop_front();
    }
}

/// Новое соединение с известным владельцем: открытые, число соединений, маяки.
fn note_conn(st: &mut St, key: &SockKey, exe: &str, pid: u32, born: f64, old: bool, open: bool) {
    if key.proto != "tcp" || st.listen_ports.contains(&key.lport) {
        return; // принятое соединение к нашему серверу
    }
    if open {
        let dom = st.names.get(&key.raddr).map(|n| n.0.clone());
        st.open.entry((key.lport, key.raddr.clone(), key.rport))
            .or_insert(Open { ts: born, exe: exe.to_string(), pid, domain: dom });
    }
    if !old {
        st.conn_hour.entry((exe.to_string(), key.raddr.clone(), key.rport)).or_default().0 += 1;
        st.fresh.push((exe.to_string(), key.raddr.clone(), born));
    }
}

fn close_open(st: &mut St, key: &(u16, String, u16), t: f64) {
    if let Some(c) = st.open.remove(key) {
        let dur = t - c.ts;
        let ch = st.conn_hour.entry((c.exe, key.1.clone(), key.2)).or_default();
        ch.1 = ch.1.max(dur);
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl Core {
    fn new() -> Self {
        Core { e: OnceLock::new(), st: Mutex::new(St::default()), sni: Mutex::new(SniSt::default()), sni_cv: Condvar::new(),
            udp_in: Mutex::new(HashMap::new()), status: Mutex::new(Status::default()) }
    }

    fn engine(&self) -> Option<&Arc<Engine>> {
        self.e.get()
    }

    // ---------------------------------------------------------- состояние источников
    fn set_destroy_events(&self, on: bool) {
        self.status.lock().unwrap_or_else(|p| p.into_inner()).destroy = on;
    }
    fn set_udp_counting(&self, on: bool) {
        self.status.lock().unwrap_or_else(|p| p.into_inner()).udp = on;
    }
    fn set_udp_error(&self, e: String) {
        self.status.lock().unwrap_or_else(|p| p.into_inner()).udp_err = Some(e);
    }
    fn set_sni(&self, on: bool, err: Option<String>) {
        let mut s = self.status.lock().unwrap_or_else(|p| p.into_inner());
        s.sni = on;
        s.sni_err = err;
    }
    fn udp_counting(&self) -> bool {
        self.status.lock().unwrap_or_else(|p| p.into_inner()).udp
    }
    fn hint_pids(&self) -> Vec<u32> {
        self.st.lock().unwrap_or_else(|p| p.into_inner()).recent_pids.iter().copied().collect()
    }

    // ---------------------------------------------------------- объём: TCP
    /// Снимок TCP-сокетов со счётчиками. initial — первый снимок после запуска: накопленное
    /// до нас не считаем. Возвращает inode, чьих владельцев надо найти.
    fn account_tcp(&self, t: f64, samples: Vec<Sample>, initial: bool) -> HashSet<u32> {
        let mut want = HashSet::new();
        let mut st = self.st.lock().unwrap_or_else(|p| p.into_inner());
        st.gen += 1;
        let gen = st.gen;
        let mut present: HashSet<(u16, String, u16)> = HashSet::new();
        st.listen_ports = samples.iter().filter(|s| s.listen).map(|s| s.key.lport).collect();
        for s in samples {
            if s.listen {
                continue;
            }
            present.insert((s.key.lport, s.key.raddr.clone(), s.key.rport));
            if st.destroyed.contains_key(&s.cookie) {
                continue;
            }
            if let Some((a, _)) = st.gone.remove(&s.cookie) {
                st.socks.insert(s.cookie, a); // пропал из одного снимка и вернулся
            }
            let acc = st.socks.entry(s.cookie).or_insert_with(|| SockAcc {
                key: s.key.clone(), inode: s.inode, last: if initial { [s.tx, s.rx] } else { [0, 0] }, pend: [0, 0],
                owner: None, born: t, gen, noted: false, old: initial,
            });
            let d = [s.tx.saturating_sub(acc.last[0]), s.rx.saturating_sub(acc.last[1])];
            acc.last = [s.tx.max(acc.last[0]), s.rx.max(acc.last[1])];
            acc.gen = gen;
            if s.inode != 0 {
                acc.inode = s.inode;
            }
            add2(&mut acc.pend, d);
            let (has_owner, inode, born) = (acc.owner.is_some(), acc.inode, acc.born);
            if !has_owner {
                let o = owner_of(&st, &s.key, inode);
                let retry = st.inode_fail.get(&inode).is_none_or(|f| t - f > 15.0);
                let acc = st.socks.get_mut(&s.cookie).unwrap();
                acc.owner = o;
                if acc.owner.is_none() {
                    if inode != 0 && retry {
                        want.insert(inode);
                    }
                    if t - born > 30.0 {
                        acc.pend = [0, 0]; // владельца так и не нашли
                    }
                    continue;
                }
            }
            let acc = st.socks.get_mut(&s.cookie).unwrap();
            let pend = std::mem::take(&mut acc.pend);
            let (exe, pid) = acc.owner.clone().unwrap();
            let first = !std::mem::replace(&mut acc.noted, true);
            let (born, old) = (acc.born, acc.old);
            credit(&mut st, &exe, &s.key.raddr, s.key.rport, pend);
            if first {
                note_conn(&mut st, &s.key, &exe, pid, born, old, true);
            }
        }
        // исчезнувшие сокеты держим ещё 30 с: рассылка о закрытии приходит позже снимка,
        // а владельца движок может назвать позже
        let gone: Vec<u64> = st.socks.iter().filter(|(_, a)| a.gen != gen).map(|(k, _)| *k).collect();
        for k in gone {
            let a = st.socks.remove(&k).unwrap();
            st.gone.insert(k, (a, t));
        }
        let waiting: Vec<u64> = st.gone.iter().filter(|(_, (a, _))| a.owner.is_none()).map(|(k, _)| *k).collect();
        for k in waiting {
            let (key, inode) = { let a = &st.gone[&k].0; (a.key.clone(), a.inode) };
            if let Some(o) = owner_of(&st, &key, inode) {
                let a = &mut st.gone.get_mut(&k).unwrap().0;
                let pend = std::mem::take(&mut a.pend);
                a.owner = Some(o.clone());
                let first = !std::mem::replace(&mut a.noted, true);
                let (born, old) = (a.born, a.old);
                credit(&mut st, &o.0, &key.raddr, key.rport, pend);
                if first {
                    note_conn(&mut st, &key, &o.0, o.1, born, old, false);
                }
            }
        }
        st.gone.retain(|_, (_, ts)| t - *ts < 30.0);
        st.destroyed.retain(|_, ts| t - *ts < 30.0);
        // закрытые соединения: их больше нет в списке ядра
        let gone: Vec<_> = st.open.iter().filter(|(k, o)| o.ts < t - 2.0 && !present.contains(*k)).map(|(k, _)| k.clone()).collect();
        for k in gone {
            close_open(&mut st, &k, t);
        }
        drop(st);
        let mut s = self.status.lock().unwrap_or_else(|p| p.into_inner());
        s.traffic = true;
        s.dests_active = true;
        want
    }

    /// Сокет уничтожен (рассылка ядра): последние байты с прошлого опроса.
    fn tcp_destroyed(&self, t: f64, s: Sample) {
        let mut st = self.st.lock().unwrap_or_else(|p| p.into_inner());
        st.destroyed.insert(s.cookie, t);
        let mut a = st.socks.remove(&s.cookie).or_else(|| st.gone.remove(&s.cookie).map(|g| g.0)).unwrap_or(SockAcc {
            key: s.key.clone(), inode: 0, last: [0, 0], pend: [0, 0], owner: None, born: t, gen: 0, noted: false, old: false,
        });
        let d = [s.tx.saturating_sub(a.last[0]), s.rx.saturating_sub(a.last[1])];
        a.last = [s.tx.max(a.last[0]), s.rx.max(a.last[1])];
        add2(&mut a.pend, d);
        if a.owner.is_none() {
            a.owner = owner_of(&st, &s.key, a.inode);
        }
        match a.owner.clone() {
            Some((exe, pid)) => {
                let pend = std::mem::take(&mut a.pend);
                credit(&mut st, &exe, &s.key.raddr, s.key.rport, pend);
                if !a.noted {
                    note_conn(&mut st, &s.key, &exe, pid, a.born, a.old, false);
                }
            }
            None => {
                st.gone.insert(s.cookie, (a, t)); // владельца назовут позже
            }
        }
        close_open(&mut st, &(s.key.lport, s.key.raddr.clone(), s.key.rport), t);
    }

    // ---------------------------------------------------------- объём: UDP
    fn add_udp_counts(&self, c: UdpCounts) {
        let mut m = self.udp_in.lock().unwrap_or_else(|p| p.into_inner());
        for (k, v) in c {
            *m.entry(k).or_default() += v;
        }
    }

    /// Счётчики пакетов UDP -> программы. udp — сокеты UDP (для владельцев по порту).
    fn account_udp(&self, t: f64, udp: Vec<Sample>) -> HashSet<u32> {
        let counts = std::mem::take(&mut *self.udp_in.lock().unwrap_or_else(|p| p.into_inner()));
        let mut want = HashSet::new();
        let mut st = self.st.lock().unwrap_or_else(|p| p.into_inner());
        st.udp_socks = udp;
        for (k, v) in counts {
            st.udp_pend.entry(k).or_insert((0, t)).0 += v;
        }
        let pend: Vec<_> = st.udp_pend.drain().collect();
        for ((tx, lport, raddr, rport), (n, first)) in pend {
            let exact = SockKey { proto: "udp", lport, raddr: raddr.clone(), rport };
            let mut owner = st.owners.get(&exact).map(|o| o.0.clone());
            let mut connected = owner.is_some();
            if owner.is_none() {
                let sock = st.udp_socks.iter().find(|s| s.key.lport == lport && s.key.raddr == raddr && s.key.rport == rport)
                    .or_else(|| st.udp_socks.iter().find(|s| s.key.lport == lport && s.key.raddr.is_empty()))
                    .map(|s| (s.inode, !s.key.raddr.is_empty()));
                if let Some((inode, conn)) = sock {
                    connected = conn;
                    owner = st.inode_owner.get(&inode).cloned();
                    if owner.is_none() && inode != 0 && st.inode_fail.get(&inode).is_none_or(|f| t - f > 15.0) {
                        want.insert(inode);
                    }
                }
            }
            match owner {
                Some((exe, _)) => {
                    let (a, pt) = if connected { (raddr.as_str(), rport) } else { ("*", 0) };
                    credit(&mut st, &exe, a, pt, if tx { [n, 0] } else { [0, n] });
                }
                None if t - first < 15.0 => {
                    st.udp_pend.insert((tx, lport, raddr, rport), (n, first));
                }
                None => {}
            }
        }
        want
    }

    fn set_inode_owners(&self, want: &HashSet<u32>, found: HashMap<u32, Owner>) {
        let t = now();
        let mut st = self.st.lock().unwrap_or_else(|p| p.into_inner());
        if st.inode_owner.len() > CACHE_MAX {
            st.inode_owner.clear();
            st.inode_owner.shrink_to_fit(); // иначе таблица остаётся прежнего размера навсегда
        }
        for ino in want {
            match found.get(ino) {
                Some(o) => {
                    st.inode_owner.insert(*ino, o.clone());
                    remember_pid(&mut st, o.1);
                }
                None => {
                    st.inode_fail.insert(*ino, t);
                }
            }
        }
    }

    // ---------------------------------------------------------- SNI
    /// Имя сайта из ClientHello исходящего соединения.
    pub fn on_sni(&self, proto: &'static str, lport: u16, raddr: &str, rport: u16, sni: &str, alpn: Option<&str>) {
        let raddr = raddr.strip_prefix("::ffff:").unwrap_or(raddr);
        let t = now();
        {
            let mut s = self.sni.lock().unwrap_or_else(|p| p.into_inner());
            s.flows.insert(SockKey { proto, lport, raddr: raddr.into(), rport }, (sni.into(), alpn.unwrap_or("").into(), t));
            s.count += 1;
        }
        self.sni_cv.notify_all();
        {
            let mut st = self.st.lock().unwrap_or_else(|p| p.into_inner());
            if st.names.get(raddr).is_none_or(|n| n.1 == "sni") {
                st.names.insert(raddr.into(), (sni.into(), "sni", t));
            }
            if let Some(c) = st.open.get_mut(&(lport, raddr.to_string(), rport)) {
                c.domain = Some(sni.into());
            }
        }
        if let Some(e) = self.engine() {
            e.store.x("UPDATE flows SET domain=?, domain_src='sni' WHERE raddr=? AND rport=? AND kind='out' AND \
                (domain IS NULL OR domain_src != 'sni')", &[p(sni), p(raddr), p(rport)]);
        }
    }

    /// Имя для соединения без DNS-имени: SNI этого соединения (подождать немного) или адреса.
    fn conn_domain(&self, proto: &str, sport: u16, raddr: &str, rport: u16) -> Option<String> {
        let proto: &'static str = if proto == "udp" { "udp" } else { "tcp" };
        let key = SockKey { proto, lport: sport, raddr: raddr.into(), rport };
        // сокет давно виден в снимках — ClientHello уже прошёл бы, ждать нечего
        let old = proto == "tcp" && self.sock_born(&key).is_some_and(|b| now() - b > 0.5);
        let wait = sport != 0 && TLS_PORTS.contains(&rport) && !old && self.status.lock().unwrap_or_else(|p| p.into_inner()).sni;
        let deadline = std::time::Instant::now() + SNI_WAIT;
        let mut s = self.sni.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if let Some(f) = s.flows.get(&key) {
                return Some(f.0.clone());
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if !wait || left.is_zero() {
                break;
            }
            s = self.sni_cv.wait_timeout(s, left).unwrap_or_else(|p| p.into_inner()).0;
        }
        drop(s);
        let st = self.st.lock().unwrap_or_else(|p| p.into_inner());
        st.names.get(raddr).filter(|n| n.1 == "sni" && now() - n.2 < 3600.0).map(|n| n.0.clone())
    }

    /// Когда сокет впервые попал в снимок ядра.
    fn sock_born(&self, key: &SockKey) -> Option<f64> {
        self.st.lock().unwrap_or_else(|p| p.into_inner()).socks.values().find(|a| a.key == *key).map(|a| a.born)
    }

    fn sni_status(&self) -> Value {
        let s = self.status.lock().unwrap_or_else(|p| p.into_inner());
        json!({"active": s.sni, "error": s.sni_err, "seen": self.sni.lock().unwrap_or_else(|p| p.into_inner()).count, "quic": true})
    }

    // ---------------------------------------------------------- DNS
    /// Программа спросила имя (запрос, пойманный на UDP :53).
    pub fn on_dns_query(&self, exe: &str, pid: u32, qname: &str, qtype: u16) {
        if pid == crate::sys::my_pid() || matches!(short(exe).as_str(), "systemd-resolved" | "systemd-resolve") {
            return; // свои запросы и запросы резолвера наверх (их уже видно от программ)
        }
        self.status.lock().unwrap_or_else(|p| p.into_inner()).dns_active = true;
        let t = now();
        let q = qname.to_lowercase().trim_end_matches('.').to_string();
        let mut st = self.st.lock().unwrap_or_else(|p| p.into_inner());
        let r = st.dnsq.entry((exe.to_string(), q.clone(), qtype)).or_insert((0, 0.0, 0.0));
        r.0 += 1;
        if r.1 == 0.0 {
            r.1 = t;
        }
        r.2 = t;
        if st.who.len() > 20000 {
            st.who.clear();
            st.who.shrink_to_fit();
        }
        st.who.insert(q, (exe.to_string(), pid, t));
        remember_pid(&mut st, pid);
    }

    /// Ответ DNS (имя, тип, код) — в окно поиска DGA и туннелей.
    pub fn on_dns_response(&self, qname: &str, qtype: u16, rcode: u8) {
        let Some(e) = self.engine() else { return };
        let monitor = !e.learning();
        let t = now();
        let alerts = {
            let mut st = self.st.lock().unwrap_or_else(|p| p.into_inner());
            // ответ резолвера программе и ответ сервера резолверу — один и тот же вопрос
            let k = (qname.to_string(), qtype);
            if st.dns_seen.get(&k).is_some_and(|s| t - s < 2.0) {
                return;
            }
            // чистка не чаще раза в 5 с (не на каждый пакет); жёсткий предел — сброс
            if st.dns_seen.len() > 20000 && t - st.dns_seen_sweep > 5.0 {
                st.dns_seen_sweep = t;
                st.dns_seen.retain(|_, s| t - *s < 2.0);
            }
            if st.dns_seen.len() > 40000 {
                st.dns_seen.clear();
                st.dns_seen.shrink_to_fit();
            }
            st.dns_seen.insert(k, t);
            let St { dnswatch, who, .. } = &mut *st;
            let who_f = |names: &[&str]| -> Option<String> {
                let mut c: HashMap<&str, usize> = HashMap::new();
                for n in names {
                    if let Some(w) = who.get(*n).filter(|w| t - w.2 < 600.0) {
                        *c.entry(w.0.as_str()).or_default() += 1;
                    }
                }
                c.into_iter().max_by_key(|x| x.1).map(|x| x.0.to_string())
            };
            dnswatch.on_query(t, qname, qtype, rcode, monitor, &who_f)
        };
        for a in alerts {
            e.raise(a.severity, "dns", &a.exe, &a.key, a.title, &a.detail, a.reasons, vec![], None, None);
        }
    }

    // ---------------------------------------------------------- запись
    /// Раз в секунду: конец минуты — в базу и проверка часа; раз в минуту — адреса и DNS.
    fn maint(&self, t: f64) {
        let Some(e) = self.engine().cloned() else { return };
        let minute = (t / 60.0) as i64;
        let (rows, check, dest_rows, dnsq_rows) = {
            let mut st = self.st.lock().unwrap_or_else(|p| p.into_inner());
            let mut rows = Vec::new();
            let mut check = false;
            if st.minute == 0 {
                st.minute = minute;
            }
            if minute != st.minute {
                let m = st.minute;
                rows = st.acc.drain().filter(|(_, v)| v[0] > 0 || v[1] > 0).map(|(exe, v)| (m * 60, exe, v)).collect();
                st.minute = minute;
                check = true;
            }
            let (mut dest_rows, mut dnsq_rows) = (Vec::new(), Vec::new());
            if t - st.last_dest_flush >= 60.0 {
                st.last_dest_flush = t;
                let hour = (t / 3600.0).floor() * 3600.0;
                let pend = std::mem::take(&mut st.dest_pend);
                let mut ch = std::mem::take(&mut st.conn_hour);
                // открытые долгие соединения тоже учитываем как «самое долгое»
                for (k, c) in &st.open {
                    let d = t - c.ts;
                    let e = ch.entry((c.exe.clone(), k.1.clone(), k.2)).or_default();
                    if d > 60.0 && d > e.1 {
                        e.1 = d;
                    }
                }
                let keys: HashSet<_> = pend.keys().chain(ch.keys()).cloned().collect();
                for k in keys {
                    let d = pend.get(&k).copied().unwrap_or_default();
                    let (n, mx) = ch.get(&k).copied().unwrap_or_default();
                    if d == [0, 0] && n == 0 && mx == 0.0 {
                        continue;
                    }
                    let dom = (k.1 != "*").then(|| st.names.get(&k.1).map(|x| x.0.clone())).flatten();
                    dest_rows.push((hour, k, dom, d, n, mx));
                }
                dnsq_rows = std::mem::take(&mut st.dnsq).into_iter().collect();
            }
            if t - st.last_sweep > 30.0 {
                st.last_sweep = t;
                if st.owners.len() > CACHE_MAX {
                    st.owners.retain(|_, v| t - v.1 < 3600.0);
                    if st.owners.len() > CACHE_MAX {
                        st.owners.clear();
                    }
                    st.owners.shrink_to_fit();
                }
                if st.names.len() > CACHE_MAX {
                    st.names.retain(|_, v| t - v.2 < 3600.0);
                    if st.names.len() > CACHE_MAX {
                        st.names.clear();
                    }
                    st.names.shrink_to_fit();
                }
                st.inode_fail.retain(|_, f| t - *f < 60.0);
                if st.open.len() > CACHE_MAX {
                    // потерянные закрытия: убрать самые старые
                    let mut v: Vec<_> = st.open.iter().map(|(k, o)| (o.ts, k.clone())).collect();
                    v.sort_by(|a, b| a.0.total_cmp(&b.0));
                    for (_, k) in v.into_iter().take(CACHE_MAX / 5) {
                        st.open.remove(&k);
                    }
                    st.open.shrink_to_fit();
                }
                drop(st);
                self.sni.lock().unwrap_or_else(|p| p.into_inner()).flows.retain(|_, v| t - v.2 < 3600.0);
            }
            (rows, check, dest_rows, dnsq_rows)
        };
        for (ts, exe, v) in rows {
            e.store.x("INSERT INTO traffic(ts, exe, tx, rx) VALUES(?,?,?,?) ON CONFLICT(ts, exe) \
                DO UPDATE SET tx=tx+excluded.tx, rx=rx+excluded.rx", &[p(ts), p(exe), p(v[0]), p(v[1])]);
        }
        for (hour, (exe, addr, port), dom, d, n, mx) in dest_rows {
            e.store.x("INSERT INTO dest_hour(ts, exe, raddr, rport, domain, tx, rx, conns, max_dur) VALUES(?,?,?,?,?,?,?,?,?) \
                ON CONFLICT(ts, exe, raddr, rport) DO UPDATE SET domain=COALESCE(excluded.domain, domain), \
                tx=tx+excluded.tx, rx=rx+excluded.rx, conns=conns+excluded.conns, max_dur=MAX(max_dur, excluded.max_dur)",
                &[p(hour), p(exe), p(addr), p(port), p(dom), p(d[0]), p(d[1]), p(n), p(mx)]);
        }
        for ((exe, q, ty), (n, f, l)) in dnsq_rows {
            e.store.x("INSERT INTO dnsq(exe, qname, qtype, count, first_seen, last_seen) VALUES(?,?,?,?,?,?) \
                ON CONFLICT(exe, qname, qtype) DO UPDATE SET count=count+excluded.count, last_seen=excluded.last_seen",
                &[p(exe), p(q), p(ty), p(n), p(f), p(l)]);
        }
        if check {
            check_hour(&e, t);
        }
        self.beacons(&e);
    }

    /// Новые исходящие соединения -> поиск маяков; тревога о новом маяке к неизвестному адресу.
    fn beacons(&self, e: &Arc<Engine>) {
        let fresh = std::mem::take(&mut self.st.lock().unwrap_or_else(|p| p.into_inner()).fresh);
        if fresh.is_empty() {
            return;
        }
        let learning = e.learning();
        let profs: HashMap<String, Value> = {
            let st = e.lock();
            fresh.iter().filter_map(|f| st.profile.get(&f.0).map(|p| (f.0.clone(), p.clone()))).collect()
        };
        let found = {
            let mut st = self.st.lock().unwrap_or_else(|p| p.into_inner());
            let mut found = Vec::new();
            for (exe, raddr, ts) in fresh {
                let name = st.names.get(&raddr).cloned();
                let known = profs.get(&exe).is_some_and(|p| host_known(p, &raddr, name.as_ref().map(|n| n.0.as_str())));
                let dest = name.filter(|n| n.1 == "dns").map(|n| n.0).unwrap_or(raddr);
                found.extend(st.beacons.on_connect(&exe, &dest, ts, known));
            }
            found
        };
        for b in found {
            if b.known || any_hosts(&short(&b.exe)) || learning {
                continue;
            }
            let ivs = beacon::iv(b.interval);
            e.raise("critical", "beacon", &b.exe, &format!("beacon:{}|{}", b.exe, b.dest),
                tl("Регулярные подключения к новому адресу (маяк)"), &tr!("{} → {} каждые {}", short(&b.exe), b.dest, ivs),
                vec![("critical", tr!("Программа подключается к {} каждые {} (разброс {}%), уже {} раз. Этого \
                    адреса нет в её профиле.", b.dest, ivs, format!("{:.0}", b.jitter * 100.0), b.count)),
                    ("info", tl("Так заражённая программа «отмечается» у сервера управления и ждёт команд. Обычные \
                        программы делают так для проверки обновлений или синхронизации — но на известные им адреса.").into())],
                vec![], None, None);
        }
    }

    // ---------------------------------------------------------- выдача
    fn open_list(&self, e: &Engine, min_age: f64) -> Vec<Value> {
        let t = now();
        let items: Vec<(u16, String, u16, f64, String, u32, Option<String>)> = {
            let st = self.st.lock().unwrap_or_else(|p| p.into_inner());
            st.open.iter().filter(|(_, c)| t - c.ts >= min_age)
                .map(|(k, c)| {
                    let dom = c.domain.clone().or_else(|| st.names.get(&k.1).map(|n| n.0.clone()));
                    (k.0, k.1.clone(), k.2, c.ts, c.exe.clone(), c.pid, dom)
                })
                .collect()
        };
        let profs: HashMap<String, Value> = {
            let st = e.lock();
            items.iter().filter_map(|i| st.profile.get(&i.4).map(|p| (i.4.clone(), p.clone()))).collect()
        };
        let mut out: Vec<Value> = items.into_iter().map(|(lport, raddr, rport, ts, exe, pid, dom)| {
            let age = t - ts;
            let mut dest = dest_info(&raddr, dom.as_deref(), None);
            let scope = dest["scope"].as_str().unwrap_or("").to_string();
            let pur = purpose::classify_flow(dom.as_deref(), Some(rport as i64), Some("tcp"), &scope);
            dest["purpose"] = pur.clone();
            let known = profs.get(&exe).is_some_and(|p| host_known(p, &raddr, dom.as_deref()));
            json!({"exe": exe, "pid": pid, "raddr": raddr, "rport": rport, "lport": lport, "domain": dom, "age": age,
                "dest": dest, "purpose": pur, "known": known, "long": age >= LONG_CONN})
        }).collect();
        out.sort_by(|a, b| b["age"].as_f64().unwrap_or(0.0).total_cmp(&a["age"].as_f64().unwrap_or(0.0)));
        out
    }

    fn beacon_list(&self) -> Vec<Value> {
        self.st.lock().unwrap_or_else(|p| p.into_inner()).beacons.list()
    }
}

/// Отправлено за последний час против нормы профиля.
fn check_hour(e: &Arc<Engine>, t: f64) {
    let rows = e.store.q("SELECT exe, SUM(tx) tx, SUM(rx) rx FROM traffic WHERE ts > ? GROUP BY exe", &[p(t - 3600.0)]);
    let since = e.lock().state.get("traffic_since").and_then(|v| v.as_f64()).unwrap_or(t);
    let learning = e.learning() || t - since < WARMUP;
    let mut alerts = Vec::new();
    {
        let mut st = e.lock();
        let mut changed = false;
        for r in &rows {
            let exe = r["exe"].as_str().unwrap_or("");
            let tx = r["tx"].as_f64().unwrap_or(0.0);
            let prof = st.profile.get(exe).cloned();
            let mx = prof.as_ref().and_then(|p| p["max_tx_hour"].as_f64()).unwrap_or(0.0);
            if learning || any_hosts(&short(exe)) {
                if prof.is_some() && tx > mx {
                    st.profile.entry(exe)["max_tx_hour"] = json!(tx as i64);
                    changed = true;
                }
                continue;
            }
            let limit = if prof.is_some() { (mx * 5.0).max(mx + 200.0 * MB).max(MIN_ALERT) } else { UNKNOWN_ALERT };
            if tx > limit {
                alerts.push((exe.to_string(), tx, mx, if tx > (limit * 3.0).max(500.0 * MB) { "critical" } else { "warning" }));
            }
        }
        if changed {
            st.profile.dirty = true;
            st.profile.save();
        }
    }
    for (exe, tx, mx, sev) in alerts {
        let reasons: Vec<Flag> = vec![
            ("serious", tr!("За последний час программа отправила {}; при обучении — не больше {} в час.", human(tx), human(mx))),
            ("info", tl("Так выглядит резервное копирование, выгрузка файлов, git push или docker push — но и кража данных.").into()),
            ("info", tl("Куда — во вкладке «Трафик» и на странице программы.").into()),
        ];
        e.raise(sev, "traffic", &exe, &format!("traffic:{exe}"), tl("Большая отправка данных"),
            &tr!("{}: отправлено {} за час, обычно до {}", short(&exe), human(tx), human(mx)), reasons,
            vec![json!({"label": tr!("Это нормально: поднять предел до {}", human(tx * 1.5)), "type": "limit",
                "field": "max_tx_hour", "value": (tx * 1.5) as i64})], None, None);
    }
}

// ---------------------------------------------------------------- выдача в API
fn n(v: &Value) -> f64 {
    v.as_f64().unwrap_or(0.0)
}

/// Сводка по адресам за период: объём, соединения, самое долгое, назначение.
fn dest_rows(e: &Engine, hours: i64, exe: Option<&str>) -> Vec<Row> {
    let since = now() - hours as f64 * 3600.0;
    let mut args = vec![p(since)];
    let mut w = "ts >= ?".to_string();
    if let Some(x) = exe {
        w += " AND exe = ?";
        args.push(p(x));
    }
    let rows = e.store.q(&format!("SELECT exe, raddr, rport, MAX(domain) domain, SUM(tx) tx, SUM(rx) rx, SUM(conns) conns, \
        MAX(max_dur) max_dur, MAX(ts) last FROM dest_hour WHERE {w} GROUP BY exe, raddr, rport"), &args);
    let mut out = Vec::new();
    for mut r in rows {
        let raddr = r["raddr"].as_str().unwrap_or("").to_string();
        if raddr != "*" && is_loopback(&raddr) {
            continue;
        }
        let domain = r["domain"].as_str().map(str::to_string);
        let mut dest = if raddr != "*" {
            dest_info(&raddr, domain.as_deref(), None)
        } else {
            json!({"ip": "*", "scope": "internet", "scope_text": tl("разные адреса (UDP)"), "domain": null})
        };
        let scope = dest["scope"].as_str().unwrap_or("").to_string();
        let pur = purpose::classify_flow(domain.as_deref(), r["rport"].as_i64(), Some("tcp"), &scope);
        dest["purpose"] = pur.clone();
        r.insert("dest".into(), dest);
        r.insert("purpose".into(), pur);
        out.push(r);
    }
    out.sort_by(|a, b| (n(&b["tx"]) + n(&b["rx"])).total_cmp(&(n(&a["tx"]) + n(&a["rx"]))));
    out
}

fn dnsq_rows(e: &Engine, exe: Option<&str>, orphan: bool, hours: i64) -> Vec<Value> {
    let mut args = vec![p(now() - hours as f64 * 3600.0)];
    let mut w = "d.last_seen >= ?".to_string();
    if let Some(x) = exe {
        w += " AND d.exe = ?";
        args.push(p(x));
    }
    let rows = e.store.q(&format!("SELECT d.*, EXISTS(SELECT 1 FROM flows f WHERE f.exe = d.exe AND \
        (f.domain = d.qname OR f.domain LIKE '%.' || d.qname)) connected FROM dnsq d WHERE {w} \
        ORDER BY d.last_seen DESC LIMIT 1500"), &args);
    let mut out = Vec::new();
    for mut r in rows {
        let connected = r["connected"].as_i64().unwrap_or(0) != 0;
        if orphan && connected {
            continue;
        }
        let q = r["qname"].as_str().unwrap_or("").to_string();
        r.insert("connected".into(), json!(connected));
        r.insert("name".into(), json!(short(r["exe"].as_str().unwrap_or(""))));
        r.insert("purpose".into(), purpose::classify(Some(&q)));
        r.insert("dga".into(), json!(dnswatch::dga_score(&q)));
        out.push(Value::Object(r));
        if out.len() >= 800 {
            break;
        }
    }
    out
}

/// Категории назначения: cat -> {cat, label, tx, rx, n[, hosts]}.
fn cats_of(rows: &[Row], hosts: bool) -> Vec<Value> {
    let mut cats: Vec<Value> = Vec::new();
    for r in rows {
        let cat = r["purpose"]["cat"].clone();
        let i = match cats.iter().position(|c| c["cat"] == cat) {
            Some(i) => i,
            None => {
                let mut c = json!({"cat": cat, "label": r["purpose"]["label"], "tx": 0, "rx": 0, "n": 0});
                if hosts {
                    c["hosts"] = json!([]);
                }
                cats.push(c);
                cats.len() - 1
            }
        };
        let c = &mut cats[i];
        c["tx"] = json!(n(&c["tx"]) as i64 + n(&r["tx"]) as i64);
        c["rx"] = json!(n(&c["rx"]) as i64 + n(&r["rx"]) as i64);
        c["n"] = json!(n(&c["n"]) as i64 + 1);
        if hosts && c["hosts"].as_array().is_some_and(|h| h.len() < 6) {
            let h = r.get("domain").filter(|d| d.is_string()).or(r.get("raddr")).cloned().unwrap_or(Value::Null);
            c["hosts"].as_array_mut().unwrap().push(h);
        }
    }
    cats
}

fn sort_cats(cats: &mut [Value], with_n: bool) {
    let w = |c: &Value| n(&c["tx"]) + n(&c["rx"]) + if with_n { n(&c["n"]) } else { 0.0 };
    cats.sort_by(|a, b| w(b).total_cmp(&w(a)));
}

pub struct Traffic {
    core: Arc<Core>,
}

pub fn new() -> Arc<dyn Feature> {
    Arc::new(Traffic { core: Arc::new(Core::new()) })
}

impl Traffic {
    fn traffic(&self, e: &Engine, hours: i64) -> Value {
        let t = now();
        let since = t - hours as f64 * 3600.0;
        let profs = e.lock().profile.progs.clone();
        let top: Vec<Value> = e.store.q("SELECT exe, SUM(tx) tx, SUM(rx) rx FROM traffic WHERE ts > ? GROUP BY exe \
            ORDER BY tx DESC LIMIT 40", &[p(since)]).into_iter().map(|mut r| {
            let exe = r["exe"].as_str().unwrap_or("").to_string();
            r.insert("name".into(), json!(short(&exe)));
            r.insert("max_tx_hour".into(), profs.get(&exe).map(|p| p["max_tx_hour"].clone()).unwrap_or(Value::Null));
            Value::Object(r)
        }).collect();
        let step: i64 = if hours > 6 { 3600 } else { 300 };
        let per: HashMap<i64, Row> = e.store.q("SELECT CAST(ts / ? AS INT) b, SUM(tx) tx, SUM(rx) rx FROM traffic \
            WHERE ts > ? GROUP BY b", &[p(step), p(since)]).into_iter().map(|r| (r["b"].as_i64().unwrap_or(0), r)).collect();
        let first = (since as i64) / step + 1;
        let series: Vec<Value> = (first..=(t as i64) / step).map(|b| {
            let r = per.get(&b);
            json!({"t": b * step, "tx": r.map(|r| n(&r["tx"]) as i64).unwrap_or(0), "rx": r.map(|r| n(&r["rx"]) as i64).unwrap_or(0)})
        }).collect();
        let since_v = e.lock().state.get("traffic_since").cloned().unwrap_or(Value::Null);
        json!({"beacons": self.core.beacon_list(), "since": since_v, "active": self.core.status.lock().unwrap_or_else(|p| p.into_inner()).traffic,
            // страны и состояние базы стран подставляет модуль блокировки (geo) через amend_get
            "geo": null, "top": top, "series": series, "step": step, "countries": []})
    }

    fn dests(&self, e: &Engine, hours: i64, exe: Option<&str>, cat: Option<&str>) -> Value {
        let mut rows = dest_rows(e, hours, exe);
        let mut cats = cats_of(&rows, false);
        sort_cats(&mut cats, false);
        if let Some(c) = cat {
            rows.retain(|r| r["purpose"]["cat"] == c);
        }
        for r in rows.iter_mut() {
            let name = short(r["exe"].as_str().unwrap_or(""));
            r.insert("name".into(), json!(name));
        }
        rows.truncate(600);
        let open: Vec<Value> = self.core.open_list(e, 60.0).into_iter().take(200).map(|mut c| {
            c["name"] = json!(short(c["exe"].as_str().unwrap_or("")));
            c
        }).collect();
        json!({"rows": rows, "cats": cats, "categories": purpose::categories_public(), "open": open})
    }

    /// Поля /api/program: назначение, адреса, DNS, открытые соединения, объём, маяки.
    fn program(&self, e: &Arc<Engine>, exe: &str, out: &mut Map<String, Value>) {
        let t = now();
        let tr = e.store.q("SELECT SUM(tx) tx, SUM(rx) rx FROM traffic WHERE exe=? AND ts > ?", &[p(exe), p(t - 86400.0)])
            .into_iter().next().unwrap_or_default();
        let drows = dest_rows(e, 24 * 7, Some(exe));
        let mut cats = cats_of(&drows, true);
        if drows.is_empty() {
            // объёма ещё нет — по соединениям
            let flows: Vec<Row> = e.store.q("SELECT raddr, domain FROM flows WHERE exe=? AND kind != 'listen' \
                ORDER BY last_seen DESC", &[p(exe)]).into_iter().filter_map(|mut f| {
                let raddr = f["raddr"].as_str().unwrap_or("").to_string();
                let scope = scope_of(&raddr).0;
                if matches!(scope, "local" | "multicast") {
                    return None;
                }
                f.insert("purpose".into(), purpose::classify_flow(f["domain"].as_str(), None, None, scope));
                f.insert("tx".into(), json!(0));
                f.insert("rx".into(), json!(0));
                Some(f)
            }).collect();
            cats = cats_of(&flows, true);
        }
        sort_cats(&mut cats, true);
        out.insert("purposes".into(), json!(cats));
        out.insert("dests".into(), json!(drows.into_iter().take(100).collect::<Vec<_>>()));
        out.insert("dnsq".into(), json!(dnsq_rows(e, Some(exe), false, 24 * 30).into_iter().take(200).collect::<Vec<_>>()));
        out.insert("open_conns".into(), json!(self.core.open_list(e, 60.0).into_iter().filter(|c| c["exe"] == exe).take(50)
            .collect::<Vec<_>>()));
        out.insert("traffic_24h".into(), Value::Object(tr));
        out.insert("beacons".into(), json!(self.core.beacon_list().into_iter().filter(|b| b["exe"] == exe).collect::<Vec<_>>()));
    }

}

fn hours_of(qs: &Qs, default: i64) -> i64 {
    qs.get("hours").and_then(|v| v.parse::<i64>().ok()).unwrap_or(default).clamp(1, 720)
}

impl Feature for Traffic {
    fn name(&self) -> &'static str {
        "traffic"
    }

    fn start(&self, e: Arc<Engine>) -> Vec<SourceStatus> {
        let _ = self.core.e.set(e.clone());
        {
            let mut st = e.lock();
            if !st.state.contains_key("traffic_since") {
                st.state.insert("traffic_since".into(), json!(now()));
                e.save_state(&st);
            }
        }
        #[cfg(target_os = "linux")]
        let (mut poller, statuses) = linux::start(&self.core);
        #[cfg(not(target_os = "linux"))]
        let statuses = {
            let msg = tl("в Windows пока нет").to_string();
            self.core.set_sni(false, Some(msg.clone()));
            vec![
                SourceStatus { name: "traffic", ok: false, error: Some(tr!("объём трафика: {}", msg)) },
                SourceStatus { name: "sni", ok: false, error: Some(tr!("имена сайтов (SNI): {}", msg)) },
                SourceStatus { name: "dnsq", ok: false, error: Some(tr!("DNS-запросы программ: {}", msg)) },
            ]
        };
        let core = self.core.clone();
        let _ = std::thread::Builder::new().name("traffic".into()).spawn(move || loop {
            let t = now();
            // ошибка в одном проходе не должна останавливать учёт
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                #[cfg(target_os = "linux")]
                if let Some(p) = poller.as_mut() {
                    p.poll(&core, t);
                }
                core.maint(t);
            }));
            if r.is_err() {
                eprintln!("! traffic: внутренняя ошибка учёта");
            }
            std::thread::sleep(Duration::from_secs(1));
        });
        statuses
    }

    fn get(&self, e: &Arc<Engine>, path: &str, qs: &Qs) -> Option<ApiResult> {
        if qs.get("host").is_some_and(|h| !h.is_empty() && h != "local") {
            return None; // другой компьютер — не наш ответ
        }
        let exe = qs.get("exe").map(|s| s.as_str()).filter(|s| !s.is_empty());
        Some(Ok(match path {
            "/api/traffic" => self.traffic(e, hours_of(qs, 24)),
            "/api/dests" => self.dests(e, hours_of(qs, 24), exe, qs.get("cat").map(|s| s.as_str()).filter(|s| !s.is_empty())),
            "/api/dnsq" => json!(dnsq_rows(e, exe, qs.get("orphan").is_some_and(|v| v == "1"), hours_of(qs, 24))),
            _ => return None,
        }))
    }

    fn summary(&self, e: &Engine, out: &mut Map<String, Value>) {
        let t = now();
        let sum = |col: &str| e.store.n(&format!("SELECT COALESCE(SUM({col}), 0) FROM traffic WHERE ts > ?"), &[p(t - 3600.0)]);
        let (active, dns_active, dests_active) = {
            let s = self.core.status.lock().unwrap_or_else(|p| p.into_inner());
            (s.traffic, s.dns_active, s.dests_active)
        };
        out.insert("traffic_active".into(), json!(active));
        out.insert("tx_1h".into(), json!(sum("tx") as i64));
        out.insert("rx_1h".into(), json!(sum("rx") as i64));
        out.insert("beacons_unknown".into(), json!(self.core.beacon_list().iter().filter(|b| b["known"] != true).count()));
        out.insert("sni".into(), self.core.sni_status());
        out.insert("dns_per_program".into(), json!(dns_active));
        out.insert("dests_active".into(), json!(dests_active));
        out.insert("long_conns".into(), json!(self.core.open_list(e, LONG_CONN).iter().filter(|c| c["known"] != true).count()));
    }

    fn amend_get(&self, e: &Arc<Engine>, path: &str, qs: &Qs, out: &mut Value) {
        if path != "/api/program" || qs.get("host").is_some_and(|h| !h.is_empty() && h != "local") {
            return;
        }
        let Some(exe) = out["exe"].as_str().map(str::to_string) else { return };
        let Some(out) = out.as_object_mut() else { return };
        self.program(e, &exe, out);
    }

    fn conn_domain(&self, proto: &str, sport: u16, raddr: &str, rport: u16) -> Option<String> {
        self.core.conn_domain(proto, sport, raddr, rport)
    }

    fn on_dns(&self, _e: &Arc<Engine>, ip: &str, name: &str) {
        let mut st = self.core.st.lock().unwrap_or_else(|p| p.into_inner());
        if st.names.len() > CACHE_MAX {
            let t = now();
            st.names.retain(|_, v| t - v.2 < 3600.0);
            if st.names.len() > CACHE_MAX {
                st.names.clear();
            }
            st.names.shrink_to_fit();
        }
        st.names.insert(ip.to_string(), (name.to_lowercase(), "dns", now()));
    }

    fn on_conn(&self, e: &Arc<Engine>, c: &ConnCtx) {
        if c.local || c.kind == "listen" || c.info.pid == 0 {
            return;
        }
        let t = now();
        let exe = c.info.exe.clone();
        let pid = c.info.pid;
        let prof = e.lock().profile.get(&exe).cloned();
        let tracking = self.core.status.lock().unwrap_or_else(|p| p.into_inner()).traffic;
        {
            let mut st = self.core.st.lock().unwrap_or_else(|p| p.into_inner());
            // владелец сокета — для учёта байтов и соединений (снимки ядра свяжут его сами)
            let key = SockKey { proto: if c.proto == "udp" { "udp" } else { "tcp" }, lport: c.sport,
                raddr: c.raddr.to_string(), rport: c.rport };
            st.owners.insert(key.clone(), ((exe.clone(), pid), t));
            remember_pid(&mut st, pid);
            if !tracking && c.kind == "out" {
                // снимков ядра нет (Windows): соединения — по сообщениям движка
                note_conn(&mut st, &key, &exe, pid, t, false, false);
            }
        }
        let name = short(&exe);
        // DNS в обход системы, случайные имена
        if c.kind == "out" && !c.learning && !c.info.tty && scope_of(c.raddr).0 != "multicast" {
            if let Some((sev, key, title, detail, reasons)) =
                dnswatch::check_flow(&exe, &name, &c.info.comm, c.proto, c.raddr, c.rport, c.domain)
            {
                let allows = if prof.is_some() {
                    vec![json!({"label": tl("Разрешить (добавить порт в профиль)"), "type": "port",
                        "port": format!("{}/{}", c.proto, c.rport)})]
                } else {
                    vec![]
                };
                e.raise(sev, "dns", &exe, &key, title, &detail, reasons, allows, Some(pid), None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(lport: u16, raddr: &str, rport: u16) -> SockKey {
        SockKey { proto: "tcp", lport, raddr: raddr.into(), rport }
    }

    #[test]
    fn human_sizes() {
        assert_eq!(human(512.0), "512 Б");
        assert_eq!(human(1024.0), "1 КБ");
        assert_eq!(human(1.5 * MB), "1.5 МБ");
        assert_eq!(human(3.0 * 1024.0 * MB), "3 ГБ");
    }

    #[test]
    fn tcp_accounting() {
        let c = Core::new();
        let s = |cookie, lport, tx, rx, inode| Sample { key: key(lport, "93.184.216.34", 443), inode, cookie, tx, rx, listen: false };
        // сокет был до запуска: накопленное не считаем
        c.account_tcp(100.0, vec![s(1, 50000, 1000, 2000, 11)], true);
        c.st.lock().unwrap_or_else(|p| p.into_inner()).owners.insert(key(50000, "93.184.216.34", 443), (("/usr/bin/curl".into(), 5), 100.0));
        c.account_tcp(101.0, vec![s(1, 50000, 1500, 2600, 11)], false);
        // новый сокет: всё с рождения; владелец пока неизвестен — копится
        let want = c.account_tcp(105.0, vec![s(1, 50000, 1500, 2600, 11), s(2, 50001, 300, 400, 22)], false);
        assert!(want.contains(&22)); // владельца ищем сразу: короткое соединение может закрыться
        let want = c.account_tcp(108.0, vec![s(1, 50000, 1500, 2600, 11), s(2, 50001, 300, 400, 22)], false);
        assert!(want.contains(&22));
        c.set_inode_owners(&want, [(22, ("/usr/bin/wget".to_string(), 6))].into());
        c.account_tcp(109.0, vec![s(1, 50000, 1500, 2600, 11), s(2, 50001, 310, 400, 22)], false);
        // закрытие с последними байтами
        c.tcp_destroyed(110.0, s(1, 50000, 1600, 2600, 0));
        c.account_tcp(111.0, vec![s(1, 50000, 1600, 2600, 11)], false); // запоздавший снимок не считается дважды
        // сокет пропал из снимка раньше, чем пришла рассылка о закрытии: не считать заново
        c.account_tcp(111.5, vec![s(4, 50004, 100, 100, 44)], false);
        c.st.lock().unwrap_or_else(|p| p.into_inner()).owners.insert(key(50004, "93.184.216.34", 443), (("/usr/bin/curl".into(), 9), 111.5));
        c.account_tcp(111.6, vec![s(4, 50004, 100, 100, 44)], false);
        c.account_tcp(111.7, vec![], false);
        c.tcp_destroyed(111.8, s(4, 50004, 150, 100, 0));
        // короткое соединение: закрылось раньше, чем движок назвал владельца
        c.account_tcp(112.0, vec![s(3, 50002, 100, 50, 33)], false);
        c.account_tcp(113.0, vec![], false);
        c.st.lock().unwrap_or_else(|p| p.into_inner()).owners.insert(key(50002, "93.184.216.34", 443), (("/usr/bin/curl".into(), 9), 113.0));
        c.account_tcp(114.0, vec![], false);
        let st = c.st.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(st.acc["/usr/bin/curl"], [850, 750]);
        // соединения: сокет 1 был до запуска — не новый; 2, 3, 4 — новые исходящие
        assert_eq!(st.fresh.len(), 3);
        assert_eq!(st.conn_hour[&("/usr/bin/curl".to_string(), "93.184.216.34".to_string(), 443)].0, 2);
        assert_eq!(st.acc["/usr/bin/wget"], [310, 400]);
        assert_eq!(st.dest_pend[&("/usr/bin/curl".to_string(), "93.184.216.34".to_string(), 443)], [850, 750]);
    }

    #[test]
    fn accepted_is_not_outgoing() {
        let c = Core::new();
        let lst = Sample { key: SockKey { proto: "tcp", lport: 22, raddr: String::new(), rport: 0 }, inode: 1, cookie: 1, tx: 0, rx: 0, listen: true };
        let acc = Sample { key: key(22, "203.0.113.9", 50123), inode: 2, cookie: 2, tx: 10, rx: 10, listen: false };
        c.st.lock().unwrap().owners.insert(key(22, "203.0.113.9", 0), (("/usr/sbin/sshd".into(), 3), 0.0));
        c.account_tcp(1.0, vec![lst.clone(), acc.clone()], false);
        let st = c.st.lock().unwrap();
        assert_eq!(st.acc["/usr/sbin/sshd"], [10, 10]);
        assert!(st.fresh.is_empty() && st.open.is_empty());
    }

    #[test]
    fn udp_accounting() {
        let c = Core::new();
        c.st.lock().unwrap_or_else(|p| p.into_inner()).owners.insert(SockKey { proto: "udp", lport: 40000, raddr: "142.250.1.1".into(), rport: 443 },
            (("/opt/brave".into(), 7), 0.0));
        c.st.lock().unwrap_or_else(|p| p.into_inner()).inode_owner.insert(33, ("/usr/bin/syncthing".into(), 8));
        c.add_udp_counts([((true, 40000, "142.250.1.1".to_string(), 443), 1200), ((false, 40000, "142.250.1.1".to_string(), 443), 5000),
            ((true, 21027, "192.168.1.255".to_string(), 21027), 100)].into());
        let unconnected = Sample { key: SockKey { proto: "udp", lport: 21027, raddr: String::new(), rport: 0 }, inode: 33, cookie: 0, tx: 0, rx: 0, listen: false };
        c.account_udp(10.0, vec![unconnected]);
        let st = c.st.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(st.acc["/opt/brave"], [1200, 5000]);
        assert_eq!(st.dest_pend[&("/usr/bin/syncthing".to_string(), "*".to_string(), 0)], [100, 0]);
    }

    #[test]
    fn sni_lookup() {
        let c = Core::new();
        c.on_sni("tcp", 50000, "::ffff:1.2.3.4", 443, "Example.com", Some("h2"));
        assert_eq!(c.conn_domain("tcp", 50000, "1.2.3.4", 443).as_deref(), Some("Example.com"));
        // другое соединение к тому же адресу — имя адреса из SNI
        assert_eq!(c.conn_domain("tcp", 50001, "1.2.3.4", 443).as_deref(), Some("Example.com"));
        assert_eq!(c.conn_domain("tcp", 50002, "5.6.7.8", 443), None);
        assert_eq!(c.sni_status()["seen"], 1);
    }
}
