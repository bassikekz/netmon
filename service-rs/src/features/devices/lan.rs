//! Локальная сеть: подмена шлюза (ARP), смена DHCP-сервера, устройства в сети, сканирование
//! портов этого компьютера.
//!
//! * Раз в 15 с: шлюз по умолчанию и его MAC. Linux: /proc/net/route, таблица соседей через
//!   netlink (RTM_GETNEIGH; запасной вариант — /proc/net/arp), DHCP-сервер и имя подключения —
//!   файлы NetworkManager в /run и /etc. Windows: GetIpForwardTable2, GetIpNetTable2,
//!   GetAdaptersAddresses. Сеть узнаётся по имени подключения + IP шлюза. MAC шлюза сменился в
//!   той же сети, или другой адрес получил MAC шлюза — подмена (arpspoof, bettercap).
//! * DHCP-сервер сменился в той же сети — чужой DHCP раздаёт свой шлюз/DNS.
//! * Устройства: всё, что видно в таблице соседей, по сетям — список с «впервые».
//! * Сканирование (Linux, root): пакетный сокет с фильтром в ядре получает только входящие TCP
//!   SYN; один источник стучится в 20+ разных портов за минуту — тревога.
use crate::l10n::tl;

use crate::engine::Engine;
use crate::explain::Flag;
use crate::store::now;
use crate::sys::SourceStatus;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const SCAN_PORTS: usize = 20;

/// Что видно о текущей сети.
#[derive(Debug, Clone, Default)]
pub struct Snap {
    /// Имя подключения (NetworkManager / адаптер Windows), может быть пустым.
    pub conn: String,
    pub dev: String,
    pub gw: String,
    /// Соседи: адрес -> MAC (строчными).
    pub macs: Vec<(String, String)>,
    pub dhcp: Option<String>,
}

/// Тревога, которую надо поднять.
#[derive(Debug)]
pub struct A {
    pub sev: &'static str,
    pub key: String,
    pub title: &'static str,
    pub detail: String,
    pub reasons: Vec<Flag>,
}

fn same_family(a: &str, b: &str) -> bool {
    match (a.parse::<IpAddr>(), b.parse::<IpAddr>()) {
        (Ok(x), Ok(y)) => x.is_ipv4() == y.is_ipv4(),
        _ => false,
    }
}

/// Обновить сведения о сетях (state["lan"]) по снимку. Возвращает (ключ сети, тревоги, нужна ли запись).
pub fn update(nets: &mut Map<String, Value>, s: &Snap, t: f64) -> (String, Vec<A>, bool) {
    let name = if s.conn.is_empty() { s.dev.clone() } else { s.conn.clone() };
    let key = format!("{name}|{}", s.gw);
    let mut alerts = Vec::new();
    let mut dirty = false;
    let macs: HashMap<&str, &str> = s.macs.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let gwmac = macs.get(s.gw.as_str()).map(|m| m.to_string());
    let first = !nets.contains_key(&key);
    if first {
        nets.insert(key.clone(), json!({"name": name, "gw": s.gw, "gw_mac": gwmac, "dhcp": s.dhcp, "first": t,
            "devices": {}}));
        dirty = true;
    }
    let net = nets.get_mut(&key).unwrap();
    net["last"] = json!(t);
    let netname = net["name"].as_str().unwrap_or("").to_string();
    let old_mac = net["gw_mac"].as_str().map(String::from);
    if let Some(gm) = &gwmac {
        match &old_mac {
            Some(om) if om != gm => {
                let twins: Vec<String> = s.macs.iter().filter(|(ip, m)| m == gm && *ip != s.gw).map(|(ip, _)| ip.clone()).collect();
                let crit = !twins.is_empty();
                let extra = if crit {
                    tr!(" Тот же MAC у {} — классическая ARP-подмена (arpspoof, bettercap).", twins.join(", "))
                } else {
                    String::new()
                };
                alerts.push(A {
                    sev: if crit { "critical" } else { "warning" },
                    key: format!("gw:{}|{gm}", s.gw),
                    title: if crit { tl("Подмена шлюза (ARP)") } else { tl("Сменился MAC-адрес роутера") },
                    detail: tr!("сеть «{}», шлюз {}: {} → {}", netname, s.gw, om, gm),
                    reasons: vec![(if crit { "critical" } else { "serious" },
                        tr!("Компьютер теперь отправляет весь трафик на другое устройство под видом роутера.{}", extra)),
                        ("info", tl("Если роутер не меняли — отключитесь от этой сети, используйте VPN. Сайты с HTTPS \
                            защищены, но DNS и незашифрованный трафик — нет.").into())],
                });
                net["gw_mac_prev"] = json!(om);
                net["gw_mac"] = json!(gm);
                dirty = true;
            }
            None => {
                net["gw_mac"] = json!(gm);
                dirty = true;
            }
            _ => {}
        }
        let twins: Vec<String> = s.macs.iter().filter(|(ip, m)| m == gm && *ip != s.gw && same_family(ip, &s.gw))
            .map(|(ip, _)| ip.clone()).collect();
        if !twins.is_empty() {
            alerts.push(A {
                sev: "critical",
                key: format!("twin:{}|{gm}|{}", s.gw, twins[0]),
                title: tl("Подмена шлюза (ARP)"),
                detail: tr!("MAC роутера {} также у {}", gm, twins.join(", ")),
                reasons: vec![("critical", tr!("Устройство {} отвечает тем же MAC, что и шлюз {}: оно выдаёт себя за \
                    роутер, чтобы трафик шёл через него.", twins.join(", "), s.gw)),
                    ("info", tl("Иногда так выглядит сам роутер с несколькими адресами — сверьте с его настройками.").into())],
            });
        }
    }
    if let Some(d) = &s.dhcp {
        match net["dhcp"].as_str().map(String::from) {
            Some(old) if &old != d => {
                alerts.push(A {
                    sev: "warning",
                    key: format!("dhcp:{key}|{d}"),
                    title: tl("Сменился DHCP-сервер"),
                    detail: tr!("сеть «{}»: был {}, стал {}", netname, old, d),
                    reasons: vec![("serious", tl("Адрес, шлюз и DNS компьютеру выдаёт другой сервер. Чужой DHCP-сервер в сети — \
                        способ направить весь ваш трафик через себя.").into()),
                        ("info", tl("Бывает и при замене роутера.").into())],
                });
                net["dhcp"] = json!(d);
                dirty = true;
            }
            None => {
                net["dhcp"] = json!(d);
                dirty = true;
            }
            _ => {}
        }
    }
    if !net["devices"].is_object() {
        net["devices"] = json!({});
    }
    let devs = net["devices"].as_object_mut().unwrap();
    for (ip, mac) in &s.macs {
        match devs.get_mut(mac) {
            None => {
                devs.insert(mac.clone(), json!({"ips": [ip], "first": t, "last": t, "new": !first}));
                dirty = true;
            }
            Some(d) => {
                d["last"] = json!(t);
                let mut ips: Vec<Value> = d["ips"].as_array().cloned().unwrap_or_default();
                if !ips.iter().any(|x| x == ip.as_str()) {
                    ips.push(json!(ip));
                    let n = ips.len();
                    d["ips"] = json!(ips[n.saturating_sub(4)..]);
                    dirty = true;
                }
            }
        }
    }
    if devs.len() > 1000 {
        let mut by: Vec<(String, f64)> = devs.iter().map(|(m, d)| (m.clone(), d["last"].as_f64().unwrap_or(0.0))).collect();
        by.sort_by(|a, b| a.1.total_cmp(&b.1));
        for (m, _) in by.into_iter().take(200) {
            devs.remove(&m);
        }
    }
    (key, alerts, dirty)
}

/// Учёт входящих SYN для обнаружения сканирования.
#[derive(Default)]
pub struct Syns {
    by_src: HashMap<String, HashMap<u16, f64>>,
    alerted: HashMap<String, f64>,
}

impl Syns {
    /// Новый SYN; Some(отсортированные порты) — пора поднять тревогу.
    pub fn add(&mut self, src: &str, dport: u16, t: f64) -> Option<Vec<u16>> {
        let d = self.by_src.entry(src.to_string()).or_default();
        d.insert(dport, t);
        if d.len() < SCAN_PORTS {
            if self.by_src.len() > 5000 {
                self.by_src.clear();
            }
            return None;
        }
        d.retain(|_, ts| t - *ts < 60.0);
        if d.len() < SCAN_PORTS || t - self.alerted.get(src).copied().unwrap_or(0.0) < 3600.0 {
            return None;
        }
        let mut ports: Vec<u16> = d.keys().copied().collect();
        ports.sort();
        self.alerted.insert(src.to_string(), t);
        Some(ports)
    }
}

#[derive(Default)]
pub struct Lan {
    cur: Mutex<Option<String>>,
    syns: Mutex<Syns>,
    scan_active: AtomicBool,
    error: Mutex<Option<String>>,
    scans: Mutex<Vec<Value>>,
}

impl Lan {
    pub fn start(self: Arc<Self>, e: Arc<Engine>) -> Vec<SourceStatus> {
        let me = self.clone();
        let e2 = e.clone();
        std::thread::Builder::new().name("lan".into()).spawn(move || me.run(e2)).ok();
        let scan = match self.clone().start_scan(e) {
            Ok(()) => SourceStatus { name: "lan_scan", ok: true, error: None },
            Err(er) => SourceStatus { name: "lan_scan", ok: false, error: Some(tr!("сканирование портов: {}", er)) },
        };
        vec![SourceStatus { name: "lan", ok: true, error: None }, scan]
    }

    fn run(&self, e: Arc<Engine>) {
        let mut last_save = 0.0;
        loop {
            match sysnet::snapshot() {
                Ok(Some(s)) => {
                    *self.error.lock().unwrap() = None;
                    let t = now();
                    let (key, alerts, dirty) = {
                        let mut st = e.st.lock().unwrap();
                        let lan = st.state.entry("lan".to_string()).or_insert_with(|| json!({}));
                        if !lan.is_object() {
                            *lan = json!({});
                        }
                        let r = update(lan.as_object_mut().unwrap(), &s, t);
                        if r.2 || t - last_save > 600.0 {
                            e.save_state(&st);
                            last_save = t;
                        }
                        r
                    };
                    let _ = dirty;
                    *self.cur.lock().unwrap() = Some(key);
                    for a in alerts {
                        e.raise(a.sev, "lan", "(сеть)", &a.key, a.title, &a.detail, a.reasons, vec![], None, None);
                    }
                }
                Ok(None) => *self.cur.lock().unwrap() = None,
                Err(er) => *self.error.lock().unwrap() = Some(er),
            }
            std::thread::sleep(std::time::Duration::from_secs(15));
        }
    }

    fn on_syn(&self, e: &Engine, src: &str, dport: u16) {
        let t = now();
        let Some(ports) = self.syns.lock().unwrap().add(src, dport, t) else { return };
        let scope = crate::explain::scope_of(src).0;
        let private = scope == "lan" || scope == "local";
        let where_ = if private { tl("из локальной сети") } else { tl("из интернета") };
        {
            let mut sc = self.scans.lock().unwrap();
            sc.insert(0, json!({"ts": t, "src": src, "ports": ports.len(), "where": where_}));
            sc.truncate(50);
        }
        let list: Vec<String> = ports.iter().take(15).map(|p| p.to_string()).collect();
        e.raise(if private { "critical" } else { "warning" }, "lan", "(сеть)", &format!("scan:{src}"),
            tl("Сканирование портов этого компьютера"), &tr!("{} ({}): {} портов за минуту", src, where_, ports.len()),
            vec![("serious", tr!("{} перебирает порты компьютера ({}{}), ищет открытые службы.", src, list.join(", "), if ports.len() > 15 { "…" } else { "" })),
                ("info", tl("В локальной сети это значит, что рядом кто-то ищет цели (или сканирует ваш же сканер/NAS). \
                    Из интернета — обычный фон, если компьютер доступен напрямую.").into())],
            vec![], None, None);
    }

    #[cfg(target_os = "linux")]
    fn start_scan(self: Arc<Self>, e: Arc<Engine>) -> Result<(), String> {
        let fd = syn::open().map_err(|er| {
            let m = if er.raw_os_error() == Some(libc::EPERM) { tl("нужен root").to_string() } else { er.to_string() };
            *self.error.lock().unwrap() = Some(tr!("сканирование: {}", m));
            m
        })?;
        self.scan_active.store(true, Ordering::Relaxed);
        std::thread::Builder::new()
            .name("lan-syn".into())
            .spawn(move || {
                let mut buf = [0u8; 256];
                loop {
                    let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
                    if n <= 0 {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        continue;
                    }
                    if let Some((src, port)) = syn::parse(&buf[..n as usize]) {
                        self.on_syn(&e, &src, port);
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn start_scan(self: Arc<Self>, _e: Arc<Engine>) -> Result<(), String> {
        let _ = (&self.syns, &self.scans);
        let _ = Self::on_syn;
        Err(tl("в Windows пока нет").into())
    }

    pub fn status(&self, e: &Engine) -> Value {
        let cur = self.cur.lock().unwrap().clone();
        let st = e.st.lock().unwrap();
        let nets = st.state.get("lan").and_then(|v| v.as_object()).cloned().unwrap_or_default();
        drop(st);
        let net = cur.as_ref().and_then(|k| nets.get(k));
        let mut devs: Vec<Value> = Vec::new();
        let mut current = Value::Null;
        if let Some(net) = net {
            let gw_mac = net["gw_mac"].clone();
            if let Some(m) = net["devices"].as_object() {
                let mut v: Vec<(&String, &Value)> = m.iter().collect();
                v.sort_by(|a, b| b.1["last"].as_f64().unwrap_or(0.0).total_cmp(&a.1["last"].as_f64().unwrap_or(0.0)));
                for (mac, d) in v.into_iter().take(300) {
                    let mut x = json!({"mac": mac});
                    if let Some(o) = d.as_object() {
                        for (k, val) in o {
                            x[k] = val.clone();
                        }
                    }
                    x["gateway"] = json!(gw_mac.as_str() == Some(mac.as_str()));
                    devs.push(x);
                }
            }
            let mut c = net.as_object().cloned().unwrap_or_default();
            c.remove("devices");
            current = Value::Object(c);
        }
        json!({"current": current, "devices": devs, "networks": nets.len(),
            "scan_active": self.scan_active.load(Ordering::Relaxed), "scans": *self.scans.lock().unwrap(),
            "error": *self.error.lock().unwrap()})
    }
}

// ------------------------------------------------------------------ Linux

#[cfg(target_os = "linux")]
mod syn {
    //! Пакетный сокет: входящие (PACKET_HOST) TCP SYN без ACK, IPv4/IPv6, не lo.
    use std::io;
    use std::net::{Ipv4Addr, Ipv6Addr};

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

    const AD: u32 = 0xfffff000; // SKF_AD_OFF

    static FILTER: [SockFilter; 23] = [
        f(0x20, 0, 0, AD + 4),    // 0 тип пакета
        f(0x15, 0, 19, 0),        // 1 PACKET_HOST? иначе -> 21
        f(0x20, 0, 0, AD + 8),    // 2 номер интерфейса
        f(0x15, 17, 0, 1),        // 3 lo -> 21
        f(0x20, 0, 0, AD),        // 4 протокол
        f(0x15, 1, 0, 0x0800),    // 5 IPv4 -> 7
        f(0x15, 9, 14, 0x86dd),   // 6 IPv6 -> 16, иначе -> 21
        f(0x30, 0, 0, 9),         // 7 ldb [9]
        f(0x15, 0, 12, 6),        // 8 TCP? иначе -> 21
        f(0x28, 0, 0, 6),         // 9 ldh [6]
        f(0x45, 10, 0, 0x1fff),   // 10 фрагмент -> 21
        f(0xb1, 0, 0, 0),         // 11 X = длина заголовка IP
        f(0x50, 0, 0, 13),        // 12 ldb [x+13] флаги TCP
        f(0x54, 0, 0, 0x12),      // 13 & (SYN|ACK)
        f(0x15, 7, 6, 2),         // 14 только SYN -> 22, иначе -> 21
        f(0x06, 0, 0, 0),         // 15
        f(0x30, 0, 0, 6),         // 16 ldb [6] следующий заголовок
        f(0x15, 0, 3, 6),         // 17 TCP? иначе -> 21
        f(0x30, 0, 0, 40 + 13),   // 18 флаги TCP
        f(0x54, 0, 0, 0x12),      // 19
        f(0x15, 1, 0, 2),         // 20 только SYN -> 22
        f(0x06, 0, 0, 0),         // 21 отбросить
        f(0x06, 0, 0, 0x80),      // 22 принять (заголовков хватит)
    ];

    pub fn open() -> io::Result<i32> {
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
        // выбросить то, что пришло до фильтра
        let mut b = [0u8; 2048];
        while unsafe { libc::recv(fd, b.as_mut_ptr() as *mut _, b.len(), libc::MSG_DONTWAIT) } > 0 {}
        Ok(fd)
    }

    /// Пакет (с заголовка IP) -> (адрес источника, порт назначения).
    pub fn parse(d: &[u8]) -> Option<(String, u16)> {
        let v = d.first()? >> 4;
        let (src, l4) = if v == 4 {
            let ihl = ((d[0] & 0xf) as usize) * 4;
            if ihl < 20 {
                return None;
            }
            let a: [u8; 4] = d.get(12..16)?.try_into().ok()?;
            (Ipv4Addr::from(a).to_string(), d.get(ihl..)?)
        } else if v == 6 {
            let a: [u8; 16] = d.get(8..24)?.try_into().ok()?;
            (Ipv6Addr::from(a).to_string(), d.get(40..)?)
        } else {
            return None;
        };
        Some((src, u16::from_be_bytes([*l4.get(2)?, *l4.get(3)?])))
    }
}

#[cfg(target_os = "linux")]
mod sysnet {
    use super::Snap;
    use crate::sys::netlink::{self, Netlink};

    /// Маршрут по умолчанию (IPv4) с наименьшей метрикой: (интерфейс, шлюз).
    pub fn default_route(text: &str) -> Option<(String, String)> {
        let mut best: Option<(u32, String, String)> = None;
        for l in text.lines().skip(1) {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 8 || f[1] != "00000000" || f[7] != "00000000" {
                continue;
            }
            let flags = u32::from_str_radix(f[3], 16).unwrap_or(0);
            let gw = u32::from_str_radix(f[2], 16).unwrap_or(0);
            if flags & 0x2 == 0 || gw == 0 {
                continue;
            }
            let metric: u32 = f[6].parse().unwrap_or(0);
            let ip = std::net::Ipv4Addr::from(gw.to_le_bytes()).to_string();
            if best.as_ref().is_none_or(|b| metric < b.0) {
                best = Some((metric, f[0].to_string(), ip));
            }
        }
        best.map(|b| (b.1, b.2))
    }

    /// Файл устройства NetworkManager: (uuid подключения, DHCP-сервер).
    pub fn nm_device(text: &str) -> (Option<String>, Option<String>) {
        let get = |k: &str| text.lines().find_map(|l| l.trim().strip_prefix(k).map(|v| v.trim().to_string())).filter(|v| !v.is_empty());
        (get("connection-uuid="), get("dhcp4.dhcp_server_identifier="))
    }

    /// Имя подключения по uuid (файлы подключений NetworkManager; читаются только id и uuid).
    fn nm_conn_name(uuid: &str) -> String {
        for dir in ["/run/NetworkManager/system-connections", "/etc/NetworkManager/system-connections"] {
            for p in super::super::ls(dir) {
                let Some(t) = super::super::read(&p) else { continue };
                let mut id = None;
                let mut u = None;
                for l in t.lines() {
                    if let Some(v) = l.strip_prefix("id=") {
                        id.get_or_insert(v.trim().to_string());
                    } else if let Some(v) = l.strip_prefix("uuid=") {
                        u.get_or_insert(v.trim().to_string());
                    }
                }
                if u.as_deref() == Some(uuid) {
                    return id.unwrap_or_default();
                }
            }
        }
        String::new()
    }

    /// Соседи интерфейса через netlink RTM_GETNEIGH: (адрес, MAC).
    fn neigh_netlink(ifindex: i32) -> std::io::Result<Vec<(String, String)>> {
        const RTM_NEWNEIGH: u16 = 28;
        const RTM_GETNEIGH: u16 = 30;
        const NUD_INCOMPLETE: u16 = 0x01;
        const NUD_FAILED: u16 = 0x20;
        let nl = Netlink::open(libc::NETLINK_ROUTE, 0)?;
        let body = [0u8; 12]; // ndmsg: AF_UNSPEC — все семейства
        nl.send(&netlink::message(RTM_GETNEIGH, 1 | 0x300, 1, &body))?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = nl.recv(&mut buf)?;
            for (ty, b) in netlink::parse(&buf[..n]) {
                if ty == netlink::NLMSG_DONE {
                    return Ok(out);
                }
                if ty == netlink::NLMSG_ERROR {
                    return Err(std::io::Error::other(crate::l10n::tl("netlink: ошибка")));
                }
                if ty != RTM_NEWNEIGH || b.len() < 12 {
                    continue;
                }
                let idx = i32::from_ne_bytes(b[4..8].try_into().unwrap());
                let state = u16::from_ne_bytes(b[8..10].try_into().unwrap());
                if idx != ifindex || state & (NUD_FAILED | NUD_INCOMPLETE) != 0 || state == 0 {
                    continue;
                }
                if let Some(x) = parse_neigh_attrs(&b[12..]) {
                    out.push(x);
                }
            }
        }
    }

    /// Атрибуты соседа: NDA_DST (1), NDA_LLADDR (2).
    pub fn parse_neigh_attrs(mut a: &[u8]) -> Option<(String, String)> {
        let (mut dst, mut ll) = (None, None);
        while a.len() >= 4 {
            let len = u16::from_ne_bytes([a[0], a[1]]) as usize;
            let ty = u16::from_ne_bytes([a[2], a[3]]);
            if len < 4 || len > a.len() {
                break;
            }
            let v = &a[4..len];
            match (ty, v.len()) {
                (1, 4) => dst = Some(std::net::Ipv4Addr::new(v[0], v[1], v[2], v[3]).to_string()),
                (1, 16) => dst = Some(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(v).ok()?).to_string()),
                (2, 6) => ll = Some(v.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")),
                _ => {}
            }
            a = &a[((len + 3) & !3).min(a.len())..];
        }
        Some((dst?, ll?))
    }

    /// Запасной вариант: /proc/net/arp (только IPv4).
    pub fn neigh_arp(text: &str, dev: &str) -> Vec<(String, String)> {
        text.lines()
            .skip(1)
            .filter_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                let flags = u32::from_str_radix(f.get(2)?.trim_start_matches("0x"), 16).unwrap_or(0);
                (f.len() >= 6 && f[5] == dev && flags & 0x2 != 0 && f[3] != "00:00:00:00:00:00")
                    .then(|| (f[0].to_string(), f[3].to_lowercase()))
            })
            .collect()
    }

    pub fn snapshot() -> Result<Option<Snap>, String> {
        let Some((dev, gw)) = default_route(&super::super::read("/proc/net/route").unwrap_or_default()) else { return Ok(None) };
        let ifindex: i32 = super::super::read(format!("/sys/class/net/{dev}/ifindex")).and_then(|s| s.trim().parse().ok()).unwrap_or(0);
        let (uuid, dhcp) = nm_device(&super::super::read(format!("/run/NetworkManager/devices/{ifindex}")).unwrap_or_default());
        let conn = uuid.map(|u| nm_conn_name(&u)).unwrap_or_default();
        let macs = match neigh_netlink(ifindex) {
            Ok(m) => m,
            Err(_) => neigh_arp(&super::super::read("/proc/net/arp").unwrap_or_default(), &dev),
        };
        Ok(Some(Snap { conn, dev, gw, macs, dhcp }))
    }
}

// ------------------------------------------------------------------ Windows

#[cfg(windows)]
mod sysnet {
    use super::Snap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::Networking::WinSock::*;

    unsafe fn sockaddr_inet(a: &SOCKADDR_INET) -> Option<String> {
        match a.si_family {
            AF_INET => Some(Ipv4Addr::from(u32::from_be(a.Ipv4.sin_addr.S_un.S_addr)).to_string()),
            AF_INET6 => Some(Ipv6Addr::from(a.Ipv6.sin6_addr.u.Byte).to_string()),
            _ => None,
        }
    }

    unsafe fn sockaddr(p: *const SOCKADDR) -> Option<String> {
        if p.is_null() {
            return None;
        }
        match (*p).sa_family {
            AF_INET => {
                let s = &*(p as *const SOCKADDR_IN);
                Some(Ipv4Addr::from(u32::from_be(s.sin_addr.S_un.S_addr)).to_string())
            }
            AF_INET6 => Some(Ipv6Addr::from((*(p as *const SOCKADDR_IN6)).sin6_addr.u.Byte).to_string()),
            _ => None,
        }
    }

    unsafe fn wstr(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }

    pub fn snapshot() -> Result<Option<Snap>, String> {
        unsafe {
            // маршрут по умолчанию
            let mut t: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
            if GetIpForwardTable2(AF_INET, &mut t) != 0 || t.is_null() {
                return Err(crate::l10n::tl("GetIpForwardTable2 не сработал").into());
            }
            let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), (*t).NumEntries as usize);
            let mut best: Option<(u32, u32, String)> = None;
            for r in rows {
                if r.DestinationPrefix.PrefixLength != 0 {
                    continue;
                }
                let Some(gw) = sockaddr_inet(&r.NextHop) else { continue };
                if gw == "0.0.0.0" {
                    continue;
                }
                if best.as_ref().is_none_or(|b| r.Metric < b.0) {
                    best = Some((r.Metric, r.InterfaceIndex, gw));
                }
            }
            FreeMibTable(t as *const _);
            let Some((_, ifindex, gw)) = best else { return Ok(None) };
            // соседи (ARP / NDP)
            let mut nt: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
            let mut macs = Vec::new();
            if GetIpNetTable2(AF_UNSPEC, &mut nt) == 0 && !nt.is_null() {
                for r in std::slice::from_raw_parts((*nt).Table.as_ptr(), (*nt).NumEntries as usize) {
                    if r.InterfaceIndex != ifindex || r.PhysicalAddressLength != 6
                        || r.State == NlnsUnreachable || r.State == NlnsIncomplete {
                        continue;
                    }
                    let mac = r.PhysicalAddress[..6].iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":");
                    if mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
                        continue;
                    }
                    if let Some(ip) = sockaddr_inet(&r.Address) {
                        macs.push((ip, mac));
                    }
                }
                FreeMibTable(nt as *const _);
            }
            // имя адаптера и DHCP-сервер
            let (mut conn, mut dhcp) = (String::new(), None);
            let mut size: u32 = 32 * 1024;
            let mut buf: Vec<u64> = vec![0; size as usize / 8];
            let mut rc = GetAdaptersAddresses(AF_INET as u32, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH, &mut size);
            if rc == 111 {
                // ERROR_BUFFER_OVERFLOW
                buf = vec![0; size as usize / 8 + 1];
                rc = GetAdaptersAddresses(AF_INET as u32, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, std::ptr::null(),
                    buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH, &mut size);
            }
            if rc == 0 {
                let mut a = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
                while !a.is_null() {
                    if (*a).Anonymous1.Anonymous.IfIndex == ifindex {
                        conn = wstr((*a).FriendlyName);
                        dhcp = sockaddr((*a).Dhcpv4Server.lpSockaddr).filter(|s| s != "0.0.0.0");
                        break;
                    }
                    a = (*a).Next;
                }
            }
            Ok(Some(Snap { conn, dev: format!("if{ifindex}"), gw, macs, dhcp }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn syn_parse_short_packets() {
        // IPv4 TCP 192.168.1.5:40000 -> :22
        let mut p = vec![0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 192, 168, 1, 5, 192, 168, 1, 2];
        p.extend_from_slice(&[0x9c, 0x40, 0, 22]);
        assert_eq!(syn::parse(&p), Some(("192.168.1.5".into(), 22)));
        for n in 0..p.len() {
            assert!(syn::parse(&p[..n]).is_none(), "{n}");
        }
        assert!(syn::parse(&[0x41; 30]).is_none()); // ihl < 20
        assert!(syn::parse(&[0x60; 39]).is_none());
    }

    fn snap(macs: &[(&str, &str)], dhcp: Option<&str>) -> Snap {
        Snap {
            conn: "Home".into(),
            dev: "wlo1".into(),
            gw: "192.168.1.1".into(),
            macs: macs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(),
            dhcp: dhcp.map(String::from),
        }
    }

    #[test]
    fn gateway_spoof() {
        let mut nets = Map::new();
        let (k, a, d) = update(&mut nets, &snap(&[("192.168.1.1", "aa:aa:aa:aa:aa:aa"), ("192.168.1.5", "bb:bb:bb:bb:bb:bb")],
            Some("192.168.1.1")), 1.0);
        assert_eq!(k, "Home|192.168.1.1");
        assert!(a.is_empty() && d);
        assert_eq!(nets[&k]["devices"]["bb:bb:bb:bb:bb:bb"]["new"], false);
        // новое устройство — «новое»
        let (_, a, _) = update(&mut nets, &snap(&[("192.168.1.1", "aa:aa:aa:aa:aa:aa"), ("192.168.1.7", "cc:cc:cc:cc:cc:cc")],
            Some("192.168.1.1")), 2.0);
        assert!(a.is_empty());
        assert_eq!(nets[&k]["devices"]["cc:cc:cc:cc:cc:cc"]["new"], true);
        // MAC шлюза стал как у другого устройства — подмена
        let (_, a, _) = update(&mut nets, &snap(&[("192.168.1.1", "bb:bb:bb:bb:bb:bb"), ("192.168.1.5", "bb:bb:bb:bb:bb:bb")],
            Some("192.168.1.1")), 3.0);
        assert_eq!(a.len(), 2);
        assert_eq!((a[0].sev, a[0].title), ("critical", "Подмена шлюза (ARP)"));
        assert!(a[0].detail.contains("aa:aa:aa:aa:aa:aa → bb:bb:bb:bb:bb:bb"));
        assert!(a[1].key.starts_with("twin:192.168.1.1|bb:bb:bb:bb:bb:bb|192.168.1.5"));
        assert_eq!(nets[&k]["gw_mac_prev"], "aa:aa:aa:aa:aa:aa");
        // другой DHCP
        let (_, a, _) = update(&mut nets, &snap(&[], Some("192.168.1.66")), 4.0);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].title, "Сменился DHCP-сервер");
        assert!(a[0].detail.contains("был 192.168.1.1, стал 192.168.1.66"));
    }

    #[test]
    fn mac_change_without_twin() {
        let mut nets = Map::new();
        update(&mut nets, &snap(&[("192.168.1.1", "aa:aa:aa:aa:aa:aa")], None), 1.0);
        let (_, a, _) = update(&mut nets, &snap(&[("192.168.1.1", "dd:dd:dd:dd:dd:dd")], None), 2.0);
        assert_eq!(a.len(), 1);
        assert_eq!((a[0].sev, a[0].title), ("warning", "Сменился MAC-адрес роутера"));
    }

    #[test]
    fn syn_scan() {
        let t = 1.8e9;
        let mut s = Syns::default();
        for p in 1..SCAN_PORTS as u16 {
            assert!(s.add("10.0.0.9", p, t).is_none());
        }
        let r = s.add("10.0.0.9", 999, t + 1.0).unwrap();
        assert_eq!(r.len(), SCAN_PORTS);
        assert!(s.add("10.0.0.9", 1000, t + 2.0).is_none()); // не чаще раза в час
        // старые SYN (больше минуты) не считаются
        for p in 1..SCAN_PORTS as u16 {
            s.add("10.0.0.10", p, t - 100.0);
        }
        assert!(s.add("10.0.0.10", 5000, t).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_parsers() {
        let route = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
            wlo1\t00000000\t01EC0A0A\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
            tun0\t0000000A\t011F0A0A\t0003\t0\t0\t50\t00FFFFFF\t0\t0\t0\n";
        assert_eq!(sysnet::default_route(route), Some(("eth0".into(), "192.168.1.1".into())));
        let nm = "[device]\nconnection-uuid=abc\n\n[dhcp4]\ndhcp4.dhcp_server_identifier=192.168.1.1\n";
        assert_eq!(sysnet::nm_device(nm), (Some("abc".into()), Some("192.168.1.1".into())));
        let arp = "IP address       HW type     Flags       HW address            Mask     Device\n\
            10.0.0.1         0x1         0x2         3C:EC:EF:3D:AA:90     *        wlo1\n\
            10.0.0.2         0x1         0x0         00:00:00:00:00:00     *        wlo1\n\
            172.20.0.3       0x1         0x2         02:42:ac:14:00:03     *        br0\n";
        assert_eq!(sysnet::neigh_arp(arp, "wlo1"), vec![("10.0.0.1".to_string(), "3c:ec:ef:3d:aa:90".to_string())]);
        // NDA_DST 4 байта + NDA_LLADDR 6 байт (выровнено до 12)
        let mut a = vec![8u8, 0, 1, 0, 192, 168, 1, 1];
        a.extend_from_slice(&[10, 0, 2, 0, 1, 2, 3, 4, 5, 6, 0, 0]);
        assert_eq!(sysnet::parse_neigh_attrs(&a), Some(("192.168.1.1".into(), "01:02:03:04:05:06".into())));
        // SYN-пакет IPv4: источник 10.0.0.9, порт назначения 22
        let mut pkt = vec![0x45u8, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 9, 10, 0, 0, 1];
        pkt.extend_from_slice(&[0x30, 0x39, 0, 22, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0, 0, 0, 0, 0, 0]);
        assert_eq!(syn::parse(&pkt), Some(("10.0.0.9".into(), 22)));
    }
}
