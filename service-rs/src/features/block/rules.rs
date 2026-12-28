//! Тексты правил: набор nftables (Linux) и команды netsh advfirewall (Windows).
//! Чистые функции — их проверяют модульные тесты, сами правила в тестах не применяются.
//! Правила другой ОС в сборке не используются (только в тестах), отсюда allow(dead_code).
#![allow(dead_code)]

use serde_json::{json, Map, Value};
use std::net::IpAddr;

/// Своя таблица nftables (остальной файрвол не трогаем).
pub const NFT_TABLE: &str = "inet netmon";
/// cgroup v2 для процессов программ без сети.
pub const CG_NAME: &str = "netmon.blocked";
/// Имена правил брандмауэра Windows.
pub const FW_IP: &str = "netmon-block-ip";
pub const FW_EXE: &str = "netmon-block-exe";
/// Сколько адресов в одном правиле netsh (у remoteip есть предел длины).
const FW_CHUNK: usize = 200;

/// Адрес или подсеть -> (адрес сети, длина префикса); биты узла обнуляются (strict=False).
pub fn parse_net(s: &str) -> Option<(IpAddr, u8)> {
    let s = s.trim();
    let (a, m) = match s.split_once('/') {
        Some((a, m)) => (a, Some(m)),
        None => (s, None),
    };
    let ip: IpAddr = a.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let pfx: u8 = match m {
        Some(m) => m.parse().ok().filter(|p| *p <= max)?,
        None => max,
    };
    Some((mask(ip, pfx), pfx))
}

fn mask(ip: IpAddr, pfx: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => {
            let m = if pfx == 0 { 0 } else { u32::MAX << (32 - pfx as u32) };
            IpAddr::V4((u32::from(a) & m).into())
        }
        IpAddr::V6(a) => {
            let m = if pfx == 0 { 0 } else { u128::MAX << (128 - pfx as u32) };
            IpAddr::V6((u128::from(a) & m).into())
        }
    }
}

/// Запись для списка: одиночный адрес — без префикса, сеть — «адрес/префикс».
pub fn net_str(n: (IpAddr, u8)) -> String {
    let max = if n.0.is_ipv4() { 32 } else { 128 };
    if n.1 == max { n.0.to_string() } else { format!("{}/{}", n.0, n.1) }
}

/// Разделить на IPv4 и IPv6, без повторов, по порядку строк (как в Python).
pub fn split_nets<'a>(addrs: impl IntoIterator<Item = &'a str>) -> (Vec<String>, Vec<String>) {
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for a in addrs {
        let Some(n) = parse_net(a) else { continue };
        if n.0.is_ipv4() { v4.push(net_str(n)) } else { v6.push(net_str(n)) }
    }
    for v in [&mut v4, &mut v6] {
        v.sort();
        v.dedup();
    }
    (v4, v6)
}

/// Полный набор правил для `nft -f -`: таблица пересобирается целиком.
pub fn nft_script<'a>(addrs: impl IntoIterator<Item = &'a str>, cgroup: bool) -> String {
    let (v4, v6) = split_nets(addrs);
    let el = |v: &[String]| if v.is_empty() { String::new() } else { format!("elements = {{ {} }}", v.join(", ")) };
    let cg = if cgroup { format!("socket cgroupv2 level 1 \"{CG_NAME}\" counter drop") } else { String::new() };
    format!(
        "
table {NFT_TABLE}
delete table {NFT_TABLE}
table {NFT_TABLE} {{
  set blk4 {{ type ipv4_addr; flags interval; auto-merge; {} }}
  set blk6 {{ type ipv6_addr; flags interval; auto-merge; {} }}
  chain out {{
    type filter hook output priority -5; policy accept;
    ip daddr @blk4 counter reject
    ip6 daddr @blk6 counter reject
    {cg}
  }}
  chain inp {{
    type filter hook input priority -5; policy accept;
    ip saddr @blk4 counter drop
    ip6 saddr @blk6 counter drop
  }}
}}
",
        el(&v4),
        el(&v6)
    )
}

/// Счётчики отброшенных пакетов из `nft list table inet netmon`.
pub fn parse_counters(out: &str) -> Map<String, Value> {
    let mut res: Map<String, Value> = Map::new();
    for line in out.lines().map(str::trim) {
        if !line.contains("counter packets") {
            continue;
        }
        let key = if line.contains("@blk4") {
            "ip4"
        } else if line.contains("@blk6") {
            "ip6"
        } else if line.contains("cgroupv2") {
            "exe"
        } else {
            continue;
        };
        let Some(n) = line.split("packets").nth(1).and_then(|s| s.split_whitespace().next()).and_then(|s| s.parse::<i64>().ok())
        else { continue };
        let cur = res.get(key).and_then(|v| v.as_i64()).unwrap_or(0);
        res.insert(key.into(), json!(cur + n));
    }
    res
}

/// Команды netsh (аргументы после netsh.exe): сначала снять свои правила, затем добавить заново.
/// Путь программы идёт одним аргументом `program="…"` (передаётся как есть, без кавычек Rust).
pub fn netsh_commands<'a>(addrs: impl IntoIterator<Item = &'a str>, programs: &[String]) -> Vec<Vec<String>> {
    let (v4, v6) = split_nets(addrs);
    let all: Vec<String> = v4.into_iter().chain(v6).collect();
    let base = |name: &str| -> Vec<String> {
        ["advfirewall", "firewall"].iter().map(|s| s.to_string()).chain([format!("name={name}")]).collect()
    };
    let mut out = Vec::new();
    for name in [FW_IP, FW_EXE] {
        let mut c: Vec<String> = vec!["advfirewall".into(), "firewall".into(), "delete".into(), "rule".into()];
        c.push(format!("name={name}"));
        out.push(c);
    }
    for chunk in all.chunks(FW_CHUNK) {
        for dir in ["out", "in"] {
            let mut c = base(FW_IP);
            c.insert(2, "add".into());
            c.insert(3, "rule".into());
            c.extend([format!("dir={dir}"), "action=block".into(), format!("remoteip={}", chunk.join(",")), "enable=yes".into()]);
            out.push(c);
        }
    }
    for p in programs {
        if p.contains('"') || p.is_empty() {
            continue;
        }
        for dir in ["out", "in"] {
            let mut c = base(FW_EXE);
            c.insert(2, "add".into());
            c.insert(3, "rule".into());
            c.extend([format!("dir={dir}"), "action=block".into(), format!("program=\"{p}\""), "enable=yes".into()]);
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nets() {
        assert_eq!(parse_net("10.1.2.3/8").map(net_str).as_deref(), Some("10.0.0.0/8"));
        assert_eq!(parse_net("1.2.3.4").map(net_str).as_deref(), Some("1.2.3.4"));
        assert_eq!(parse_net("1.2.3.4/32").map(net_str).as_deref(), Some("1.2.3.4"));
        assert_eq!(parse_net("2001:db8::1/32").map(net_str).as_deref(), Some("2001:db8::/32"));
        assert!(parse_net("1.2.3.4/33").is_none());
        assert!(parse_net("example.com").is_none());
    }

    #[test]
    fn nft_rules_text() {
        let s = nft_script(["5.6.7.8", "1.2.3.4", "1.2.3.4", "10.9.9.9/16", "2a00::1", "bad"], true);
        assert!(s.contains("table inet netmon\ndelete table inet netmon\ntable inet netmon {"));
        assert!(s.contains("set blk4 { type ipv4_addr; flags interval; auto-merge; elements = { 1.2.3.4, 10.9.0.0/16, 5.6.7.8 } }"));
        assert!(s.contains("set blk6 { type ipv6_addr; flags interval; auto-merge; elements = { 2a00::1 } }"));
        assert!(s.contains("ip daddr @blk4 counter reject"));
        assert!(s.contains("ip6 saddr @blk6 counter drop"));
        assert!(s.contains("socket cgroupv2 level 1 \"netmon.blocked\" counter drop"));
        // пустые наборы — без elements, без cgroup — без правила программ
        let e = nft_script([], false);
        assert!(e.contains("set blk4 { type ipv4_addr; flags interval; auto-merge;  }"));
        assert!(!e.contains("cgroupv2"));
        println!("{s}");
    }

    #[test]
    fn counters() {
        let out = "table inet netmon {\n chain out {\n  ip daddr @blk4 counter packets 7 bytes 420 reject\n  \
            ip6 daddr @blk6 counter packets 1 bytes 80 reject\n  socket cgroupv2 level 1 \"netmon.blocked\" counter packets 3 bytes 9 drop\n }\n \
            chain inp {\n  ip saddr @blk4 counter packets 2 bytes 100 drop\n }\n}";
        let c = parse_counters(out);
        assert_eq!(c["ip4"], 9);
        assert_eq!(c["ip6"], 1);
        assert_eq!(c["exe"], 3);
    }

    #[test]
    fn netsh() {
        let cmds = netsh_commands(["1.2.3.4", "2a00::/16"], &["C:\\Program Files\\App\\app.exe".to_string()]);
        let lines: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
        assert_eq!(lines[0], "advfirewall firewall delete rule name=netmon-block-ip");
        assert_eq!(lines[1], "advfirewall firewall delete rule name=netmon-block-exe");
        assert_eq!(lines[2], "advfirewall firewall add rule name=netmon-block-ip dir=out action=block remoteip=1.2.3.4,2a00::/16 enable=yes");
        assert_eq!(lines[3], "advfirewall firewall add rule name=netmon-block-ip dir=in action=block remoteip=1.2.3.4,2a00::/16 enable=yes");
        assert_eq!(lines[4], "advfirewall firewall add rule name=netmon-block-exe dir=out action=block program=\"C:\\Program Files\\App\\app.exe\" enable=yes");
        assert_eq!(lines.len(), 6);
        for l in &lines {
            println!("netsh {l}");
        }
    }
}
