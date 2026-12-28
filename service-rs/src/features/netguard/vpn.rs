//! Утечки мимо VPN. Если VPN заворачивает весь интернет (маршрут до 1.1.1.1 идёт через
//! интерфейс VPN), то соединение с адресом в интернете, у которого адрес источника — от
//! обычной сетевой карты, идёт мимо туннеля: сайт видит настоящий адрес, провайдер — куда.
//!
//! Отдельно: VPN завернул только IPv4, а IPv6 идёт напрямую.
use std::net::IpAddr;

/// Программы самого VPN: их соединение с сервером VPN и должно идти мимо туннеля.
pub const VPN_CLIENTS: &[&str] = &["openvpn", "wireguard-go", "tailscaled", "nordvpnd", "nordvpn", "protonvpn",
    "protonvpn-app", "mullvad-daemon", "openconnect", "vpnc", "charon", "charon-systemd", "starter", "pppd", "sstpc",
    "warp-svc", "zerotier-one", "amneziawg-go", "amneziavpn", "AmneziaVPN", "xray", "v2ray", "sing-box", "hiddify",
    "outline-ss-local", "ss-local", "sslocal", "nekoray", "expressvpnd", "surfshark", "windscribe", "ivpn-service",
    "pia-daemon", "forticlient", "openfortivpn", "globalprotect", "PanGPS", "cisco-anyconnect", "vpnagentd",
    "NetworkManager", "nm-openvpn-service", "netbird", "headscale", "nebula", "hysteria", "tun2socks",
    "clash", "mihomo", "geph4-client", "lantern", "psiphon"];

const VPN_PREFIX: &[&str] = &["tun", "tap", "wg", "ppp", "tailscale", "nordlynx", "proton", "mullvad", "ipsec",
    "vti", "zt", "utun", "nebula", "amn", "outline", "netbird", "wt", "cloudflare", "warp", "gpd", "cscotun", "vpn"];

/// Интерфейс VPN: по имени или по типу (65534 — туннель без MAC: tun, WireGuard).
pub fn is_vpn_iface(name: &str, typ: u32) -> bool {
    if name == "lo" {
        return false;
    }
    typ == 65534 || VPN_PREFIX.iter().any(|p| name.starts_with(p))
}

/// Интерфейс из вывода `ip route get …` («… dev wg0 src …»).
pub fn route_dev(out: &str) -> Option<String> {
    let mut it = out.split_whitespace();
    while let Some(w) = it.next() {
        if w == "dev" {
            return it.next().map(String::from);
        }
    }
    None
}

/// Адрес в интернете (не своя сеть, не служебный).
pub fn public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified() || v.is_multicast()
                || v.is_broadcast() || (o[0] == 100 && (64..128).contains(&o[1])) || o[0] == 0 || o[0] >= 224)
        }
        IpAddr::V6(v) => {
            let s = v.segments()[0];
            !(v.is_loopback() || v.is_unspecified() || v.is_multicast() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80)
                && (s & 0xe000) == 0x2000
        }
    }
}

/// Программа из списка VPN-клиентов (по имени процесса или файла).
pub fn is_vpn_client(name: &str) -> bool {
    let n = name.rsplit('/').next().unwrap_or(name);
    VPN_CLIENTS.iter().any(|c| n == *c || n.starts_with(&format!("{c}-")))
}

/// Конечные точки WireGuard из `wg show all endpoints` (интерфейс, ключ, адрес:порт).
pub fn wg_endpoints(out: &str) -> Vec<IpAddr> {
    out.lines().filter_map(|l| {
        let ep = l.split_whitespace().nth(2)?;
        let host = if let Some(r) = ep.strip_prefix('[') { r.split(']').next()? } else { ep.rsplit_once(':')?.0 };
        host.parse().ok()
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basics() {
        assert!(is_vpn_iface("wg0", 65534));
        assert!(is_vpn_iface("tun0", 65534));
        assert!(is_vpn_iface("tailscale0", 65534));
        assert!(is_vpn_iface("proton0", 1));
        assert!(!is_vpn_iface("wlo1", 1));
        assert!(!is_vpn_iface("docker0", 1));
        assert!(!is_vpn_iface("lo", 772));
        assert_eq!(route_dev("1.1.1.1 via 192.168.0.1 dev wlo1 src 192.168.0.17 uid 1000"), Some("wlo1".into()));
        assert_eq!(route_dev("1.1.1.1 dev wg0 table 51820 src 10.2.0.2 uid 1000"), Some("wg0".into()));
        assert_eq!(route_dev("RTNETLINK answers: Network is unreachable"), None);
        assert!(public(&"1.1.1.1".parse().unwrap()));
        assert!(!public(&"10.0.0.1".parse().unwrap()));
        assert!(!public(&"100.100.1.1".parse().unwrap()));
        assert!(public(&"2606:4700::1111".parse().unwrap()));
        assert!(!public(&"fe80::1".parse().unwrap()));
        assert!(!public(&"fd00::1".parse().unwrap()));
        assert!(is_vpn_client("/usr/sbin/openvpn"));
        assert!(is_vpn_client("tailscaled"));
        assert!(!is_vpn_client("firefox"));
        assert_eq!(wg_endpoints("wg0\tKEY=\t203.0.113.5:51820\nwg1\tK2\t[2001:db8::1]:51820\nwg2\tK3\t(none)\n"),
            vec!["203.0.113.5".parse::<IpAddr>().unwrap(), "2001:db8::1".parse().unwrap()]);
    }
}
