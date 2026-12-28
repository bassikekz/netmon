//! Код подключения (NM1-…), адреса этого компьютера, имя и ОС, base64url, случайные токены.
use crate::l10n::tl;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Сетевые интерфейсы, по которым клиенты не придут (виртуальные, мосты контейнеров).
const SKIP_IFACES: &[&str] = &["lo", "docker", "br-", "veth", "virbr", "lxc", "cni", "flannel", "podman", "vmnet",
    "vboxnet", "zt"];

#[derive(Debug, Clone, PartialEq)]
pub struct JoinCode {
    pub addrs: Vec<String>,
    pub port: u16,
    pub key: String,
    /// sha256 сертификата сервера (64 hex, строчные).
    pub fp: String,
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// base64url без «=» в конце (как urlsafe_b64encode(...).rstrip("=")).
pub fn b64url(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for ch in data.chunks(3) {
        let b = [ch[0], *ch.get(1).unwrap_or(&0), *ch.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        let chars = ch.len() + 1;
        for i in 0..chars {
            out.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

/// Разбор base64url (паддинг «=» не обязателен; стандартный алфавит тоже принимаем).
pub fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0;
    for c in s.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return Err(tr!("недопустимый символ «{}»", c as char)),
        };
        acc = acc << 6 | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if bits >= 6 {
        return Err(tl("неполная строка").into());
    }
    Ok(out)
}

fn random(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).expect("нет источника случайных чисел");
    b
}

/// Как secrets.token_urlsafe(n).
pub fn token_urlsafe(n: usize) -> String {
    b64url(&random(n))
}

/// Как secrets.token_hex(n).
pub fn token_hex(n: usize) -> String {
    hex(&random(n))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn sha256_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

/// Сравнение без утечки по времени.
pub fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn encode_code(addrs: &[String], port: u16, key: &str, fp: &str) -> String {
    // порядок ключей как у прежней службы: a, p, k, f
    let raw = format!("{{\"a\":{},\"p\":{port},\"k\":{},\"f\":{}}}", json!(addrs), json!(key), json!(fp));
    format!("NM1-{}", b64url(raw.as_bytes()))
}

/// Код подключения → адреса, порт, ключ, отпечаток.
pub fn parse_code(code: &str) -> Result<JoinCode, String> {
    let code = code.trim();
    let Some(body) = code.strip_prefix("NM1-") else {
        return Err(tl("код подключения должен начинаться с NM1-").into());
    };
    let d: Value = b64url_decode(body)
        .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
        .map_err(|e| tr!("код повреждён: {}", e))?;
    let addrs: Vec<String> = d["a"].as_array().map(|a| {
        a.iter().filter_map(|x| x.as_str()).filter(|x| x.len() < 256).map(String::from).collect()
    }).unwrap_or_default();
    let port = d["p"].as_i64().or_else(|| d["p"].as_str().and_then(|s| s.parse().ok())).unwrap_or(0);
    let key = d["k"].as_str().unwrap_or("").to_string();
    let fp = d["f"].as_str().unwrap_or("").to_lowercase();
    let fp_ok = fp.len() == 64 && fp.bytes().all(|c| c.is_ascii_hexdigit());
    if addrs.is_empty() || !(1..65536).contains(&port) || key.chars().count() < 16 || !fp_ok {
        return Err(tl("в коде нет адреса, порта, ключа или отпечатка").into());
    }
    Ok(JoinCode { addrs, port: port as u16, key, fp })
}

/// Имя компьютера.
pub fn hostname() -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: буфер нужной длины, gethostname пишет строку с нулём в конце
        if unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) } == 0 {
            let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            return String::from_utf8_lossy(&buf[..n]).into_owned();
        }
        "?".into()
    }
    #[cfg(windows)]
    {
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "?".into())
    }
}

/// Название ОС (PRETTY_NAME из /etc/os-release).
pub fn osname() -> String {
    #[cfg(windows)]
    {
        "Windows".into()
    }
    #[cfg(not(windows))]
    {
        std::fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|t| {
                t.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=").map(|v| v.trim().trim_matches('"').to_string()))
            })
            .unwrap_or_else(|| "Linux".into())
    }
}

/// Версия ядра.
pub fn kernel() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease").map(|s| s.trim().to_string()).unwrap_or_default()
}

/// IPv4-адреса этого компьютера, по которым к нему могут подключиться клиенты
/// (адрес маршрута по умолчанию — первым).
pub fn local_addrs() -> Vec<String> {
    let mut out = iface_addrs();
    if let Ok(s) = std::net::UdpSocket::bind("0.0.0.0:0") {
        // пакет не уходит: connect у UDP только выбирает маршрут
        if s.connect("192.0.2.1:9").is_ok() {
            if let Ok(a) = s.local_addr() {
                let main = a.ip().to_string();
                if !a.ip().is_unspecified() {
                    out.retain(|x| *x != main);
                    out.insert(0, main);
                }
            }
        }
    }
    out.truncate(6);
    out
}

#[cfg(target_os = "linux")]
fn iface_addrs() -> Vec<String> {
    let mut out = Vec::new();
    let mut ifa: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs выделяет список, который освобождаем freeifaddrs
    if unsafe { libc::getifaddrs(&mut ifa) } != 0 {
        return out;
    }
    let mut cur = ifa;
    while !cur.is_null() {
        // SAFETY: элемент списка от getifaddrs
        let it = unsafe { &*cur };
        cur = it.ifa_next;
        if it.ifa_addr.is_null() || it.ifa_name.is_null() {
            continue;
        }
        // SAFETY: имя — строка с нулём в конце
        let name = unsafe { std::ffi::CStr::from_ptr(it.ifa_name) }.to_string_lossy().into_owned();
        let up = it.ifa_flags & libc::IFF_UP as u32 != 0;
        if !up || SKIP_IFACES.iter().any(|p| name.starts_with(p))
            || std::path::Path::new(&format!("/sys/class/net/{name}/bridge")).exists()
        {
            continue;
        }
        // SAFETY: ifa_addr не NULL; для AF_INET это sockaddr_in
        if unsafe { (*it.ifa_addr).sa_family } as i32 == libc::AF_INET {
            let sin = unsafe { &*(it.ifa_addr as *const libc::sockaddr_in) };
            let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            if !out.contains(&ip.to_string()) {
                out.push(ip.to_string());
            }
        }
    }
    // SAFETY: список от getifaddrs
    unsafe { libc::freeifaddrs(ifa) };
    out
}

#[cfg(not(target_os = "linux"))]
fn iface_addrs() -> Vec<String> {
    let _ = SKIP_IFACES;
    Vec::new()
}

/// Файрвол ufw включён? (по его файлу настроек — без запуска программ и без root)
pub fn ufw_active() -> Option<bool> {
    let t = std::fs::read_to_string("/etc/ufw/ufw.conf").ok()?;
    Some(t.lines().any(|l| l.trim().replace(' ', "").eq_ignore_ascii_case("ENABLED=yes")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64_roundtrip() {
        for n in 0..40 {
            let d: Vec<u8> = (0..n as u8).map(|x| x.wrapping_mul(37)).collect();
            assert_eq!(b64url_decode(&b64url(&d)).unwrap(), d);
        }
        assert_eq!(b64url(b"\xfb\xff"), "-_8");
        assert_eq!(token_urlsafe(18).len(), 24);
        assert_eq!(token_hex(16).len(), 32);
    }

    #[test]
    fn code_compatible_with_python() {
        // python3: fleet.encode_code(["192.168.1.5","10.0.0.2"], 8788, "k"*24, "ab"*32)
        let py = "NM1-eyJhIjpbIjE5Mi4xNjguMS41IiwiMTAuMC4wLjIiXSwicCI6ODc4OCwiayI6Imtra2tra2tra2tra2tra2tra2tra2trayIsImYiOiJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiIn0";
        let c = parse_code(py).unwrap();
        assert_eq!(c.addrs, vec!["192.168.1.5", "10.0.0.2"]);
        assert_eq!(c.port, 8788);
        assert_eq!(c.key, "k".repeat(24));
        assert_eq!(encode_code(&c.addrs, c.port, &c.key, &c.fp), py);
        assert!(parse_code("NM2-xx").is_err());
        assert!(parse_code("NM1-@@").is_err());
        assert!(parse_code(&encode_code(&["1.2.3.4".into()], 0, &"k".repeat(20), &"ab".repeat(32))).is_err());
        assert!(parse_code(&encode_code(&["1.2.3.4".into()], 1, "short", &"ab".repeat(32))).is_err());
    }

    #[test]
    fn same_ct() {
        assert!(same("abc", "abc"));
        assert!(!same("abc", "abd"));
        assert!(!same("abc", "ab"));
    }
}
