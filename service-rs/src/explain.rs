//! Человеческие пояснения: что за порт, что за адрес, чем подозрительна программа.
use crate::l10n::tl;

use serde_json::{json, Value};
use std::net::IpAddr;

pub type Flag = (&'static str, String);

const PORTS: &[(u16, &str, &str)] = &[
    (20, "FTP-data", "передача файлов по FTP"),
    (21, "FTP", "передача файлов, без шифрования"),
    (22, "SSH", "удалённый доступ к командной строке / git по SSH"),
    (23, "Telnet", "удалённый доступ без шифрования — сегодня почти не используется"),
    (25, "SMTP", "отправка почты между серверами"),
    (53, "DNS", "запрос «какой IP у этого имени»"),
    (67, "DHCP", "получение IP-адреса от роутера"),
    (68, "DHCP", "получение IP-адреса от роутера"),
    (80, "HTTP", "веб без шифрования"),
    (123, "NTP", "синхронизация времени"),
    (137, "NetBIOS", "сетевое окружение Windows"),
    (138, "NetBIOS", "сетевое окружение Windows"),
    (139, "SMB", "общие папки Windows"),
    (143, "IMAP", "получение почты"),
    (443, "HTTPS", "шифрованный веб-трафик (сайты, API, обновления)"),
    (445, "SMB", "общие папки Windows"),
    (465, "SMTPS", "отправка почты (шифрованная)"),
    (546, "DHCPv6", "получение IPv6-адреса"),
    (547, "DHCPv6", "получение IPv6-адреса"),
    (587, "SMTP", "отправка почты клиентом"),
    (631, "IPP", "печать (CUPS)"),
    (853, "DNS-over-TLS", "шифрованные DNS-запросы"),
    (993, "IMAPS", "получение почты (шифрованное)"),
    (995, "POP3S", "получение почты (шифрованное)"),
    (1194, "OpenVPN", "VPN-туннель"),
    (1716, "KDE Connect", "связь с телефоном (KDE Connect / GSConnect)"),
    (1900, "SSDP", "поиск устройств в локальной сети (UPnP)"),
    (3000, "dev-сервер", "часто — локальный веб-сервер разработки"),
    (3306, "MySQL", "база данных MySQL"),
    (3389, "RDP", "удалённый рабочий стол Windows"),
    (3478, "STUN", "звонки и видеосвязь (WebRTC)"),
    (5222, "XMPP", "мессенджеры / push-уведомления"),
    (5228, "Google push", "push-уведомления Google"),
    (5353, "mDNS", "поиск устройств в локальной сети (Avahi/Bonjour)"),
    (5355, "LLMNR", "поиск имён в локальной сети"),
    (5432, "PostgreSQL", "база данных PostgreSQL"),
    (6379, "Redis", "база данных Redis"),
    (8080, "HTTP-alt", "веб/прокси на альтернативном порту"),
    (8443, "HTTPS-alt", "шифрованный веб на альтернативном порту"),
    (9418, "git", "протокол git"),
    (11211, "memcached", "кэш memcached"),
    (27017, "MongoDB", "база данных MongoDB"),
    (51820, "WireGuard", "VPN-туннель"),
];

const SUSPICIOUS: &[(u16, &str)] = &[
    (23, "Telnet — нешифрованный удалённый доступ, используется ботнетами"),
    (1080, "SOCKS-прокси — может использоваться для туннелирования трафика"),
    (1337, "«leet»-порт, любимый вредоносами и бэкдорами"),
    (3333, "порт майнинг-пулов (Stratum)"),
    (3389, "RDP — удалённый рабочий стол Windows"),
    (4444, "порт по умолчанию Metasploit / reverse shell"),
    (5555, "ADB (отладка Android) / майнинг"),
    (6666, "IRC — каналы управления ботнетами"),
    (6667, "IRC — каналы управления ботнетами"),
    (6697, "IRC — каналы управления ботнетами"),
    (8333, "сеть Bitcoin"),
    (9001, "Tor (ретранслятор)"),
    (9050, "Tor (SOCKS)"),
    (9150, "Tor Browser (SOCKS)"),
    (14444, "порт майнинг-пулов (Monero)"),
    (31337, "«elite»-порт, классический бэкдор"),
];

const ORGS: &[(&str, &str)] = &[
    ("anthropic.com", "Anthropic"), ("claude.ai", "Anthropic"),
    ("google.com", "Google"), ("googleapis.com", "Google"), ("gstatic.com", "Google"),
    ("googleusercontent.com", "Google"), ("1e100.net", "Google"), ("youtube.com", "Google"),
    ("ytimg.com", "Google"), ("googlevideo.com", "Google"), ("doubleclick.net", "Google (реклама)"),
    ("cloudflare.com", "Cloudflare"), ("cloudflare-dns.com", "Cloudflare DNS"),
    ("akamaitechnologies.com", "Akamai CDN"), ("akamaiedge.net", "Akamai CDN"),
    ("amazonaws.com", "Amazon AWS"), ("cloudfront.net", "Amazon CloudFront"),
    ("microsoft.com", "Microsoft"), ("live.com", "Microsoft"), ("azure.com", "Microsoft Azure"),
    ("windowsupdate.com", "Microsoft (обновления)"), ("msftconnecttest.com", "Microsoft"),
    ("visualstudio.com", "Microsoft (VS Code)"), ("vscode-cdn.net", "Microsoft (VS Code)"),
    ("github.com", "GitHub"), ("githubusercontent.com", "GitHub"), ("ghcr.io", "GitHub"),
    ("telegram.org", "Telegram"), ("t.me", "Telegram"),
    ("ubuntu.com", "Canonical (Ubuntu)"), ("canonical.com", "Canonical (Ubuntu)"),
    ("snapcraft.io", "Canonical (Snap Store)"), ("launchpad.net", "Canonical (Launchpad)"),
    ("mozilla.org", "Mozilla"), ("mozilla.net", "Mozilla"), ("firefox.com", "Mozilla"),
    ("brave.com", "Brave"), ("bravesoftware.com", "Brave"),
    ("jetbrains.com", "JetBrains"), ("intellij.net", "JetBrains"),
    ("docker.io", "Docker"), ("docker.com", "Docker"),
    ("pypi.org", "PyPI"), ("pythonhosted.org", "PyPI"), ("npmjs.org", "npm"),
    ("apple.com", "Apple"), ("icloud.com", "Apple"),
    ("facebook.com", "Meta"), ("fbcdn.net", "Meta"), ("whatsapp.net", "Meta (WhatsApp)"),
    ("yandex.ru", "Яндекс"), ("yandex.net", "Яндекс"), ("ya.ru", "Яндекс"),
    ("mail.ru", "VK / Mail.ru"), ("vk.com", "VK"),
    ("kz", "Казахстан (.kz)"),
];

const INTERPRETERS: &[&str] = &["python", "python3", "perl", "ruby", "php", "node", "bash", "sh", "dash", "zsh", "nc",
    "ncat", "netcat", "socat", "telnet", "busybox", "powershell", "pwsh", "cmd", "wscript", "cscript", "mshta"];

pub fn port_info(proto: &str, port: Option<u16>) -> Value {
    let Some(p) = port.filter(|p| *p != 0) else {
        return json!({"num": "eph", "name": tl("случайный"), "text": tl("временный порт, выбранный системой"),
            "suspicious": null});
    };
    let (mut name, mut text) = PORTS
        .iter()
        .find(|x| x.0 == p)
        .map(|x| (tl(x.1).to_string(), tl(x.2).to_string()))
        .unwrap_or_else(|| ("?".into(), tl("нестандартный порт — назначение неизвестно").into()));
    if proto == "udp" && p == 443 {
        name = "QUIC".into();
        text = tl("шифрованный веб-трафик поверх UDP (HTTP/3)").into();
    }
    let susp = SUSPICIOUS.iter().find(|x| x.0 == p).map(|x| tl(x.1));
    json!({"num": p, "name": name, "text": text, "suspicious": susp})
}

pub fn org_of(domain: Option<&str>) -> Option<&'static str> {
    let d = domain?.to_lowercase();
    ORGS.iter().find(|(s, _)| d == *s || d.ends_with(&format!(".{s}"))).map(|x| tl(x.1))
}

/// (scope, пояснение) для адреса.
pub fn scope_of(ip: &str) -> (&'static str, &'static str) {
    let Ok(a) = ip.parse::<IpAddr>() else { return ("?", "") };
    if a.is_loopback() {
        return ("local", tl("этот компьютер (loopback)"));
    }
    if a.is_multicast() || ip == "255.255.255.255" {
        return ("multicast", tl("широковещательная рассылка в локальной сети"));
    }
    if a.is_unspecified() {
        return ("any", tl("все сетевые интерфейсы"));
    }
    let private = match a {
        IpAddr::V4(v) => v.is_private() || v.is_link_local() || v.octets()[0] == 100 && (64..128).contains(&v.octets()[1]),
        IpAddr::V6(v) => {
            let s = v.segments()[0];
            (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
    };
    if private {
        if ip.starts_with("172.17.") || ip.starts_with("172.18.") {
            return ("lan", tl("сеть Docker-контейнеров"));
        }
        return ("lan", tl("локальная сеть (роутер, другие устройства)"));
    }
    ("internet", tl("интернет"))
}

pub fn is_loopback(ip: &str) -> bool {
    ip.parse::<IpAddr>().map(|a| a.is_loopback()).unwrap_or(false)
}

/// Страна/AS адреса (подставляет модуль geo): {"cc","country","flag","asn","as"} или null.
pub static GEO: std::sync::OnceLock<fn(&str) -> Value> = std::sync::OnceLock::new();

pub fn dest_info(ip: &str, domain: Option<&str>, src: Option<&str>) -> Value {
    let (scope, text) = scope_of(ip);
    let geo = match GEO.get() {
        Some(f) if scope == "internet" => f(ip),
        _ => Value::Null,
    };
    let pur = crate::features::traffic::purpose::classify_flow(domain, None, None, scope);
    let org = org_of(domain).map(Value::from).unwrap_or_else(|| pur["owner"].clone());
    json!({"ip": ip, "domain": domain, "domain_src": src, "scope": scope, "scope_text": text,
        "org": org, "geo": geo, "purpose": pur})
}

pub fn dest_text(d: &Value) -> String {
    let ip = d["ip"].as_str().unwrap_or("?");
    let mut s = match d["domain"].as_str() {
        Some(dom) => format!("{dom} ({ip})"),
        None => ip.to_string(),
    };
    if let Some(o) = d["org"].as_str() {
        s += &format!(", {o}");
    }
    let pur = &d["purpose"];
    if !matches!(pur["cat"].as_str(), None | Some("unknown") | Some("lan")) {
        s += &format!(" [{}]", pur["label"].as_str().unwrap_or("").to_lowercase());
    }
    let g = &d["geo"];
    if g.is_object() {
        let asn = g["asn"].as_i64().filter(|a| *a != 0).map(|a| format!("AS{a}")).unwrap_or_default();
        let as_name: String = g["as"].as_str().unwrap_or("").chars().take(40).collect();
        let parts: Vec<&str> = [g["country"].as_str().unwrap_or(""), asn.as_str(), as_name.as_str()]
            .into_iter().filter(|x| !x.is_empty()).collect();
        if !parts.is_empty() {
            s += &format!(", {}", parts.join(" "));
        }
    }
    if d["scope"] != "internet" {
        s += &format!(" — {}", d["scope_text"].as_str().unwrap_or(""));
    }
    s
}

pub fn program_flags(real: Option<&str>, deleted: bool, package: Option<&str>) -> Vec<Flag> {
    let mut f = Vec::new();
    let r = real.unwrap_or("");
    if deleted {
        f.push(("critical", tl("Файл программы удалён с диска после запуска — так часто делают вредоносы, чтобы \
            замести следы (или программа просто обновилась и ещё не перезапущена).").into()));
    }
    if crate::sys::is_tmp(r) {
        f.push(("critical", tl("Программа запущена из временной папки — нормальные приложения так почти никогда \
            не делают.").into()));
    }
    if !r.is_empty() && package.is_none() {
        let home = r.starts_with("/home/") || r.starts_with("/opt/") || r.starts_with("/root/")
            || r.contains(":\\Users\\") || r.contains(":\\Program Files");
        if home {
            f.push(("info", tl("Установлена вручную (не из пакетного менеджера).").into()));
        } else {
            f.push(("warning", tl("Файл не принадлежит ни одному пакету системы.").into()));
        }
    }
    if r.is_empty() {
        f.push(("warning", tl("Не удалось определить файл программы (процесс уже завершился или нет прав).").into()));
    }
    let base = crate::sys::basename(r).trim_end_matches(".exe");
    let b = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    if INTERPRETERS.contains(&b) {
        f.push(("warning", tr!("Это интерпретатор/утилита ({}): сеть использует скрипт или команда — \
            смотрите командную строку.", base)));
    }
    f
}

pub fn flow_flags(dest: &Value, port: &Value, kind: &str) -> Vec<Flag> {
    let mut f = Vec::new();
    if let Some(s) = port["suspicious"].as_str() {
        f.push(("serious", tr!("Порт {}: {}.", port["num"], s)));
    }
    if kind == "out" && dest["scope"] == "internet" && dest["domain"].is_null() {
        f.push(("info", tl("У адреса нет DNS-имени в кэше — программа могла подключиться по IP напрямую.").into()));
    }
    if kind == "in" && dest["scope"] == "internet" {
        f.push(("warning", tl("Входящее подключение из интернета.").into()));
    }
    f
}

/// Короткое имя: /snap/brave/*/.../brave -> brave, .../claude/versions/* -> claude.
pub fn short(exe: &str) -> String {
    if let Some((interp, script)) = exe.split_once(' ') {
        let s = script.rsplit(' ').next().unwrap_or(script);
        let b = crate::sys::basename(s);
        return format!("{} {}", short(interp), if b.is_empty() { script } else { b });
    }
    let mut parts: Vec<&str> = exe.split(['/', '\\']).filter(|c| !c.is_empty() && *c != "*").collect();
    while parts.len() > 1 && matches!(*parts.last().unwrap(), "versions" | "bin" | "current" | "latest") {
        parts.pop();
    }
    parts.last().map(|s| s.to_string()).unwrap_or_else(|| exe.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names() {
        assert_eq!(short("/home/u/.local/share/claude/versions/*"), "claude");
        assert_eq!(short("/usr/bin/python3 /x/scan.py"), "python3 scan.py");
        assert_eq!(scope_of("192.168.1.5").0, "lan");
        assert_eq!(scope_of("8.8.8.8").0, "internet");
        assert_eq!(port_info("tcp", Some(4444))["suspicious"].is_string(), true);
    }
}
