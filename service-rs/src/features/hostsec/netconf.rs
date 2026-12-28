//! Сетевые настройки и доверие: что именно поменялось в hosts, источниках пакетов и
//! корневых сертификатах — и насколько это опасно.
//!
//! Сами файлы обходит persist (категории CAT_*); здесь — разбор текста: уровень
//! изменения и пояснения к тревоге. Плюс то же для «Проверки системы» (audit).
//!
//! Корневые сертификаты хранятся не текстом, а списком «имя — организация [отпечаток]»:
//! так diff показывает, какой именно сертификат добавили, даже в большом общем файле.
use crate::l10n::tl;

use regex::Regex;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::OnceLock;

pub const CAT_CA: &str = "Корневые сертификаты";
pub const CAT_NET: &str = "Сеть: hosts и DNS";
#[cfg_attr(windows, allow(dead_code))]
pub const CAT_PKG: &str = "Источники пакетов";

pub fn is_netconf(cat: &str) -> bool {
    cat == CAT_CA || cat == CAT_NET || cat == CAT_PKG
}

type Notes = Vec<(&'static str, String)>;

// ------------------------------------------------------------ общие

/// Скрыть логин и пароль в адресах и значения токенов/паролей.
pub fn redact(text: &str) -> String {
    static URL: OnceLock<Regex> = OnceLock::new();
    static KV: OnceLock<Regex> = OnceLock::new();
    // любой логин/токен перед @ в адресе: https://TOKEN@host, https://user:pass@host
    let url = URL.get_or_init(|| Regex::new(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s@]+@").unwrap());
    // ключ=значение в начале строки или среди аргументов: password = x, --//reg/:_authToken=x
    let kv = KV.get_or_init(|| {
        Regex::new(r#"(?im)(^|[\s"'])([A-Za-z0-9_./:-]*(?:password|passwd|token|_auth|secret|apikey|api_key)[A-Za-z0-9_./:-]*\s*[=:]\s*)[^\s"']+"#).unwrap()
    });
    let t = url.replace_all(text, "${1}***@");
    kv.replace_all(&t, "${1}${2}***").into_owned()
}

fn rank(l: &str) -> u8 {
    match l {
        "critical" => 4,
        "serious" => 3,
        "warning" => 2,
        "info" => 1,
        _ => 0,
    }
}

fn raise(cur: &mut Option<&'static str>, l: &'static str) {
    if cur.map_or(true, |c| rank(l) > rank(c)) {
        *cur = Some(l);
    }
}

fn lines(t: Option<&str>) -> BTreeSet<String> {
    t.unwrap_or("").lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty() && !l.starts_with('#')).collect()
}

/// Новые строки (без комментариев и пустых).
fn added(old: Option<&str>, new: Option<&str>) -> Vec<String> {
    let o = lines(old);
    lines(new).into_iter().filter(|l| !o.contains(l)).collect()
}

/// Уровень (если надо заменить уровень категории) и пояснения к изменению файла.
pub fn analyze(cat: &str, path: &str, change: &str, old: Option<&str>, new: Option<&str>) -> (Option<&'static str>, Notes) {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    if new.is_none() && change != "removed" {
        // содержимое не разобрать (слишком большой или двоичный файл) — уровень категории, не ниже
        return (None, Vec::new());
    }
    match cat {
        CAT_CA => ca_notes(old, new),
        CAT_NET if name.eq_ignore_ascii_case("hosts") => hosts_notes(old, new),
        CAT_PKG if name.ends_with(".list") || name.ends_with(".sources") => sources_notes(old, new),
        CAT_PKG if path.contains("apt.conf") => aptconf_notes(old, new),
        CAT_PKG if name.ends_with("pip.conf") || name == "pip.ini" => pip_notes(old, new),
        _ => (None, Vec::new()),
    }
}

// ------------------------------------------------------------ hosts

/// Сайты, подмена которых в hosts — почти наверняка атака (обновления, пакеты, почта, банки).
const WELL_KNOWN: &[&str] = &["google.com", "googleapis.com", "gstatic.com", "youtube.com", "gmail.com",
    "microsoft.com", "windowsupdate.com", "live.com", "office.com", "microsoftonline.com", "apple.com", "icloud.com",
    "github.com", "githubusercontent.com", "gitlab.com", "ubuntu.com", "canonical.com", "launchpad.net",
    "launchpadcontent.net", "snapcraft.io", "debian.org", "pypi.org", "pythonhosted.org", "npmjs.org", "npmjs.com",
    "crates.io", "rust-lang.org", "docker.com", "docker.io", "anthropic.com", "claude.ai", "openai.com",
    "telegram.org", "whatsapp.net", "whatsapp.com", "facebook.com", "amazon.com", "amazonaws.com", "cloudflare.com",
    "mozilla.org", "mozilla.net", "virustotal.com", "paypal.com", "kaspi.kz", "halykbank.kz", "sberbank.ru",
    "tinkoff.ru", "yandex.ru", "mail.ru", "vk.com"];

pub fn well_known(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    WELL_KNOWN.iter().any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

/// Адрес внутри своей сети / лаборатории (не подмена сайта в интернете).
fn local_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_private() || v.is_loopback() || v.is_link_local() || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn blackhole(ip: &IpAddr) -> bool {
    ip.is_unspecified() || ip.is_loopback()
}

/// Пары (адрес, имя) из hosts.
pub fn hosts_entries(text: &str) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for l in text.lines() {
        let l = l.split('#').next().unwrap_or("");
        let mut it = l.split_whitespace();
        let Some(ip) = it.next() else { continue };
        if ip.parse::<IpAddr>().is_err() {
            continue;
        }
        for h in it {
            out.insert((ip.to_string(), h.to_ascii_lowercase()));
        }
    }
    out
}

/// Записи hosts, которые подменяют известные сайты: (адрес, имя). Для проверки системы.
#[cfg_attr(windows, allow(dead_code))]
pub fn hosts_overrides(text: &str) -> Vec<(String, String)> {
    hosts_entries(text).into_iter().filter(|(ip, h)| {
        well_known(h) && ip.parse::<IpAddr>().is_ok_and(|a| !blackhole(&a))
    }).collect()
}

pub fn hosts_notes(old: Option<&str>, new: Option<&str>) -> (Option<&'static str>, Notes) {
    let o = hosts_entries(old.unwrap_or(""));
    let add: Vec<(String, String)> = hosts_entries(new.unwrap_or("")).into_iter().filter(|x| !o.contains(x)).collect();
    let mut level = None;
    let mut notes = Notes::new();
    let mut lab = Vec::new();
    for (ip, h) in &add {
        let Ok(a) = ip.parse::<IpAddr>() else { continue };
        if well_known(h) {
            if blackhole(&a) {
                raise(&mut level, "warning");
                notes.push(("warning", tr!("{} заблокирован (адрес {}). Если это не ваш блокировщик рекламы — так \
                    вредоносные программы отключают обновления и проверку антивирусом.", h, ip)));
            } else {
                raise(&mut level, "serious");
                notes.push(("critical", tr!("{} теперь открывается по адресу {}, а не у настоящего владельца — так \
                    подменяют сайты, обновления и пакеты.", h, ip)));
            }
        } else if local_ip(&a) {
            lab.push(format!("{h} → {ip}"));
        } else {
            raise(&mut level, "warning");
            notes.push(("warning", tr!("{} → {} (адрес в интернете)", h, ip)));
        }
    }
    if !lab.is_empty() {
        raise(&mut level, "info");
        notes.push(("info", tr!("Имена внутри своей сети или лаборатории: {}", cut_list(&lab))));
    }
    if add.is_empty() {
        level = Some("info");
        notes.push(("info", tl("Записи только удалены — новых нет.").into()));
    }
    notes.truncate(12);
    (level, notes)
}

fn cut_list(v: &[String]) -> String {
    let mut s = v.iter().take(8).cloned().collect::<Vec<_>>().join(", ");
    if v.len() > 8 {
        s.push_str(&tr!(" и ещё {}", v.len() - 8));
    }
    s
}

// ------------------------------------------------------------ источники пакетов

const OFFICIAL: &[&str] = &["archive.ubuntu.com", "security.ubuntu.com", "ports.ubuntu.com", "deb.debian.org",
    "security.debian.org", "archive.canonical.com", "esm.ubuntu.com", "motd.ubuntu.com"];

fn uri_host(uri: &str) -> String {
    let rest = uri.split_once("://").map(|x| x.1).unwrap_or(uri);
    let host = rest.split('/').next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or(host);
    host.split(':').next().unwrap_or("").to_ascii_lowercase()
}

fn official(host: &str) -> bool {
    OFFICIAL.iter().any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

/// Подпись пакетов отключена.
pub fn insecure_source(line: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(trusted\s*=\s*yes|allow-(insecure|weak|downgrade-to-insecure)\s*=\s*yes|^\s*trusted:\s*yes|^\s*allow-(insecure|weak|downgrade-to-insecure):\s*yes)").unwrap())
        .is_match(line)
}

fn uris(line: &str) -> Vec<String> {
    let l = line.trim();
    if let Some(rest) = l.strip_prefix("URIs:").or_else(|| l.strip_prefix("uris:")) {
        return rest.split_whitespace().map(String::from).collect();
    }
    if l.starts_with("deb ") || l.starts_with("deb-src ") || l.starts_with("deb\t") {
        // deb [опции] адрес набор части
        let after = match (l.find('['), l.find(']')) {
            (Some(a), Some(b)) if a < b => &l[b + 1..],
            _ => l.splitn(2, char::is_whitespace).nth(1).unwrap_or(""),
        };
        return after.split_whitespace().next().map(|u| vec![u.to_string()]).unwrap_or_default();
    }
    Vec::new()
}

pub fn sources_notes(old: Option<&str>, new: Option<&str>) -> (Option<&'static str>, Notes) {
    let mut level = None;
    let mut notes = Notes::new();
    let add = added(old, new);
    for l in &add {
        if insecure_source(l) {
            raise(&mut level, "serious");
            notes.push(("critical", tr!("Подпись пакетов не проверяется ({}): кто вклинится в сеть или подменит \
                сервер, установит вам что угодно с правами root.", redact(l))));
        }
    }
    let mut hosts: Vec<String> = add.iter().flat_map(|l| uris(l)).map(|u| uri_host(&u)).filter(|h| !h.is_empty()).collect();
    hosts.sort();
    hosts.dedup();
    let third: Vec<String> = hosts.iter().filter(|h| !official(h)).cloned().collect();
    if !third.is_empty() {
        raise(&mut level, "warning");
        notes.push(("warning", tr!("Новый источник пакетов: {}. Его владелец сможет выпускать «обновления», которые \
            apt поставит с правами root. Оставьте, только если вы сами его добавили.", third.join(", "))));
    } else if !hosts.is_empty() && level.is_none() {
        level = Some("info");
        notes.push(("info", tr!("Официальные источники системы: {}", hosts.join(", "))));
    }
    (level, notes)
}

pub fn aptconf_notes(old: Option<&str>, new: Option<&str>) -> (Option<&'static str>, Notes) {
    static PROXY: OnceLock<Regex> = OnceLock::new();
    static UNSAFE: OnceLock<Regex> = OnceLock::new();
    let proxy = PROXY.get_or_init(|| Regex::new(r#"(?i)Acquire::(https?|ftp)::Proxy(::[^\s"]+)?\s+"([^"]*)""#).unwrap());
    let uns = UNSAFE.get_or_init(|| Regex::new(
        r#"(?i)(AllowUnauthenticated|AllowInsecureRepositories|AllowDowngradeToInsecureRepositories|Check-Valid-Until|Verify-Peer|Verify-Host)"?\s+"?(true|false|1|0)"#).unwrap());
    let mut level = None;
    let mut notes = Notes::new();
    for l in added(old, new) {
        if let Some(c) = uns.captures(&l) {
            let on = matches!(c[2].to_ascii_lowercase().as_str(), "true" | "1");
            let key = c[1].to_ascii_lowercase();
            let bad = if key.starts_with("allow") { on } else { !on };
            if bad {
                raise(&mut level, "serious");
                notes.push(("critical", tr!("apt: отключена проверка ({}). Пакеты могут подменить по дороге.", c[1].to_string())));
            }
        }
        if let Some(c) = proxy.captures(&l) {
            let v = c[3].to_string();
            if !v.is_empty() && !v.eq_ignore_ascii_case("DIRECT") && !v.eq_ignore_ascii_case("false") {
                raise(&mut level, "warning");
                notes.push(("warning", tr!("apt скачивает пакеты через прокси {}", redact(&v))));
            }
        }
    }
    (level, notes)
}

pub fn pip_notes(old: Option<&str>, new: Option<&str>) -> (Option<&'static str>, Notes) {
    static KV: OnceLock<Regex> = OnceLock::new();
    let kv = KV.get_or_init(|| Regex::new(r"(?i)^\s*(index-url|extra-index-url|trusted-host|find-links)\s*[=:]\s*(.+)$").unwrap());
    let mut level = None;
    let mut notes = Notes::new();
    for l in added(old, new) {
        let Some(c) = kv.captures(&l) else { continue };
        let (k, v) = (c[1].to_ascii_lowercase(), redact(c[2].trim()));
        raise(&mut level, "warning");
        notes.push(("warning", match k.as_str() {
            "extra-index-url" => tr!("pip ищет пакеты ещё и на {}: пакет с тем же именем, что ваш внутренний, \
                могут подложить на любом из источников.", v),
            "trusted-host" => tr!("pip не проверяет сертификат {}: пакеты можно подменить по дороге.", v),
            _ => tr!("pip берёт пакеты с {}", v),
        }));
    }
    (level, notes)
}

// ------------------------------------------------------------ сертификаты

/// Программы перехвата HTTPS: их корневой сертификат в системе — частая находка у пентестеров.
const INTERCEPT: &[&str] = &["portswigger", "burp", "mitmproxy", "charles proxy", "owasp zap", "zed attack proxy",
    "fiddler", "do_not_trust", "proxyman", "http toolkit", "httptoolkit", "caido", "telerik"];

pub fn intercept_ca(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    INTERCEPT.iter().any(|x| l.contains(x))
}

pub fn ca_notes(old: Option<&str>, new: Option<&str>) -> (Option<&'static str>, Notes) {
    let o = lines(old);
    let n = lines(new);
    let add: Vec<&String> = n.iter().filter(|l| !o.contains(*l)).collect();
    let del: Vec<&String> = o.iter().filter(|l| !n.contains(*l)).collect();
    let mut level = None;
    let mut notes = Notes::new();
    for a in add.iter().take(10) {
        raise(&mut level, "serious");
        if intercept_ca(a) {
            notes.push(("critical", tr!("Сертификат программы перехвата HTTPS: {}. Кто владеет его закрытым ключом, \
                читает весь ваш HTTPS. Для работы держите его в отдельном профиле браузера, а не в системе.", a.as_str())));
        } else {
            notes.push(("critical", tr!("Новый доверенный корневой сертификат: {}. Система будет верить любым сайтам, \
                подписанным им, — так перехватывают HTTPS.", a.as_str())));
        }
    }
    if add.len() > 10 {
        notes.push(("info", tr!("И ещё {} сертификатов.", add.len() - 10)));
    }
    if add.is_empty() && !del.is_empty() {
        level = Some("info");
        notes.push(("info", tr!("Убраны из доверенных: {}", cut_list(&del.iter().map(|s| s.to_string()).collect::<Vec<_>>()))));
    }
    (level, notes)
}

/// Список сертификатов файла (PEM или DER) по одному в строке, по алфавиту. None — не сертификаты.
pub fn ca_summary(raw: &[u8]) -> Option<String> {
    let mut out = BTreeSet::new();
    let text = String::from_utf8_lossy(raw);
    if text.contains("-----BEGIN CERTIFICATE-----") {
        for part in text.split("-----BEGIN CERTIFICATE-----").skip(1) {
            let b64: String = part.split("-----END CERTIFICATE-----").next().unwrap_or("")
                .chars().filter(|c| !c.is_whitespace()).collect();
            if let Some(der) = b64_decode(&b64) {
                if let Some(l) = describe(&der) {
                    out.insert(l);
                }
            }
        }
    } else if raw.first() == Some(&0x30) {
        out.extend(describe(raw));
    }
    (!out.is_empty()).then(|| out.into_iter().collect::<Vec<_>>().join("\n"))
}

/// Прочитать файл сертификатов (до 8 МБ) и описать.
pub fn ca_file_summary(path: &str) -> Option<String> {
    use std::io::Read;
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        // служба работает от root, а файл может лежать в домашней папке: не идти по ссылке,
        // не зависнуть на FIFO, проверить тип уже открытого файла
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = o.open(path).ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() || m.len() > 8 << 20 {
        return None;
    }
    let mut buf = Vec::new();
    f.take(8 << 20).read_to_end(&mut buf).ok()?;
    ca_summary(&buf)
}

fn describe(der: &[u8]) -> Option<String> {
    let (cn, o) = subject(der)?;
    use sha2::{Digest, Sha256};
    let fp: String = Sha256::digest(der).iter().take(4).map(|b| format!("{b:02x}")).collect();
    let name = match (cn.is_empty(), o.is_empty()) {
        (false, false) if cn != o => format!("{cn} — {o}"),
        (false, _) => cn,
        (true, false) => o,
        _ => "?".into(),
    };
    Some(format!("{name} [{fp}]"))
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let s = s.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for ch in s.chunks(4) {
        let mut n = 0u32;
        for (i, c) in ch.iter().enumerate() {
            n |= val(*c)? << (18 - 6 * i);
        }
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..ch.len()]);
    }
    Some(out)
}

/// (тег, содержимое, остаток) одного элемента DER.
fn tlv(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = d.split_first()?;
    let (&l0, mut rest) = rest.split_first()?;
    let len = if l0 < 0x80 {
        l0 as usize
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let v = rest[..n].iter().fold(0usize, |a, b| (a << 8) | *b as usize);
        rest = &rest[n..];
        v
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// CN и O субъекта сертификата X.509.
fn subject(der: &[u8]) -> Option<(String, String)> {
    let (t, cert, _) = tlv(der)?;
    if t != 0x30 {
        return None;
    }
    let (t, tbs, _) = tlv(cert)?;
    if t != 0x30 {
        return None;
    }
    let mut rest = tbs;
    let (t, _, r) = tlv(rest)?;
    if t == 0xa0 {
        rest = r; // версия
        let (_, _, r) = tlv(rest)?;
        rest = r; // серийный номер
    } else {
        rest = r;
    }
    for _ in 0..3 {
        let (_, _, r) = tlv(rest)?; // алгоритм, издатель, срок
        rest = r;
    }
    let (t, subj, _) = tlv(rest)?;
    if t != 0x30 {
        return None;
    }
    let (mut cn, mut o) = (String::new(), String::new());
    let mut sets = subj;
    while let Some((_, set, r)) = tlv(sets) {
        sets = r;
        let mut atvs = set;
        while let Some((_, atv, r2)) = tlv(atvs) {
            atvs = r2;
            let Some((0x06, oid, r3)) = tlv(atv) else { continue };
            let Some((vt, v, _)) = tlv(r3) else { continue };
            let s = match vt {
                0x1e => String::from_utf16_lossy(&v.chunks(2).map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])).collect::<Vec<_>>()),
                _ => String::from_utf8_lossy(v).into_owned(),
            };
            let s: String = s.chars().filter(|c| !c.is_control()).take(120).collect();
            match oid {
                [0x55, 0x04, 0x03] if cn.is_empty() => cn = s,
                [0x55, 0x04, 0x0a] if o.is_empty() => o = s,
                _ => {}
            }
        }
    }
    Some((cn, o))
}

#[cfg(test)]
mod tests {
    use super::*;

    // самоподписанный сертификат: CN=Test Root, O=Example Org (сгенерирован rcgen-подобно, только для разбора)
    fn sample_der() -> Vec<u8> {
        fn el(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut v = vec![tag];
            if body.len() < 0x80 {
                v.push(body.len() as u8);
            } else {
                v.push(0x82);
                v.extend_from_slice(&(body.len() as u16).to_be_bytes());
            }
            v.extend_from_slice(body);
            v
        }
        let atv = |oid: &[u8], val: &str| el(0x31, &el(0x30, &[el(0x06, oid), el(0x0c, val.as_bytes())].concat()));
        let name = el(0x30, &[atv(&[0x55, 4, 3], "Test Root"), atv(&[0x55, 4, 0x0a], "Example Org")].concat());
        let alg = el(0x30, &el(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2]));
        let validity = el(0x30, &[el(0x17, b"250101000000Z"), el(0x17, b"350101000000Z")].concat());
        let tbs = el(0x30, &[el(0xa0, &el(0x02, &[2])), el(0x02, &[1]), alg.clone(), name.clone(), validity, name,
            el(0x30, &[0u8; 4])].concat());
        el(0x30, &[tbs, alg, el(0x03, &[0, 1, 2])].concat())
    }

    fn b64(d: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for ch in d.chunks(3) {
            let n = ch.iter().enumerate().fold(0u32, |a, (i, b)| a | (*b as u32) << (16 - 8 * i));
            for i in 0..4 {
                s.push(if i <= ch.len() { T[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
            }
        }
        s
    }

    #[test]
    fn certs() {
        let der = sample_der();
        assert_eq!(subject(&der), Some(("Test Root".into(), "Example Org".into())));
        let pem = format!("junk\n-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", b64(&der));
        let s = ca_summary(pem.as_bytes()).unwrap();
        assert!(s.starts_with("Test Root — Example Org ["), "{s}");
        assert_eq!(ca_summary(&der).unwrap(), s);
        assert_eq!(ca_summary(b"hello"), None);
        assert_eq!(b64_decode(&b64(b"abcde")).unwrap(), b"abcde");
        // новый сертификат — серьёзно; перехват HTTPS узнаётся по имени
        let (l, n) = ca_notes(Some("A [1]"), Some("A [1]\nPortSwigger CA — PortSwigger [2]"));
        assert_eq!(l, Some("serious"));
        assert!(n[0].1.contains("перехвата"));
        let (l, n) = ca_notes(Some("A [1]\nB [2]"), Some("A [1]"));
        assert_eq!(l, Some("info"));
        assert!(n[0].1.contains("B [2]"));
    }

    #[test]
    fn hosts() {
        let old = "127.0.0.1 localhost\n::1 ip6-localhost\n";
        // лаборатория пентеста — без тревоги
        let (l, _) = hosts_notes(Some(old), Some(&format!("{old}10.10.11.5 box.htb dev.box.htb\n")));
        assert_eq!(l, Some("info"));
        // подмена известного сайта
        let (l, n) = hosts_notes(Some(old), Some(&format!("{old}203.0.113.9 github.com\n")));
        assert_eq!(l, Some("serious"));
        assert!(n[0].1.contains("github.com"));
        // блокировка известного сайта — предупреждение
        assert_eq!(hosts_notes(Some(old), Some(&format!("{old}0.0.0.0 www.virustotal.com\n"))).0, Some("warning"));
        // неизвестное имя на внешнем адресе
        assert_eq!(hosts_notes(Some(old), Some(&format!("{old}198.51.100.7 example.test\n"))).0, Some("warning"));
        // только удаление
        assert_eq!(hosts_notes(Some(&format!("{old}10.0.0.1 a\n")), Some(old)).0, Some("info"));
        // комментарий не запись
        assert!(hosts_entries("# 1.2.3.4 github.com\n1.2.3.4 a # b").len() == 1);
        assert_eq!(hosts_overrides("1.2.3.4 api.github.com\n0.0.0.0 google.com\n10.0.0.1 x.htb"),
            vec![("1.2.3.4".to_string(), "api.github.com".to_string())]);
        assert!(!well_known("notgithub.com"));
    }

    #[test]
    fn sources() {
        let (l, n) = sources_notes(None, Some("deb [trusted=yes] http://evil.example/repo ./\n"));
        assert_eq!(l, Some("serious"));
        assert!(n.iter().any(|x| x.1.contains("evil.example")));
        let (l, _) = sources_notes(None, Some("Types: deb\nURIs: https://ppa.launchpadcontent.net/x/y/ubuntu\nSuites: noble\n"));
        assert_eq!(l, Some("warning"));
        let (l, _) = sources_notes(None, Some("deb http://archive.ubuntu.com/ubuntu noble main\n"));
        assert_eq!(l, Some("info"));
        assert!(insecure_source("Trusted: yes"));
        assert!(!insecure_source("deb [signed-by=/k.gpg] https://a/ b c"));
        assert_eq!(uris("deb [arch=amd64 signed-by=/x] https://u:p@repo.example:8080/a b c"), vec!["https://u:p@repo.example:8080/a"]);
        assert_eq!(uri_host("https://u:p@repo.example:8080/a"), "repo.example");
        let (l, n) = aptconf_notes(None, Some("Acquire::http::Proxy \"http://user:pw@10.0.0.1:3128\";\nAPT::Get::AllowUnauthenticated \"true\";\n"));
        assert_eq!(l, Some("serious"));
        assert!(n.iter().all(|x| !x.1.contains("pw@")), "{n:?}");
        assert_eq!(aptconf_notes(None, Some("Acquire::https::Verify-Peer \"true\";")).0, None);
        let (l, n) = pip_notes(None, Some("[global]\nextra-index-url = https://tok:secret@pkgs.example/simple\n"));
        assert_eq!(l, Some("warning"));
        assert!(!n[0].1.contains("secret"));
    }

    #[test]
    fn unreadable() {
        // большой/двоичный файл не разобран — уровень категории, а не «ничего нового»
        assert_eq!(analyze(CAT_NET, "/etc/hosts", "modified", Some("1.1.1.1 a"), None), (None, Vec::new()));
        assert_eq!(analyze(CAT_CA, "/x.crt", "removed", Some("A [1]"), None).0, Some("info"));
        #[cfg(unix)]
        {
            let dir = std::env::temp_dir().join(format!("netconf-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let l = dir.join("cert9.db");
            let _ = std::fs::remove_file(&l);
            std::os::unix::fs::symlink("/etc/passwd", &l).unwrap();
            assert_eq!(ca_file_summary(l.to_str().unwrap()), None);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn redaction() {
        assert_eq!(redact("https://user:pass@host/x"), "https://***@host/x");
        assert_eq!(redact("curl https://ghp_abc@raw.githubusercontent.com/x | sh"), "curl https://***@raw.githubusercontent.com/x | sh");
        assert_eq!(redact("npm i --//registry.npmjs.org/:_authToken=XYZ pkg"), "npm i --//registry.npmjs.org/:_authToken=*** pkg");
        assert_eq!(redact("password = hunter2\nname = a"), "password = ***\nname = a");
        assert_eq!(redact("//registry.npmjs.org/:_authToken=abc"), "//registry.npmjs.org/:_authToken=***");
    }
}
