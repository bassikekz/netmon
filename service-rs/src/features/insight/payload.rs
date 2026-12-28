//! Содержимое отправляемых данных: разбор HTTP, поиск утечек секретов и скрытие
//! паролей/токенов перед сохранением (как netmonlib/payload.py).
use crate::l10n::tl;

use regex::bytes::Regex as BRegex;
use regex::Regex;
use std::sync::OnceLock;

pub const HTTP_METHODS: &[&[u8]] =
    &[b"GET ", b"POST ", b"PUT ", b"PATCH ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"CONNECT "];
pub const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub const HIDDEN: &str = "•••скрыто•••";

pub fn lib_label(lib: &str) -> &str {
    match lib {
        "ssl" => "TLS (OpenSSL)",
        "gnutls" => "TLS (GnuTLS)",
        "node" => "TLS (Node.js)",
        "go" => "TLS (Go)",
        "tcp" => tl("без шифрования"),
        x => x,
    }
}

/// (уровень, id, текст)
pub type PFlag = (&'static str, &'static str, String);

struct Secret {
    level: &'static str,
    id: &'static str,
    rx: BRegex,
    text: &'static str,
}

fn secrets() -> &'static [Secret] {
    static S: OnceLock<Vec<Secret>> = OnceLock::new();
    S.get_or_init(|| {
        let s = |level, id, rx: &str, text| Secret { level, id, rx: BRegex::new(rx).unwrap(), text };
        vec![
            s("critical", "private_key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
                tl("Отправляется приватный ключ (SSH/TLS) — классическая кража ключей.")),
            s("critical", "shadow", r"root:\$[0-9a-z]{1,2}\$", tl("Похоже на содержимое /etc/shadow (хеши паролей).")),
            s("serious", "passwd", r"root:x:0:0:", tl("Похоже на содержимое /etc/passwd (список пользователей).")),
            s("serious", "aws_key", r"AKIA[0-9A-Z]{16}", tl("В данных есть ключ доступа AWS.")),
            s("serious", "browser_db", r"SQLite format 3\x00",
                tl("Отправляется файл базы SQLite — так крадут пароли и cookies браузеров.")),
            s("warning", "env_dump", r"(?-u)(?:\b(?:HOME|PATH|USER|SHELL)=[^\x00\n]{1,80}[\x00\n]){3}",
                tl("Отправляются переменные окружения процесса.")),
        ]
    })
}

struct Redact {
    header: Regex,
    param: Regex,
    key: Regex,
    basic: BRegex,
    plain_pw: BRegex,
}

fn rx() -> &'static Redact {
    static R: OnceLock<Redact> = OnceLock::new();
    R.get_or_init(|| Redact {
        header: Regex::new(
            r"(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token|api-key|x-goog-api-key|private-token|x-amz-security-token|x-csrf-token)(\s*:\s*)(.+)$",
        )
        .unwrap(),
        param: Regex::new(
            r#"(?i)(\b(?:pass(?:word|wd)?|pwd|passphrase|token|access_token|refresh_token|id_token|secret|client_secret|api_?key|apikey|auth|session|sessionid|otp|pin)\b["']?\s*[=:]\s*["']?)([^&"'\s,}<]{1,})"#,
        )
        .unwrap(),
        key: Regex::new(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)").unwrap(),
        basic: BRegex::new(r"(?im)^authorization:\s*basic").unwrap(),
        plain_pw: BRegex::new(r"(?i)\b(pass(word|wd)?|pwd)=[^&\s]{2,}").unwrap(),
    })
}

/// Скрыть пароли, токены, cookies и тела приватных ключей.
pub fn redact(text: &str) -> String {
    let r = rx();
    // `$` в (?m) у Python не захватывает \r — у regex тоже; \r остаётся в группе 3 и исчезает
    let t = r.header.replace_all(text, |c: &regex::Captures| {
        let tail = if c[3].ends_with('\r') { "\r" } else { "" };
        format!("{}{}{HIDDEN}{tail}", &c[1], &c[2])
    });
    let t = r.param.replace_all(&t, |c: &regex::Captures| format!("{}{HIDDEN}", &c[1]));
    let t = r.key.replace_all(&t, |c: &regex::Captures| {
        format!("{}\n{HIDDEN}\n{}", &c[1], c.get(2).map(|m| m.as_str()).unwrap_or(""))
    });
    t.into_owned()
}

pub fn is_tls_record(data: &[u8]) -> bool {
    data.len() >= 3 && matches!(data[0], 0x14..=0x17) && data[1] == 0x03
}

fn printable(c: char) -> bool {
    matches!(c, '\t' | '\r' | '\n') || (!c.is_control() && c != '\u{fffd}' && !matches!(c, '\u{2028}' | '\u{2029}'))
}

/// Байты -> (текст, двоичное ли). Двоичное показываем hex-дампом.
pub fn to_text(data: &[u8]) -> (String, bool) {
    if data.is_empty() {
        return (String::new(), false);
    }
    let text = String::from_utf8_lossy(data).into_owned();
    let total = text.chars().count();
    let good = text.chars().filter(|c| printable(*c)).count();
    if good as f64 / total as f64 >= 0.85 {
        return (text, false);
    }
    let mut lines = Vec::new();
    for (i, row) in data[..data.len().min(512)].chunks(16).enumerate() {
        let hex: Vec<String> = row.iter().map(|b| format!("{b:02x}")).collect();
        let asc: String = row.iter().map(|&b| if (32..127).contains(&b) { b as char } else { '.' }).collect();
        lines.push(format!("{:04x}  {:<47}  {asc}", i * 16, hex.join(" ")));
    }
    (lines.join("\n"), true)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Http {
    pub proto: &'static str,
    pub method: Option<String>,
    pub target: Option<String>,
    pub host: Option<String>,
}

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

/// Начало запроса HTTP/1.x или HTTP/2 -> сведения о запросе.
pub fn parse_http(data: &[u8], h2_conn: bool) -> Option<Http> {
    if HTTP_METHODS.iter().any(|m| data.starts_with(m)) {
        let end = data.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(data.len());
        let head = latin1(&data[..end]);
        let mut lines = head.split("\r\n");
        let first = lines.next().unwrap_or("");
        let parts: Vec<&str> = first.split(' ').collect();
        let mut host = None;
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                if k.trim().eq_ignore_ascii_case("host") {
                    host = Some(v.trim().to_string());
                }
            }
        }
        return Some(Http {
            proto: "HTTP/1.1",
            method: Some(parts[0].to_string()),
            target: Some(parts.get(1).copied().unwrap_or("").to_string()),
            host,
        });
    }
    if data.starts_with(H2_PREFACE) || h2_conn {
        return Some(Http { proto: "HTTP/2", method: None, target: None, host: None });
    }
    None
}

/// Из кадров HTTP/2 достаём содержимое DATA; заголовки сжаты HPACK — их не видно.
pub fn h2_frames_text(data: &[u8]) -> Option<Vec<u8>> {
    let data = data.strip_prefix(H2_PREFACE).unwrap_or(data);
    let mut out: Vec<u8> = Vec::new();
    let mut any = false;
    let mut pos = 0;
    while pos + 9 <= data.len() {
        let ln = u32::from_be_bytes([0, data[pos], data[pos + 1], data[pos + 2]]) as usize;
        let typ = data[pos + 3];
        let body = &data[(pos + 9).min(data.len())..(pos + 9 + ln).min(data.len())];
        match typ {
            0 if !body.is_empty() => {
                out.extend_from_slice(body);
                any = true;
            }
            1 => {
                out.extend_from_slice(tr!("[заголовки HTTP/2: {} байт, сжаты HPACK]\n", ln).as_bytes());
                any = true;
            }
            0 | 3 | 4 | 6 | 7 | 8 => {}
            _ => break,
        }
        pos += 9 + ln;
    }
    any.then_some(out)
}

/// Флаги риска по исходным байтам.
pub fn analyze(data: &[u8], lib: &str) -> Vec<PFlag> {
    let mut flags: Vec<PFlag> =
        secrets().iter().filter(|s| s.rx.is_match(data)).map(|s| (s.level, s.id, s.text.to_string())).collect();
    if lib == "tcp" && (rx().basic.is_match(data) || rx().plain_pw.is_match(data)) {
        flags.push(("serious", "plain_password",
            tl("Пароль передаётся БЕЗ шифрования — его может прочитать любой в той же сети (Wi-Fi, провайдер).").into()));
    }
    flags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_request() {
        let d = b"POST /login?x=1 HTTP/1.1\r\nHost: example.com:8080\r\nContent-Type: a\r\n\r\npassword=hunter2&u=1";
        let h = parse_http(d, false).unwrap();
        assert_eq!(h.method.as_deref(), Some("POST"));
        assert_eq!(h.target.as_deref(), Some("/login?x=1"));
        assert_eq!(h.host.as_deref(), Some("example.com:8080"));
        let f = analyze(d, "tcp");
        assert!(f.iter().any(|x| x.1 == "plain_password"));
        assert!(analyze(d, "ssl").is_empty());
        assert!(parse_http(b"hello", false).is_none());
        assert_eq!(parse_http(b"\0\0", true).unwrap().proto, "HTTP/2");
    }

    #[test]
    fn redaction() {
        let t = "GET /?token=abc123&q=1 HTTP/1.1\r\nAuthorization: Bearer xyz\r\nCookie: a=b\r\n\r\n{\"password\": \"p@ss\"}";
        let r = redact(t);
        assert!(!r.contains("abc123") && !r.contains("xyz") && !r.contains("a=b") && !r.contains("p@ss"), "{r}");
        assert!(r.contains("q=1"));
        assert!(r.contains("Authorization: •••скрыто•••\r\n"));
        let k = redact("x -----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\nBBBB\n-----END OPENSSH PRIVATE KEY----- y");
        assert!(!k.contains("AAAA") && k.contains("-----END OPENSSH PRIVATE KEY----- y"), "{k}");
    }

    #[test]
    fn secrets_found() {
        let f = analyze(b"-----BEGIN RSA PRIVATE KEY-----\nMII", "tcp");
        assert_eq!(f[0].0, "critical");
        assert!(analyze(b"root:x:0:0:root:/root:/bin/bash", "tcp").iter().any(|x| x.1 == "passwd"));
        assert!(analyze(b"HOME=/root\nPATH=/bin\nUSER=root\n", "tcp").iter().any(|x| x.1 == "env_dump"));
        assert!(analyze(b"id=AKIAABCDEFGHIJKLMNOP", "tcp").iter().any(|x| x.1 == "aws_key"));
        assert!(analyze(b"Authorization: Basic Zm9vOmJhcg==", "tcp").iter().any(|x| x.1 == "plain_password"));
    }

    #[test]
    fn text_and_binary() {
        assert_eq!(to_text(b"hello\r\n"), ("hello\r\n".into(), false));
        let (t, bin) = to_text(&[0u8, 1, 2, 3, 0xff, 0xfe, 7, 8]);
        assert!(bin);
        assert!(t.starts_with("0000  00 01 02 03 ff fe 07 08"), "{t}");
        assert!(is_tls_record(&[0x16, 0x03, 0x01]));
        assert!(!is_tls_record(b"GET"));
    }

    #[test]
    fn h2() {
        let mut d = H2_PREFACE.to_vec();
        d.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]); // SETTINGS
        d.extend_from_slice(&[0, 0, 3, 1, 4, 0, 0, 0, 1, 1, 2, 3]); // HEADERS
        d.extend_from_slice(&[0, 0, 2, 0, 1, 0, 0, 0, 1, b'h', b'i']); // DATA
        let t = String::from_utf8(h2_frames_text(&d).unwrap()).unwrap();
        assert_eq!(t, "[заголовки HTTP/2: 3 байт, сжаты HPACK]\nhi");
    }
}
