//! Простейший HTTP/1.1 поверх любого потока (у нас — TLS): один запрос на соединение.
//! Формат совпадает с прежней службой (http.server / http.client в Python).

#![cfg_attr(not(feature = "tls"), allow(dead_code))]
use crate::l10n::tl;

use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Instant;

/// Сжатое тело запроса.
pub const MAX_BODY: usize = 16 << 20;
/// После распаковки (защита от «zip-бомбы»): считается потоково при распаковке.
pub const MAX_RAW: usize = 16 << 20;
/// Тело /v1/hello (и сжатое, и распакованное).
pub const MAX_HELLO: usize = 64 << 10;
const MAX_HEAD: usize = 64 << 10;

pub struct Req {
    pub method: String,
    pub path: String,
    headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Req {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    /// Длина тела по заголовку.
    pub fn content_length(&self) -> usize {
        self.header("Content-Length").and_then(|v| v.parse().ok()).unwrap_or(0)
    }
}

/// TCP-поток с общим сроком на чтение: тайм-аут каждого read — остаток срока
/// (иначе медленный клиент по байту держит соединение сколько угодно).
pub struct DeadlineStream {
    pub s: TcpStream,
    pub until: Instant,
}

impl Read for DeadlineStream {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, tl("истёк срок запроса")));
        }
        self.s.set_read_timeout(Some(left))?;
        self.s.read(b)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.s.write(b)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.s.flush()
    }
}

/// Заголовок до пустой строки; остаток (начало тела) — вторым.
fn read_head<S: Read>(s: &mut S) -> std::io::Result<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(i + 4);
            buf.truncate(i);
            return Ok((String::from_utf8_lossy(&buf).into_owned(), rest));
        }
        if buf.len() > MAX_HEAD {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, tl("слишком длинный заголовок")));
        }
        let n = s.read(&mut chunk)?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, tl("соединение закрыто")));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn parse_headers<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<(String, String)> {
    lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

/// Прочитать заголовок запроса; в body — то, что уже пришло после заголовка.
pub fn read_head_req<S: Read>(s: &mut S) -> Result<Req, (u16, String)> {
    let (head, body) = read_head(s).map_err(|e| (400, e.to_string()))?;
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let headers = parse_headers(lines);
    Ok(Req { method, path, headers, body })
}

/// Дочитать тело не длиннее max.
pub fn read_body<S: Read>(s: &mut S, req: &mut Req, max: usize) -> Result<(), (u16, String)> {
    let n = req.content_length();
    if n > max {
        return Err((413, tl("слишком большой запрос").into()));
    }
    if req.body.len() < n {
        // память растёт по мере прихода данных, а не сразу на n байт
        let want = (n - req.body.len()) as u64;
        let got = s.take(want).read_to_end(&mut req.body).map_err(|e| (400, e.to_string()))?;
        if (got as u64) < want {
            return Err((400, tl("соединение закрыто").into()));
        }
    }
    req.body.truncate(n);
    Ok(())
}

/// Прочитать запрос. Ошибка — (код ответа, текст).
#[cfg(test)]
pub fn read_request<S: Read>(s: &mut S) -> Result<Req, (u16, String)> {
    let mut req = read_head_req(s)?;
    read_body(s, &mut req, MAX_BODY)?;
    Ok(req)
}

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

pub fn write_response<S: Write>(s: &mut S, code: u16, body: &Value) -> std::io::Result<()> {
    let b = body.to_string();
    let head = format!(
        "HTTP/1.1 {code} {}\r\nServer: netmon\r\nContent-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        reason(code),
        b.len()
    );
    s.write_all(head.as_bytes())?;
    s.write_all(b.as_bytes())?;
    s.flush()
}

/// Клиент: POST и ответ (код, тело). Сервер закрывает соединение после ответа.
pub fn post<S: Read + Write>(s: &mut S, host: &str, path: &str, body: &[u8], headers: &[(&str, &str)])
    -> std::io::Result<(u16, Vec<u8>)> {
    let mut head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: netmon\r\nAccept-Encoding: identity\r\n\
         Content-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes())?;
    s.write_all(body)?;
    s.flush()?;
    let (head, mut rest) = read_head(s)?;
    let mut lines = head.split("\r\n");
    let code: u16 = lines.next().and_then(|l| l.split_whitespace().nth(1)).and_then(|c| c.parse().ok()).unwrap_or(0);
    let hs = parse_headers(lines);
    let len = hs.iter().find(|(k, _)| k.eq_ignore_ascii_case("Content-Length")).and_then(|(_, v)| v.parse::<usize>().ok());
    match len {
        Some(n) => {
            if n > MAX_RAW {
                return Err(std::io::Error::other("ответ сервера слишком большой"));
            }
            if rest.len() < n {
                let want = (n - rest.len()) as u64;
                let mut more = Vec::new();
                s.take(want).read_to_end(&mut more)?;
                if (more.len() as u64) < want {
                    return Err(std::io::ErrorKind::UnexpectedEof.into());
                }
                rest.extend_from_slice(&more);
            }
            rest.truncate(n);
        }
        None => {
            // без длины — до закрытия соединения (TLS без close_notify тоже считаем концом)
            let mut more = Vec::new();
            let _ = s.take(MAX_RAW as u64).read_to_end(&mut more);
            rest.extend_from_slice(&more);
        }
    }
    Ok((code, rest))
}

pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(5));
    let _ = enc.write_all(data);
    enc.finish().unwrap_or_default()
}

/// Чтение не больше max байт: дальше — ошибка и отметка `over`.
struct Limit<R> {
    r: R,
    left: usize,
    over: bool,
}

impl<R: Read> Read for Limit<R> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let k = b.len().min(self.left.saturating_add(1));
        let n = self.r.read(&mut b[..k])?;
        if n > self.left {
            self.over = true;
            return Err(std::io::Error::other("limit"));
        }
        self.left -= n;
        Ok(n)
    }
}

/// Тело → JSON потоком: распаковка gzip и разбор без промежуточного буфера;
/// распакованного не больше max (иначе 413).
pub fn decode_json(body: &[u8], gzip: bool, max: usize) -> Result<Value, (u16, String)> {
    if body.is_empty() {
        return Ok(serde_json::json!({}));
    }
    let src: Box<dyn Read + '_> = if gzip { Box::new(flate2::read::GzDecoder::new(body)) } else { Box::new(body) };
    let mut lim = Limit { r: src, left: max, over: false };
    let r = serde_json::from_reader::<_, Value>(&mut lim);
    match r {
        Ok(v) => Ok(v),
        Err(_) if lim.over => Err((413, tl("слишком большой запрос").into())),
        Err(e) if e.is_io() && gzip => Err((400, format!("gzip: {e}"))),
        Err(e) => Err((400, e.to_string())),
    }
}

#[cfg(test)]
/// Распаковать gzip не больше max байт; больше — None.
pub fn gunzip(data: &[u8], max: usize) -> Result<Option<Vec<u8>>, String> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data)
        .take(max as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("gzip: {e}"))?;
    Ok((out.len() <= max).then_some(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// Поток: читаем из одного буфера, пишем в другой.
    struct Duplex(Cursor<Vec<u8>>, Vec<u8>);
    impl Read for Duplex {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(b)
        }
    }
    impl Write for Duplex {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.1.write(b)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn request_and_gzip() {
        let body = gzip(br#"{"a":1}"#);
        let mut raw = format!("POST /v1/push HTTP/1.1\r\nHost: x\r\ncontent-length: {}\r\nX-Netmon-Host: abc\r\n\r\n", body.len())
            .into_bytes();
        raw.extend_from_slice(&body);
        raw.extend_from_slice(b"garbage");
        let r = read_request(&mut Cursor::new(raw)).unwrap();
        assert_eq!(r.path, "/v1/push");
        assert_eq!(r.header("x-netmon-host"), Some("abc"));
        assert_eq!(gunzip(&r.body, 100).unwrap().unwrap(), br#"{"a":1}"#);
        assert_eq!(gunzip(&gzip(&[0u8; 1000]), 999).unwrap(), None);
        let big = format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n", MAX_BODY + 1);
        assert_eq!(read_request(&mut Cursor::new(big.into_bytes())).err().unwrap().0, 413);
        // обрезанное тело — ошибка, без выделения памяти на весь Content-Length
        let short = b"POST / HTTP/1.1\r\nContent-Length: 1000\r\n\r\nabc".to_vec();
        assert_eq!(read_request(&mut Cursor::new(short)).err().unwrap().0, 400);
    }

    #[test]
    fn decode_json_limits() {
        assert_eq!(decode_json(&gzip(br#"{"a":[1,2]}"#), true, 100).unwrap()["a"][1], 2);
        assert_eq!(decode_json(br#"{"a":1}"#, false, 100).unwrap()["a"], 1);
        assert_eq!(decode_json(b"", true, 10).unwrap(), serde_json::json!({}));
        // бомба: 10 МБ пробелов внутри JSON сжимаются в ~10 КБ, предел 64 КБ
        let mut bomb = b"{\"a\":".to_vec();
        bomb.extend(std::iter::repeat_n(b' ', 10 << 20));
        bomb.extend_from_slice(b"1}");
        assert_eq!(decode_json(&gzip(&bomb), true, 64 << 10).err().unwrap().0, 413);
        assert_eq!(decode_json(b"not gzip", true, 100).err().unwrap().0, 400);
        assert_eq!(decode_json(b"{bad", false, 100).err().unwrap().0, 400);
    }

    #[test]
    fn client_reads_response() {
        let resp = b"HTTP/1.0 401 Unauthorized\r\nContent-Length: 13\r\n\r\n{\"error\":\"x\"}".to_vec();
        let mut d = Duplex(Cursor::new(resp), Vec::new());
        let (code, body) = post(&mut d, "h:1", "/v1/hello", b"zz", &[("X-A", "b")]).unwrap();
        assert_eq!(code, 401);
        assert_eq!(body, br#"{"error":"x"}"#);
        assert!(String::from_utf8_lossy(&d.1).contains("X-A: b\r\n"));
    }
}
