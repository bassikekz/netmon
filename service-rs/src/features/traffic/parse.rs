//! Разбор пакетов: заголовки IP/TCP/UDP, TLS ClientHello (имя сайта — SNI), QUIC v1 Initial,
//! сообщения DNS. Чистые функции без ОС — проверяются юнит-тестами на байтовых образцах.
//!
//! QUIC Initial шифруется ключом, выводимым из DCID по RFC 9001 — его можно расшифровать
//! (это не взлом: ключ публичный по стандарту). Chrome дробит ClientHello на куски CRYPTO
//! в случайном порядке и по двум пакетам — собираем по смещениям.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use aes::cipher::{BlockEncrypt, KeyInit};
use aes_gcm::aead::{Aead, Payload};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const QUIC_V1_SALT: [u8; 20] = [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
    0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a];

// ---------------------------------------------------------------- IP
/// Пакет от сетевого заголовка (AF_PACKET, SOCK_DGRAM).
#[derive(Debug)]
pub struct Ip<'a> {
    pub proto: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    /// Длина IP-пакета по заголовку.
    pub len: usize,
    /// Начало заголовка TCP/UDP.
    pub l4: &'a [u8],
}

/// IPv4 (без фрагментов) или IPv6 без заголовков расширения.
pub fn parse_ip(p: &[u8]) -> Option<Ip<'_>> {
    match p.first()? >> 4 {
        4 => {
            let ihl = (p[0] & 0x0f) as usize * 4;
            if p.len() < 20 || ihl < 20 {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(p[12], p[13], p[14], p[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(p[16], p[17], p[18], p[19]));
            Some(Ip { proto: p[9], src, dst, len: u16::from_be_bytes([p[2], p[3]]) as usize, l4: p.get(ihl..)? })
        }
        6 => {
            if p.len() < 40 {
                return None;
            }
            let a: [u8; 16] = p[8..24].try_into().ok()?;
            let b: [u8; 16] = p[24..40].try_into().ok()?;
            let unmap = |v: Ipv6Addr| v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v));
            Some(Ip { proto: p[6], src: unmap(Ipv6Addr::from(a)), dst: unmap(Ipv6Addr::from(b)),
                len: 40 + u16::from_be_bytes([p[4], p[5]]) as usize, l4: &p[40..] })
        }
        _ => None,
    }
}

pub fn ports(l4: &[u8]) -> Option<(u16, u16)> {
    Some((u16::from_be_bytes([*l4.first()?, *l4.get(1)?]), u16::from_be_bytes([*l4.get(2)?, *l4.get(3)?])))
}

/// Данные TCP-сегмента.
pub fn tcp_payload(l4: &[u8]) -> Option<&[u8]> {
    let off = (*l4.get(12)? >> 4) as usize * 4;
    l4.get(off..)
}

// ---------------------------------------------------------------- TLS ClientHello
fn vec_at(b: &[u8], i: usize, n: usize) -> Option<(&[u8], usize)> {
    let mut ln = 0usize;
    for k in 0..n {
        ln = (ln << 8) | *b.get(i + k)? as usize;
    }
    let start = i + n;
    Some((b.get(start..start + ln)?, start + ln))
}

/// hs — сообщение Handshake (тип 1, длина 3 байта, тело). Возвращает (sni, alpn);
/// обрезанное сообщение тоже разбирается, сколько есть.
pub fn parse_client_hello(hs: &[u8]) -> (Option<String>, Option<String>) {
    if hs.len() < 4 || hs[0] != 1 {
        return (None, None);
    }
    let b = &hs[4..];
    let inner = || -> Option<(Option<String>, Option<String>)> {
        let mut i = 2 + 32;
        (_, i) = vec_at(b, i, 1)?; // session id
        (_, i) = vec_at(b, i, 2)?; // cipher suites
        (_, i) = vec_at(b, i, 1)?; // compression
        let ext_len = u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize;
        i += 2;
        let end = b.len().min(i + ext_len);
        let (mut sni, mut alpn) = (None, None);
        while i + 4 <= end {
            let et = u16::from_be_bytes([b[i], b[i + 1]]);
            let el = u16::from_be_bytes([b[i + 2], b[i + 3]]) as usize;
            let Some(body) = b.get(i + 4..i + 4 + el) else { break };
            i += 4 + el;
            if et == 0 && body.len() > 5 {
                let (lst, _) = vec_at(body, 0, 2)?;
                let mut j = 0;
                while j + 3 <= lst.len() {
                    let nt = lst[j];
                    let (name, nj) = vec_at(lst, j + 1, 2)?;
                    j = nj;
                    if nt == 0 && !name.is_empty() {
                        let s = String::from_utf8_lossy(name).to_lowercase();
                        sni = Some(s.trim_end_matches('.').to_string());
                        break;
                    }
                }
            } else if et == 16 && body.len() > 2 {
                let (lst, _) = vec_at(body, 0, 2)?;
                let (mut j, mut protos) = (0, Vec::new());
                while j < lst.len() {
                    let Some((p, nj)) = vec_at(lst, j, 1) else { break };
                    j = nj;
                    protos.push(String::from_utf8_lossy(p).into_owned());
                }
                protos.truncate(4);
                alpn = Some(protos.join(","));
            }
        }
        Some((sni, alpn))
    };
    inner().unwrap_or((None, None))
}

/// TCP-данные, начинающиеся с записи TLS Handshake: 16 03 xx len(2) + сообщение.
pub fn tls_record_sni(payload: &[u8]) -> (Option<String>, Option<String>) {
    if payload.len() < 6 || payload[0] != 0x16 || payload[1] != 3 {
        return (None, None);
    }
    parse_client_hello(&payload[5..])
}

// ---------------------------------------------------------------- QUIC Initial
type HmacSha256 = Hmac<Sha256>;

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC принимает ключ любой длины");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn hkdf_expand_label(secret: &[u8], label: &[u8], length: usize) -> Vec<u8> {
    let mut full = b"tls13 ".to_vec();
    full.extend_from_slice(label);
    let mut info = (length as u16).to_be_bytes().to_vec();
    info.push(full.len() as u8);
    info.extend_from_slice(&full);
    info.push(0);
    let (mut out, mut t, mut n) = (Vec::new(), Vec::new(), 1u8);
    while out.len() < length {
        t = hmac(secret, &[&t, &info, &[n]]).to_vec();
        out.extend_from_slice(&t);
        n += 1;
    }
    out.truncate(length);
    out
}

/// Ключи клиента для Initial: (key, iv, hp).
pub fn initial_keys(dcid: &[u8]) -> ([u8; 16], [u8; 12], [u8; 16]) {
    let initial = hmac(&QUIC_V1_SALT, &[dcid]);
    let cs = hkdf_expand_label(&initial, b"client in", 32);
    let key = hkdf_expand_label(&cs, b"quic key", 16).try_into().unwrap();
    let iv = hkdf_expand_label(&cs, b"quic iv", 12).try_into().unwrap();
    let hp = hkdf_expand_label(&cs, b"quic hp", 16).try_into().unwrap();
    (key, iv, hp)
}

fn varint(b: &[u8], i: usize) -> Option<(u64, usize)> {
    let v = *b.get(i)?;
    let n = 1usize << (v >> 6);
    let mut x = (v & 0x3f) as u64;
    for k in 1..n {
        x = (x << 8) | *b.get(i + k)? as u64;
    }
    Some((x, i + n))
}

fn hp_mask(hp: &[u8; 16], sample: &[u8]) -> [u8; 16] {
    let c = aes::Aes128::new(hp.into());
    let mut block = aes::Block::clone_from_slice(&sample[..16]);
    c.encrypt_block(&mut block);
    block.into()
}

/// Кадры CRYPTO из расшифрованного Initial: [(смещение, данные)].
fn crypto_frames(plain: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut frames = Vec::new();
    let mut j = 0;
    let mut step = || -> Option<bool> {
        let t = *plain.get(j)?;
        match t {
            0x00 | 0x01 => j += 1, // PADDING, PING
            0x06 => {
                let (off, nj) = varint(plain, j + 1)?;
                let (ln, nj) = varint(plain, nj)?;
                let d = plain.get(nj..nj + ln as usize)?;
                frames.push((off, d.to_vec()));
                j = nj + ln as usize;
            }
            0x02 | 0x03 => {
                let (_, nj) = varint(plain, j + 1)?;
                let (_, nj) = varint(plain, nj)?;
                let (cnt, nj) = varint(plain, nj)?;
                let (_, mut nj) = varint(plain, nj)?;
                for _ in 0..cnt * 2 {
                    (_, nj) = varint(plain, nj)?;
                }
                if t == 0x03 {
                    for _ in 0..3 {
                        (_, nj) = varint(plain, nj)?;
                    }
                }
                j = nj;
            }
            _ => return Some(false),
        }
        Some(true)
    };
    while let Some(true) = step() {}
    frames
}

/// Расшифровать QUIC v1 Initial клиента: (dcid, [(offset, data)]). В датаграмме может быть
/// несколько склеенных QUIC-пакетов — берём первый (Initial).
pub fn quic_initial_crypto(pkt: &[u8]) -> Option<(Vec<u8>, Vec<(u64, Vec<u8>)>)> {
    if pkt.len() < 7 || pkt[0] & 0xb0 != 0x80 || pkt[1..5] != [0, 0, 0, 1] {
        return None;
    }
    let mut i = 5;
    let dl = *pkt.get(i)? as usize;
    let dcid = pkt.get(i + 1..i + 1 + dl)?.to_vec();
    i += 1 + dl;
    let sl = *pkt.get(i)? as usize;
    i += 1 + sl;
    let (tok_len, ni) = varint(pkt, i)?;
    i = ni + tok_len as usize;
    let (length, ni) = varint(pkt, i)?;
    let pn_off = ni;
    let (key, iv, hp) = initial_keys(&dcid);
    let sample = pkt.get(pn_off + 4..pn_off + 20)?;
    let mask = hp_mask(&hp, sample);
    let first = pkt[0] ^ (mask[0] & 0x0f);
    let pn_len = (first & 0x03) as usize + 1;
    let mut header = vec![first];
    header.extend_from_slice(pkt.get(1..pn_off)?);
    let mut pn: u64 = 0;
    for k in 0..pn_len {
        let b = pkt.get(pn_off + k)? ^ mask[1 + k];
        header.push(b);
        pn = (pn << 8) | b as u64;
    }
    let mut nonce = iv;
    for (k, b) in pn.to_be_bytes().iter().enumerate() {
        nonce[4 + k] ^= b;
    }
    let ct = pkt.get(pn_off + pn_len..pn_off + length as usize)?;
    let cipher = aes_gcm::Aes128Gcm::new((&key).into());
    let plain = cipher.decrypt((&nonce).into(), Payload { msg: ct, aad: &header }).ok()?;
    Some((dcid, crypto_frames(&plain)))
}

/// Предел одновременно собираемых потоков (вытесняется старейший).
pub const QUIC_MAX_FLOWS: usize = 256;
/// Предел кадров CRYPTO и байт на поток; ClientHello дальше этого смещения не ищем.
pub const QUIC_MAX_FRAMES: usize = 64;
pub const QUIC_MAX_BYTES: usize = 16 * 1024;

/// Сборка ClientHello из кусков CRYPTO по DCID (Chrome шлёт его в двух пакетах).
#[derive(Default)]
pub struct QuicAssembler {
    flows: HashMap<Vec<u8>, (f64, BTreeMap<u64, Vec<u8>>, bool)>,
}

impl QuicAssembler {
    /// Добавить пакет; Some((sni, alpn)) — когда имя найдено.
    pub fn push(&mut self, now: f64, pkt: &[u8]) -> Option<(String, String)> {
        let (dcid, frames) = quic_initial_crypto(pkt)?;
        self.push_frames(now, dcid, frames)
    }

    /// Добавить расшифрованные кадры CRYPTO потока `dcid`.
    fn push_frames(&mut self, now: f64, dcid: Vec<u8>, frames: Vec<(u64, Vec<u8>)>) -> Option<(String, String)> {
        if !self.flows.contains_key(&dcid) && self.flows.len() >= QUIC_MAX_FLOWS {
            // сначала устаревшие; если их нет — самый старый поток
            self.flows.retain(|_, v| now - v.0 < 10.0);
            if self.flows.len() >= QUIC_MAX_FLOWS {
                let old = self.flows.iter().min_by(|a, b| a.1 .0.total_cmp(&b.1 .0)).map(|(k, _)| k.clone());
                if let Some(k) = old {
                    self.flows.remove(&k);
                }
            }
        }
        let st = self.flows.entry(dcid).or_insert_with(|| (now, BTreeMap::new(), false));
        if st.2 {
            return None;
        }
        let mut bytes: usize = st.1.values().map(|d| d.len()).sum();
        for (off, d) in frames {
            let end = off.saturating_add(d.len() as u64);
            if end > QUIC_MAX_BYTES as u64 || st.1.len() >= QUIC_MAX_FRAMES || bytes + d.len() > QUIC_MAX_BYTES {
                continue;
            }
            bytes += d.len();
            if let Some(old) = st.1.insert(off, d) {
                bytes -= old.len();
            }
        }
        // непрерывный кусок с нуля
        let (mut buf, mut pos) = (Vec::new(), 0u64);
        for (&off, d) in &st.1 {
            if off > pos {
                break;
            }
            if off + d.len() as u64 > pos {
                buf.extend_from_slice(&d[(pos - off) as usize..]);
                pos = off + d.len() as u64;
            }
        }
        if buf.len() < 4 {
            return None;
        }
        let (sni, alpn) = parse_client_hello(&buf);
        let need = 4 + ((buf[1] as usize) << 16 | (buf[2] as usize) << 8 | buf[3] as usize);
        if sni.is_some() || buf.len() >= need || need > QUIC_MAX_BYTES {
            st.2 = true;
            st.1.clear(); // имя найдено или не найдётся — данные больше не нужны
        }
        sni.map(|s| (s, alpn.unwrap_or_else(|| "h3".into())))
    }

    pub fn sweep(&mut self, now: f64) {
        self.flows.retain(|_, v| now - v.0 < 10.0);
    }
}

// ---------------------------------------------------------------- DNS
#[derive(Debug, PartialEq)]
pub struct DnsMsg {
    pub id: u16,
    pub response: bool,
    pub rcode: u8,
    pub qname: String,
    pub qtype: u16,
}

fn read_name(msg: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut parts: Vec<String> = Vec::new();
    let mut end = None;
    for _ in 0..128 {
        let len = *msg.get(off)? as usize;
        if len == 0 {
            return Some((parts.join("."), end.unwrap_or(off + 1)));
        }
        if len & 0xc0 == 0xc0 {
            let p = ((len & 0x3f) << 8) | *msg.get(off + 1)? as usize;
            end.get_or_insert(off + 2);
            off = p;
            continue;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        parts.push(String::from_utf8_lossy(msg.get(off + 1..off + 1 + len)?).to_lowercase());
        off += 1 + len;
    }
    None
}

/// Запрос или ответ DNS: первый вопрос (имя, тип), код ответа.
pub fn parse_dns(msg: &[u8]) -> Option<DnsMsg> {
    if msg.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]);
    if qd == 0 || msg[2] & 0x78 != 0 {
        return None; // нет вопроса или не обычный запрос (opcode != 0)
    }
    let (qname, o) = read_name(msg, 12)?;
    let qtype = u16::from_be_bytes([*msg.get(o)?, *msg.get(o + 1)?]);
    if qname.is_empty() {
        return None;
    }
    Some(DnsMsg { id: u16::from_be_bytes([msg[0], msg[1]]), response: msg[2] & 0x80 != 0, rcode: msg[3] & 0x0f,
        qname, qtype })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s = s.trim();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn rfc9001_keys() {
        // RFC 9001, приложение A.1 (DCID 0x8394c8f03e515708)
        let (key, iv, hp) = initial_keys(&unhex("8394c8f03e515708"));
        assert_eq!(key.to_vec(), unhex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(iv.to_vec(), unhex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(hp.to_vec(), unhex("9f50449e04a0e810283a1e9933adedd2"));
        // A.2: маска защиты заголовка
        let mask = hp_mask(&hp, &unhex("d1b1c98dd7689fb8ec11d242b123dc9b"));
        assert_eq!(mask[..5].to_vec(), unhex("437b9aec36"));
    }

    #[test]
    fn client_hello_from_openssl() {
        // запись TLS от OpenSSL: SNI www.example.com, ALPN h2,http/1.1
        let rec = unhex(include_str!("testdata/client_hello.hex"));
        assert_eq!(tls_record_sni(&rec), (Some("www.example.com".into()), Some("h2,http/1.1".into())));
        // обрезанный — без паники
        for n in [0, 5, 10, 50, 100, 200] {
            let _ = tls_record_sni(&rec[..n.min(rec.len())]);
        }
        assert_eq!(parse_client_hello(&[2, 0, 0, 0]), (None, None));
    }

    #[test]
    fn quic_initial() {
        // QUIC v1 Initial, зашифрованный python3-cryptography (SNI quic.example.org)
        let pkt = unhex(include_str!("testdata/quic_initial.hex"));
        let (dcid, frames) = quic_initial_crypto(&pkt).expect("расшифровка");
        assert_eq!(dcid.len(), 8);
        assert_eq!(frames.len(), 1);
        let mut a = QuicAssembler::default();
        assert_eq!(a.push(1.0, &pkt), Some(("quic.example.org".into(), "h3".into())));
        assert_eq!(a.push(1.1, &pkt), None); // уже найдено
        let mut bad = pkt.clone();
        bad[100] ^= 1;
        assert!(quic_initial_crypto(&bad).is_none());
        assert!(quic_initial_crypto(&pkt[..30]).is_none());
    }

    #[test]
    fn quic_split_crypto() {
        // ClientHello, разрезанный на два кадра CRYPTO в обратном порядке
        let rec = unhex(include_str!("testdata/client_hello.hex"));
        let hs = &rec[5..];
        let mut plain = vec![0x06, 0x41, 0x00]; // CRYPTO off=256
        let tail = &hs[256..];
        plain.extend_from_slice(&[0x40 | (tail.len() >> 8) as u8, tail.len() as u8]);
        plain.extend_from_slice(tail);
        plain.extend_from_slice(&[0x06, 0x00, 0x41, 0x00]); // CRYPTO off=0 len=256
        plain.extend_from_slice(&hs[..256]);
        plain.extend_from_slice(&[0, 0, 0]);
        let fr = crypto_frames(&plain);
        assert_eq!(fr.len(), 2);
        assert_eq!(fr[0].0, 256);
        let mut buf = fr[1].1.clone();
        buf.extend_from_slice(&fr[0].1);
        assert_eq!(parse_client_hello(&buf).0.as_deref(), Some("www.example.com"));
    }

    #[test]
    fn quic_limits() {
        let mut a = QuicAssembler::default();
        // потоков не больше предела, вытесняется старейший
        for i in 0..(QUIC_MAX_FLOWS as u32 + 100) {
            a.push_frames(1.0 + i as f64 * 0.001, i.to_be_bytes().to_vec(), vec![(100, vec![1; 10])]);
        }
        assert_eq!(a.flows.len(), QUIC_MAX_FLOWS);
        assert!(!a.flows.contains_key(&0u32.to_be_bytes().to_vec()));
        assert!(a.flows.contains_key(&(QUIC_MAX_FLOWS as u32 + 99).to_be_bytes().to_vec()));
        // кадров и байт на поток — не больше предела; дальние смещения отбрасываются
        let id = b"flow".to_vec();
        let many: Vec<(u64, Vec<u8>)> = (0..1000u64).map(|i| (1 + i * 100, vec![0; 100])).collect();
        a.push_frames(5.0, id.clone(), many);
        a.push_frames(5.0, id.clone(), vec![(1 << 40, vec![0; 1000]), (u64::MAX - 5, vec![0; 10])]);
        let f = &a.flows[&id];
        assert!(f.1.len() <= QUIC_MAX_FRAMES);
        assert!(f.1.values().map(|d| d.len()).sum::<usize>() <= QUIC_MAX_BYTES);
        assert!(f.1.keys().all(|o| *o < QUIC_MAX_BYTES as u64));
        // разметка ClientHello длиннее предела — поток закрывается, данные освобождаются
        let id2 = b"flow2".to_vec();
        a.push_frames(5.0, id2.clone(), vec![(4, vec![0; 10])]);
        a.push_frames(5.0, id2.clone(), vec![(0, vec![1, 0xff, 0xff, 0xff])]);
        assert!(a.flows[&id2].2 && a.flows[&id2].1.is_empty());
        a.sweep(100.0);
        assert!(a.flows.is_empty());
    }

    #[test]
    fn dns_query_and_response() {
        // запрос: id 0x1234, RD, example.com TXT
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
        q.extend_from_slice(b"\x07Example\x03com\x00\x00\x10\x00\x01");
        q.extend_from_slice(&[0, 0, 41, 4, 0xd0, 0, 0, 0, 0, 0, 0]); // EDNS
        assert_eq!(parse_dns(&q), Some(DnsMsg { id: 0x1234, response: false, rcode: 0, qname: "example.com".into(), qtype: 16 }));
        // ответ NXDOMAIN
        let mut r = vec![0x12, 0x34, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0];
        r.extend_from_slice(b"\x03xyz\x07example\x03com\x00\x00\x01\x00\x01");
        let m = parse_dns(&r).unwrap();
        assert!(m.response);
        assert_eq!((m.rcode, m.qname.as_str(), m.qtype), (3, "xyz.example.com", 1));
        assert!(parse_dns(&r[..14]).is_none());
        assert!(parse_dns(&[0; 12]).is_none());
    }

    #[test]
    fn ip_headers() {
        // IPv4 UDP 10.0.0.2:5353 -> 1.1.1.1:53
        let mut p = vec![0x45, 0, 0, 36, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 1, 1, 1, 1];
        p.extend_from_slice(&[0x14, 0xe9, 0, 53, 0, 16, 0, 0]);
        p.extend_from_slice(&[0; 8]);
        let ip = parse_ip(&p).unwrap();
        assert_eq!((ip.proto, ip.src.to_string(), ip.dst.to_string(), ip.len), (17, "10.0.0.2".into(), "1.1.1.1".into(), 36));
        assert_eq!(ports(ip.l4), Some((5353, 53)));
        assert!(parse_ip(&[0x60; 10]).is_none());
    }
}
