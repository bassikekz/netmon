//! Подозрительный DNS: случайные имена (DGA), передача данных в DNS (туннель),
//! DNS в обход системы (DoH/DoT/прямой :53).
//!
//! Поток запросов без процесса — ответы DNS из пакетного сокета (имя, тип, код ответа);
//! с процессом — домены соединений и сами соединения.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
use crate::l10n::tl;

use crate::explain::Flag;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

/// Публичные DoH/DoT-резолверы: HTTPS на эти адреса не от браузера — DNS мимо системы.
pub const DOH_IPS: &[&str] = &[
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
    "2606:4700:4700::1111", "2606:4700:4700::1001",
    "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
    "9.9.9.9", "149.112.112.112", "9.9.9.11", "2620:fe::fe", "2620:fe::9",
    "94.140.14.14", "94.140.15.15", "208.67.222.222", "208.67.220.220",
    "45.90.28.0", "45.90.30.0", "185.228.168.9", "76.76.2.0", "76.76.10.0",
    "77.88.8.8", "77.88.8.1", "194.242.2.2", "86.54.11.1",
];
/// Кому можно ходить в DNS напрямую.
pub const DNS_CLIENTS: &[&str] = &["systemd-resolved", "systemd-resolve", "dnsmasq", "NetworkManager", "dockerd",
    "containerd", "avahi-daemon", "unbound", "named", "stubby", "dnscrypt-proxy", "cloudflared", "tailscaled", "openvpn",
    "wg-quick", "nm-openvpn-service", "chronyd", "slirp4netns", "pasta", "passt", "rootlessport", "k3s", "kubelet",
    "coredns"];
const SKIP_SUFFIX: &[&str] = &[".arpa", ".local", ".lan", ".home", ".internal", ".localdomain"];
/// Легальные длинные/случайные имена: CDN, антивирусные репутации, облака.
const NOISY_BASES: &[&str] = &["akamaiedge.net", "akamai.net", "cloudfront.net", "amazonaws.com", "googleapis.com",
    "gvt1.com", "gvt2.com", "1e100.net", "azureedge.net", "trafficmanager.net", "msedge.net", "windows.net",
    "fastly.net", "spamhaus.org", "sophosxl.net", "mcafee.com", "avast.com", "avg.com", "spotify.com",
    "googlevideo.com", "doubleclick.net", "cloudflare.net", "edgekey.net", "edgesuite.net", "apple.com", "icloud.com",
    "office.com", "live.com", "dropbox.com", "docker.io", "github.com", "githubusercontent.com", "ubuntu.com",
    "snapcraft.io"];
const VOWELS: &str = "aeiouy";

fn skip(d: &str) -> bool {
    SKIP_SUFFIX.iter().any(|s| d.ends_with(s))
}

pub fn base_of(d: &str) -> String {
    let parts: Vec<&str> = d.split('.').collect();
    let n = parts.len();
    if n >= 3 && parts[n - 1].len() == 2 && ["co", "com", "org", "net", "gov", "edu", "ac"].contains(&parts[n - 2]) {
        return parts[n - 3..].join(".");
    }
    parts[n.saturating_sub(2)..].join(".")
}

pub fn entropy(s: &str) -> f64 {
    let chars: Vec<char> = s.chars().collect();
    if chars.is_empty() {
        return 0.0;
    }
    let mut c: HashMap<char, usize> = HashMap::new();
    for ch in &chars {
        *c.entry(*ch).or_default() += 1;
    }
    let n = chars.len() as f64;
    -c.values().map(|&k| k as f64 / n * (k as f64 / n).log2()).sum::<f64>()
}

/// 0..1: насколько регистрируемое имя похоже на сгенерированное.
pub fn dga_score(domain: &str) -> f64 {
    let d = domain.to_lowercase();
    let d = d.trim_end_matches('.');
    if skip(d) || d.starts_with("xn--") {
        return 0.0;
    }
    let b = base_of(d);
    if NOISY_BASES.contains(&b.as_str()) {
        return 0.0;
    }
    let label: Vec<char> = b.split('.').next().unwrap_or("").chars().collect();
    let len = label.len();
    if len < 10 || label.contains(&'-') {
        return 0.0;
    }
    let letters: Vec<char> = label.iter().copied().filter(|c| c.is_alphabetic()).collect();
    let digits = label.iter().filter(|c| c.is_ascii_digit()).count();
    let vowel_ratio = letters.iter().filter(|c| VOWELS.contains(**c)).count() as f64 / letters.len().max(1) as f64;
    let s: String = label.iter().collect();
    let ent = entropy(&s);
    // самая длинная серия согласных
    let (mut run, mut best) = (0, 0);
    for ch in &label {
        run = if ch.is_alphabetic() && !VOWELS.contains(*ch) { run + 1 } else { 0 };
        best = best.max(run);
    }
    let mut score = 0.0;
    score += if ent >= 3.5 { 0.35 } else if ent >= 3.2 { 0.15 } else { 0.0 };
    score += if vowel_ratio < 0.22 { 0.25 } else if vowel_ratio < 0.3 { 0.1 } else { 0.0 };
    score += if best >= 5 { 0.2 } else { 0.0 };
    score += if digits >= 3 && digits + 3 <= len { 0.2 } else { 0.0 };
    score += if len >= 16 { 0.1 } else { 0.0 };
    if len >= 12 && label.iter().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) && digits >= 3 {
        score += 0.3; // hex-строка — типично для DGA
    }
    f64::min(score, 1.0)
}

pub fn tunnel_like(qname: &str) -> bool {
    let d = qname.to_lowercase();
    let d = d.trim_end_matches('.');
    let b = base_of(d);
    if skip(d) || NOISY_BASES.contains(&b.as_str()) {
        return false;
    }
    let sub = d[..d.len() - b.len()].trim_end_matches('.');
    sub.len() >= 60 || sub.split('.').any(|l| l.len() >= 45)
}

/// Тревога, которую надо поднять: (уровень, ключ, программа, заголовок, подробно, причины, домен).
pub struct DnsAlert {
    pub severity: &'static str,
    pub key: String,
    pub exe: String,
    pub title: &'static str,
    pub detail: String,
    pub reasons: Vec<Flag>,
}

/// Сколько ответов держать в окне.
pub const MAX_Q: usize = 20000;

/// Окно в 5 минут по ответам DNS.
#[derive(Default)]
pub struct DnsWatch {
    /// (ts, qname, rcode, qtype)
    q: VecDeque<(f64, String, u8, u16)>,
    last_eval: f64,
}

impl DnsWatch {
    /// Добавить ответ; раз в 30 с — оценка. `who` — какая программа спрашивала эти имена.
    pub fn on_query(&mut self, now: f64, qname: &str, qtype: u16, rcode: u8, monitor: bool,
        who: &dyn Fn(&[&str]) -> Option<String>) -> Vec<DnsAlert> {
        self.q.push_back((now, qname.to_lowercase().trim_end_matches('.').to_string(), rcode, qtype));
        // окно 5 минут и жёсткий предел числа записей (поток ответов может быть огромным)
        while self.q.front().is_some_and(|x| now - x.0 > 300.0) || self.q.len() > MAX_Q {
            self.q.pop_front();
        }
        if now - self.last_eval < 30.0 {
            return Vec::new();
        }
        self.last_eval = now;
        if !monitor {
            return Vec::new();
        }
        self.evaluate(now, who)
    }

    fn evaluate(&self, now: f64, who: &dyn Fn(&[&str]) -> Option<String>) -> Vec<DnsAlert> {
        let mut out = Vec::new();
        // 1) DGA: много случайных имён, особенно несуществующих
        let mut dga: BTreeMap<&str, u8> = BTreeMap::new();
        for (_, qn, rc, _) in &self.q {
            if !dga.contains_key(qn.as_str()) && dga_score(qn) >= 0.6 {
                dga.insert(qn, *rc);
            }
        }
        let nx = dga.values().filter(|rc| **rc == 3).count();
        if dga.len() >= 8 || nx >= 5 {
            let names: Vec<&str> = dga.keys().copied().collect();
            let sample = names.iter().take(8).copied().collect::<Vec<_>>().join(", ");
            let w = who(&names);
            out.push(DnsAlert {
                severity: if nx >= 5 { "critical" } else { "warning" },
                key: format!("dga:{}", (now / 3600.0) as i64),
                exe: w.clone().unwrap_or_else(|| "(DNS)".into()),
                title: tl("Запросы к случайным доменам (похоже на DGA)"),
                detail: tr!("за 5 минут {} случайных имён, из них несуществующих {}", dga.len(), nx),
                reasons: vec![
                    ("serious", tl("Вредоносные программы генерируют имена доменов по алгоритму (DGA) и перебирают их, \
                        пока не найдут живой сервер управления. Большинство таких имён не существует.").into()),
                    ("info", tr!("Примеры: {}.", sample)),
                    match &w {
                        Some(w) => ("serious", tr!("Спрашивала программа: {}.", w)),
                        None => ("info", tl("Какая программа спрашивала, неизвестно: посмотрите «Ленту» и «Запуски» за \
                            это время.").into()),
                    },
                ],
            });
        }
        // 2) туннель: много длинных уникальных поддоменов одного домена
        let mut per_base: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
        let mut txt: BTreeMap<String, usize> = BTreeMap::new();
        for (_, qn, _, qt) in &self.q {
            let b = base_of(qn);
            if tunnel_like(qn) {
                per_base.entry(b.clone()).or_default().insert(qn);
            }
            if *qt == 16 || *qt == 10 {
                *txt.entry(b).or_default() += 1;
            }
        }
        for (b, names) in &per_base {
            if names.len() >= 15 {
                let v: Vec<&str> = names.iter().copied().collect();
                out.push(tunnel(b, names.len(), tl("длинных уникальных поддоменов"), &v[..3], who(&v)));
            }
        }
        for (b, n) in &txt {
            if *n >= 60 && !NOISY_BASES.contains(&b.as_str()) && !skip(b) {
                let v: Vec<&str> = self.q.iter().filter(|x| base_of(&x.1) == *b).map(|x| x.1.as_str()).collect();
                out.push(tunnel(b, *n, tl("TXT-запросов"), &[], who(&v)));
            }
        }
        out
    }
}

fn tunnel(base: &str, n: usize, what: &str, sample: &[&str], who: Option<String>) -> DnsAlert {
    let mut reasons: Vec<Flag> = vec![("critical", tr!("К домену {} идёт поток запросов с длинными случайными \
        поддоменами. Так через DNS выносят данные или управляют заражённой машиной (DNS-туннель): DNS обычно не \
        блокируют.", base))];
    if !sample.is_empty() {
        let s: Vec<String> = sample.iter().map(|s| s.chars().take(90).collect()).collect();
        reasons.push(("info", tr!("Примеры: {}", s.join(", "))));
    }
    if let Some(w) = &who {
        reasons.push(("serious", tr!("Спрашивала программа: {}.", w)));
    }
    reasons.push(("info", tl("Если вы сами запускали dnscat/iodine или сканер DNS — это оно.").into()));
    DnsAlert {
        severity: "critical",
        key: format!("tunnel:{base}"),
        exe: who.unwrap_or_else(|| "(DNS)".into()),
        title: tl("Передача данных через DNS"),
        detail: tr!("{}: {} {} за 5 минут", base, n, what),
        reasons,
    }
}

/// Проверка исходящего соединения конкретной программы:
/// (уровень, ключ, заголовок, подробно, причины) или None.
pub fn check_flow(exe: &str, name: &str, comm: &str, proto: &str, ip: &str, rport: u16, domain: Option<&str>)
    -> Option<(&'static str, String, &'static str, String, Vec<Flag>)> {
    if DNS_CLIENTS.contains(&comm) || DNS_CLIENTS.contains(&name) {
        return None;
    }
    let browser = crate::profile::is_browser(name);
    if rport == 853 {
        return Some(("warning", format!("dot:{exe}"), tl("DNS-over-TLS в обход системы"), format!("{name} → {ip}:853"),
            vec![("warning", tl("Программа сама шифрует DNS-запросы и отправляет их мимо системного резолвера. Так \
                делают и приватные приложения, и вредоносные — чтобы их запросы не было видно.").into())]));
    }
    if rport == 53 && !ip.starts_with("127.") && ip != "::1" {
        return Some(("warning", format!("dns53:{exe}|{ip}"), tl("DNS в обход системы"),
            format!("{name} → {ip}:53 ({proto})"),
            vec![("warning", tl("Программа спрашивает DNS напрямую у сервера, минуя системный резолвер. Обычные \
                программы так не делают; так делают сканеры (dig, subfinder…) и вредоносные программы.").into())]));
    }
    if rport == 443 && DOH_IPS.contains(&ip) && !browser {
        return Some(("warning", format!("doh:{exe}|{ip}"), tl("DNS-over-HTTPS в обход системы"), format!("{name} → {ip}:443"),
            vec![("warning", tr!("{} — публичный DoH-резолвер. Не браузер, который ходит к нему по HTTPS, \
                скорее всего прячет свои DNS-запросы.", ip))]));
    }
    if let Some(d) = domain.filter(|_| !browser) {
        let s = dga_score(d);
        if s >= 0.7 {
            let b = base_of(d.trim_end_matches('.'));
            return Some(("warning", format!("dgaflow:{exe}|{b}"), tl("Случайное имя домена"), format!("{name} → {d}"),
                vec![("warning", tr!("Имя {} похоже на сгенерированное алгоритмом (оценка {} из 1): так \
                    выглядят адреса серверов управления вредоносных программ.", b, format!("{:.1}", s)))]));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_bounded() {
        let mut w = DnsWatch::default();
        let none = |_: &[&str]| None;
        for i in 0..(MAX_Q + 1000) {
            w.on_query(1.0 + i as f64 * 1e-4, &format!("n{i}.example.com"), 1, 0, false, &none);
        }
        assert!(w.q.len() <= MAX_Q);
    }

    #[test]
    fn dga() {
        assert!(dga_score("xjw3k9qpz7vbt2.com") >= 0.6, "{}", dga_score("xjw3k9qpz7vbt2.com"));
        assert!(dga_score("a3f9c2b7e1d4f6a8.net") >= 0.6);
        assert_eq!(dga_score("wikipedia.org"), 0.0);
        assert!(dga_score("stackoverflow.com") < 0.6); // как в Python: 0.35
        assert!(dga_score("documentation.example.com") < 0.6);
        assert_eq!(dga_score("xjw3k9qpz7vbt2.local"), 0.0);
        assert_eq!(base_of("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(base_of("com"), "com");
    }

    #[test]
    fn tunnel_and_window() {
        let long = "a".repeat(50);
        assert!(tunnel_like(&format!("{long}.x.evil.com")));
        assert!(!tunnel_like("www.example.com"));
        let mut w = DnsWatch::default();
        let who = |_: &[&str]| Some("/usr/bin/iodine".to_string());
        let mut alerts = Vec::new();
        for i in 0..20 {
            alerts.extend(w.on_query(1000.0 + i as f64, &format!("{long}{i:02}.t.evil.com"), 16, 0, true, &who));
        }
        alerts.extend(w.on_query(1040.0, "ok.example.com", 1, 0, true, &who));
        assert!(alerts.iter().any(|a| a.key == "tunnel:evil.com" && a.exe == "/usr/bin/iodine"));
    }

    #[test]
    fn flows() {
        assert!(check_flow("/x/a", "a", "a", "udp", "8.8.8.8", 53, None).is_some());
        assert!(check_flow("/x/a", "a", "a", "udp", "127.0.0.53", 53, None).is_none());
        assert!(check_flow("/x/dnsmasq", "dnsmasq", "dnsmasq", "udp", "8.8.8.8", 53, None).is_none());
        assert!(check_flow("/x/a", "a", "a", "tcp", "1.1.1.1", 443, None).is_some());
        assert!(check_flow("/x/firefox", "firefox", "firefox", "tcp", "1.1.1.1", 443, None).is_none());
        assert_eq!(check_flow("/x/a", "a", "a", "tcp", "9.9.9.9", 853, None).unwrap().1, "dot:/x/a");
    }
}
