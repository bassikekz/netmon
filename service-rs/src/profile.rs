//! Профиль сетевого поведения программ (profile.yaml) — тот же формат, что у прежней службы.

use serde_json::{json, Map, Value};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const HOSTS_ANY_THRESHOLD: usize = 25;

pub const BROWSERS: &[&str] = &["brave", "chrome", "chromium", "google-chrome", "firefox", "firefox-bin", "msedge",
    "opera", "vivaldi", "yandex_browser"];
pub const ANY_HOSTS_EXTRA: &[&str] = &["code", "idea", "openidea", "pycharm", "webstorm", "goland", "clion", "rider",
    "cursor", "zed", "sublime_text", "snapd", "telegram-desktop"];
const SHARED_BASES: &[&str] = &["amazonaws.com", "cloudfront.net", "azure.com", "cloudapp.net", "azurewebsites.net",
    "googleusercontent.com", "appspot.com", "web.app", "firebaseio.com", "herokuapp.com", "github.io", "ngrok.io",
    "ngrok-free.app", "trycloudflare.com", "workers.dev", "pages.dev", "vercel.app", "netlify.app", "duckdns.org",
    "no-ip.org", "ddns.net", "1e100.net", "akamaitechnologies.com", "akamaiedge.net", "linodeusercontent.com",
    "digitaloceanspaces.com", "onion", "repl.co", "glitch.me", "pastebin.com"];

pub fn is_browser(name: &str) -> bool {
    BROWSERS.contains(&name.trim_end_matches(".exe"))
}

pub fn any_hosts(name: &str) -> bool {
    let n = name.trim_end_matches(".exe");
    is_browser(n) || ANY_HOSTS_EXTRA.contains(&n)
}

pub struct Profile {
    pub path: PathBuf,
    pub progs: Map<String, Value>,
    pub mtime: u64,
    pub dirty: bool,
}

fn mtime(p: &Path) -> u64 {
    std::fs::metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

pub fn load_yaml(path: &Path) -> Map<String, Value> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_yaml::from_str::<Value>(&t).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

pub fn save_yaml(path: &Path, header: &str, v: &Map<String, Value>) {
    let body = serde_yaml::to_string(&Value::Object(v.clone())).unwrap_or_default();
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, format!("{header}{body}")).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

impl Profile {
    pub fn load(path: PathBuf) -> Self {
        let progs = load_yaml(&path);
        let mtime = mtime(&path);
        Profile { path, progs, mtime, dirty: false }
    }

    /// Файл поправили вручную — перечитать.
    pub fn reload_if_changed(&mut self) {
        let m = mtime(&self.path);
        if m != self.mtime && !self.dirty {
            self.progs = load_yaml(&self.path);
            self.mtime = m;
        }
    }

    pub fn save(&mut self) {
        save_yaml(&self.path, "# Профиль сетевого поведения программ (netmon). Можно править вручную.\n\
            # hosts: any — любые хосты; в hosts можно писать IP, домен, *.домен, подсеть.\n", &self.progs);
        self.mtime = mtime(&self.path);
        self.dirty = false;
    }

    pub fn get(&self, exe: &str) -> Option<&Value> {
        self.progs.get(exe)
    }

    pub fn entry(&mut self, exe: &str) -> &mut Value {
        self.progs.entry(exe.to_string()).or_insert_with(blank)
    }

    pub fn len(&self) -> usize {
        self.progs.len()
    }
}

pub fn blank() -> Value {
    json!({"listen": [], "remote_ports": [], "hosts": [], "max_conns": 0, "max_per_min": 0})
}

pub fn list(p: &Value, key: &str) -> Vec<String> {
    p[key].as_array().map(|a| a.iter().map(|x| x.as_str().map(str::to_string).unwrap_or_else(|| x.to_string())).collect())
        .unwrap_or_default()
}

pub fn add_to(p: &mut Value, key: &str, item: &str) -> bool {
    let mut l = list(p, key);
    if l.iter().any(|x| x == item) {
        return false;
    }
    l.push(item.to_string());
    l.sort();
    l.dedup();
    p[key] = json!(l);
    true
}

pub fn base_domain(d: &str) -> String {
    let d = d.to_lowercase();
    let d = d.trim_end_matches('.').trim_start_matches("*.");
    let parts: Vec<&str> = d.split('.').collect();
    let n = parts.len();
    if n >= 3 && parts[n - 1].len() == 2 && ["co", "com", "org", "net", "gov", "edu", "ac"].contains(&parts[n - 2]) {
        return parts[n - 3..].join(".");
    }
    parts[n.saturating_sub(2)..].join(".")
}

fn in_cidr(ip: &str, net: &str) -> bool {
    let Some((a, bits)) = net.split_once('/') else { return false };
    let (Ok(ip), Ok(a), Ok(bits)) = (ip.parse::<IpAddr>(), a.parse::<IpAddr>(), bits.parse::<u32>()) else {
        return false;
    };
    match (ip, a) {
        (IpAddr::V4(x), IpAddr::V4(y)) if bits <= 32 => {
            let m = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            u32::from(x) & m == u32::from(y) & m
        }
        (IpAddr::V6(x), IpAddr::V6(y)) if bits <= 128 => {
            let m = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            u128::from(x) & m == u128::from(y) & m
        }
        _ => false,
    }
}

pub fn host_known(p: &Value, ip: &str, domain: Option<&str>) -> bool {
    if p["hosts"] == "any" {
        return true;
    }
    let hosts = list(p, "hosts");
    for h in &hosts {
        if h == ip || domain == Some(h.as_str()) {
            return true;
        }
        if let (Some(d), Some(suf)) = (domain, h.strip_prefix("*.")) {
            if d == suf || d.ends_with(&format!(".{suf}")) {
                return true;
            }
        }
        if h.contains('/') && in_cidr(ip, h) {
            return true;
        }
    }
    if let Some(d) = domain {
        let bd = base_domain(d);
        if !SHARED_BASES.contains(&bd.as_str())
            && hosts.iter().any(|h| h.chars().any(|c| c.is_alphabetic()) && base_domain(h) == bd)
        {
            return true;
        }
    }
    false
}

/// Обучение: запомнить, что программа так делала.
pub fn learn(p: &mut Value, kind: &str, proto: &str, rport: u16, spec: Option<&str>, raddr: &str,
    domain: Option<&str>, from_dns: bool) -> bool {
    let mut changed = false;
    if let Some(s) = spec {
        changed |= add_to(p, "listen", s);
    }
    if kind == "out" {
        changed |= add_to(p, "remote_ports", &format!("{proto}/{rport}"));
        if !host_known(p, raddr, domain) {
            let host = if from_dns { domain.unwrap_or(raddr) } else { raddr };
            let mut hosts = list(p, "hosts");
            hosts.push(host.to_string());
            hosts.sort();
            hosts.dedup();
            p["hosts"] = if hosts.len() > HOSTS_ANY_THRESHOLD { json!("any") } else { json!(hosts) };
            changed = true;
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hosts() {
        let p = json!({"hosts": ["github.com", "*.ubuntu.com", "10.0.0.0/8"]});
        assert!(host_known(&p, "1.2.3.4", Some("api.github.com")));
        assert!(host_known(&p, "1.2.3.4", Some("archive.ubuntu.com")));
        assert!(host_known(&p, "10.1.2.3", None));
        assert!(!host_known(&p, "8.8.8.8", Some("evil.com")));
        assert!(!host_known(&json!({"hosts": ["x.amazonaws.com"]}), "1.1.1.1", Some("y.amazonaws.com")));
    }
}
