//! Из какого пакета файл. Читаем базу dpkg напрямую (/var/lib/dpkg/info), без запуска dpkg.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

const INFO: &str = "/var/lib/dpkg/info";

fn cache() -> &'static Mutex<HashMap<String, Option<String>>> {
    static C: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Пакет, установивший файл (по всем *.list). Дорого, поэтому результат кешируется.
fn dpkg_owner(path: &str) -> Option<String> {
    let rd = std::fs::read_dir(INFO).ok()?;
    let alt = path.strip_prefix("/usr").filter(|a| a.starts_with('/')); // usrmerge: /usr/bin -> /bin
    for e in rd.flatten() {
        let name = e.file_name();
        let Some(pkg) = name.to_str().and_then(|n| n.strip_suffix(".list")) else { continue };
        let Ok(text) = std::fs::read_to_string(e.path()) else { continue };
        if text.lines().any(|l| l == path || Some(l) == alt) {
            return Some(pkg.split(':').next().unwrap_or(pkg).to_string());
        }
    }
    None
}

pub fn package_of(real: &str) -> Option<String> {
    if real.is_empty() || !real.starts_with('/') {
        return None;
    }
    if let Some(rest) = real.strip_prefix("/snap/") {
        return Some(format!("snap: {}", rest.split('/').next().unwrap_or("")));
    }
    if real.contains("/flatpak/") {
        return Some("flatpak".into());
    }
    // в домашних и временных папках пакетных файлов не бывает — не тратим время
    if !["/usr/", "/bin/", "/sbin/", "/lib", "/opt/", "/etc/"].iter().any(|p| real.starts_with(p)) {
        return None;
    }
    if let Some(v) = cache().lock().unwrap().get(real) {
        return v.clone();
    }
    let v = dpkg_owner(real).map(|p| format!("deb: {p}"));
    let mut c = cache().lock().unwrap();
    if c.len() > 20000 {
        c.clear();
    }
    c.insert(real.to_string(), v.clone());
    v
}

/// Файл совпадает с тем, что установил пакет (md5 из базы dpkg): обновление, а не подмена.
pub fn package_verified(real: &str) -> bool {
    use md5::{Digest, Md5};
    let Some(pkg) = package_of(real).and_then(|p| p.strip_prefix("deb: ").map(str::to_string)) else {
        return false;
    };
    let rel = real.trim_start_matches('/');
    let alt = real.strip_prefix("/usr/").unwrap_or(rel);
    let Ok(rd) = std::fs::read_dir(INFO) else { return false };
    let want = rd.flatten().find_map(|e| {
        let n = e.file_name().to_string_lossy().into_owned();
        let p = n.strip_suffix(".md5sums")?;
        if p.split(':').next()? != pkg {
            return None;
        }
        let text = std::fs::read_to_string(e.path()).ok()?;
        text.lines().find_map(|l| {
            let (sum, file) = l.split_once("  ")?;
            (file == rel || file == alt).then(|| sum.to_string())
        })
    });
    let Some(want) = want else { return false };
    let Ok(f) = std::fs::File::open(real) else { return false };
    let mut h = Md5::new();
    if std::io::copy(&mut std::io::BufReader::with_capacity(64 << 10, f), &mut h).is_err() {
        return false;
    }
    let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    got == want
}
