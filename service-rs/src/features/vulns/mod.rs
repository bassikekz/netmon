//! Известные уязвимости в установленных программах.
//!
//! - Пакеты системы и ядро (Ubuntu и производные): раз в сутки скачивается открытая база
//!   уведомлений безопасности Canonical (OVAL, USN) и сверяется с /var/lib/dpkg/status и uname
//!   у себя. Наружу не уходит ничего, кроме обычного запроса файла.
//! - Пакеты Python и npm, поставленные мимо apt: по базе osv.dev, только если включено
//!   (`vulns_osv`): туда уходят имена и версии пакетов.
//! - Для каждой уязвимости — работает ли сейчас программа из этого пакета (/proc/*/maps).
//!
//! Тревога — о новых важных (Critical, High или используемых сейчас) уведомлениях.

pub mod oval;
pub mod osv;

use super::{ApiResult, Feature, Qs};
use crate::engine::Engine;
use crate::l10n::tl;
use crate::store::now;
use crate::sys::SourceStatus;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

const DAY: f64 = 86400.0;
/// Сверка с пакетами: при изменении dpkg или раз в час (ради «работает сейчас»).
const RESCAN: f64 = 3600.0;
/// Предел скачанного файла и распакованного XML.
const MAX_BZ2: u64 = 100 * 1024 * 1024;
const MAX_XML: u64 = 300 * 1024 * 1024;

pub(super) fn fname(p: &Path) -> String {
    p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

#[derive(Default)]
struct St {
    codename: Option<String>,
    distro: String,
    db: Option<Arc<oval::Db>>,
    /// для какой версии Ubuntu загружена db
    db_code: String,
    /// следующая попытка скачать после ошибки (в том числе когда базы ещё нет)
    next_try: f64,
    db_error: Option<String>,
    fetched: f64,
    scanned: f64,
    dpkg_mtime: f64,
    kernel: String,
    pkgs_count: usize,
    findings: Vec<Value>,
    libs: Vec<Value>,
    libs_count: usize,
    libs_places: BTreeMap<String, usize>,
    libs_scanned: f64,
    libs_error: Option<String>,
    osv_cache: HashMap<String, (String, Value)>,
    working: bool,
}

struct Core {
    main: OnceLock<usize>,
    st: Mutex<St>,
    kick: AtomicBool,
    kick_libs: AtomicBool,
}

pub struct Vulns(Arc<Core>);

pub fn new() -> Arc<dyn Feature> {
    Arc::new(Vulns(Arc::new(Core { main: OnceLock::new(), st: Mutex::new(St::default()), kick: AtomicBool::new(false),
        kick_libs: AtomicBool::new(false) })))
}

fn state_get(e: &Engine, k: &str) -> Option<Value> {
    e.lock().state.get(k).cloned()
}

fn state_set(e: &Engine, k: &str, v: Value) {
    let mut st = e.lock();
    st.state.insert(k.to_string(), v);
    e.save_state(&st);
}

fn on(e: &Engine, k: &str) -> bool {
    let v = e.get_setting(k);
    v == true || v.as_i64().is_some_and(|x| x != 0)
}

/// (ID, кодовое имя Ubuntu) из os-release; производные (Mint, Pop!_OS) — по UBUNTU_CODENAME.
pub fn distro(os_release: &str) -> (String, Option<String>) {
    let mut kv = HashMap::new();
    for l in os_release.lines() {
        if let Some((k, v)) = l.split_once('=') {
            kv.insert(k.trim(), v.trim().trim_matches('"').to_string());
        }
    }
    let name = kv.get("PRETTY_NAME").or(kv.get("NAME")).cloned().unwrap_or_default();
    let id = kv.get("ID").cloned().unwrap_or_default();
    let code = kv.get("UBUNTU_CODENAME").filter(|c| !c.is_empty()).cloned()
        .or_else(|| (id == "ubuntu").then(|| kv.get("VERSION_CODENAME").cloned()).flatten())
        .filter(|c| c.chars().all(|ch| ch.is_ascii_lowercase()) && !c.is_empty() && c.len() < 20);
    (name, code)
}

/// Установленный пакет.
pub struct Inst {
    pub ver: String,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub arch: String,
    /// исходный пакет (поле Source без версии; нет — имя пакета)
    pub src: String,
}

/// Установленные пакеты из /var/lib/dpkg/status.
pub fn dpkg_status(text: &str) -> HashMap<String, Inst> {
    let mut out = HashMap::new();
    for block in text.split("\n\n") {
        let (mut name, mut ver, mut arch, mut src, mut ok) = ("", "", "", "", false);
        for l in block.lines() {
            if let Some(v) = l.strip_prefix("Package: ") {
                name = v.trim();
            } else if let Some(v) = l.strip_prefix("Source: ") {
                src = v.split_whitespace().next().unwrap_or("");
            } else if let Some(v) = l.strip_prefix("Version: ") {
                ver = v.trim();
            } else if let Some(v) = l.strip_prefix("Architecture: ") {
                arch = v.trim();
            } else if let Some(v) = l.strip_prefix("Status: ") {
                ok = v.trim().ends_with(" installed");
            }
        }
        if ok && !name.is_empty() && !ver.is_empty() {
            let src = if src.is_empty() { name } else { src };
            out.insert(name.to_string(), Inst { ver: ver.to_string(), arch: arch.to_string(), src: src.to_string() });
        }
    }
    out
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// `apt list --upgradable`: обновления из репозитория безопасности → (имя, установлено, новая версия).
pub fn apt_security(out: &str) -> Vec<(String, String, String)> {
    out.lines().filter_map(|l| {
        let (name, rest) = l.split_once('/')?;
        let mut it = rest.split_whitespace();
        let suites = it.next()?;
        let cand = it.next()?;
        if !suites.split(',').any(|s| s.ends_with("-security")) || name.contains(' ') {
            return None;
        }
        let have = l.split("upgradable from: ").nth(1).map(|x| x.trim_end_matches(']').trim()).unwrap_or("");
        Some((name.to_string(), have.to_string(), cand.to_string()))
    }).take(2000).collect()
}

fn sev_rank(s: &str) -> u8 {
    match s {
        "Critical" => 0,
        "High" => 1,
        "Medium" => 2,
        "Low" => 3,
        _ => 4,
    }
}

fn url_for(codename: &str) -> String {
    std::env::var("NETMON_VULNS_URL").ok().filter(|u| !u.is_empty())
        .unwrap_or_else(|| format!("https://security-metadata.canonical.com/oval/com.ubuntu.{codename}.usn.oval.xml.bz2"))
}

/// Скачать базу (с If-Modified-Since) и разобрать: Ok(None) — не изменилась.
fn fetch(url: &str, last_mod: Option<&str>, tmp: &Path) -> Result<Option<(oval::Db, Option<String>)>, String> {
    use std::io::{Read, Write};
    let mut req = super::block::intel::agent(600).get(url);
    if let Some(lm) = last_mod.filter(|s| !s.is_empty()) {
        req = req.set("If-Modified-Since", lm);
    }
    let r = match req.call() {
        Ok(r) => r,
        Err(ureq::Error::Status(304, _)) => return Ok(None),
        Err(e) => return Err(tr!("не удалось скачать базу уязвимостей: {}", e)),
    };
    if r.status() == 304 {
        return Ok(None);
    }
    let lm = r.header("Last-Modified").map(|s| s.chars().take(64).collect::<String>());
    {
        let mut f = std::fs::File::create(tmp).map_err(|e| e.to_string())?;
        let mut body = r.into_reader().take(MAX_BZ2 + 1);
        let n = std::io::copy(&mut body, &mut f).map_err(|e| tr!("не удалось скачать базу уязвимостей: {}", e))?;
        if n > MAX_BZ2 {
            return Err(tl("база уязвимостей слишком большая").into());
        }
        f.flush().map_err(|e| e.to_string())?;
    }
    let db = parse_bz2(tmp);
    let _ = std::fs::remove_file(tmp);
    Ok(Some((db?, lm)))
}

/// Распаковать местной программой bzip2 и разобрать потоком.
fn parse_bz2(file: &Path) -> Result<oval::Db, String> {
    use std::io::Read;
    let mut child = std::process::Command::new("bzip2").arg("-dc").arg(file)
        .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null())
        .spawn().map_err(|_| tl("нет программы bzip2 (sudo apt install bzip2)").to_string())?;
    let out = child.stdout.take().ok_or("bzip2")?;
    let r = oval::parse(std::io::BufReader::with_capacity(256 * 1024, out.take(MAX_XML)));
    let st = child.wait();
    let db = match r {
        Ok(d) => d,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };
    // повреждённый архив: bzip2 отдаёт целые блоки и завершается с ошибкой — неполная база не нужна
    if !st.is_ok_and(|s| s.success()) {
        return Err(tl("база уязвимостей пустая или в незнакомом формате").into());
    }
    if db.defs.is_empty() {
        return Err(tl("база уязвимостей пустая или в незнакомом формате").into());
    }
    Ok(db)
}

fn mtime(p: &str) -> f64 {
    std::fs::metadata(p).ok().and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// Какие файлы сейчас используются процессами: путь (без /usr в начале) → имена программ.
#[cfg(target_os = "linux")]
fn in_use() -> HashMap<String, BTreeSet<String>> {
    use std::io::Read;
    let mut m: HashMap<String, BTreeSet<String>> = HashMap::new();
    for b in crate::sys::proc_list() {
        let mut s = String::new();
        let Ok(f) = std::fs::File::open(format!("/proc/{}/maps", b.pid)) else { continue };
        let _ = f.take(4 * 1024 * 1024).read_to_string(&mut s);
        let mut files: HashSet<&str> = s.lines().filter_map(|l| l.find(" /").map(|i| l[i + 1..].trim_end_matches(" (deleted)"))).collect();
        let exe = b.real.clone().unwrap_or_default();
        files.insert(exe.trim_end_matches(" (deleted)"));
        let name = if b.comm.is_empty() { fname(Path::new(&exe)) } else { b.comm.clone() };
        for f in files {
            if f.starts_with('/') && m.len() < 200_000 {
                let set = m.entry(norm_path(f)).or_default();
                if set.len() < 20 {
                    set.insert(name.clone());
                }
            }
        }
    }
    m
}

#[cfg(target_os = "linux")]
fn norm_path(p: &str) -> String {
    p.strip_prefix("/usr").filter(|r| r.starts_with('/')).unwrap_or(p).to_string()
}

/// Программы, которые сейчас используют файлы пакета.
#[cfg(target_os = "linux")]
fn running_of(pkg: &str, arch: &str, used: &HashMap<String, BTreeSet<String>>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let info = "/var/lib/dpkg/info";
    let list = std::fs::read_to_string(format!("{info}/{pkg}:{arch}.list"))
        .or_else(|_| std::fs::read_to_string(format!("{info}/{pkg}.list"))).unwrap_or_default();
    for l in list.lines().take(50_000) {
        if let Some(names) = used.get(&norm_path(l.trim())) {
            out.extend(names.iter().cloned());
        }
    }
    out
}

impl Core {
    fn is_main(&self, e: &Engine) -> bool {
        self.main.get().is_none_or(|m| *m == e as *const Engine as usize)
    }

    fn db_path(e: &Engine, code: &str) -> PathBuf {
        e.data_dir.join(format!("vulns-{code}.json"))
    }

    fn run(self: Arc<Self>, e: Arc<Engine>) {
        let delay = std::env::var("NETMON_VULNS_DELAY").ok().and_then(|v| v.parse().ok()).unwrap_or(90);
        std::thread::sleep(std::time::Duration::from_secs(delay));
        loop {
            if !on(&e, "vulns") {
                // выключено: просьбы проверить не копятся (иначе цикл ожидания ниже не спит)
                self.kick.store(false, Ordering::Relaxed);
                self.kick_libs.store(false, Ordering::Relaxed);
            } else {
                self.st.lock().unwrap().working = true;
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.cycle(&e)));
                if r.is_err() {
                    eprintln!("netmon: vulns: сбой проверки уязвимостей");
                    self.kick.store(false, Ordering::Relaxed);
                    self.kick_libs.store(false, Ordering::Relaxed);
                }
                self.st.lock().unwrap().working = false;
            }
            for _ in 0..60 {
                if self.kick.load(Ordering::Relaxed) || self.kick_libs.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
    }

    fn cycle(&self, e: &Arc<Engine>) {
        let kick = self.kick.swap(false, Ordering::Relaxed);
        let kick_libs = self.kick_libs.swap(false, Ordering::Relaxed);
        let t = now();
        // 1. дистрибутив и база
        let (distro, code) = distro(&std::fs::read_to_string("/etc/os-release").unwrap_or_default());
        {
            let mut st = self.st.lock().unwrap();
            st.distro = distro;
            st.codename = code.clone();
        }
        let mut changed = false;
        if let Some(code) = code.filter(|_| cfg!(target_os = "linux")) {
            {
                // обновили Ubuntu до новой версии без перезапуска: старая база не подходит
                let mut st = self.st.lock().unwrap();
                if st.db.is_some() && st.db_code != code {
                    st.db = None;
                    st.next_try = 0.0;
                }
            }
            if self.st.lock().unwrap().db.is_none() {
                if let Some(db) = std::fs::File::open(Self::db_path(e, &code)).ok()
                    .and_then(|f| serde_json::from_reader::<_, oval::Db>(std::io::BufReader::new(f)).ok()).filter(|d| d.v == oval::FORMAT) {
                    let mut st = self.st.lock().unwrap();
                    st.db = Some(Arc::new(db));
                    st.db_code = code.clone();
                    changed = true;
                }
            }
            let meta = state_get(e, "vulns_meta").unwrap_or(json!({}));
            let fetched = if meta["code"] == code.as_str() { meta["fetched"].as_f64().unwrap_or(0.0) } else { 0.0 };
            self.st.lock().unwrap().fetched = fetched;
            let (have, next_try) = {
                let st = self.st.lock().unwrap();
                (st.db.is_some(), st.next_try)
            };
            if kick || (t >= next_try && (t - fetched > DAY || !have)) {
                let lm = if have && meta["code"] == code.as_str() { meta["last_modified"].as_str().map(String::from) } else { None };
                let tmp = e.data_dir.join("vulns-download.tmp");
                match fetch(&url_for(&code), lm.as_deref(), &tmp) {
                    Ok(Some((db, lm))) => {
                        let path = Self::db_path(e, &code);
                        let part = path.with_extension("json.part");
                        if serde_json::to_vec(&db).ok().is_some_and(|b| std::fs::write(&part, b).is_ok()) {
                            let _ = std::fs::rename(&part, &path);
                        }
                        let mut st = self.st.lock().unwrap();
                        st.db = Some(Arc::new(db));
                        st.db_code = code.clone();
                        st.db_error = None;
                        st.fetched = t;
                        drop(st);
                        state_set(e, "vulns_meta", json!({"code": code, "fetched": t, "last_modified": lm}));
                        changed = true;
                    }
                    Ok(None) => {
                        self.st.lock().unwrap().fetched = t;
                        self.st.lock().unwrap().db_error = None;
                        let mut m = meta.clone();
                        m["fetched"] = json!(t);
                        state_set(e, "vulns_meta", m);
                    }
                    Err(err) => {
                        // повторить не раньше чем через час
                        let mut m = meta.clone();
                        m["code"] = json!(code);
                        m["fetched"] = json!(fetched.max(t - DAY + 3600.0));
                        state_set(e, "vulns_meta", m);
                        let mut st = self.st.lock().unwrap();
                        st.db_error = Some(err);
                        st.next_try = t + 3600.0;
                    }
                }
            }
        }
        // 2. сверка с пакетами
        let dm = mtime("/var/lib/dpkg/status");
        let (scanned, last_dm) = {
            let st = self.st.lock().unwrap();
            (st.scanned, st.dpkg_mtime)
        };
        if changed || kick || dm != last_dm || t - scanned > RESCAN {
            self.scan(e, dm);
        }
        // 3. Python и npm
        if on(e, "vulns_osv") {
            let last = self.st.lock().unwrap().libs_scanned;
            if kick || kick_libs || t - last > DAY {
                self.scan_libs(e);
            }
        }
    }

    fn scan(&self, e: &Arc<Engine>, dm: f64) {
        let Some(db) = self.st.lock().unwrap().db.clone() else { return };
        let status = dpkg_status(&std::fs::read_to_string("/var/lib/dpkg/status").unwrap_or_default());
        if status.is_empty() {
            // dpkg/status не прочитался (обновление пакетов в процессе?) — не затирать прошлый результат
            return;
        }
        let vers: HashMap<String, (String, String)> = status.iter().map(|(k, v)| (k.clone(), (v.ver.clone(), v.src.clone()))).collect();
        let uname = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
        let host = oval::Host { pkgs: &vers, uname: &uname };
        #[cfg(target_os = "linux")]
        let used = in_use();
        let mut findings = Vec::new();
        for d in &db.defs {
            let Some(hit) = oval::check(d, &host) else { continue };
            #[allow(unused_mut)]
            let mut running: BTreeSet<String> = BTreeSet::new();
            #[cfg(target_os = "linux")]
            for (p, _, _) in &hit.pkgs {
                let arch = status.get(p).map(|x| x.arch.as_str()).unwrap_or("");
                running.extend(running_of(p, arch, &used));
            }
            let pkgs: Vec<Value> = hit.pkgs.iter().map(|(n, have, fix)| json!({"name": n, "installed": have, "fixed": fix,
                "pro": fix.contains("esm")})).collect();
            let pro = !pkgs.is_empty() && pkgs.iter().all(|p| p["pro"] == true);
            let max_cvss = d.cves.iter().filter_map(|c| c.cvss).fold(0.0f32, f32::max);
            findings.push(json!({
                "usn": d.usn, "title": d.title.split(" -- ").nth(1).unwrap_or(&d.title), "sev": d.sev, "issued": d.issued,
                "cves": d.cves.iter().take(8).map(|c| json!({"id": c.id, "prio": c.prio, "cvss": c.cvss})).collect::<Vec<_>>(),
                "cve_count": d.cves.len(), "max_cvss": if max_cvss > 0.0 { json!(max_cvss) } else { Value::Null },
                "pkgs": pkgs, "kernel": hit.kernel, "pro": pro, "running": running.into_iter().take(12).collect::<Vec<_>>(),
                "url": format!("https://ubuntu.com/security/notices/{}", d.usn),
            }));
        }
        // обновления безопасности, для которых нет уведомления USN в базе (бывает у части пакетов)
        #[cfg(target_os = "linux")]
        {
            let covered: HashSet<String> = findings.iter().flat_map(|f| f["pkgs"].as_array().cloned().unwrap_or_default())
                .filter_map(|p| p["name"].as_str().map(String::from)).collect();
            let (rc, out, _) = super::devices::run_cmd(std::process::Command::new("apt").args(["list", "--upgradable"])
                .env("LC_ALL", "C"), std::time::Duration::from_secs(60));
            let extra: Vec<Value> = if rc == 0 { apt_security(&out) } else { vec![] }.into_iter()
                .filter(|(n, _, _)| !covered.contains(n))
                .map(|(n, have, fix)| json!({"name": n, "installed": have, "fixed": fix, "pro": fix.contains("esm")})).collect();
            if !extra.is_empty() {
                let mut running = BTreeSet::new();
                for p in &extra {
                    let n = p["name"].as_str().unwrap_or("");
                    running.extend(running_of(n, status.get(n).map(|x| x.arch.as_str()).unwrap_or(""), &used));
                }
                findings.push(json!({"usn": "", "title": tl("Обновления безопасности без уведомления USN"), "sev": "", "issued": "",
                    "cves": [], "cve_count": 0, "max_cvss": null, "pkgs": extra, "kernel": null, "pro": false,
                    "running": running.into_iter().take(12).collect::<Vec<_>>(), "url": ""}));
            }
        }
        findings.sort_by(|a, b| {
            let k = |x: &Value| (sev_rank(x["sev"].as_str().unwrap_or("")), x["running"].as_array().is_none_or(|r| r.is_empty()));
            k(a).cmp(&k(b)).then_with(|| b["issued"].as_str().cmp(&a["issued"].as_str()))
        });
        {
            let mut st = self.st.lock().unwrap();
            st.findings = findings.clone();
            st.scanned = now();
            st.dpkg_mtime = dm;
            st.kernel = uname;
            st.pkgs_count = status.len();
        }
        self.alert_new(e, &findings);
    }

    fn alert_new(&self, e: &Arc<Engine>, findings: &[Value]) {
        let seen: HashSet<String> = state_get(e, "vuln_seen").and_then(|v| v.as_array().cloned()).unwrap_or_default()
            .iter().filter_map(|x| x.as_str().map(String::from)).collect();
        let important = |f: &Value| {
            let s = f["sev"].as_str().unwrap_or("");
            s == "Critical" || s == "High" || (!f["running"].as_array().is_none_or(|r| r.is_empty()) && s == "Medium") || !f["kernel"].is_null() && s != "Low"
        };
        let new: Vec<&Value> = findings.iter().filter(|f| f["usn"] != "" && !seen.contains(f["usn"].as_str().unwrap_or("")) && important(f)).collect();
        if new.is_empty() {
            return;
        }
        // помним только то, о чём уже предупредили: уведомление, ставшее важным позже, тоже даст тревогу
        let mut keep: Vec<String> = seen.into_iter().collect();
        keep.extend(new.iter().filter_map(|f| f["usn"].as_str().map(String::from)));
        keep.sort();
        keep.dedup();
        if keep.len() > 5000 {
            let cut = keep.len() - 5000;
            keep.drain(..cut);
        }
        state_set(e, "vuln_seen", json!(keep));
        let crit = new.iter().any(|f| f["sev"] == "Critical");
        let mut reasons: Vec<(&'static str, String)> = Vec::new();
        for f in new.iter().take(8) {
            let lvl = match f["sev"].as_str().unwrap_or("") {
                "Critical" => "critical",
                "High" => "serious",
                _ => "warning",
            };
            let what: Vec<String> = f["pkgs"].as_array().into_iter().flatten().take(3)
                .map(|p| format!("{} {} → {}", p["name"].as_str().unwrap_or(""), p["installed"].as_str().unwrap_or(""), p["fixed"].as_str().unwrap_or(""))).collect();
            let what = if let Some(k) = f["kernel"].as_str() { tr!("ядро {}", k) } else { what.join(", ") };
            let run: Vec<&str> = f["running"].as_array().into_iter().flatten().filter_map(|x| x.as_str()).take(4).collect();
            let mut t = format!("{} ({}): {} — {}", f["usn"].as_str().unwrap_or(""), f["sev"].as_str().unwrap_or(""), f["title"].as_str().unwrap_or(""), what);
            if !run.is_empty() {
                t.push_str(&tr!("; используется сейчас: {}", run.join(", ")));
            }
            reasons.push((lvl, t));
        }
        if new.len() > 8 {
            reasons.push(("info", tr!("и ещё {} — список в разделе «Уязвимости»", new.len() - 8)));
        }
        let pro = new.iter().any(|f| f["pro"] == true);
        reasons.push(("info", tl("Исправить: sudo apt update && sudo apt full-upgrade, затем перезапустить программы из списка (для ядра — перезагрузка).").into()));
        if pro {
            reasons.push(("info", tl("Часть исправлений выходит только в Ubuntu Pro (бесплатно для личного использования): sudo pro attach.").into()));
        }
        let first = new[0]["usn"].as_str().unwrap_or("").to_string();
        e.raise(if crit { "critical" } else { "warning" }, "vuln", "", &format!("vulns:{first}:{}", new.len()),
            &tr!("Известные уязвимости в установленных программах: {}", new.len()), "", reasons, Vec::new(), None, None);
    }

    fn scan_libs(&self, e: &Arc<Engine>) {
        let homes = super::aiwatch::homes(e);
        let pkgs = osv::inventory(&homes);
        let mut cache = std::mem::take(&mut self.st.lock().unwrap().osv_cache);
        let r = if pkgs.is_empty() { Ok(vec![]) } else { osv::check(&pkgs, &mut cache) };
        if !on(e, "vulns_osv") {
            // выключили, пока шла проверка
            self.st.lock().unwrap().osv_cache = cache;
            return;
        }
        let mut st = self.st.lock().unwrap();
        st.osv_cache = cache;
        st.libs_count = pkgs.len();
        st.libs_places = osv::places(&pkgs);
        st.libs_scanned = now();
        match r {
            Ok(mut libs) => {
                libs.sort_by_key(|x| x["vulns"].as_array().map(|a| a.iter().map(|v| sev_rank(v["sev"].as_str().unwrap_or(""))).min().unwrap_or(4)).unwrap_or(4));
                st.libs = libs.clone();
                st.libs_error = None;
                drop(st);
                self.alert_libs(e, &libs);
            }
            Err(err) => st.libs_error = Some(err),
        }
    }

    fn alert_libs(&self, e: &Arc<Engine>, libs: &[Value]) {
        let seen: HashSet<String> = state_get(e, "vuln_lib_seen").and_then(|v| v.as_array().cloned()).unwrap_or_default()
            .iter().filter_map(|x| x.as_str().map(String::from)).collect();
        let mut all = Vec::new();
        let mut reasons: Vec<(&'static str, String)> = Vec::new();
        let mut n_new = 0;
        let mut crit = false;
        for l in libs {
            for v in l["vulns"].as_array().into_iter().flatten() {
                let k = format!("{}:{}:{}", l["eco"].as_str().unwrap_or(""), l["name"].as_str().unwrap_or(""), v["id"].as_str().unwrap_or(""));
                all.push(k.clone());
                let s = v["sev"].as_str().unwrap_or("");
                if seen.contains(&k) || !(s == "Critical" || s == "High") {
                    continue;
                }
                n_new += 1;
                crit |= s == "Critical";
                if reasons.len() < 8 {
                    let fixed: Vec<&str> = v["fixed"].as_array().into_iter().flatten().filter_map(|x| x.as_str()).collect();
                    reasons.push((if s == "Critical" { "critical" } else { "serious" }, format!("{} {} ({}, {}): {}{}", l["name"].as_str().unwrap_or(""),
                        l["version"].as_str().unwrap_or(""), l["eco"].as_str().unwrap_or(""), v["id"].as_str().unwrap_or(""), v["summary"].as_str().unwrap_or(""),
                        if fixed.is_empty() { String::new() } else { tr!(" — исправлено в {}", fixed.join(", ")) })));
                }
            }
        }
        state_set(e, "vuln_lib_seen", json!(all));
        if n_new == 0 {
            return;
        }
        reasons.push(("info", tl("Обновите пакет: pip install -U <имя> (pipx upgrade <имя>), npm update -g <имя>.").into()));
        e.raise(if crit { "critical" } else { "warning" }, "vuln_lib", "", &format!("vuln_lib:{}:{n_new}", all.len()),
            &tr!("Уязвимые пакеты Python/npm: {}", n_new), "", reasons, Vec::new(), None, None);
    }

    fn api(&self, e: &Engine) -> Value {
        let st = self.st.lock().unwrap();
        let count = |s: &str| st.findings.iter().filter(|f| f["sev"] == s).count();
        let supported = cfg!(target_os = "linux") && st.codename.is_some();
        let mut notes = Vec::new();
        if !cfg!(target_os = "linux") {
            notes.push(tl("Проверка пакетов по базе уязвимостей пока есть только для Ubuntu и производных.").to_string());
        } else if st.codename.is_none() && !st.distro.is_empty() {
            notes.push(tr!("{} пока не поддерживается: база уязвимостей подключена только для Ubuntu и производных.", st.distro));
        }
        json!({
            "enabled": on(e, "vulns"), "osv_enabled": on(e, "vulns_osv"), "supported": supported, "working": st.working,
            "distro": st.distro, "codename": st.codename, "kernel": st.kernel, "packages": st.pkgs_count,
            "db": {"generated": st.db.as_ref().map(|d| d.generated.clone()), "count": st.db.as_ref().map(|d| d.defs.len()),
                "fetched": st.fetched, "error": st.db_error},
            "scanned": st.scanned,
            "totals": {"all": st.findings.len(), "critical": count("Critical"), "high": count("High"), "medium": count("Medium"),
                "low": st.findings.len() - count("Critical") - count("High") - count("Medium"),
                "running": st.findings.iter().filter(|f| f["running"].as_array().is_some_and(|r| !r.is_empty())).count(),
                "kernel": st.findings.iter().filter(|f| !f["kernel"].is_null()).count(),
                "pro": st.findings.iter().filter(|f| f["pro"] == true).count()},
            "findings": st.findings.iter().take(500).cloned().collect::<Vec<_>>(),
            "libs": {"scanned": st.libs_scanned, "error": st.libs_error, "count": st.libs_count, "places": st.libs_places,
                "items": st.libs.iter().take(300).cloned().collect::<Vec<_>>()},
            "notes": notes,
        })
    }
}

impl Feature for Vulns {
    fn name(&self) -> &'static str {
        "vulns"
    }

    fn start(&self, e: Arc<Engine>) -> Vec<SourceStatus> {
        let _ = self.0.main.set(Arc::as_ptr(&e) as usize);
        let core = self.0.clone();
        let ok = std::thread::Builder::new().name("vulns".into()).spawn(move || core.run(e)).is_ok();
        vec![SourceStatus { name: "vulns", ok, error: (!ok).then(|| tl("проверка уязвимостей: поток не запустился").into()) }]
    }

    fn get(&self, e: &Arc<Engine>, path: &str, qs: &Qs) -> Option<ApiResult> {
        if path != "/api/vulns" {
            return None;
        }
        if qs.get("host").is_some_and(|h| !h.is_empty() && h != "local") || !self.0.is_main(e) {
            return Some(Ok(json!({"remote": true})));
        }
        Some(Ok(self.0.api(e)))
    }

    fn post(&self, e: &Arc<Engine>, path: &str, _data: &Value, _qs: &Qs) -> Option<ApiResult> {
        if path != "/api/vulns/scan" || !self.0.is_main(e) {
            return None;
        }
        if !on(e, "vulns") {
            return Some(Ok(json!({"ok": false, "error": tl("Проверка уязвимостей выключена.")})));
        }
        self.0.kick.store(true, Ordering::Relaxed);
        Some(Ok(json!({"ok": true})))
    }

    fn summary(&self, e: &Engine, out: &mut Map<String, Value>) {
        if !self.0.is_main(e) {
            return;
        }
        let st = self.0.st.lock().unwrap();
        let c = |s: &str| st.findings.iter().filter(|f| f["sev"] == s).count();
        let libs = st.libs.iter().map(|l| l["vulns"].as_array().map_or(0, |a| a.len())).sum::<usize>();
        out.insert("vulns".into(), json!({"all": st.findings.len(), "critical": c("Critical"), "high": c("High"),
            "running": st.findings.iter().filter(|f| f["running"].as_array().is_some_and(|r| !r.is_empty())).count(),
            "libs": libs, "scanned": st.scanned}));
    }

    fn on_settings(&self, e: &Arc<Engine>, kw: &Map<String, Value>) {
        if !self.0.is_main(e) {
            return;
        }
        if kw.get("vulns_osv").is_some_and(|v| v == true) {
            self.0.kick_libs.store(true, Ordering::Relaxed);
        }
        if kw.get("vulns").is_some_and(|v| v == true) {
            self.0.kick.store(true, Ordering::Relaxed);
        }
        if kw.get("vulns_osv").is_some_and(|v| v == false) {
            let mut st = self.0.st.lock().unwrap();
            st.libs.clear();
            st.libs_scanned = 0.0;
            st.libs_count = 0;
            st.libs_places.clear();
            st.libs_error = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_release() {
        let (n, c) = distro("NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_CODENAME=noble\nUBUNTU_CODENAME=noble\nPRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\n");
        assert_eq!((n.as_str(), c.as_deref()), ("Ubuntu 24.04.3 LTS", Some("noble")));
        let (_, c) = distro("ID=linuxmint\nVERSION_CODENAME=xia\nUBUNTU_CODENAME=noble\n");
        assert_eq!(c.as_deref(), Some("noble"));
        let (_, c) = distro("ID=debian\nVERSION_CODENAME=bookworm\n");
        assert_eq!(c, None);
        let (_, c) = distro("ID=ubuntu\nVERSION_CODENAME=../../x\n");
        assert_eq!(c, None);
    }

    #[test]
    fn apt_list() {
        let out = "Listing...\nlibgl1-amber-dri/noble-updates,noble-security 21.3.9-0ubuntu3~24.04.2 amd64 [upgradable from: 21.3.9-0ubuntu2]\n\
                   code/stable 1.96 amd64 [upgradable from: 1.95]\n";
        assert_eq!(apt_security(out), vec![("libgl1-amber-dri".into(), "21.3.9-0ubuntu2".into(), "21.3.9-0ubuntu3~24.04.2".into())]);
    }

    #[test]
    fn dpkg() {
        let s = "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3.4\n\n\
                 Package: gone\nStatus: deinstall ok config-files\nVersion: 1.0\n\nPackage: libc6\nStatus: install ok installed\nVersion: 2.39-0ubuntu8\nArchitecture: amd64\n";
        let m = dpkg_status(s);
        assert_eq!(m.len(), 2);
        assert_eq!(m["openssl"].ver, "3.0.13-0ubuntu3.4");
        assert_eq!(m["openssl"].src, "openssl");
        let m = dpkg_status("Package: libssl3t64\nStatus: install ok installed\nSource: openssl (3.0.13-0ubuntu3)\nVersion: 3.0.13-0ubuntu3.4\n");
        assert_eq!(m["libssl3t64"].src, "openssl");
        assert!(!m.contains_key("gone"));
    }
}
