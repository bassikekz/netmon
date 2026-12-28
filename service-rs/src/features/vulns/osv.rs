//! Пакеты Python и npm, поставленные мимо apt, и их уязвимости по базе osv.dev.
//!
//! Список пакетов берётся по именам папок (`requests-2.31.0.dist-info`) и по package.json
//! глобальных пакетов npm. В osv.dev уходят только имя пакета, версия и экосистема — без путей,
//! имён пользователей и названий проектов. Включается отдельно (по умолчанию выключено).

use super::super::aiwatch::safe::{self, Base};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

/// Адрес osv.dev (NETMON_OSV_URL — для проверки на поддельном сервере).
fn base() -> String {
    std::env::var("NETMON_OSV_URL").ok().filter(|u| !u.is_empty()).unwrap_or_else(|| "https://api.osv.dev".into())
}
/// Сколько описаний уязвимостей запрашивать за один проход.
const MAX_DETAILS: usize = 200;
const MAX_PKGS: usize = 5000;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pkg {
    /// PyPI | npm
    pub eco: &'static str,
    pub name: String,
    pub version: String,
    /// Где установлен (для показа: «система», «pipx», «~/.local»…)
    pub place: String,
}

/// Имя по PEP 503: регистр и разделители не важны.
pub fn py_norm(n: &str) -> String {
    let mut out = String::new();
    let mut sep = false;
    for c in n.chars() {
        if c == '-' || c == '_' || c == '.' {
            sep = true;
        } else {
            if sep && !out.is_empty() {
                out.push('-');
            }
            sep = false;
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

/// `requests-2.31.0.dist-info` → (requests, 2.31.0).
pub fn dist_info(dir: &str) -> Option<(String, String)> {
    let stem = dir.strip_suffix(".dist-info").or_else(|| dir.strip_suffix(".egg-info"))?;
    let (name, ver) = stem.split_once('-')?;
    // у egg-info бывает -py3.12 в конце
    let ver = ver.split("-py").next().unwrap_or(ver);
    if name.is_empty() || !ver.starts_with(|c: char| c.is_ascii_digit()) || ver.len() > 64 || name.len() > 128 {
        return None;
    }
    Some((py_norm(name), ver.to_string()))
}

/// Пакет поставлен не из PyPI по имени: у таких pip пишет direct_url.json (папка, файл, git,
/// архив по ссылке — PEP 610). Имя может быть названием вашего проекта или закрытого пакета —
/// в osv.dev не отправляем, если файл есть вообще (содержимое не важно).
pub fn py_direct(dist_info_dir: &Path) -> bool {
    std::fs::symlink_metadata(dist_info_dir.join("direct_url.json")).is_ok()
}

/// Общий реестр npm: только такие пакеты можно спрашивать в osv.dev.
const NPM_REGISTRY: &str = "https://registry.npmjs.org/";

/// Отправлять ли пакет npm в osv.dev. resolved — откуда поставлен (из .package-lock.json;
/// npm 7+ не пишет _resolved в package.json). Неизвестно откуда: пакеты @scope/… часто из
/// закрытых реестров — не отправляем, без scope — из общего реестра по умолчанию.
pub fn npm_send(text: &str, resolved: Option<&str>) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(text) else { return false };
    if v["private"] == true {
        return false;
    }
    match resolved.or(v["_resolved"].as_str()) {
        Some(r) => r.starts_with(NPM_REGISTRY),
        None => !v["name"].as_str().unwrap_or("@").starts_with('@'),
    }
}

/// «resolved» пакетов из lock-файла: путь в node_modules (node_modules/@s/x) → адрес.
pub fn lock_resolved(text: &str) -> HashMap<String, String> {
    let Ok(v) = serde_json::from_str::<Value>(text) else { return HashMap::new() };
    v["packages"].as_object().into_iter().flatten().filter_map(|(k, x)| {
        // ссылка на папку (link: true) — не из реестра
        let r = if x["link"] == true { "link:" } else { x["resolved"].as_str()? };
        Some((k.clone(), r.to_string()))
    }).collect()
}

fn py_dirs_in(list: &[(PathBuf, std::fs::Metadata)]) -> Vec<PathBuf> {
    list.iter().filter(|(p, md)| md.is_dir() && super::fname(p).starts_with("python3")).map(|(p, _)| p.clone()).collect()
}

fn push_py(out: &mut BTreeSet<Pkg>, entries: &[(PathBuf, std::fs::Metadata)], place: &str) {
    for (p, md) in entries {
        if !md.is_dir() {
            continue;
        }
        if let Some((name, version)) = dist_info(&super::fname(p)) {
            if py_direct(p) {
                continue;
            }
            if out.len() < MAX_PKGS {
                out.insert(Pkg { eco: "PyPI", name, version, place: place.to_string() });
            }
        }
    }
}

/// name/version из package.json.
pub fn npm_meta(text: &str) -> Option<(String, String)> {
    let v: Value = serde_json::from_str(text).ok()?;
    let n = v["name"].as_str()?.chars().take(214).collect::<String>();
    let ver = v["version"].as_str()?.chars().take(64).collect::<String>();
    (!n.is_empty() && !ver.is_empty()).then_some((n, ver))
}

/// Предел lock-файла npm.
const LOCK_MAX: u64 = 16 * 1024 * 1024;

fn push_npm(out: &mut BTreeSet<Pkg>, root: &Path, place: &str, list: &dyn Fn(&Path) -> Vec<(PathBuf, std::fs::Metadata)>,
    read: &dyn Fn(&Path, u64) -> Option<String>) {
    let mut dirs = Vec::new();
    for (p, md) in list(root) {
        if !md.is_dir() {
            continue;
        }
        if super::fname(&p).starts_with('@') {
            dirs.extend(list(&p).into_iter().filter(|(_, m)| m.is_dir()).map(|(q, _)| q));
        } else {
            dirs.push(p);
        }
    }
    if dirs.is_empty() {
        return;
    }
    // откуда поставлены: скрытый lock в node_modules (npm 7+), иначе package-lock.json рядом
    let lock = read(&root.join(".package-lock.json"), LOCK_MAX)
        .or_else(|| root.parent().and_then(|p| read(&p.join("package-lock.json"), LOCK_MAX)))
        .map(|t| lock_resolved(&t)).unwrap_or_default();
    for d in dirs.into_iter().take(2000) {
        let Some(text) = read(&d.join("package.json"), 512 * 1024) else { continue };
        let key = d.strip_prefix(root).ok().map(|r| format!("node_modules/{}", r.to_string_lossy().replace('\\', "/")));
        if !npm_send(&text, key.and_then(|k| lock.get(&k)).map(|s| s.as_str())) {
            continue;
        }
        if let Some((name, version)) = npm_meta(&text) {
            if out.len() < MAX_PKGS {
                out.insert(Pkg { eco: "npm", name, version, place: place.to_string() });
            }
        }
    }
}

/// Пакеты Python и npm вне apt: системные (/usr/local) и в домашних папках `homes`.
pub fn inventory(homes: &[Base]) -> Vec<Pkg> {
    let mut out = BTreeSet::new();
    // системные — тоже безопасным чтением: node_modules в /usr/local часто отдают пользователю
    // (sudo chown), и он мог бы подложить ссылку или FIFO
    if let Some(b) = Base::owned(Path::new("/usr/local/lib")) {
        let mut budget = safe::MAX_ENTRIES;
        for py in py_dirs_in(&safe::ls(&b, &b.dir.clone(), &mut budget)) {
            for sub in ["dist-packages", "site-packages"] {
                push_py(&mut out, &safe::ls(&b, &py.join(sub), &mut budget), "/usr/local");
            }
        }
    }
    for root in ["/usr/local/lib/node_modules", "/usr/lib/node_modules"] {
        let Some(b) = Base::owned(Path::new(root)) else { continue };
        let ls = |d: &Path| {
            let mut bud = 5000usize;
            safe::ls(&b, d, &mut bud)
        };
        let rd = |p: &Path, n: u64| safe::read_text(&b, p, n);
        push_npm(&mut out, &b.dir.clone(), root.trim_end_matches("/lib/node_modules"), &ls, &rd);
    }
    // домашние папки: только безопасное чтение (без ссылок, владелец — хозяин папки)
    for b in homes {
        let mut budget = safe::MAX_ENTRIES;
        let ls = |d: &Path| {
            let mut bud = 5000usize;
            safe::ls(b, d, &mut bud)
        };
        let rd = |p: &Path, n: u64| safe::read_text(b, p, n);
        let local_lib = b.join(&[".local", "lib"]);
        for py in py_dirs_in(&safe::ls(b, &local_lib, &mut budget)) {
            push_py(&mut out, &safe::ls(b, &py.join("site-packages"), &mut budget), "~/.local");
        }
        for (tool, rel) in [("pipx", [".local", "share", "pipx", "venvs"]), ("uv tool", [".local", "share", "uv", "tools"])] {
            for (venv, md) in safe::ls(b, &b.join(&rel), &mut budget) {
                if !md.is_dir() {
                    continue;
                }
                let place = format!("{tool}: {}", super::fname(&venv));
                for py in py_dirs_in(&safe::ls(b, &venv.join("lib"), &mut budget)) {
                    push_py(&mut out, &safe::ls(b, &py.join("site-packages"), &mut budget), &place);
                }
            }
        }
        for rel in [&[".npm-global", "lib", "node_modules"][..], &[".local", "lib", "node_modules"][..]] {
            push_npm(&mut out, &b.join(rel), "~", &ls, &rd);
        }
        for (ver, md) in safe::ls(b, &b.join(&[".nvm", "versions", "node"]), &mut budget) {
            if md.is_dir() {
                push_npm(&mut out, &ver.join("lib").join("node_modules"), &format!("nvm {}", super::fname(&ver)), &ls, &rd);
            }
        }
    }
    // одна запись на (экосистема, имя, версия)
    let mut seen = BTreeSet::new();
    out.into_iter().filter(|p| seen.insert((p.eco, p.name.clone(), p.version.clone()))).collect()
}

// ------------------------------------------------------------ osv.dev

pub fn batch_body(pkgs: &[Pkg]) -> Value {
    json!({"queries": pkgs.iter().map(|p| json!({"package": {"ecosystem": p.eco, "name": p.name}, "version": p.version})).collect::<Vec<_>>()})
}

/// Ответ querybatch → для каждого пакета список (id, modified).
pub fn parse_batch(v: &Value, n: usize) -> Vec<Vec<(String, String)>> {
    let res = v["results"].as_array().cloned().unwrap_or_default();
    (0..n).map(|i| {
        res.get(i).and_then(|r| r["vulns"].as_array()).map(|a| a.iter().take(100).filter_map(|x| {
            Some((x["id"].as_str()?.chars().take(80).collect(), x["modified"].as_str().unwrap_or("").chars().take(40).collect()))
        }).collect()).unwrap_or_default()
    }).collect()
}

/// Описание уязвимости: кратко, уровень, CVE, версии с исправлением для пакета.
pub fn parse_vuln(v: &Value, eco: &str, name: &str) -> Value {
    let sev = v["database_specific"]["severity"].as_str().unwrap_or("").to_ascii_uppercase();
    let sev = match sev.as_str() {
        "CRITICAL" => "Critical",
        "HIGH" => "High",
        "MODERATE" | "MEDIUM" => "Medium",
        "LOW" => "Low",
        _ => "",
    };
    let aliases: Vec<String> = v["aliases"].as_array().map(|a| a.iter().filter_map(|x| x.as_str())
        .filter(|x| x.starts_with("CVE-")).take(5).map(String::from).collect()).unwrap_or_default();
    let norm = |n: &str| if eco == "PyPI" { py_norm(n) } else { n.to_string() };
    let mut fixed = BTreeSet::new();
    for a in v["affected"].as_array().into_iter().flatten() {
        if a["package"]["ecosystem"].as_str() != Some(eco) || a["package"]["name"].as_str().map(norm).as_deref() != Some(name) {
            continue;
        }
        for r in a["ranges"].as_array().into_iter().flatten() {
            for e in r["events"].as_array().into_iter().flatten() {
                if let Some(f) = e["fixed"].as_str() {
                    fixed.insert(f.chars().take(40).collect::<String>());
                }
            }
        }
    }
    let summary = v["summary"].as_str().or_else(|| v["details"].as_str()).unwrap_or("").chars().take(240).collect::<String>();
    json!({"id": v["id"], "summary": summary, "sev": sev, "cves": aliases, "fixed": fixed.into_iter().take(4).collect::<Vec<_>>()})
}

/// Проверить пакеты в osv.dev. cache: «экосистема|пакет|id» → (modified, разобранное описание
/// parse_vuln) — между проходами; полные документы osv.dev не храним (они большие).
pub fn check(pkgs: &[Pkg], cache: &mut HashMap<String, (String, Value)>) -> Result<Vec<Value>, String> {
    let agent = super::super::block::intel::agent(60);
    let mut found: Vec<(usize, Vec<(String, String)>)> = Vec::new();
    for (ci, chunk) in pkgs.chunks(500).enumerate() {
        let r = agent.post(&format!("{}/v1/querybatch", base())).send_json(batch_body(chunk)).map_err(|e| format!("osv.dev: {e}"))?;
        let v: Value = r.into_json().map_err(|e| format!("osv.dev: {e}"))?;
        for (i, ids) in parse_batch(&v, chunk.len()).into_iter().enumerate() {
            if !ids.is_empty() {
                found.push((ci * 500 + i, ids));
            }
        }
    }
    let mut fetched = 0;
    let mut out = Vec::new();
    let mut keep = BTreeSet::new();
    for (i, ids) in found {
        let p = &pkgs[i];
        let mut vulns = Vec::new();
        for (id, modified) in ids {
            let key = format!("{}|{}|{id}", p.eco, p.name);
            let fresh = cache.get(&key).is_some_and(|c| c.0 == modified);
            if !fresh && fetched < MAX_DETAILS && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.') {
                fetched += 1;
                if let Ok(r) = agent.get(&format!("{}/v1/vulns/{id}", base())).call() {
                    if let Ok(v) = r.into_json::<Value>() {
                        cache.insert(key.clone(), (modified.clone(), parse_vuln(&v, p.eco, &p.name)));
                    }
                }
            }
            let d = cache.get(&key).map(|c| c.1.clone()).unwrap_or_else(|| json!({"id": id, "summary": "", "sev": "", "cves": [], "fixed": []}));
            vulns.push(d);
            keep.insert(key);
        }
        out.push(json!({"eco": p.eco, "name": p.name, "version": p.version, "place": p.place, "vulns": vulns}));
    }
    // держим в кэше только нужное
    if cache.len() > 2000 {
        cache.retain(|k, _| keep.contains(k));
    }
    Ok(out)
}

/// Сколько пакетов по местам — для показа.
pub fn places(pkgs: &[Pkg]) -> BTreeMap<String, usize> {
    let mut m = BTreeMap::new();
    for p in pkgs {
        *m.entry(format!("{} · {}", p.eco, p.place)).or_insert(0) += 1;
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(dist_info("requests-2.31.0.dist-info"), Some(("requests".into(), "2.31.0".into())));
        assert_eq!(dist_info("Flask_Cors-4.0.1.dist-info"), Some(("flask-cors".into(), "4.0.1".into())));
        assert_eq!(dist_info("six-1.16.0-py3.12.egg-info"), Some(("six".into(), "1.16.0".into())));
        assert_eq!(dist_info("__pycache__"), None);
        assert_eq!(dist_info("foo-bar.dist-info"), None);
        assert_eq!(npm_meta(r#"{"name":"@scope/x","version":"1.2.3"}"#), Some(("@scope/x".into(), "1.2.3".into())));
        assert_eq!(npm_meta(r#"{"name":"x"}"#), None);
        assert!(!npm_send(r#"{"name":"@corp/tool","version":"1.0.0","_resolved":"https://npm.corp.example/@corp/tool/-/tool-1.0.0.tgz"}"#, None));
        assert!(!npm_send(r#"{"name":"x","version":"1.0.0","private":true}"#, None));
        assert!(npm_send(r#"{"name":"left-pad","version":"1.0.0","_resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz"}"#, None));
        // resolved неизвестен: без scope — общий реестр, со scope — не отправляем
        assert!(npm_send(r#"{"name":"left-pad","version":"1.0.0"}"#, None));
        assert!(!npm_send(r#"{"name":"@corp/tool","version":"1.0.0"}"#, None));
        // из lock-файла
        assert!(npm_send(r#"{"name":"@types/node","version":"1.0.0"}"#, Some("https://registry.npmjs.org/@types/node/-/node-1.0.0.tgz")));
        assert!(!npm_send(r#"{"name":"left-pad","version":"1.0.0"}"#, Some("git+ssh://git@github.com/corp/left-pad.git#abc")));
        assert!(!npm_send(r#"{"name":"left-pad","version":"1.0.0"}"#, Some("https://registry.npmjs.org.evil.example/x.tgz")));
        let l = lock_resolved(r#"{"packages":{"":{},"node_modules/a":{"resolved":"https://registry.npmjs.org/a/-/a-1.tgz"},
            "node_modules/b":{"link":true,"resolved":"../b"}}}"#);
        assert_eq!(l["node_modules/a"], "https://registry.npmjs.org/a/-/a-1.tgz");
        assert_eq!(l["node_modules/b"], "link:");
    }

    #[cfg(unix)]
    #[test]
    fn inventory_filter() {
        let home = std::env::temp_dir().join(format!("netmon-osv-inv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let sp = home.join(".local/lib/python3.12/site-packages");
        for d in ["nmtest_ok-2.31.0.dist-info", "myproj-0.1.0.dist-info", "corp_lib-1.0.dist-info"] {
            std::fs::create_dir_all(sp.join(d)).unwrap();
        }
        // из папки и из git — у обоих direct_url.json
        std::fs::write(sp.join("myproj-0.1.0.dist-info/direct_url.json"), r#"{"url":"file:///x","dir_info":{}}"#).unwrap();
        std::fs::write(sp.join("corp_lib-1.0.dist-info/direct_url.json"),
            r#"{"url":"https://git.corp.example/lib.git","vcs_info":{"vcs":"git","commit_id":"abc"}}"#).unwrap();
        let nm = home.join(".npm-global/lib/node_modules");
        for (d, name) in [("nmtest-pad", "nmtest-pad"), ("@corp/tool", "@corp/tool"), ("@types/nmtest-node", "@types/nmtest-node"),
            ("private-git", "private-git"), ("@unk/x", "@unk/x")] {
            std::fs::create_dir_all(nm.join(d)).unwrap();
            std::fs::write(nm.join(d).join("package.json"), format!(r#"{{"name":"{name}","version":"1.0.0"}}"#)).unwrap();
        }
        std::fs::write(nm.join(".package-lock.json"), r#"{"packages":{
            "node_modules/nmtest-pad":{"resolved":"https://registry.npmjs.org/nmtest-pad/-/nmtest-pad-1.0.0.tgz"},
            "node_modules/@corp/tool":{"resolved":"https://npm.corp.example/@corp/tool/-/tool-1.0.0.tgz"},
            "node_modules/@types/nmtest-node":{"resolved":"https://registry.npmjs.org/@types/nmtest-node/-/node-1.0.0.tgz"},
            "node_modules/private-git":{"resolved":"git+ssh://git@git.corp.example/p.git#1"}}}"#).unwrap();
        let b = Base::owned(&home).unwrap();
        // только из проверочной папки (системные /usr/local тоже попадают в список)
        let mut names: Vec<String> = inventory(&[b]).into_iter().filter(|p| p.place.starts_with('~')).map(|p| p.name).collect();
        names.sort();
        assert_eq!(names, vec!["@types/nmtest-node", "nmtest-ok", "nmtest-pad"], "{names:?}");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn osv_parsing() {
        let pk = vec![Pkg { eco: "PyPI", name: "jinja2".into(), version: "3.1.2".into(), place: "~/.local".into() },
            Pkg { eco: "npm", name: "nmtest-pad".into(), version: "1.0.0".into(), place: "~".into() }];
        let b = batch_body(&pk);
        assert_eq!(b["queries"][0]["package"]["ecosystem"], "PyPI");
        assert_eq!(b["queries"][1]["version"], "1.0.0");
        // в запросе нет мест установки
        assert!(!b.to_string().contains(".local"));
        let r = json!({"results": [{"vulns": [{"id": "GHSA-h5c8-rqwp-cp95", "modified": "2024-01-01T00:00:00Z"}]}, {}]});
        let p = parse_batch(&r, 2);
        assert_eq!(p[0].len(), 1);
        assert!(p[1].is_empty());
        let v = json!({"id": "GHSA-h5c8-rqwp-cp95", "summary": "Jinja vulnerable to HTML attribute injection", "aliases": ["CVE-2024-22195"],
            "database_specific": {"severity": "MODERATE"},
            "affected": [{"package": {"ecosystem": "PyPI", "name": "Jinja2"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.1.3"}]}]},
                {"package": {"ecosystem": "PyPI", "name": "other"}, "ranges": [{"events": [{"fixed": "9"}]}]}]});
        let d = parse_vuln(&v, "PyPI", "jinja2");
        assert_eq!(d["sev"], "Medium");
        assert_eq!(d["cves"][0], "CVE-2024-22195");
        assert_eq!(d["fixed"], json!(["3.1.3"]));
    }
}
