//! Расширения браузеров: новые и получившие новые права.
//!
//! Chromium-семейство (Brave, Chrome, Chromium, Edge, Vivaldi, Opera; обычные и snap/flatpak;
//! в Windows — профили в AppData) — каталоги Extensions/<id>/<версия>/manifest.json.
//! Firefox — extensions.json профиля. Опрос раз в 10 минут. При первом запуске всё найденное
//! считается известным.
use crate::l10n::tl;

use super::{fname, human_users};
use crate::features::aiwatch::safe::{self, Base};
use crate::engine::Engine;
use crate::store::now;
use crate::sys::SourceStatus;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[cfg(unix)]
const CHROMIUM: &[(&str, &[&str])] = &[
    ("Brave", &[".config/BraveSoftware/Brave-Browser", "snap/brave/current/.config/BraveSoftware/Brave-Browser",
        ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"]),
    ("Chrome", &[".config/google-chrome", ".var/app/com.google.Chrome/config/google-chrome"]),
    ("Chromium", &[".config/chromium", "snap/chromium/common/chromium", ".var/app/org.chromium.Chromium/config/chromium"]),
    ("Edge", &[".config/microsoft-edge"]),
    ("Vivaldi", &[".config/vivaldi"]),
    ("Opera", &[".config/opera"]),
];
#[cfg(unix)]
const FIREFOX: &[&str] = &[".mozilla/firefox", "snap/firefox/common/.mozilla/firefox", ".var/app/org.mozilla.firefox/.mozilla/firefox"];

#[cfg(windows)]
const CHROMIUM: &[(&str, &[&str])] = &[
    ("Brave", &["AppData\\Local\\BraveSoftware\\Brave-Browser\\User Data"]),
    ("Chrome", &["AppData\\Local\\Google\\Chrome\\User Data"]),
    ("Chromium", &["AppData\\Local\\Chromium\\User Data"]),
    ("Edge", &["AppData\\Local\\Microsoft\\Edge\\User Data"]),
    ("Vivaldi", &["AppData\\Local\\Vivaldi\\User Data"]),
    ("Opera", &["AppData\\Roaming\\Opera Software"]),
];
#[cfg(windows)]
const FIREFOX: &[&str] = &["AppData\\Roaming\\Mozilla\\Firefox\\Profiles"];

const IGNORE_IDS: &[&str] = &["nmmhkkegccagdldgiimedpiccmgmieda", "ghbmnnjooekpmoecnnnilnnbdlolhkhi",
    "mhjfbmdgcfjbbpaeojofohoefgiehjai", "neajdppkdcdipfabeoofebfddakdcjhd"];

fn danger(p: &str) -> Option<&'static str> {
    Some(match p {
        "<all_urls>" | "*://*/*" => tl("видит и меняет все сайты"),
        "http://*/*" => tl("все сайты (http)"),
        "https://*/*" => tl("все сайты (https)"),
        "cookies" => tl("читает cookie (сессии входа)"),
        "webRequest" => tl("видит все запросы"),
        "webRequestBlocking" => tl("может менять запросы"),
        "declarativeNetRequest" => tl("меняет запросы"),
        "nativeMessaging" => tl("запускает программы на компьютере"),
        "debugger" => tl("отладчик страниц — полный доступ"),
        "proxy" => tl("направляет трафик через прокси"),
        "clipboardRead" => tl("читает буфер обмена"),
        "history" => tl("история посещений"),
        "tabs" => tl("адреса всех вкладок"),
        "management" => tl("управляет другими расширениями"),
        "downloads" => tl("скачивает файлы"),
        "privacy" => tl("меняет настройки приватности"),
        "scripting" => tl("внедряет скрипты в страницы"),
        "webNavigation" => tl("следит за переходами"),
        "desktopCapture" => tl("запись экрана"),
        "identity" => tl("вход в аккаунты"),
        _ => return None,
    })
}

/// Опасные права словами.
pub fn risk<S: AsRef<str>>(perms: &[S]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for p in perms {
        let p = p.as_ref();
        if let Some(d) = danger(p) {
            out.insert(d.to_string());
        } else if p.ends_with("/*") && (p.contains("*://*") || p.starts_with("<all")) {
            out.insert(danger("<all_urls>").unwrap().to_string());
        }
    }
    out.into_iter().collect()
}

/// Предел manifest.json и messages.json; extensions.json Firefox бывает в несколько МБ.
const MANIFEST_MAX: u64 = safe::SMALL_MAX;
const FF_MAX: u64 = 16 * 1024 * 1024;

/// Прочитать JSON внутри домашней папки: без ссылок, FIFO и устройств, с пределом
/// (служба от root — пользователь мог подложить ссылку на /dev/zero или чужой файл).
fn load(b: &Base, p: &Path, limit: u64) -> Option<Value> {
    let t = safe::read_text(b, p, limit)?;
    serde_json::from_str(t.trim_start_matches('\u{feff}')).ok()
}

/// «__MSG_имя__» -> текст из _locales.
fn msg(b: &Base, ext_dir: &Path, s: &str, default_locale: Option<&str>) -> String {
    let Some(key) = s.strip_prefix("__MSG_").and_then(|k| k.strip_suffix("__")) else { return s.to_string() };
    for loc in [default_locale.unwrap_or(""), "en", "en_US", "ru"] {
        if loc.is_empty() || loc.contains(['/', '\\']) || loc == ".." {
            continue;
        }
        let Some(m) = load(b, &ext_dir.join("_locales").join(loc).join("messages.json"), MANIFEST_MAX) else { continue };
        if let Some(o) = m.as_object() {
            for (k, v) in o {
                if k.eq_ignore_ascii_case(key) {
                    return v["message"].as_str().unwrap_or(s).to_string();
                }
            }
        }
    }
    s.to_string()
}

fn strs(v: &Value) -> impl Iterator<Item = String> + '_ {
    v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from))
}

/// Путь rel внутри домашней папки. Звено-ссылка допускается только на соседнее имя в той же
/// папке (snap/brave/current -> 123); дальше safe всё равно не проходит по ссылкам.
pub(crate) fn rel_dir(b: &Base, rel: &str) -> PathBuf {
    let mut p = b.dir.clone();
    for c in Path::new(rel).components() {
        let std::path::Component::Normal(c) = c else { return p };
        p.push(c);
        if std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
            let Ok(t) = std::fs::read_link(&p) else { return p };
            let mut tc = t.components();
            if let (Some(std::path::Component::Normal(n)), None) = (tc.next(), tc.next()) {
                p.set_file_name(n);
            }
        }
    }
    p
}

/// Подкаталоги (без ссылок).
pub(crate) fn subdirs(b: &Base, dir: &Path, budget: &mut usize) -> Vec<PathBuf> {
    safe::ls(b, dir, budget).into_iter().filter(|(_, m)| m.is_dir()).map(|(p, _)| p).collect()
}

/// Найти все расширения у всех пользователей (homes — (имя, домашний каталог, uid);
/// uid u32::MAX — владелец каталога, для проверок).
pub fn scan(homes: &[(String, PathBuf, u32)]) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for (user, home, uid) in homes {
        let Some(b) = Base::new(home, *uid) else { continue };
        let mut budget = safe::MAX_ENTRIES;
        for (browser, rels) in CHROMIUM {
            for rel in *rels {
                for prof_dir in subdirs(&b, &rel_dir(&b, rel), &mut budget) {
                    let exts = prof_dir.join("Extensions");
                    let pname = fname(&prof_dir);
                    for ext in subdirs(&b, &exts, &mut budget) {
                        let eid = fname(&ext);
                        if IGNORE_IDS.contains(&eid.as_str()) || eid == "Temp" {
                            continue;
                        }
                        let mut found = None;
                        for d in subdirs(&b, &ext, &mut budget) {
                            if let Some(m) = load(&b, &d.join("manifest.json"), MANIFEST_MAX) {
                                found = Some((d, m));
                            }
                        }
                        let Some((d, man)) = found else { continue };
                        let d = &d;
                        let mut perms: BTreeSet<String> = strs(&man["permissions"]).collect();
                        perms.extend(strs(&man["host_permissions"]));
                        for cs in man["content_scripts"].as_array().into_iter().flatten() {
                            perms.extend(strs(&cs["matches"]));
                        }
                        let name = man["name"].as_str().map(|n| msg(&b, d, n, man["default_locale"].as_str()))
                            .filter(|n| !n.is_empty()).unwrap_or_else(|| eid.clone());
                        let key = format!("{user}|{browser}|{pname}|{eid}");
                        out.insert(key.clone(), json!({"key": key, "user": user, "browser": browser, "profile": pname,
                            "id": eid, "name": name, "version": man["version"], "perms": perms,
                            "path": d.to_string_lossy()}));
                    }
                }
            }
        }
        for rel in FIREFOX {
            for prof_dir in subdirs(&b, &rel_dir(&b, rel), &mut budget) {
                let Some(data) = load(&b, &prof_dir.join("extensions.json"), FF_MAX) else { continue };
                let pname = fname(&prof_dir);
                for a in data["addons"].as_array().into_iter().flatten() {
                    if a["type"] != "extension" || a["location"] != "app-profile" {
                        continue;
                    }
                    let up = &a["userPermissions"];
                    let perms: BTreeSet<String> = strs(&up["permissions"]).chain(strs(&up["origins"])).collect();
                    let id = a["id"].as_str().unwrap_or("").to_string();
                    let key = format!("{user}|Firefox|{pname}|{id}");
                    let name = a["defaultLocale"]["name"].as_str().filter(|s| !s.is_empty()).unwrap_or(&id).to_string();
                    out.insert(key.clone(), json!({"key": key, "user": user, "browser": "Firefox", "profile": pname,
                        "id": id, "name": name, "version": a["version"], "perms": perms, "active": a["active"],
                        "path": a["path"]}));
                }
            }
        }
    }
    out
}

fn str_set(v: &Value) -> BTreeSet<String> {
    strs(v).collect()
}

/// Тревога, которую надо поднять.
pub struct A {
    pub sev: &'static str,
    pub exe: String,
    pub key: String,
    pub title: &'static str,
    pub detail: String,
    pub reasons: Vec<crate::explain::Flag>,
}

/// Сравнить найденное с известным (state["ext_known"]). Возвращает (тревоги, изменилось ли).
pub fn compare(known: &mut serde_json::Map<String, Value>, cur: &BTreeMap<String, Value>, first: bool, t: f64) -> (Vec<A>, bool) {
    let mut alerts = Vec::new();
    let mut changed = false;
    for (k, x) in cur {
        let browser = x["browser"].as_str().unwrap_or("");
        let name = x["name"].as_str().unwrap_or("");
        let ver = x["version"].as_str().unwrap_or("");
        match known.get_mut(k) {
            None => {
                known.insert(k.clone(), json!({"name": x["name"], "version": x["version"], "perms": x["perms"], "ts": t}));
                changed = true;
                if !first {
                    let r = risk(&strs(&x["perms"]).collect::<Vec<_>>());
                    alerts.push(A {
                        sev: "warning",
                        exe: format!("({browser})"),
                        key: format!("ext:{k}"),
                        title: tl("Установлено расширение браузера"),
                        detail: format!("{browser}: {name} {ver}"),
                        reasons: vec![
                            (if r.is_empty() { "info" } else { "serious" },
                                tr!("Права: {}.", if r.is_empty() { tl("без опасных прав").to_string() } else { r.join(", ") })),
                            ("info", tr!("ID {}, профиль {}, пользователь {}.", x["id"].as_str().unwrap_or(""), x["profile"].as_str().unwrap_or(""), x["user"].as_str().unwrap_or(""))),
                            ("info", tl("Если ставили не вы — удалите его в настройках браузера. Расширения ставят и \
                                вредоносные программы, и «бесплатные» VPN/загрузчики.").into()),
                        ],
                    });
                }
            }
            Some(old) => {
                let added: Vec<String> = str_set(&x["perms"]).difference(&str_set(&old["perms"])).cloned().collect();
                if !added.is_empty() {
                    let r = risk(&added);
                    let rtxt = if r.is_empty() { String::new() } else { format!(" ({})", r.join("; ")) };
                    let shown: Vec<&str> = added.iter().take(12).map(|s| s.as_str()).collect();
                    alerts.push(A {
                        sev: if r.is_empty() { "warning" } else { "critical" },
                        exe: format!("({browser})"),
                        key: format!("extperm:{k}|{ver}"),
                        title: tl("Расширение получило новые права"),
                        detail: format!("{browser}: {name} {} → {ver}", old["version"].as_str().unwrap_or("None")),
                        reasons: vec![
                            (if r.is_empty() { "serious" } else { "critical" },
                                tr!("После обновления расширение запросило: {}{}.", shown.join(", "), rtxt)),
                            ("serious", tl("Так выглядит перекупленное расширение: новый владелец выпускает «обновление» \
                                со сбором данных или рекламой.").into()),
                            ("info", tl("Браузер мог отключить его до подтверждения новых прав — проверьте.").into()),
                        ],
                    });
                    old["version"] = x["version"].clone();
                    old["perms"] = x["perms"].clone();
                    changed = true;
                } else if old["version"] != x["version"] {
                    old["version"] = x["version"].clone();
                    changed = true;
                }
            }
        }
    }
    (alerts, changed)
}

#[derive(Default)]
pub struct Ext {
    current: Mutex<BTreeMap<String, Value>>,
    error: Mutex<Option<String>>,
}

impl Ext {
    pub fn start(self: Arc<Self>, e: Arc<Engine>) -> SourceStatus {
        let me = self.clone();
        std::thread::Builder::new()
            .name("browserext".into())
            .spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(
                    std::env::var("NETMON_EXT_DELAY").ok().and_then(|s| s.parse().ok()).unwrap_or(30)));
                loop {
                    me.check(&e);
                    std::thread::sleep(std::time::Duration::from_secs(600));
                }
            })
            .ok();
        SourceStatus { name: "ext", ok: true, error: None }
    }

    pub fn check(&self, e: &Engine) {
        let homes: Vec<(String, PathBuf, u32)> = human_users().into_iter().map(|u| (u.name, u.home, u.uid)).collect();
        let cur = scan(&homes);
        let t = now();
        let alerts = {
            let mut st = e.st.lock().unwrap();
            let first = st.state.get("ext_init") != Some(&Value::Bool(true));
            st.state.insert("ext_init".into(), json!(true));
            let known = st.state.entry("ext_known".to_string()).or_insert_with(|| json!({}));
            if !known.is_object() {
                *known = json!({});
            }
            let (alerts, changed) = compare(known.as_object_mut().unwrap(), &cur, first, t);
            if changed || first {
                e.save_state(&st);
            }
            alerts
        };
        *self.current.lock().unwrap() = cur;
        *self.error.lock().unwrap() = None;
        for a in alerts {
            e.raise(a.sev, "ext", &a.exe, &a.key, a.title, &a.detail, a.reasons, vec![], None, None);
        }
    }

    pub fn status(&self, e: &Engine) -> Value {
        let known = super::state_get(e, "ext_known");
        let cur = self.current.lock().unwrap().clone();
        let mut rows: Vec<Value> = cur
            .iter()
            .map(|(k, x)| {
                let mut v = x.clone();
                v["risk"] = json!(risk(&strs(&x["perms"]).collect::<Vec<_>>()));
                v["since"] = known[k]["ts"].clone();
                v
            })
            .collect();
        rows.sort_by(|a, b| {
            (a["browser"].as_str().unwrap_or(""), a["name"].as_str().unwrap_or(""))
                .cmp(&(b["browser"].as_str().unwrap_or(""), b["name"].as_str().unwrap_or("")))
        });
        json!({"extensions": rows, "error": *self.error.lock().unwrap()})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risks() {
        assert_eq!(risk(&["tabs", "storage", "https://*.example.com/*"]), vec!["адреса всех вкладок"]);
        assert_eq!(risk(&["*://*.x.com/*"]), vec!["видит и меняет все сайты"]);
        assert!(risk::<&str>(&[]).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn scan_and_compare() {
        let home = std::env::temp_dir().join(format!("netmon-ext-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let ext = home.join(".config/google-chrome/Default/Extensions/abcdefgh/1.0_0");
        std::fs::create_dir_all(ext.join("_locales/en")).unwrap();
        std::fs::write(ext.join("manifest.json"), "\u{feff}{\"name\":\"__MSG_appName__\",\"version\":\"1.0\",\"default_locale\":\"en\",\
            \"permissions\":[\"storage\"],\"content_scripts\":[{\"matches\":[\"<all_urls>\"]}]}").unwrap();
        std::fs::write(ext.join("_locales/en/messages.json"), "{\"APPNAME\":{\"message\":\"Тест\"}}").unwrap();
        let ff = home.join(".mozilla/firefox/p1.default");
        std::fs::create_dir_all(&ff).unwrap();
        std::fs::write(ff.join("extensions.json"), r#"{"addons":[{"id":"a@b","type":"extension","location":"app-profile",
            "version":"2","active":true,"defaultLocale":{"name":"FF"},"userPermissions":{"permissions":["cookies"],"origins":[]}},
            {"id":"sys@moz","type":"extension","location":"app-system-defaults"}]}"#).unwrap();
        // ссылки на /dev/zero и чужой файл, FIFO: не читаются (раньше — OOM или зависание)
        let bad = home.join(".config/google-chrome/Default/Extensions/zzzz/1.0");
        std::fs::create_dir_all(&bad).unwrap();
        std::os::unix::fs::symlink("/dev/zero", bad.join("manifest.json")).unwrap();
        let ff2 = home.join(".mozilla/firefox/p2.default");
        std::fs::create_dir_all(&ff2).unwrap();
        let fifo = std::ffi::CString::new(ff2.join("extensions.json").as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        std::os::unix::fs::symlink("/dev/zero", home.join(".mozilla/firefox/p3")).unwrap();
        let cur = scan(&[("u".into(), home.clone(), u32::MAX)]);
        assert_eq!(cur.len(), 2);
        let c = &cur["u|Chrome|Default|abcdefgh"];
        assert_eq!(c["name"], "Тест");
        assert_eq!(c["perms"], json!(["<all_urls>", "storage"]));
        assert_eq!(cur["u|Firefox|p1.default|a@b"]["name"], "FF");

        let mut known = serde_json::Map::new();
        let (a, ch) = compare(&mut known, &cur, true, 1.0);
        assert!(a.is_empty() && ch);
        // новое право после обновления
        let mut cur2 = cur.clone();
        cur2.get_mut("u|Firefox|p1.default|a@b").unwrap()["perms"] = json!(["cookies", "nativeMessaging"]);
        cur2.get_mut("u|Firefox|p1.default|a@b").unwrap()["version"] = json!("3");
        let (a, _) = compare(&mut known, &cur2, false, 2.0);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].sev, "critical");
        assert!(a[0].detail.ends_with("FF 2 → 3"));
        // новое расширение
        let mut cur3 = cur2.clone();
        cur3.insert("u|Brave|Default|zzz".into(), json!({"browser": "Brave", "name": "Z", "version": "1", "perms": [],
            "id": "zzz", "profile": "Default", "user": "u"}));
        let (a, _) = compare(&mut known, &cur3, false, 3.0);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].title, "Установлено расширение браузера");
        let _ = std::fs::remove_dir_all(&home);
    }
}
