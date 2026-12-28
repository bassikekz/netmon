//! «Стандартное поведение» в базе компьютера-клиента: сервер размечает присланные тревоги и
//! запуски сам (как standard.backfill прежней службы).
use crate::l10n::tl;

use crate::standard::{alert_reason, exec_reason};
use crate::store::{p, Row, Store};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

const SYSTEM_ROOT_OK: &[&str] = &["systemd-executor", "install", "geoclue", "mandb", "unix_chkpwd",
    "polkit-agent-helper-1", "dbus-daemon-launch-helper", "fwupd"];
const SHADOW_READERS: &[&str] = &["dpkg-preconfigure", "debconf", "frontend", "passwd", "chage", "unix_chkpwd", "usermod",
    "useradd", "chpasswd", "pwck", "grpck", "gpasswd", "shadowconfig"];
const DOCKER_CLIENTS: &[&str] = &["docker", "docker-compose", "dockerd", "com.docker.cli", "docker-buildx", "containerd",
    "podman", "java", "testcontainers"];
/// тексты признаков запуска → их id (для тревог без строки запуска). Начала русских текстов
/// (в том числе от прежней службы) ищутся подстрокой; полные ключи из execcheck.rs — ещё и в
/// переводе на текущий язык (тексты тревог сохраняются на языке компьютера в момент события).
const FLAG_TEXTS: &[(&str, &str)] = &[("Программа запущена из памяти", "memfd"), ("Программа запущена из временной", "tmp"),
    ("Интерпретатор выполняет скрипт из временной", "tmp_script"), ("Запущен файл из «Загрузок»", "downloads"),
    ("Браузеры, офис, мессенджеры и просмотрщики", "chain"), ("Делает исполняемым файл во временной папке", "cmd:chmod_tmp")];
const FLAG_KEYS: &[(&str, &str)] = &[
    ("Программа запущена из памяти или удалённого файла — «бесфайловый» запуск, так прячутся вредоносы.", "memfd"),
    ("Программа запущена из временной папки — нормальные приложения туда себя не ставят.", "tmp"),
    ("Интерпретатор выполняет скрипт из временной папки.", "tmp_script"),
    ("Запущен файл из «Загрузок» / с рабочего стола — проверьте, что вы его знаете.", "downloads"),
    ("{} запустил {}. Браузеры, офис, мессенджеры и просмотрщики открывают чужие файлы — запуск \
        оболочки/интерпретатора из них — типичный признак эксплойта или вредного макроса.", "chain"),
    ("Делает исполняемым файл во временной папке.", "cmd:chmod_tmp")];

// Шаблоны строк тревоги «Подозрительный запуск программы» — те же ключи, что в execcheck.rs.
const T_CHAIN: &str = "Цепочка запуска: {} › {}";
const T_CMD: &str = "Командная строка: {}";
const T_FILE: &str = "Файл: {}{}; пользователь: {}; {}";
const T_SCRIPT: &str = " (скрипт {})";
const NO_PKG: &str = "не из пакета";
// Шаблоны тревог hostsec (kernel.rs, revshell.rs).
const T_ROOT: &str = "{} (pid {}, был uid {}) стал root";
const T_PRELOAD: &str = "{} (pid {}) загружает {}";

/// Регулярка по шаблону перевода: `{}` по порядку или `{N}` — группа с шаблоном `pats[N]`.
fn tpl_regex(tpl: &str, pats: &[&str]) -> Option<Regex> {
    let mut re = String::from("(?s)^");
    let (mut lit, mut next) = (String::new(), 0usize);
    let mut it = tpl.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '{' if it.peek() == Some(&'{') => {
                it.next();
                lit.push('{');
            }
            '}' if it.peek() == Some(&'}') => {
                it.next();
                lit.push('}');
            }
            '{' => {
                let mut num = String::new();
                while let Some(&d) = it.peek() {
                    it.next();
                    if d == '}' {
                        break;
                    }
                    num.push(d);
                }
                let i = if num.is_empty() { next += 1; next - 1 } else { num.parse().ok()? };
                re += &regex::escape(&lit);
                lit.clear();
                re += &format!("(?P<a{i}>{})", pats.get(i)?);
            }
            c => lit.push(c),
        }
    }
    re += &regex::escape(&lit);
    re.push('$');
    Regex::new(&re).ok()
}

/// Разобрать текст по шаблону: русский ключ или его перевод на текущий язык.
/// Значения — по номерам подстановок в исходном (русском) шаблоне.
fn tpl_match(tpl: &str, pats: &[&str], text: &str) -> Option<Vec<String>> {
    static C: OnceLock<Mutex<HashMap<String, Option<Regex>>>> = OnceLock::new();
    let cache = C.get_or_init(Default::default);
    for t in [tpl, tl(tpl)] {
        let rx = {
            let mut c = cache.lock().unwrap_or_else(|p| p.into_inner());
            c.entry(t.to_string()).or_insert_with(|| tpl_regex(t, pats)).clone()
        };
        if let Some(m) = rx.and_then(|r| r.captures(text)) {
            return Some((0..pats.len()).map(|i| m.name(&format!("a{i}")).map_or("", |x| x.as_str()).to_string()).collect());
        }
    }
    None
}

fn is_no_pkg(pk: &str) -> bool {
    pk.starts_with(NO_PKG) || pk.starts_with(tl(NO_PKG))
}

struct Rx {
    selftest: Regex,
    preload: Regex,
    root_uid: Regex,
    file_path: Regex,
}

fn rx() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| Rx {
        selftest: Regex::new(r"netmon-asktest|/dev/(tcp|udp)/192\.0\.2\.\d+/").unwrap(),
        preload: Regex::new(r"загружает (.+?)(?: \(файла нет\))?$").unwrap(),
        root_uid: Regex::new(r"был uid (\d+)\)").unwrap(),
        file_path: Regex::new(r"→ (\S+)$").unwrap(),
    })
}

fn base(p: &str) -> &str {
    crate::sys::basename(p.split_whitespace().next().unwrap_or(""))
}

fn arr(v: &Value) -> Vec<Value> {
    match v {
        Value::String(s) => serde_json::from_str::<Value>(if s.is_empty() { "[]" } else { s })
            .ok().and_then(|x| x.as_array().cloned()).unwrap_or_default(),
        Value::Array(a) => a.clone(),
        _ => Vec::new(),
    }
}

fn s<'a>(r: &'a Row, k: &str) -> &'a str {
    r.get(k).and_then(|v| v.as_str()).unwrap_or("")
}

/// Строка execs → причина «стандартного» (пусто — не стандартное).
pub fn exec_row_reason(x: &Row) -> String {
    let flags = arr(x.get("flags").unwrap_or(&Value::Null));
    let chain = arr(x.get("chain").unwrap_or(&Value::Null));
    exec_reason(s(x, "path"), s(x, "real"), s(x, "cmdline"), s(x, "package"), &chain, &flags)
}

/// Восстановить запуск по тексту тревоги «Подозрительный запуск программы».
fn exec_from_alert(reasons: &[Value]) -> Row {
    let mut row: Row = json!({"flags": [], "chain": [], "path": "", "real": "", "cmdline": "", "package": ""})
        .as_object().cloned().unwrap_or_default();
    let mut flags = Vec::new();
    for r in reasons {
        let t = r["text"].as_str().unwrap_or("");
        if r["level"] == "info" {
            if let Some(m) = tpl_match(T_CHAIN, &[".*", ".*?"], t) {
                // имена цепочки (без самого запущенного файла)
                let chain: Vec<Value> = m[0].split(" › ").map(|n| json!({"name": n})).collect();
                row.insert("chain".into(), json!(chain));
            } else if let Some(m) = tpl_match(T_CMD, &[".*"], t) {
                row.insert("cmdline".into(), json!(m[0]));
            } else if let Some(m) = tpl_match(T_FILE, &[r"\S+", ".*?", "[^;]*", ".*"], t) {
                let real = m[0].as_str();
                let script = tpl_match(T_SCRIPT, &[r"\S+"], &m[1]).map(|x| x[0].clone());
                row.insert("real".into(), json!(real));
                row.insert("path".into(), json!(script.as_deref().unwrap_or(real)));
                let pk = m[3].as_str();
                row.insert("package".into(), json!(if is_no_pkg(pk) { "" } else { pk }));
            }
            continue;
        }
        // не узнали текст признака — «other»: такой запуск не считается стандартным
        let id = FLAG_TEXTS.iter().find(|(pre, _)| t.contains(pre)).map(|x| x.1)
            .or_else(|| FLAG_KEYS.iter().find(|(k, _)| tpl_match(k, &[".*", ".*"], t).is_some()).map(|x| x.1))
            .unwrap_or("other");
        flags.push(json!({"id": id, "level": "critical", "allowed": false}));
    }
    row.insert("flags".into(), json!(flags));
    row
}

/// Строка alerts → причина «стандартного».
pub fn alert_row_reason(store: &Store, a: &Row) -> String {
    let kind = s(a, "kind");
    let reasons = arr(a.get("reasons").unwrap_or(&Value::Null));
    let detail = s(a, "detail");
    let exe = s(a, "exe");
    let texts: Vec<&str> = reasons.iter().filter_map(|r| r["text"].as_str()).collect();
    let blob = [detail, exe].into_iter().chain(texts.iter().copied()).collect::<Vec<_>>().join("\n");
    if rx().selftest.is_match(&blob) {
        return tl("проверка самого netmon (selftest)").into();
    }
    match kind {
        "exec" => {
            let rows = match a.get("id") {
                Some(id) if !id.is_null() => store.q("SELECT * FROM execs WHERE alert_id=? LIMIT 1", &[id.clone()]),
                _ => Vec::new(),
            };
            exec_row_reason(&rows.into_iter().next().unwrap_or_else(|| exec_from_alert(&reasons)))
        }
        "preload" => {
            // detail: «… загружает lib1, lib2» — русский (в том числе прежней службы) или перевод
            let libs = rx().preload.captures(detail).and_then(|m| m.get(1)).map(|m| m.as_str().to_string())
                .or_else(|| tpl_match(T_PRELOAD, &[".*?", ".*?", ".*"], detail).map(|m| m[2].clone()))
                .unwrap_or_default();
            let snap_l10n = |lib: &str| lib.starts_with("/snap/")
                && (lib.contains("$LIB") || lib.contains("${LIB}") || lib.contains("/gnome-platform/"));
            if !libs.is_empty() && libs.split(", ").all(snap_l10n) {
                return tl("snap-приложение подключает свою библиотеку перевода (gnome-platform)").into();
            }
            String::new()
        }
        // ключ тревоги «Получение root в обход sudo» — root:<exe>, не зависит от языка
        "kernel" if s(a, "key").starts_with("root:") || s(a, "title").starts_with("Получение root") => {
            let from_events = match a.get("id") {
                Some(id) if !id.is_null() => store
                    .q("SELECT uid FROM kernel_events WHERE alert_id=? AND type='root' LIMIT 1", &[id.clone()])
                    .into_iter().next().and_then(|r| r.get("uid").and_then(|v| v.as_i64())),
                _ => None,
            };
            let uid: i64 = from_events
                .or_else(|| rx().root_uid.captures(detail).and_then(|m| m[1].parse().ok()))
                .or_else(|| tpl_match(T_ROOT, &[".*?", r"\d+", r"\d+"], detail).and_then(|m| m[2].parse().ok()))
                .unwrap_or(-1);
            let pkg = crate::sys::package_of(exe).unwrap_or_default();
            if 0 < uid && uid < 1000 && SYSTEM_ROOT_OK.contains(&base(exe)) && pkg.starts_with("deb:")
                && crate::sys::package_verified(exe) {
                return tl("системная служба из пакета (файл не изменён) меняет учётную запись").into();
            }
            String::new()
        }
        "file" => {
            let path = rx().file_path.captures(detail).and_then(|m| m.get(1)).map(|m| m.as_str()).unwrap_or("");
            let prog = base(exe);
            if exe.contains("netmon.py") || blob.split('\n').next().unwrap_or("").contains("netmon.py") {
                return tl("сам netmon (проверка системы)").into();
            }
            if path.ends_with("/.docker/config.json") && (DOCKER_CLIENTS.contains(&prog) || prog.starts_with("docker-credential-")) {
                return tl("клиент Docker читает свой конфиг").into();
            }
            if (path == "/etc/shadow" || path == "/etc/gshadow") && SHADOW_READERS.contains(&prog) {
                return tl("системная утилита учётных записей (обновление пакетов)").into();
            }
            String::new()
        }
        _ => alert_reason(kind, detail, &reasons),
    }
}

/// Разметить ещё не разобранные строки. Возвращает их число.
pub fn backfill(store: &Store, limit: i64) -> usize {
    let mut n = 0;
    for a in store.q("SELECT * FROM alerts WHERE std IS NULL ORDER BY id DESC LIMIT ?", &[p(limit)]) {
        let r = alert_row_reason(store, &a);
        store.x("UPDATE alerts SET std=? WHERE id=?", &[p(r), a["id"].clone()]);
        n += 1;
    }
    for x in store.q("SELECT * FROM execs WHERE std IS NULL AND flags NOT IN ('[]', '') ORDER BY id DESC LIMIT ?", &[p(limit)]) {
        let r = exec_row_reason(&x);
        store.x("UPDATE execs SET std=? WHERE id=?", &[p(r), x["id"].clone()]);
        n += 1;
    }
    // запуски без признаков — заведомо не «стандартные срабатывания»
    store.x("UPDATE execs SET std='' WHERE std IS NULL AND flags IN ('[]', '')", &[]);
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_alert_from_text() {
        let reasons = vec![
            json!({"level": "critical", "text": "Программа запущена из временной папки /tmp"}),
            json!({"level": "info", "text": "Цепочка запуска: claude › bash › run"}),
            json!({"level": "info", "text": "Командная строка: /tmp/claude-1000/x/run"}),
            json!({"level": "info", "text": "Файл: /tmp/claude-1000/x/run; пользователь: u; не из пакета"}),
        ];
        let r = exec_from_alert(&reasons);
        assert_eq!(r["flags"][0]["id"], "tmp");
        assert_eq!(r["chain"].as_array().unwrap().len(), 2);
        assert_eq!(r["package"], "");
        assert!(!exec_row_reason(&r).is_empty());
    }

    #[test]
    fn exec_alert_script_and_package() {
        let reasons = vec![
            json!({"level": "critical", "text": "x запустил y. Браузеры, офис, мессенджеры и просмотрщики открывают чужие файлы — \
                запуск оболочки/интерпретатора из них — типичный признак эксплойта или вредного макроса."}),
            json!({"level": "critical", "text": "Неизвестный новый признак"}),
            json!({"level": "info", "text": "Цепочка запуска: a › b › c › d"}),
            json!({"level": "info", "text": "Файл: /usr/bin/python3 (скрипт /tmp/x.py); пользователь: u; deb:python3"}),
        ];
        let r = exec_from_alert(&reasons);
        assert_eq!(r["flags"][0]["id"], "chain");
        assert_eq!(r["flags"][1]["id"], "other");
        assert_eq!(r["chain"].as_array().unwrap().len(), 3);
        assert_eq!(r["real"], "/usr/bin/python3");
        assert_eq!(r["path"], "/tmp/x.py");
        assert_eq!(r["package"], "deb:python3");
        // неизвестный признак — запуск не «стандартный»
        assert!(exec_row_reason(&r).is_empty());
    }

    #[test]
    fn template_regex() {
        let m = tpl_match("{} (pid {}, был uid {}) стал root", &[".*?", r"\d+", r"\d+"], "su (pid 12, был uid 1000) стал root");
        assert_eq!(m.unwrap()[2], "1000");
        // перевод может переставить подстановки
        let r = tpl_regex("root from uid {2} (pid {1}): {0}", &[".*?", r"\d+", r"\d+"]).unwrap();
        let c = r.captures("root from uid 7 (pid 3): x").unwrap();
        assert_eq!((&c["a0"], &c["a1"], &c["a2"]), ("x", "3", "7"));
        assert!(tpl_match("Командная строка: {}", &[".*"], "Command line: ls").is_none());
    }
}
