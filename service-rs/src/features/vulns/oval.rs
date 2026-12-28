//! База уязвимостей Ubuntu (OVAL от Canonical, файл com.ubuntu.<версия>.usn.oval.xml).
//!
//! Каждое уведомление USN — условие над установленными пакетами («пакет X версии меньше Y») и над
//! работающим ядром («ядро такой сборки, версия меньше Z»). Файл большой (десятки МБ XML), поэтому
//! он разбирается потоком один раз после скачивания и сохраняется в сжатом виде (`Db`), а сверка
//! с компьютером идёт по `Db`.
//!
//! Неизвестные проверки (livepatch, содержимое файлов) считаются невыполненными: лучше пропустить
//! редкий случай, чем показать уязвимость, которой нет.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::io::BufRead;

/// Пределы разбора: файл приходит из сети.
const MAX_DEFS: usize = 50_000;
const MAX_NAMES: usize = 1_000;
const MAX_TEXT: usize = 64 * 1024;
const MAX_DEPTH: usize = 32;
/// Предел числа проверок, состояний, объектов и переменных.
const MAX_ITEMS: usize = 500_000;
pub const FORMAT: u32 = 2;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum Crit {
    And(Vec<Crit>),
    Or(Vec<Crit>),
    /// Любой из пакетов установлен версии меньше `lt`. `src` — исходный пакет из базы: тот же
    /// двоичный пакет собирают разные исходные (gcc-13 и gcc-13-cross), сравнивать версии
    /// можно только у установленного из того же исходного.
    Pkg { names: Vec<String>, lt: String, #[serde(default)] src: String },
    /// Работает ядро, чья сборка (uname -r) подходит под шаблон.
    KPat(String),
    /// Версия работающего ядра (0:6.8.0-35) меньше `lt`.
    KLt(String),
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Cve {
    pub id: String,
    pub prio: String,
    pub cvss: Option<f32>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Def {
    pub usn: String,
    pub title: String,
    /// Critical | High | Medium | Low | Negligible | None
    pub sev: String,
    pub issued: String,
    pub cves: Vec<Cve>,
    pub crit: Crit,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Db {
    /// Версия формата: сохранённая база другого формата разбирается заново.
    #[serde(default)]
    pub v: u32,
    /// Время выпуска файла (generator/timestamp).
    pub generated: String,
    pub defs: Vec<Def>,
}

// ------------------------------------------------------------ версии Debian

fn order(c: Option<char>) -> i32 {
    match c {
        None => 0,
        Some('~') => -1,
        Some(c) if c.is_ascii_alphabetic() => c as i32,
        Some(c) => c as i32 + 256,
    }
}

/// Сравнение частей версии по правилам dpkg (verrevcmp).
fn verrevcmp(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        let mut first_diff = 0;
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let ac = order(a.get(i).filter(|c| !c.is_ascii_digit()).map(|c| *c as char));
            let bc = order(b.get(j).filter(|c| !c.is_ascii_digit()).map(|c| *c as char));
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }
        while i < a.len() && a[i] == b'0' {
            i += 1;
        }
        while j < b.len() && b[j] == b'0' {
            j += 1;
        }
        while i < a.len() && a[i].is_ascii_digit() && j < b.len() && b[j].is_ascii_digit() {
            if first_diff == 0 {
                first_diff = a[i] as i32 - b[j] as i32;
            }
            i += 1;
            j += 1;
        }
        if i < a.len() && a[i].is_ascii_digit() {
            return Ordering::Greater;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            return Ordering::Less;
        }
        if first_diff != 0 {
            return first_diff.cmp(&0);
        }
    }
    Ordering::Equal
}

fn split_ver(v: &str) -> (u64, &str, &str) {
    let (epoch, rest) = match v.split_once(':') {
        Some((e, r)) if e.chars().all(|c| c.is_ascii_digit()) && !e.is_empty() => (e.parse().unwrap_or(0), r),
        _ => (0, v),
    };
    match rest.rsplit_once('-') {
        Some((up, rev)) => (epoch, up, rev),
        None => (epoch, rest, ""),
    }
}

/// Сравнение версий пакетов Debian (эпоха:версия-ревизия, ~ меньше всего).
pub fn deb_cmp(a: &str, b: &str) -> Ordering {
    let (ea, ua, ra) = split_ver(a.trim());
    let (eb, ub, rb) = split_ver(b.trim());
    ea.cmp(&eb).then_with(|| verrevcmp(ua, ub)).then_with(|| verrevcmp(ra, rb))
}

/// Версия ядра для сравнения: 6.8.0-35-generic → 0:6.8.0-35.
pub fn kernel_evr(release: &str) -> Option<String> {
    static RE: std::sync::OnceLock<Option<regex::Regex>> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r"^([\d.]+-\d+)[-\w+.~]*$").ok()).as_ref()?;
    re.captures(release.trim()).map(|c| format!("0:{}", &c[1]))
}

/// Шаблон сборки ядра подходит? (скомпилированные шаблоны кэшируются: их тысячи, проверка — каждый час)
fn kpat_match(p: &str, uname: &str) -> bool {
    use std::cell::RefCell;
    thread_local! {
        static C: RefCell<HashMap<String, Option<regex::Regex>>> = RefCell::new(HashMap::new());
    }
    C.with(|c| {
        let mut c = c.borrow_mut();
        if c.len() > 20_000 {
            c.clear();
        }
        c.entry(p.to_string()).or_insert_with(|| regex::Regex::new(p).ok()).as_ref().is_some_and(|re| re.is_match(uname))
    })
}

// ------------------------------------------------------------ сверка

/// Что установлено и какое ядро работает.
pub struct Host<'a> {
    /// двоичный пакет → (версия, исходный пакет)
    pub pkgs: &'a HashMap<String, (String, String)>,
    pub uname: &'a str,
}

/// Совпадение: какие пакеты уязвимы (имя, установлено, исправлено) и ядро ли это.
#[derive(Default, Debug, Clone)]
pub struct Hit {
    pub pkgs: Vec<(String, String, String)>,
    pub kernel: Option<String>,
}

fn eval(c: &Crit, h: &Host, hit: &mut Hit) -> bool {
    match c {
        Crit::And(v) => {
            if v.is_empty() {
                return false;
            }
            let mut tmp = Hit::default();
            let ok = v.iter().all(|x| eval(x, h, &mut tmp));
            if ok {
                hit.pkgs.extend(tmp.pkgs);
                hit.kernel = hit.kernel.take().or(tmp.kernel);
            }
            ok
        }
        Crit::Or(v) => {
            let mut any = false;
            for x in v {
                any |= eval(x, h, hit);
            }
            any
        }
        Crit::Pkg { names, lt, src } => {
            let mut any = false;
            for n in names {
                if let Some((ver, isrc)) = h.pkgs.get(n) {
                    if (src.is_empty() || isrc == src) && deb_cmp(ver, lt) == Ordering::Less {
                        hit.pkgs.push((n.clone(), ver.clone(), lt.clone()));
                        any = true;
                    }
                }
            }
            any
        }
        Crit::KPat(p) => kpat_match(p, h.uname),
        Crit::KLt(lt) => {
            let ok = kernel_evr(h.uname).is_some_and(|k| deb_cmp(&k, lt) == Ordering::Less);
            if ok {
                hit.kernel = Some(format!("{} → {}", h.uname, lt.trim_start_matches("0:")));
            }
            ok
        }
        Crit::Unknown => false,
    }
}

/// Уведомление относится к этому компьютеру?
pub fn check(d: &Def, h: &Host) -> Option<Hit> {
    let mut hit = Hit::default();
    if !eval(&d.crit, h, &mut hit) {
        return None;
    }
    hit.pkgs.sort();
    hit.pkgs.dedup();
    Some(hit)
}

// ------------------------------------------------------------ разбор XML

#[derive(Default)]
struct RawDef {
    usn: String,
    title: String,
    sev: String,
    issued: String,
    cves: Vec<Cve>,
    crit: Option<RawCrit>,
}

enum RawCrit {
    Node { and: bool, kids: Vec<RawCrit> },
    Test(String),
}

enum RawTest {
    Dpkg { obj: String, ste: String },
    Uname { ste: String },
    Var { ste: String },
    Other,
}

#[derive(Default)]
struct Raw {
    generated: String,
    defs: Vec<RawDef>,
    tests: HashMap<String, RawTest>,
    /// dpkginfo_object → имя переменной со списком пакетов (или сами имена)
    objs: HashMap<String, Result<String, Vec<String>>>,
    /// dpkginfo_object → исходный пакет (из комментария «The 'gcc-13' package binaries»)
    obj_src: HashMap<String, String>,
    /// state → (операция, значение)
    states: HashMap<String, (String, String)>,
    vars: HashMap<String, Vec<String>>,
}

fn local(name: &[u8]) -> &[u8] {
    match name.iter().rposition(|c| *c == b':') {
        Some(i) => &name[i + 1..],
        None => name,
    }
}

fn attr(e: &quick_xml::events::BytesStart, key: &str) -> Option<String> {
    e.attributes().flatten().find(|a| a.key.as_ref() == key.as_bytes())
        .and_then(|a| a.normalized_value(quick_xml::XmlVersion::Implicit1_0).ok().map(|v| v.chars().take(4096).collect()))
}

fn entity(name: &str) -> Option<char> {
    Some(match name {
        "lt" => '<',
        "gt" => '>',
        "amp" => '&',
        "quot" => '"',
        "apos" => '\'',
        _ => return None,
    })
}

/// Разобрать OVAL потоком.
pub fn parse<R: BufRead>(r: R) -> Result<Db, String> {
    use quick_xml::events::Event;
    let mut rd = quick_xml::Reader::from_reader(r);
    let mut buf = Vec::new();
    let mut raw = Raw::default();
    // стек имён элементов
    let mut path: Vec<Vec<u8>> = Vec::new();
    let mut text = String::new();
    let mut def: Option<RawDef> = None;
    let mut crit_stack: Vec<RawCrit> = Vec::new();
    let mut cve: Option<Cve> = None;
    let mut cur_test: Option<(String, Vec<u8>, Option<String>, Option<String>)> = None;
    let mut cur_obj: Option<String> = None;
    let mut cur_state: Option<(String, String)> = None; // id, операция
    let mut cur_var: Option<(String, Vec<String>)> = None;
    let mut in_name_var = false;
    // уровни <criteria> глубже MAX_DEPTH: в стек не кладутся, и их закрытие ничего не снимает
    let mut skipped = 0usize;
    // документ закрыт полностью (обрезанный файл — ошибка, а не неполная база)
    let mut seen_root = false;
    let mut closed_root = false;
    loop {
        let ev = rd.read_event_into(&mut buf).map_err(|e| format!("XML: {e}"))?;
        let (start, empty) = match &ev {
            Event::Start(_) => (true, false),
            Event::Empty(_) => (true, true),
            _ => (false, false),
        };
        match ev {
            Event::Start(ref e) | Event::Empty(ref e) if start => {
                let qn = e.name();
                let ln = local(qn.as_ref()).to_vec();
                text.clear();
                if path.is_empty() {
                    seen_root = true;
                }
                if raw.tests.len() + raw.states.len() + raw.objs.len() + raw.vars.len() > MAX_ITEMS {
                    return Err("OVAL: слишком много записей".into());
                }
                match ln.as_slice() {
                    b"timestamp" if raw.generated.is_empty() => {}
                    b"definition" => {
                        if attr(e, "class").as_deref() == Some("patch") && raw.defs.len() < MAX_DEFS {
                            def = Some(RawDef::default());
                            crit_stack.clear();
                        }
                    }
                    b"reference" if def.is_some() => {
                        if attr(e, "source").as_deref() == Some("USN") {
                            if let Some(d) = def.as_mut() {
                                d.usn = attr(e, "ref_id").unwrap_or_default();
                            }
                        }
                    }
                    b"issued" if def.is_some() => {
                        if let Some(d) = def.as_mut() {
                            d.issued = attr(e, "date").unwrap_or_default().chars().take(10).collect();
                        }
                    }
                    b"cve" if def.is_some() => {
                        cve = Some(Cve {
                            id: String::new(),
                            prio: attr(e, "priority").unwrap_or_default(),
                            cvss: attr(e, "cvss_score").and_then(|v| v.parse().ok()),
                        });
                    }
                    b"criteria" if def.is_some() && !empty => {
                        if crit_stack.len() < MAX_DEPTH && skipped == 0 {
                            let and = attr(e, "operator").is_none_or(|o| o != "OR");
                            crit_stack.push(RawCrit::Node { and, kids: Vec::new() });
                        } else {
                            skipped += 1;
                        }
                    }
                    b"criterion" if def.is_some() => {
                        if let (Some(RawCrit::Node { kids, .. }), Some(t)) = (crit_stack.last_mut(), attr(e, "test_ref")) {
                            kids.push(RawCrit::Test(t));
                        }
                    }
                    n if n.ends_with(b"_test") => {
                        if let Some(id) = attr(e, "id") {
                            cur_test = Some((id, n.to_vec(), None, None));
                        }
                    }
                    b"object" if cur_test.is_some() => {
                        if let Some(t) = cur_test.as_mut() {
                            t.2 = attr(e, "object_ref");
                        }
                    }
                    b"state" if cur_test.is_some() => {
                        if let Some(t) = cur_test.as_mut() {
                            t.3 = attr(e, "state_ref");
                        }
                    }
                    b"dpkginfo_object" => {
                        cur_obj = attr(e, "id");
                        if let (Some(id), Some(c)) = (cur_obj.clone(), attr(e, "comment")) {
                            if let Some(src) = c.strip_prefix("The '").and_then(|r| r.split_once("' package binaries")).map(|x| x.0) {
                                if !src.is_empty() && !src.contains(' ') {
                                    raw.obj_src.insert(id, src.to_string());
                                }
                            }
                        }
                    }
                    b"name" if cur_obj.is_some() => {
                        if let (Some(id), Some(v)) = (cur_obj.clone(), attr(e, "var_ref")) {
                            raw.objs.insert(id, Ok(v));
                            in_name_var = true;
                        } else {
                            in_name_var = false;
                        }
                    }
                    n if n.ends_with(b"_state") => {
                        if let Some(id) = attr(e, "id") {
                            cur_state = Some((id, String::new()));
                        }
                    }
                    b"evr" | b"os_release" | b"value" if cur_state.is_some() => {
                        if let Some(s) = cur_state.as_mut() {
                            s.1 = attr(e, "operation").unwrap_or_else(|| "equals".into());
                        }
                    }
                    b"constant_variable" => {
                        if let Some(id) = attr(e, "id") {
                            cur_var = Some((id, Vec::new()));
                        }
                    }
                    _ => {}
                }
                if !empty {
                    path.push(ln);
                } else if ln != b"criteria" {
                    // пустой элемент закрывается сразу (пустой <criteria/> в стек не попал)
                    close(&mut raw, &ln, "", &mut def, &mut crit_stack, &mut cve, &mut cur_test, &mut cur_obj, &mut cur_state, &mut cur_var, &mut in_name_var);
                }
            }
            Event::Text(t) => {
                if text.len() < MAX_TEXT {
                    text.push_str(&t.decode().map_err(|e| format!("XML: {e}"))?);
                }
            }
            Event::CData(t) => {
                if text.len() < MAX_TEXT {
                    text.push_str(&String::from_utf8_lossy(&t));
                }
            }
            Event::GeneralRef(r) => {
                if let Ok(Some(c)) = r.resolve_char_ref() {
                    text.push(c);
                } else if let Some(c) = entity(&String::from_utf8_lossy(&r)) {
                    text.push(c);
                }
            }
            Event::End(_) => {
                let ln = path.pop().unwrap_or_default();
                if path.is_empty() && seen_root {
                    closed_root = true;
                }
                let t = std::mem::take(&mut text);
                if ln == b"criteria" && skipped > 0 {
                    skipped -= 1;
                    buf.clear();
                    continue;
                }
                if ln == b"timestamp" && raw.generated.is_empty() {
                    raw.generated = t.trim().chars().take(40).collect();
                }
                close(&mut raw, &ln, t.trim(), &mut def, &mut crit_stack, &mut cve, &mut cur_test, &mut cur_obj, &mut cur_state, &mut cur_var, &mut in_name_var);
            }
            Event::Eof => {
                if !closed_root {
                    return Err("OVAL: файл оборван".into());
                }
                break;
            }
            _ => {}
        }
        buf.clear();
    }
    Ok(resolve(raw))
}

#[allow(clippy::too_many_arguments)]
fn close(raw: &mut Raw, ln: &[u8], t: &str, def: &mut Option<RawDef>, crit_stack: &mut Vec<RawCrit>, cve: &mut Option<Cve>,
    cur_test: &mut Option<(String, Vec<u8>, Option<String>, Option<String>)>, cur_obj: &mut Option<String>,
    cur_state: &mut Option<(String, String)>, cur_var: &mut Option<(String, Vec<String>)>, in_name_var: &mut bool) {
    match ln {
        b"title" => {
            if let Some(d) = def.as_mut() {
                if d.title.is_empty() {
                    d.title = t.chars().take(300).collect();
                }
            }
        }
        b"severity" => {
            if let Some(d) = def.as_mut() {
                d.sev = t.chars().take(20).collect();
            }
        }
        b"cve" => {
            if let (Some(mut c), Some(d)) = (cve.take(), def.as_mut()) {
                c.id = t.chars().take(40).collect();
                if d.cves.len() < 500 {
                    d.cves.push(c);
                }
            }
        }
        b"criteria" => {
            if def.is_some() {
                if let Some(node) = crit_stack.pop() {
                    match crit_stack.last_mut() {
                        Some(RawCrit::Node { kids, .. }) => kids.push(node),
                        _ => {
                            if let Some(d) = def.as_mut() {
                                d.crit = Some(node);
                            }
                        }
                    }
                }
            }
        }
        b"definition" => {
            if let Some(d) = def.take() {
                if !d.usn.is_empty() && d.crit.is_some() {
                    raw.defs.push(d);
                }
            }
        }
        n if n.ends_with(b"_test") => {
            if let Some((id, kind, obj, ste)) = cur_test.take() {
                let t = match (kind.as_slice(), obj, ste) {
                    (b"dpkginfo_test", Some(obj), Some(ste)) => RawTest::Dpkg { obj, ste },
                    (b"uname_test", _, Some(ste)) => RawTest::Uname { ste },
                    (b"variable_test", _, Some(ste)) => RawTest::Var { ste },
                    _ => RawTest::Other,
                };
                raw.tests.insert(id, t);
            }
        }
        b"name" => {
            if let Some(id) = cur_obj.clone() {
                if !*in_name_var && !t.is_empty() {
                    raw.objs.insert(id, Err(vec![t.to_string()]));
                }
            }
            *in_name_var = false;
        }
        b"dpkginfo_object" => *cur_obj = None,
        b"evr" | b"os_release" | b"value" => {
            if let Some((id, op)) = cur_state.as_ref() {
                raw.states.insert(id.clone(), (op.clone(), t.chars().take(400).collect()));
            }
            if let Some((_, vals)) = cur_var.as_mut() {
                if ln == b"value" && vals.len() < MAX_NAMES && !t.is_empty() {
                    vals.push(t.chars().take(200).collect());
                }
            }
        }
        n if n.ends_with(b"_state") => *cur_state = None,
        b"constant_variable" => {
            if let Some((id, vals)) = cur_var.take() {
                raw.vars.insert(id, vals);
            }
        }
        _ => {}
    }
}

fn resolve_crit(c: RawCrit, raw: &Raw) -> Crit {
    match c {
        RawCrit::Node { and, kids } => {
            let k: Vec<Crit> = kids.into_iter().map(|x| resolve_crit(x, raw)).collect();
            if k.len() == 1 {
                return k.into_iter().next().unwrap();
            }
            if and { Crit::And(k) } else { Crit::Or(k) }
        }
        RawCrit::Test(id) => {
            let Some(t) = raw.tests.get(&id) else { return Crit::Unknown };
            match t {
                RawTest::Dpkg { obj, ste } => {
                    let names = match raw.objs.get(obj) {
                        Some(Ok(var)) => raw.vars.get(var).cloned().unwrap_or_default(),
                        Some(Err(names)) => names.clone(),
                        None => vec![],
                    };
                    match raw.states.get(ste) {
                        Some((op, v)) if op == "less than" && !names.is_empty() && !v.is_empty() => {
                            Crit::Pkg { names, lt: v.clone(), src: raw.obj_src.get(obj).cloned().unwrap_or_default() }
                        }
                        _ => Crit::Unknown,
                    }
                }
                RawTest::Uname { ste } => match raw.states.get(ste) {
                    Some((op, v)) if op == "pattern match" && regex::Regex::new(v).is_ok() => Crit::KPat(v.clone()),
                    _ => Crit::Unknown,
                },
                RawTest::Var { ste } => match raw.states.get(ste) {
                    Some((op, v)) if op == "less than" => Crit::KLt(v.clone()),
                    _ => Crit::Unknown,
                },
                RawTest::Other => Crit::Unknown,
            }
        }
    }
}

fn resolve(mut raw: Raw) -> Db {
    let defs = std::mem::take(&mut raw.defs);
    let mut out = Vec::with_capacity(defs.len());
    for d in defs {
        let Some(c) = d.crit else { continue };
        let crit = resolve_crit(c, &raw);
        if crit == Crit::Unknown {
            continue;
        }
        out.push(Def { usn: d.usn, title: d.title, sev: d.sev, issued: d.issued, cves: d.cves, crit });
    }
    Db { v: FORMAT, generated: raw.generated, defs: out }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        use Ordering::*;
        for (a, b, o) in [
            ("1.0", "1.0", Equal),
            ("1.0~rc1", "1.0", Less),
            ("1.0-1ubuntu0.1", "1.0-1", Greater),
            ("2:1.0", "1:9.9", Greater),
            ("3.0.13-0ubuntu3.1", "3.0.13-0ubuntu3.4", Less),
            ("1.7.17-1ubuntu0.1~esm2", "1.7.17-1ubuntu0.1", Less),
            ("6.8.0-35", "6.8.0-100", Less),
            ("1.2a", "1.2", Greater),
            ("1.2+dfsg", "1.2", Greater),
            ("0:7.0.0-44", "0:6.8.0-35", Greater),
        ] {
            assert_eq!(deb_cmp(a, b), o, "{a} vs {b}");
        }
        assert_eq!(kernel_evr("6.8.0-35-generic").as_deref(), Some("0:6.8.0-35"));
        assert_eq!(kernel_evr("7.0.0-44-generic").as_deref(), Some("0:7.0.0-44"));
    }

    const SAMPLE: &str = r#"<oval_definitions xmlns="x" xmlns:oval="o" xmlns:linux-def="l" xmlns:unix-def="u" xmlns:ind-def="i">
  <generator><oval:timestamp>2026-12-25T07:43:45</oval:timestamp></generator>
  <definitions>
    <definition id="d100" class="inventory"><metadata><title>inv</title></metadata><criteria><criterion test_ref="t100"/></criteria></definition>
    <definition id="d1" class="patch"><metadata><title>USN-1-1 -- OpenSSL &amp; friends</title>
      <reference source="USN" ref_id="USN-1-1" ref_url="u"/><reference source="CVE" ref_id="CVE-2024-1"/>
      <advisory><severity>High</severity><issued date="2024-05-23T09:27:17Z"/>
      <cve href="h" priority="high" cvss_score="8.1">CVE-2024-1</cve></advisory></metadata>
      <criteria><extend_definition definition_ref="d100"/><criterion test_ref="t1" comment="openssl"/></criteria></definition>
    <definition id="d2" class="patch"><metadata><title>USN-2-1 -- Linux kernel</title>
      <reference source="USN" ref_id="USN-2-1"/><advisory><severity>Medium</severity></advisory></metadata>
      <criteria><extend_definition definition_ref="d100"/><criteria operator="OR">
        <criteria operator="AND"><criterion test_ref="tk1"/><criterion test_ref="tk2"/></criteria>
        <criteria operator="AND"><criterion test_ref="tk3"/><criterion test_ref="tk2"/></criteria>
      </criteria></criteria></definition>
    <definition id="d3" class="patch"><metadata><title>USN-3-1 -- livepatch</title><reference source="USN" ref_id="USN-3-1"/></metadata>
      <criteria><criterion test_ref="tf"/></criteria></definition>
  </definitions>
  <tests>
    <linux-def:dpkginfo_test id="t1" check="at least one"><linux-def:object object_ref="o1"/><linux-def:state state_ref="s1"/></linux-def:dpkginfo_test>
    <unix-def:uname_test id="tk1"><unix-def:object object_ref="o200"/><unix-def:state state_ref="sk1"/></unix-def:uname_test>
    <unix-def:uname_test id="tk3"><unix-def:object object_ref="o200"/><unix-def:state state_ref="sk3"/></unix-def:uname_test>
    <ind-def:variable_test id="tk2"><ind-def:object object_ref="o210"/><ind-def:state state_ref="sk2"/></ind-def:variable_test>
    <unix-def:file_test id="tf"><unix-def:object object_ref="of"/><unix-def:state state_ref="sf"/></unix-def:file_test>
  </tests>
  <objects>
    <linux-def:dpkginfo_object id="o1" comment="The 'openssl' package binaries"><linux-def:name var_ref="v1" var_check="at least one"/></linux-def:dpkginfo_object>
  </objects>
  <states>
    <linux-def:dpkginfo_state id="s1"><linux-def:evr datatype="debian_evr_string" operation="less than">3.0.13-0ubuntu3.1</linux-def:evr></linux-def:dpkginfo_state>
    <unix-def:uname_state id="sk1"><unix-def:os_release operation="pattern match">6\.8\.0\-\d+(\-generic|\-generic\-64k)</unix-def:os_release></unix-def:uname_state>
    <unix-def:uname_state id="sk3"><unix-def:os_release operation="pattern match">6\.8\.0\-\d+(\-lowlatency)</unix-def:os_release></unix-def:uname_state>
    <ind-def:variable_state id="sk2"><ind-def:value datatype="debian_evr_string" operation="less than">0:6.8.0-35</ind-def:value></ind-def:variable_state>
  </states>
  <variables>
    <constant_variable id="v1" datatype="string"><value>libssl3t64</value><value>openssl</value></constant_variable>
  </variables>
</oval_definitions>"#;

    #[test]
    fn truncated_and_deep() {
        // обрезанный файл — ошибка
        let cut = &SAMPLE[..SAMPLE.find("<states>").unwrap()];
        assert!(parse(cut.as_bytes()).is_err());
        // слишком глубокие criteria не ломают дерево родителя
        let mut deep = String::from(r#"<o><definitions><definition class="patch"><metadata><title>t</title><reference source="USN" ref_id="USN-9-1"/></metadata><criteria operator="OR">"#);
        for _ in 0..40 { deep.push_str("<criteria>"); }
        for _ in 0..40 { deep.push_str("</criteria>"); }
        deep.push_str(r#"<criterion test_ref="t1"/></criteria></definition></definitions><tests><linux-def:dpkginfo_test id="t1"><linux-def:object object_ref="o1"/><linux-def:state state_ref="s1"/></linux-def:dpkginfo_test></tests>
            <objects><linux-def:dpkginfo_object id="o1"><linux-def:name var_ref="v1"/></linux-def:dpkginfo_object></objects>
            <states><linux-def:dpkginfo_state id="s1"><linux-def:evr operation="less than">2</linux-def:evr></linux-def:dpkginfo_state></states>
            <variables><constant_variable id="v1"><value>p</value></constant_variable></variables></o>"#);
        let db = parse(deep.as_bytes()).unwrap();
        assert_eq!(db.defs.len(), 1);
        assert!(matches!(&db.defs[0].crit, Crit::Or(k) if k.iter().any(|x| matches!(x, Crit::Pkg { .. }))));
    }

    #[test]
    fn parse_and_check() {
        let db = parse(SAMPLE.as_bytes()).unwrap();
        assert_eq!(db.generated, "2026-12-25T07:43:45");
        assert_eq!(db.defs.len(), 2, "livepatch (неизвестная проверка) отброшен");
        let d1 = &db.defs[0];
        assert_eq!(d1.usn, "USN-1-1");
        assert_eq!(d1.title, "USN-1-1 -- OpenSSL & friends");
        assert_eq!(d1.sev, "High");
        assert_eq!(d1.issued, "2024-05-23");
        assert_eq!(d1.cves[0].id, "CVE-2024-1");
        assert_eq!(d1.cves[0].cvss, Some(8.1));
        assert_eq!(d1.crit, Crit::Pkg { names: vec!["libssl3t64".into(), "openssl".into()], lt: "3.0.13-0ubuntu3.1".into(), src: "openssl".into() });

        let mut pkgs = HashMap::new();
        let p = |v: &str| (v.to_string(), "openssl".to_string());
        pkgs.insert("libssl3t64".to_string(), p("3.0.13-0ubuntu3"));
        pkgs.insert("openssl".to_string(), p("3.0.13-0ubuntu3.4"));
        let h = Host { pkgs: &pkgs, uname: "6.8.0-31-generic" };
        let hit = check(d1, &h).unwrap();
        assert_eq!(hit.pkgs, vec![("libssl3t64".into(), "3.0.13-0ubuntu3".into(), "3.0.13-0ubuntu3.1".into())]);
        let k = check(&db.defs[1], &h).unwrap();
        assert!(k.kernel.is_some() && k.pkgs.is_empty());
        // новее — не уязвимо; другая сборка ядра — не подходит
        assert!(check(&db.defs[1], &Host { pkgs: &pkgs, uname: "6.8.0-40-generic" }).is_none());
        assert!(check(&db.defs[1], &Host { pkgs: &pkgs, uname: "7.0.0-20-generic" }).is_none());
        // тот же двоичный пакет из другого исходного — не сравниваем
        pkgs.insert("libssl3t64".into(), ("3.0.13-0ubuntu3".into(), "openssl-cross".into()));
        assert!(check(d1, &Host { pkgs: &pkgs, uname: "x" }).is_none());
        pkgs.insert("libssl3t64".into(), p("3.0.13-0ubuntu3.1"));
        assert!(check(d1, &Host { pkgs: &pkgs, uname: "x" }).is_none());
    }
}
