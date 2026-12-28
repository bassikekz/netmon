//! Переводы netmon.
//!
//! Ключ — русская строка из исходников (как в gettext): `t("Обзор")`, `tr!("доступна версия {}", v)`.
//! Каталоги `locales/<язык>.json` ({"русская строка": "перевод"}) вшиваются в программу.
//! Нет перевода — казахский показывает русский, остальные языки — английский, затем русский.
//! В шаблонах `{}` — значения по порядку; перевод может переставить их как `{0}`, `{1}`.

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

/// Код языка, название на самом языке.
pub const LANGS: &[(&str, &str)] = &[
    ("ru", "Русский"),
    ("en", "English"),
    ("kk", "Қазақша"),
    ("zh", "中文"),
    ("es", "Español"),
    ("pt", "Português"),
    ("fr", "Français"),
    ("de", "Deutsch"),
    ("tr", "Türkçe"),
    ("ja", "日本語"),
    ("ar", "العربية (beta)"),
];

fn source(code: &str) -> &'static str {
    match code {
        "en" => include_str!("../locales/en.json"),
        "kk" => include_str!("../locales/kk.json"),
        "zh" => include_str!("../locales/zh.json"),
        "es" => include_str!("../locales/es.json"),
        "pt" => include_str!("../locales/pt.json"),
        "fr" => include_str!("../locales/fr.json"),
        "de" => include_str!("../locales/de.json"),
        "tr" => include_str!("../locales/tr.json"),
        "ja" => include_str!("../locales/ja.json"),
        "ar" => include_str!("../locales/ar.json"),
        _ => "{}",
    }
}

type Catalog = HashMap<String, String>;

fn catalog(i: usize) -> &'static Catalog {
    static C: OnceLock<Vec<OnceLock<Catalog>>> = OnceLock::new();
    let all = C.get_or_init(|| LANGS.iter().map(|_| OnceLock::new()).collect());
    all[i].get_or_init(|| {
        let m: HashMap<String, serde_json::Value> = serde_json::from_str(source(LANGS[i].0)).unwrap_or_default();
        m.into_iter().filter_map(|(k, v)| Some((k, v.as_str()?.to_string()))).filter(|(_, v)| !v.is_empty()).collect()
    })
}

static CUR: AtomicUsize = AtomicUsize::new(usize::MAX);

fn idx(code: &str) -> Option<usize> {
    let c = code.trim().to_lowercase();
    let c = c.split(['_', '-', '.', '@']).next().unwrap_or("");
    let c = if c == "kz" { "kk" } else { c };
    LANGS.iter().position(|(k, _)| *k == c)
}

/// Выбрать язык ("en", "kk", "ru_RU.UTF-8"…). Пустой или "auto" — язык системы.
pub fn set_lang(code: &str) {
    let i = if code.is_empty() || code == "auto" { idx(&system_lang()) } else { idx(code) };
    CUR.store(i.unwrap_or(1), Ordering::Relaxed);
}

/// Текущий язык (код).
pub fn lang() -> &'static str {
    LANGS[cur()].0
}

fn cur() -> usize {
    let i = CUR.load(Ordering::Relaxed);
    if i == usize::MAX {
        set_lang("auto");
        return CUR.load(Ordering::Relaxed);
    }
    i
}

/// Язык системы: LC_ALL / LC_MESSAGES / LANG (Linux), язык пользователя (Windows).
pub fn system_lang() -> String {
    for k in ["LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"] {
        if let Ok(v) = std::env::var(k) {
            let v = v.split(':').next().unwrap_or("").to_string();
            if !v.is_empty() && v != "C" && v != "POSIX" && !v.starts_with("C.") {
                return v;
            }
        }
    }
    #[cfg(windows)]
    {
        let mut buf = [0u16; 85];
        // SAFETY: буфер нужного размера (LOCALE_NAME_MAX_LENGTH)
        let n = unsafe { windows_sys::Win32::Globalization::GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
        if n > 1 {
            return String::from_utf16_lossy(&buf[..n as usize - 1]);
        }
    }
    "en".into()
}

/// Перевод строки (ключ — русский текст).
pub fn t(s: &str) -> &str {
    let i = cur();
    if i == 0 {
        return s;
    }
    if let Some(v) = catalog(i).get(s) {
        return v;
    }
    if LANGS[i].0 != "kk" {
        if let Some(v) = catalog(1).get(s) {
            return v;
        }
    }
    s
}

/// Подставить значения в переведённый шаблон: `{}` по порядку, `{0}` `{1}` по номеру, `{{` `}}` — скобки.
pub fn fmt(tpl: &str, args: &[&dyn Display]) -> String {
    fmt_raw(t(tpl), args)
}

/// Подстановка без перевода (для тестов, которые проверяют русский текст).
pub fn fmt_raw(tpl: &str, args: &[&dyn Display]) -> String {
    let mut out = String::with_capacity(tpl.len() + 16);
    let mut next = 0usize;
    let mut it = tpl.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        match c {
            '{' if it.peek().map(|x| x.1) == Some('{') => {
                it.next();
                out.push('{');
            }
            '}' if it.peek().map(|x| x.1) == Some('}') => {
                it.next();
                out.push('}');
            }
            '{' => {
                let rest = &tpl[i + 1..];
                let Some(end) = rest.find('}') else {
                    out.push_str(&tpl[i..]);
                    break;
                };
                let inner = &rest[..end];
                let n = if inner.is_empty() {
                    next += 1;
                    Some(next - 1)
                } else {
                    inner.parse::<usize>().ok()
                };
                match n.and_then(|n| args.get(n)) {
                    Some(a) => out.push_str(&a.to_string()),
                    None => out.push_str(&tpl[i..i + end + 2]),
                }
                for _ in 0..end + 1 {
                    it.next();
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// `tr!("Найдено {} программ", n)` — перевод шаблона и подстановка.
#[macro_export]
macro_rules! tr {
    ($tpl:expr $(, $arg:expr)* $(,)?) => {
        $crate::fmt($tpl, &[$(&$arg as &dyn ::std::fmt::Display),*])
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(fmt("a {} b {} c", &[&1, &"x"]), "a 1 b x c");
        assert_eq!(fmt("{1}-{0}", &[&1, &2]), "2-1");
        assert_eq!(fmt("{{}} {}", &[&5]), "{} 5");
        assert_eq!(fmt("{} {}", &[&5]), "5 {}");
    }

    #[test]
    fn codes() {
        assert_eq!(idx("ru_RU.UTF-8"), Some(0));
        assert_eq!(idx("kk_KZ"), Some(2));
        assert_eq!(idx("zh-CN"), Some(3));
        assert_eq!(idx("ar_SA.UTF-8"), Some(10));
        assert_eq!(idx("xx"), None);
    }

    #[test]
    fn catalogs_parse() {
        for (i, (code, _)) in LANGS.iter().enumerate().skip(1) {
            let n = catalog(i).len();
            assert!(serde_json::from_str::<serde_json::Value>(source(code)).is_ok(), "{code}.json");
            let _ = n;
        }
    }
}
