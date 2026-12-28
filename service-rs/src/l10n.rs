//! Переводы текстов службы (причины тревог, проверки, ошибки источников).
//!
//! Ключ — русская строка, каталоги общие с окном (`i18n/locales`). Язык — настройка `lang`;
//! «auto» — язык пользователя рабочего стола. Текст сохраняется в базе на языке, выбранном
//! в момент события. В тестах перевод выключен: они проверяют русский текст.

/// Выбрать язык по настройке службы.
pub fn apply(setting: &str, user: Option<&str>) {
    if setting.is_empty() || setting == "auto" {
        if let Some(l) = crate::sys::user_lang(user) {
            netmon_i18n::set_lang(&l);
            return;
        }
    }
    netmon_i18n::set_lang(setting);
}

/// Перевод строки.
#[cfg(not(test))]
pub fn tl(s: &str) -> &str {
    netmon_i18n::t(s)
}

#[cfg(test)]
pub fn tl(s: &str) -> &str {
    s
}

/// Перевод шаблона и подстановка значений (для `tr!`).
pub fn fmt(tpl: &str, args: &[&dyn std::fmt::Display]) -> String {
    if cfg!(test) {
        netmon_i18n::fmt_raw(tpl, args)
    } else {
        netmon_i18n::fmt(tpl, args)
    }
}

/// `tr!("найдено {} программ", n)` — перевод шаблона и подстановка.
macro_rules! tr {
    ($tpl:expr $(, $arg:expr)* $(,)?) => {
        $crate::l10n::fmt($tpl, &[$(&$arg as &dyn ::std::fmt::Display),*])
    };
}
