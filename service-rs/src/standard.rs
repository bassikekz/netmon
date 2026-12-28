//! «Стандартное поведение»: срабатывания, которые на обычной системе происходят сами.
//! Правила узкие: каждое требует и «кто», и «что» и не срабатывает при других признаках.
use crate::l10n::tl;

use regex::Regex;
use serde_json::Value;
use std::collections::HashSet;
use std::sync::OnceLock;

pub const CONTAINER_MARK: &str = "работает внутри контейнера";

const BUILD_TOOLS: &[&str] = &["java", "gradle", "gradlew", "go", "cargo", "rustc", "make", "gmake", "ctest", "mvn",
    "bazel", "ninja", "msbuild", "dotnet"];
const BROWSERS: &[&str] = &["brave", "chrome", "chromium", "google-chrome", "firefox", "firefox-bin", "msedge",
    "microsoft-edge", "opera", "vivaldi-bin"];
const SNAP_LAUNCH_TOOLS: &[&str] = &["chmod", "mkdir", "rm", "cp", "ln", "mv", "cat", "ls", "touch", "sed", "grep",
    "cut", "head", "tail", "dirname", "basename", "readlink", "realpath", "md5sum", "sha256sum",
    "xdg-user-dirs-update", "find", "sort", "tr", "date", "id", "stat", "awk", "gawk", "mawk", "dbus-send"];

struct Rx {
    selftest: Regex,
    claude: Regex,
    ide: Regex,
    browser_helpers: Regex,
    snap: Regex,
    lan: Regex,
}

fn rx() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| Rx {
        selftest: Regex::new(r"netmon-asktest|/dev/(tcp|udp)/192\.0\.2\.\d+/").unwrap(),
        claude: Regex::new(r"/tmp/claude-\d+/").unwrap(),
        ide: Regex::new(r"--init-file\s+/tmp/[\w.+-]*shell-integration[\w.+-]*/|/tmp/[\w.+-]*shell-integration[\w.+-]*/")
            .unwrap(),
        browser_helpers: Regex::new(
            r"(^|\s|/)(xdg-settings|xdg-mime|xdg-open|xdg-email|xdg-icon-resource|xdg-desktop-menu|xdg-screensaver)(\s|$)|^(\S*/)?(ba|da)?sh\s+(/usr/bin/(google-chrome(-stable|-beta)?|chromium(-browser)?|brave-browser|microsoft-edge(-stable)?|opera|vivaldi)|/opt/google/chrome/google-chrome|/opt/brave\.com/brave/brave-browser)(\s|$)",
        )
        .unwrap(),
        snap: Regex::new(r"/snap/[\w.-]+/").unwrap(),
        lan: Regex::new(r"локальная сеть|172\.(1[6-9]|2\d|3[01])\.|10\.\d+\.\d+\.\d+|192\.168\.").unwrap(),
    })
}

fn base(p: &str) -> &str {
    crate::sys::basename(p.split_whitespace().next().unwrap_or(""))
}

/// Запуск: flags — [{level, id, allowed}], chain — [{name, exe}] от дальнего к родителю.
pub fn exec_reason(path: &str, real: &str, cmd: &str, pkg: &str, chain: &[Value], flags: &[Value]) -> String {
    let bad: HashSet<&str> = flags
        .iter()
        .filter(|f| f["allowed"] != true && matches!(f["level"].as_str(), Some("critical" | "serious")))
        .filter_map(|f| f["id"].as_str())
        .collect();
    if bad.is_empty() {
        return String::new();
    }
    let sub = |allowed: &[&str]| bad.iter().all(|b| allowed.contains(b));
    let r = rx();
    let names: Vec<&str> = chain
        .iter()
        .flat_map(|c| [c["name"].as_str().unwrap_or(""), base(c["exe"].as_str().unwrap_or(""))])
        .collect();
    let parent = chain
        .last()
        .map(|c| {
            let b = base(c["exe"].as_str().unwrap_or(""));
            if b.is_empty() { c["name"].as_str().unwrap_or("").to_string() } else { b.to_string() }
        })
        .unwrap_or_default();
    if r.selftest.is_match(cmd) || r.selftest.is_match(path) {
        return tl("проверка самого netmon (selftest)").into();
    }
    if sub(&["memfd"]) && (path.starts_with("/proc/self/fd/") || path.starts_with("/dev/fd/"))
        && real.starts_with('/') && !real.starts_with("/memfd:") && (pkg.starts_with("deb:") || pkg.starts_with("snap:"))
    {
        return tl("служба запущена systemd или snap через дескриптор файла из пакета").into();
    }
    if sub(&["tmp", "tmp_script", "cmd:chmod_tmp"]) && (r.claude.is_match(cmd) || r.claude.is_match(path))
        && names.iter().any(|n| *n == "claude" || *n == "node")
    {
        return tl("скрипты Claude Code (ИИ-ассистент в терминале)").into();
    }
    if sub(&["tmp"]) && BUILD_TOOLS.contains(&parent.as_str()) && real.starts_with("/tmp/") && pkg.is_empty() {
        return tr!("тесты или сборка проекта ({} запускает собранный файл)", parent);
    }
    if sub(&["tmp_script"]) && r.ide.is_match(cmd) {
        return tl("встроенный терминал редактора кода (IDE)").into();
    }
    if sub(&["chain"]) {
        if BROWSERS.contains(&parent.as_str()) && r.browser_helpers.is_match(cmd) {
            return tl("браузер запускает свои служебные скрипты").into();
        }
        let child = base(real);
        let snap_parent = chain.iter().any(|c| c["exe"].as_str().unwrap_or("").starts_with("/snap/"));
        if SNAP_LAUNCH_TOOLS.contains(&child) && r.snap.is_match(cmd)
            && (snap_parent || matches!(parent.as_str(), "telegram-desktop" | "telegram-deskto" | "Telegram"))
        {
            return tl("стартовый скрипт snap-приложения настраивает свою папку").into();
        }
    }
    String::new()
}

/// Сетевые тревоги (запуски размечаются в execcheck).
pub fn alert_reason(kind: &str, detail: &str, reasons: &[Value]) -> String {
    let blob: String = std::iter::once(detail)
        .chain(reasons.iter().filter_map(|r| r["text"].as_str()))
        .collect::<Vec<_>>()
        .join("\n");
    if rx().selftest.is_match(&blob) {
        return tl("проверка самого netmon (selftest)").into();
    }
    if matches!(kind, "new_listen" | "new_host" | "new_port" | "new_program") && (blob.contains(CONTAINER_MARK) || blob.contains(tl(CONTAINER_MARK))) {
        if kind == "new_listen" {
            return tl("порт внутри контейнера: снаружи доступен, только если Docker его опубликовал").into();
        }
        // пояснение адреса в detail — на языке, выбранном при тревоге: русский ключ или текущий перевод
        let lan = rx().lan.is_match(detail)
            || ["локальная сеть (роутер, другие устройства)", "сеть Docker-контейнеров"].iter().any(|k| detail.contains(tl(k)));
        if lan && !blob.contains("internet") {
            return tl("контейнеры общаются между собой во внутренней сети Docker").into();
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn claude_tmp_is_standard_but_revshell_is_not() {
        let chain = vec![json!({"name": "claude", "exe": "/home/u/.local/share/claude/versions/*"})];
        let f = vec![json!({"level": "critical", "id": "tmp", "allowed": false})];
        assert!(!exec_reason("/tmp/claude-1000/x/run", "/tmp/claude-1000/x/run", "/tmp/claude-1000/x/run", "", &chain, &f).is_empty());
        let f2 = vec![f[0].clone(), json!({"level": "critical", "id": "cmd:devtcp", "allowed": false})];
        assert!(exec_reason("/tmp/claude-1000/x/run", "/tmp/claude-1000/x/run", "x", "", &chain, &f2).is_empty());
    }
}
