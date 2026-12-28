//! Всё, что зависит от операционной системы. Остальная служба (профиль, проверки, база,
//! API) общая для Linux и Windows и видит только типы отсюда.

use std::sync::mpsc::Sender;

pub mod dnsmatch;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

/// Событие от источника ОС.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub enum RawEvent {
    /// Запуск программы: pid, родитель, uid, путь запущенного файла.
    Exec { pid: u32, ppid: u32, uid: u32, filename: String, comm: String },
    /// Соединение: kind = out | in | listen.
    Conn { kind: &'static str, proto: &'static str, pid: u32, addr: String, rport: u16, lport: u16 },
    /// Ответ DNS: адрес -> имя.
    Dns { ip: String, name: String },
}

/// Сведения о процессе.
#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct ProcInfo {
    pub pid: u32,
    /// Ключ программы: путь с * вместо версий; у интерпретаторов — «путь скрипт».
    pub exe: String,
    pub real: Option<String>,
    pub deleted: bool,
    pub comm: String,
    pub cmdline: String,
    pub ppid: u32,
    pub parent: String,
    pub uid: u32,
    pub user: String,
    pub tty: bool,
    pub script: Option<String>,
    /// Процесс видит другие файлы (snap, контейнер).
    pub other_mnt: bool,
    /// Процесс в другой сети (контейнер).
    pub other_net: bool,
}

/// Звено цепочки родителей.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Ancestor {
    pub pid: u32,
    pub name: String,
    pub exe: Option<String>,
}

/// Краткие сведения о процессе для быстрого обхода всех процессов (без хешей и пакетов).
#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct ProcBrief {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    /// Путь исполняемого файла (нет — нет прав или процесс ядра).
    pub real: Option<String>,
    /// Аргументы командной строки (в Windows — только путь программы).
    pub args: Vec<String>,
    pub uid: u32,
}

/// Потребление ресурсов процессом.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcUsage {
    /// Процессорное время (пользователь + ядро), секунды.
    pub cpu_s: f64,
    /// Занятая память (RSS), байты.
    pub rss: u64,
    /// Время запуска (Unix-время).
    pub start: Option<f64>,
}

/// Сокет TCP в состоянии LISTEN.
#[derive(Debug, Clone)]
pub struct Listener {
    pub addr: std::net::IpAddr,
    pub port: u16,
    /// Владелец, если удалось найти.
    pub pid: Option<u32>,
    /// Пользователь сокета (Linux, sock_diag); в Windows 0.
    pub uid: u32,
}

/// Состояние одного источника событий для вкладки «Обзор».
#[derive(Debug, Clone, serde::Serialize)]
pub struct SourceStatus {
    pub name: &'static str,
    pub ok: bool,
    pub error: Option<String>,
}

pub type EventTx = Sender<RawEvent>;

pub const UNKNOWN: &str = "<unknown>";

/// Версии в пути -> *, чтобы обновление не делало программу «новой».
pub fn norm_exe(path: &str) -> String {
    let sep = if path.contains('\\') && !path.contains('/') { '\\' } else { '/' };
    path.split(sep)
        .map(|c| if is_version(c) { "*" } else { c })
        .collect::<Vec<_>>()
        .join(&sep.to_string())
}

fn is_version(c: &str) -> bool {
    let c = c.strip_prefix('v').unwrap_or(c);
    !c.is_empty()
        && c.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Интерпретаторы, у которых программой считается скрипт.
#[allow(dead_code)]
pub fn is_script_host(base: &str) -> bool {
    let b = base.trim_end_matches(".exe");
    let stem = b.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    matches!(stem, "python" | "node" | "nodejs" | "ruby" | "perl" | "php" | "bash" | "sh" | "dash"
        | "zsh" | "java" | "pythonw" | "powershell" | "pwsh" | "wscript" | "cscript")
}

/// Какой скрипт выполняет интерпретатор: python3 /x/scan.py -> /x/scan.py.
#[allow(dead_code)]
pub fn script_of(args: &[String], cwd: Option<&str>) -> Option<String> {
    let join = |a: &str| -> String {
        if a.starts_with('/') || a.contains(":\\") {
            a.to_string()
        } else {
            normpath(&format!("{}/{}", cwd.unwrap_or(""), a))
        }
    };
    let mut i = 1;
    while i < args.len() {
        let a = args[i].as_str();
        if (a == "-m" || a == "-jar") && i + 1 < args.len() {
            let nxt = if a == "-jar" { join(&args[i + 1]) } else { args[i + 1].clone() };
            return Some(format!("{a} {}", norm_exe(&nxt)));
        }
        if a == "-c" || a == "-e" {
            return Some(a.to_string());
        }
        if matches!(a, "-W" | "-X" | "-cp" | "-classpath" | "--require" | "-r") {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(norm_exe(&join(a)));
    }
    None
}

#[allow(dead_code)]
pub fn normpath(p: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    format!("/{}", out.join("/"))
}

pub fn basename(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_become_star() {
        assert_eq!(norm_exe("/home/u/.local/share/claude/versions/2.1.3"), "/home/u/.local/share/claude/versions/*");
        assert_eq!(norm_exe("/usr/bin/python3"), "/usr/bin/python3");
    }

    #[test]
    fn scripts() {
        let a: Vec<String> = ["python3", "-u", "scan.py", "x"].iter().map(|s| s.to_string()).collect();
        assert_eq!(script_of(&a, Some("/home/u")).as_deref(), Some("/home/u/scan.py"));
        assert!(is_script_host("python3.12"));
        assert!(!is_script_host("curl"));
    }
}
