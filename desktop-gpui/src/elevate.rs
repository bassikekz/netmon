//! «Запустить службу с правами администратора»: окно само остаётся обычной программой,
//! а установку и запуск службы делает системный запрос пароля (pkexec / UAC).
use netmon_i18n::t as tl;

use std::path::PathBuf;
use std::process::Command;

#[cfg(windows)]
const SVC: &str = "netmon-svc.exe";
#[cfg(not(windows))]
const SVC: &str = "netmon-svc";

/// Где лежит служба: рядом с окном, установленная, или собранная из исходников.
pub fn find_service() -> Option<PathBuf> {
    let mut c: Vec<PathBuf> = Vec::new();
    if let Some(p) = std::env::var_os("NETMON_SVC") {
        c.push(p.into());
    }
    if let Ok(me) = std::env::current_exe() {
        if let Some(dir) = me.parent() {
            c.push(dir.join(SVC));
            c.push(dir.join("bin").join(SVC));
            // desktop-gpui/target/release -> service-rs/target/release
            c.push(dir.join("../../../service-rs/target/release").join(SVC));
        }
    }
    #[cfg(not(windows))]
    c.push("/opt/netmon/bin/netmon-svc".into());
    #[cfg(windows)]
    if let Some(pf) = std::env::var_os("ProgramFiles") {
        c.push(PathBuf::from(pf).join("netmon").join(SVC));
    }
    c.into_iter().find(|p| p.is_file()).and_then(|p| p.canonicalize().ok())
}

fn current_user() -> String {
    std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_default()
}

/// Установить и запустить службу с правами администратора. Блокирует до ответа на запрос пароля.
pub fn install_service() -> Result<String, String> {
    let svc = find_service().ok_or_else(|| netmon_i18n::tr!("не найден {}: соберите службу (cargo build --release в service-rs)", SVC))?;
    #[cfg(not(windows))]
    let out = Command::new("pkexec")
        .arg(&svc)
        .args(["install", "--user", &current_user()])
        .output()
        .map_err(|e| format!("pkexec: {e}"))?;
    #[cfg(windows)]
    let out = {
        let arg = format!("install --user {}", current_user());
        let ps = format!(
            "$p = Start-Process -FilePath '{}' -ArgumentList '{}' -Verb RunAs -Wait -PassThru -WindowStyle Hidden; exit $p.ExitCode",
            svc.display().to_string().replace('\'', "''"),
            arg.replace('\'', "''")
        );
        Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", &ps]).output()
            .map_err(|e| format!("powershell: {e}"))?
    };
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)).trim().to_string();
    match out.status.code() {
        Some(0) => Ok(if text.is_empty() { tl("Служба запущена с правами администратора").into() } else { text.trim_start_matches("✓ ").to_string() }),
        Some(126) | None if !cfg!(windows) => Err(tl("запрос пароля отменён").into()),
        Some(127) if !cfg!(windows) && text.contains("authentication agent") => {
            Err(tl("нет окна запроса пароля (polkit). Выполните в терминале: sudo netmon-svc install").into())
        }
        _ => Err(if text.is_empty() { tl("служба не установлена").into() } else { text.trim_start_matches("✗ ").to_string() }),
    }
}
