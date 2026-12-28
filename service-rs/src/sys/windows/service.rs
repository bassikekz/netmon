//! Установка в Windows: копия в Program Files и задание Планировщика «при старте системы»
//! от SYSTEM с наивысшими правами (schtasks встроен в Windows).
use crate::l10n::tl;

use std::path::PathBuf;
use std::process::Command;

const TASK: &str = "netmon";

pub fn program_data() -> String {
    format!("{}\\netmon", std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into()))
}

fn bin() -> PathBuf {
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| "C:\\Program Files".into());
    PathBuf::from(pf).join("netmon").join("netmon-svc.exe")
}

pub fn default_data_dir() -> String {
    format!("{}\\data", program_data())
}

pub fn default_profile() -> String {
    format!("{}\\profile.yaml", program_data())
}

fn run(args: &[&str]) -> Result<String, String> {
    let o = Command::new(args[0]).args(&args[1..]).output().map_err(|e| format!("{}: {e}", args[0]))?;
    let text = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    if o.status.success() { Ok(text) } else { Err(format!("{}: {}", args[0], text.trim())) }
}

pub fn installed_bin() -> PathBuf {
    bin()
}

pub fn install(user: Option<String>) -> Result<String, String> {
    if !super::is_root() {
        return Err(tl("нужны права администратора (кнопка в окне или «Запуск от имени администратора»)").into());
    }
    let user = user.or_else(|| std::env::var("USERNAME").ok()).unwrap_or_default();
    let target = bin();
    std::fs::create_dir_all(target.parent().unwrap()).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(default_data_dir()).map_err(|e| e.to_string())?;
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let _ = run(&["schtasks", "/End", "/TN", TASK]);
    if me != target {
        std::fs::copy(&me, &target).map_err(|e| tr!("копирование: {}", e))?;
        // окно и значок — рядом со службой: их тоже обновляет служба
        for n in ["netmon-gpui.exe", "netmon-tray.exe"] {
            if let (Some(src), Some(dst)) = (me.parent().map(|d| d.join(n)), target.parent().map(|d| d.join(n))) {
                if src.exists() {
                    let _ = std::fs::copy(&src, &dst);
                }
            }
        }
    }
    let tr = format!("\"{}\" run --user {user}", target.display());
    run(&["schtasks", "/Create", "/F", "/TN", TASK, "/SC", "ONSTART", "/RU", "SYSTEM", "/RL", "HIGHEST", "/TR", &tr])?;
    run(&["schtasks", "/Run", "/TN", TASK])?;
    Ok(tr!("служба netmon установлена ({}) и запущена", target.display()))
}

pub fn uninstall() -> Result<String, String> {
    let _ = run(&["schtasks", "/End", "/TN", TASK]);
    run(&["schtasks", "/Delete", "/F", "/TN", TASK])?;
    Ok(tr!("служба netmon удалена; данные остались в {}", program_data()))
}

pub fn status() -> String {
    run(&["schtasks", "/Query", "/TN", TASK]).map(|t| if t.contains("Running") || t.contains("Выполняется") { "active" } else { "inactive" }.into())
        .unwrap_or_else(|_| "not installed".into())
}
