//! Установка службы systemd. Запускается от root (через pkexec из окна или sudo).
use crate::l10n::tl;

use std::fs;
use std::path::Path;
use std::process::Command;

pub const DIR: &str = "/opt/netmon";
pub const BIN: &str = "/opt/netmon/bin/netmon-svc";
const UNIT: &str = "/etc/systemd/system/netmon.service";

/// Пользователь, от чьего имени попросили установить (для уведомлений и токена окна).
pub fn invoking_user() -> Option<String> {
    if let Ok(u) = std::env::var("SUDO_USER") {
        if !u.is_empty() && u != "root" {
            return Some(u);
        }
    }
    let uid: u32 = std::env::var("PKEXEC_UID").ok()?.parse().ok()?;
    Some(super::user_name(uid))
}

fn run(cmd: &[&str]) -> Result<(), String> {
    let st = Command::new(cmd[0]).args(&cmd[1..]).status().map_err(|e| format!("{}: {e}", cmd[0]))?;
    if st.success() { Ok(()) } else { Err(tr!("{} завершился с ошибкой", cmd.join(" "))) }
}

pub fn installed_bin() -> std::path::PathBuf {
    std::path::PathBuf::from(BIN)
}

pub fn install(user: Option<String>) -> Result<String, String> {
    if !super::is_root() {
        return Err(tl("нужны права root: sudo netmon-svc install (или кнопка в окне)").into());
    }
    let user = user.or_else(invoking_user).unwrap_or_default();
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    fs::create_dir_all(format!("{DIR}/bin")).map_err(|e| e.to_string())?;
    fs::create_dir_all(format!("{DIR}/data")).map_err(|e| e.to_string())?;
    super::secure_dir(Path::new(&format!("{DIR}/data")));
    if me != Path::new(BIN) {
        // копия во временный файл и переименование: работающую службу не ломаем
        let tmp = format!("{BIN}.new");
        fs::copy(&me, &tmp).map_err(|e| tr!("копирование: {}", e))?;
        fs::rename(&tmp, BIN).map_err(|e| e.to_string())?;
    }
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(BIN, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    }
    write_unit(&unit_text(&user))?;
    run(&["systemctl", "daemon-reload"])?;
    run(&["systemctl", "enable", "netmon"])?;
    run(&["systemctl", "restart", "netmon"])?;
    Ok(tr!("служба netmon установлена ({}) и запущена", BIN))
}

pub fn uninstall() -> Result<String, String> {
    if !super::is_root() {
        return Err(tl("нужны права root").into());
    }
    let _ = run(&["systemctl", "disable", "--now", "netmon"]);
    let _ = fs::remove_file(UNIT);
    run(&["systemctl", "daemon-reload"])?;
    Ok(tl("служба netmon удалена; данные остались в /opt/netmon/data").into())
}

pub fn status() -> String {
    Command::new("systemctl")
        .args(["is-active", "netmon"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|_| "unknown".into())
}

pub fn default_data_dir() -> String {
    format!("{DIR}/data")
}

pub fn default_profile() -> String {
    format!("{DIR}/profile.yaml")
}
/// Текст юнита systemd. Ограничения — только те, что не мешают работе: служба запускает nft,
/// ip, journalctl, apt, runuser/setpriv (уведомления и PipeWire от имени пользователя), завершает
/// процессы, пишет /opt/netmon (данные, профиль, самообновление), читает домашние папки, ставит
/// метки fanotify и читает /sys/fs/cgroup. Поэтому без ProtectSystem/ProtectHome/PrivateTmp/
/// CapabilityBoundingSet. UMask=0077: файл токена окну отдаётся явно (chown, 0600), каталог
/// /run/netmon создаёт systemd с RuntimeDirectoryMode.
pub fn unit_text(user: &str) -> String {
    let user_arg = if user.is_empty() { String::new() } else { format!(" --user {user}") };
    format!("[Unit]\n\
         Description=netmon - наблюдение за сетью и запусками программ\n\
         After=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart={BIN} run --data {DIR}/data --profile {DIR}/profile.yaml{user_arg}\n\
         Restart=always\n\
         RestartSec=5\n\
         RuntimeDirectory=netmon\n\
         RuntimeDirectoryMode=0755\n\
         Environment=MALLOC_ARENA_MAX=2\n\
         UMask=0077\n\
         NoNewPrivileges=yes\n\
         ProtectKernelModules=yes\n\
         RestrictRealtime=yes\n\
         RestrictSUIDSGID=yes\n\
         LockPersonality=yes\n\
         RestrictNamespaces=yes\n\
         MemoryMax=1G\n\
         TasksMax=512\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n")
}

/// Пользователь из строки ExecStart уже установленного юнита («--user имя»).
pub fn unit_user(unit: &str) -> Option<String> {
    let exec = unit.lines().find_map(|l| l.strip_prefix("ExecStart="))?;
    let mut it = exec.split_whitespace();
    it.find(|a| *a == "--user")?;
    it.next().filter(|u| u.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))).map(String::from)
}

/// Записать юнит (через временный файл). true — изменился.
fn write_unit(text: &str) -> Result<bool, String> {
    if fs::read_to_string(UNIT).is_ok_and(|t| t == text) {
        return Ok(false);
    }
    let tmp = format!("{UNIT}.tmp");
    let _ = fs::remove_file(&tmp);
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o644)
            .custom_flags(libc::O_NOFOLLOW).open(&tmp).map_err(|e| format!("{tmp}: {e}"))?;
        f.write_all(text.as_bytes()).map_err(|e| format!("{tmp}: {e}"))?;
    }
    fs::rename(&tmp, UNIT).map_err(|e| format!("{UNIT}: {e}"))?;
    Ok(true)
}

/// После самообновления юнит остаётся старым: установленная служба при запуске переписывает
/// его по текущей версии и делает daemon-reload (новые ограничения — со следующего перезапуска).
pub fn refresh_unit() {
    if !super::is_root() || std::env::current_exe().ok().as_deref() != Some(Path::new(BIN)) {
        return;
    }
    let Ok(old) = fs::read_to_string(UNIT) else { return };
    let mut text = unit_text(&unit_user(&old).unwrap_or_default());
    // строку запуска оставляем как была (вдруг там свои --port, --data)
    if let (Some(o), Some(n)) = (old.lines().find(|l| l.starts_with("ExecStart=")), text.lines().find(|l| l.starts_with("ExecStart="))) {
        text = text.replacen(n, o, 1);
    }
    match write_unit(&text) {
        Ok(true) => {
            if let Err(e) = run(&["systemctl", "daemon-reload"]) {
                println!("! {e}");
            }
        }
        Ok(false) => {}
        Err(e) => println!("! {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit() {
        let t = unit_text("ivan");
        assert!(t.contains("--user ivan\n") && t.contains("UMask=0077\n") && t.contains("NoNewPrivileges=yes\n"));
        assert!(t.contains("Environment=MALLOC_ARENA_MAX=2\n"));
        assert!(!t.contains("ProtectSystem") && !t.contains("ProtectHome") && !t.contains("PrivateTmp"));
        assert_eq!(unit_user(&t).as_deref(), Some("ivan"));
        assert_eq!(unit_user(&unit_text("")), None);
        assert_eq!(unit_user("ExecStart=/x run --user a;rm\n"), None);
    }
}
