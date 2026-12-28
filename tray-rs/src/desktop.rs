//! Значки, пункт меню приложений, автозапуск, запуск окна, единственный экземпляр.

use std::path::PathBuf;

pub const APP_ID: &str = "io.netmon.Netmon";

const COLORS: &[(&str, &str)] =
    &[("ok", "#2e9d57"), ("warn", "#e0a100"), ("bad", "#d93636"), ("off", "#8a8a8a"), ("learn", "#3478c6")];
const EXCL: &str = r##"<rect x="29" y="17" width="6" height="20" rx="3" fill="#fff"/><circle cx="32" cy="45" r="3.6" fill="#fff"/>"##;

fn mark(name: &str) -> &'static str {
    match name {
        "ok" => r##"<path d="M22 32l7 7 14-15" stroke="#fff" stroke-width="6" fill="none" stroke-linecap="round" stroke-linejoin="round"/>"##,
        "off" => r##"<path d="M24 24l16 16M40 24 24 40" stroke="#fff" stroke-width="6" stroke-linecap="round"/>"##,
        "learn" => r##"<circle cx="32" cy="32" r="9" fill="none" stroke="#fff" stroke-width="5"/><circle cx="32" cy="32" r="3" fill="#fff"/>"##,
        _ => EXCL,
    }
}

fn shield(color: &str, mark: &str) -> String {
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><path d="M32 4 8 13v17c0 15 10 26 24 30 14-4 24-15 24-30V13z" fill="{color}"/><path d="M32 10 14 17v13c0 11 7.5 20 18 23.5C42.5 50 50 41 50 30V17z" fill="#fff" fill-opacity=".18"/>{mark}</svg>"##
    )
}

fn home() -> PathBuf {
    std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from).unwrap_or_default()
}

fn xdg(var: &str, default: &str) -> PathBuf {
    std::env::var_os(var).map(PathBuf::from).unwrap_or_else(|| home().join(default))
}

pub fn icons_dir() -> PathBuf {
    xdg("XDG_DATA_HOME", ".local/share").join("netmon/icons")
}

/// Записать значки (только изменившиеся). Возвращает путь к «ok».
pub fn write_icons() -> PathBuf {
    let dir = icons_dir();
    let _ = std::fs::create_dir_all(&dir);
    for (name, color) in COLORS {
        let svg = shield(color, mark(name));
        let p = dir.join(format!("netmon-{name}.svg"));
        if std::fs::read_to_string(&p).ok().as_deref() != Some(svg.as_str()) {
            let _ = std::fs::write(&p, svg);
        }
    }
    dir.join("netmon-ok.svg")
}

fn me() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("netmon-tray"))
}

/// Окно netmon-gpui: рядом с этой программой или в /opt/netmon.
pub fn gpui_path() -> PathBuf {
    let name = if cfg!(windows) { "netmon-gpui.exe" } else { "netmon-gpui" };
    let near = me().parent().map(|d| d.join(name));
    if let Some(p) = near.filter(|p| p.exists()) {
        return p;
    }
    let opt = PathBuf::from("/opt/netmon").join(name);
    if opt.exists() {
        return opt;
    }
    PathBuf::from(name)
}

/// Открыть окно (оно само следит, чтобы было одно, и переключает вкладку).
pub fn open_window(frag: &str) -> bool {
    let frag = if frag.is_empty() { "overview" } else { frag };
    let mut c = std::process::Command::new(gpui_path());
    c.args(["--open", frag]).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        c.process_group(0);
    }
    match c.spawn() {
        // дождаться в отдельном потоке, чтобы не копились зомби
        Ok(mut ch) => {
            std::thread::spawn(move || ch.wait());
            true
        }
        Err(_) => false,
    }
}

pub fn install() -> i32 {
    let icon = write_icons();
    let apps = xdg("XDG_DATA_HOME", ".local/share").join("applications");
    let autostart = xdg("XDG_CONFIG_HOME", ".config").join("autostart");
    let _ = std::fs::create_dir_all(&apps);
    let _ = std::fs::create_dir_all(&autostart);
    let _ = std::fs::remove_file(apps.join("netmon.desktop"));
    let gpui = gpui_path();
    let me = me();
    let common = format!("Icon={}\nTerminal=false\nCategories=System;Security;Network;Monitor;\nStartupWMClass={APP_ID}\n",
        icon.display());
    let menu = netmon_i18n::tr!("[Desktop Entry]\nType=Application\nName=netmon\nComment=Какие программы куда выходят в сеть, тревоги, защита\n\
         Keywords=firewall;network;security;сеть;тревоги;\nExec={}\n{}StartupNotify=true\nActions=Alerts;Quit;\n\n\
         [Desktop Action Alerts]\nName=Тревоги\nExec={} --open alerts\n\n\
         [Desktop Action Quit]\nName=Закрыть netmon\nExec={} --quit\n", gpui.display(), common, gpui.display(), me.display());
    let auto = netmon_i18n::tr!("[Desktop Entry]\nType=Application\nName=netmon (значок у часов)\nExec={}\n{}NoDisplay=true\n\
         X-GNOME-Autostart-enabled=true\nX-GNOME-Autostart-Delay=5\n", me.display(), common);
    let ok = std::fs::write(apps.join(format!("{APP_ID}.desktop")), menu).is_ok()
        && std::fs::write(autostart.join("netmon-desktop.desktop"), auto).is_ok();
    if ok {
        println!("Добавлено: netmon в меню приложений, значок у часов запускается при входе.");
        0
    } else {
        eprintln!("Не удалось записать ярлыки в {} / {}", apps.display(), autostart.display());
        1
    }
}

pub fn uninstall() -> i32 {
    let apps = xdg("XDG_DATA_HOME", ".local/share").join("applications");
    let autostart = xdg("XDG_CONFIG_HOME", ".config").join("autostart");
    for p in [apps.join(format!("{APP_ID}.desktop")), apps.join("netmon.desktop"), autostart.join("netmon-desktop.desktop")] {
        let _ = std::fs::remove_file(p);
    }
    println!("Убрано из меню приложений и автозапуска.");
    0
}

/// Файл с pid работающего значка (в личной папке сеанса).
#[cfg_attr(not(unix), allow(dead_code))]
pub fn pid_file() -> PathBuf {
    let dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    dir.join("netmon-tray.pid")
}

#[cfg(unix)]
pub fn quit_running() -> i32 {
    let pid: i32 = std::fs::read_to_string(pid_file()).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    // проверяем, что это действительно наш значок, а не чужой процесс с тем же номером
    let ours = pid > 0
        && std::fs::read_link(format!("/proc/{pid}/exe")).ok().and_then(|p| p.file_name().map(|n| n.to_owned()))
            == me().file_name().map(|n| n.to_owned());
    if ours && unsafe { libc_kill(pid, 15) } == 0 {
        println!("Значок netmon закрыт.");
        0
    } else {
        println!("Значок netmon не запущен.");
        1
    }
}

#[cfg(unix)]
extern "C" {
    #[link_name = "kill"]
    fn libc_kill(pid: i32, sig: i32) -> i32;
}

#[cfg(not(unix))]
pub fn quit_running() -> i32 {
    0
}
