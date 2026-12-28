//! netmon на рабочем столе: значок у часов и уведомления с кнопками (замена netmon_desktop.py).
//!
//! Окно — netmon-gpui. Значок меняет цвет по состоянию, уведомления приходят с кнопками
//! «Разрешить» / «Заблокировать» / «Подробнее» (открывает окно на нужной тревоге).
//! Работает от обычного пользователя, говорит со службой через локальный API; токен служба
//! кладёт в /run/netmon/token (читает только этот пользователь). Пока значок на связи, служба
//! не шлёт свои уведомления — их показывает он.
//!
//!   netmon-tray              значок у часов (так запускается при входе в систему)
//!   netmon-tray --open [вкладка]  открыть окно (например: --open alerts)
//!   netmon-tray --quit       закрыть значок
//!   netmon-tray --install    добавить в меню приложений и автозапуск
//!   netmon-tray --uninstall  убрать оттуда

mod api;
mod desktop;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("--install") => desktop::install(),
        Some("--uninstall") => desktop::uninstall(),
        Some("--open") => {
            desktop::open_window(args.get(1).map(String::as_str).unwrap_or(""));
            0
        }
        Some("--quit") => desktop::quit_running(),
        Some("-h" | "--help") => {
            println!("netmon-tray [--open ВКЛАДКА | --quit | --install | --uninstall]");
            0
        }
        _ => run(),
    };
    std::process::exit(code);
}

#[cfg(target_os = "linux")]
fn run() -> i32 {
    linux::run()
}

#[cfg(windows)]
fn run() -> i32 {
    windows::run()
}

#[cfg(not(any(target_os = "linux", windows)))]
fn run() -> i32 {
    desktop::open_window("");
    0
}
