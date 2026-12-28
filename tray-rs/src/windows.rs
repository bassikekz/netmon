//! Windows: значок в области уведомлений (Shell_NotifyIcon), меню по правой кнопке,
//! всплывающие уведомления о тревогах. Только встроенные функции Windows.
use netmon_i18n::t as tl;

use crate::api::Api;
use crate::desktop;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{CreateBitmap, DeleteObject};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_ERROR, NIIF_INFO, NIIF_WARNING, NIM_ADD,
    NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const WM_TRAY: u32 = WM_APP + 1;
const WM_STATE: u32 = WM_APP + 2;
const NIN_BALLOONUSERCLICK: u32 = WM_USER + 5;

fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn copy_into(dst: &mut [u16], s: &str) {
    let w: Vec<u16> = s.encode_utf16().take(dst.len() - 1).collect();
    dst[..w.len()].copy_from_slice(&w);
    dst[w.len()] = 0;
}

#[derive(Default)]
struct Shared {
    state: Option<Value>,
    alerts: Vec<Value>,
    status: String,
    icon: &'static str,
    /// Уведомления, которые ещё не показаны.
    pending: Vec<Value>,
    /// Тревога последнего показанного уведомления (клик по нему открывает её).
    last_alert: Option<i64>,
    dnd_until: f64,
}

struct App {
    api: Api,
    sh: Mutex<Shared>,
    hwnd: Mutex<HWND>,
}

unsafe impl Send for App {}
unsafe impl Sync for App {}

static APP: OnceLock<Arc<App>> = OnceLock::new();

/// Цветной кружок 32×32 — значок состояния.
fn make_icon(kind: &str) -> HICON {
    let (r, g, b) = match kind {
        "ok" => (0x2e, 0x9d, 0x57),
        "warn" => (0xe0, 0xa1, 0x00),
        "bad" => (0xd9, 0x36, 0x36),
        "learn" => (0x34, 0x78, 0xc6),
        _ => (0x8a, 0x8a, 0x8a),
    };
    let mut px = vec![0u32; 32 * 32];
    for y in 0..32 {
        for x in 0..32 {
            let (dx, dy) = (x as f32 - 15.5, y as f32 - 15.5);
            if dx * dx + dy * dy <= 14.5 * 14.5 {
                px[y * 32 + x] = 0xff00_0000 | (r << 16) | (g << 8) | b;
            }
        }
    }
    let mask = vec![0u8; 32 * 32 / 8];
    unsafe {
        let color = CreateBitmap(32, 32, 1, 32, px.as_ptr() as _);
        let maskb = CreateBitmap(32, 32, 1, 1, mask.as_ptr() as _);
        let info = ICONINFO { fIcon: 1, xHotspot: 0, yHotspot: 0, hbmMask: maskb, hbmColor: color };
        let icon = CreateIconIndirect(&info);
        DeleteObject(color as _);
        DeleteObject(maskb as _);
        icon
    }
}

fn nid(hwnd: HWND) -> NOTIFYICONDATAW {
    let mut n: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    n.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    n.hWnd = hwnd;
    n.uID = 1;
    n
}

fn refresh(sh: &mut Shared) {
    let Some(s) = &sh.state else {
        sh.icon = "off";
        sh.status = tl("netmon: служба не отвечает").into();
        return;
    };
    let crit = s["alerts_by_severity"]["critical"].as_i64().unwrap_or(0);
    let n = s["alerts_new"].as_i64().unwrap_or(0);
    let learn = s["mode"] == "learn";
    sh.icon = if crit > 0 { "bad" } else if n > 0 { "warn" } else if learn { "learn" } else { "ok" };
    let mode = if learn { tl("Обучение") } else { tl("Наблюдение") };
    sh.status = if n > 0 { netmon_i18n::tr!("netmon — {}, новых тревог: {}", mode, n) } else { netmon_i18n::tr!("netmon — {}, тревог нет", mode) };
}

unsafe fn apply(hwnd: HWND, app: &App) {
    let mut sh = app.sh.lock().unwrap();
    let mut n = nid(hwnd);
    n.uFlags = NIF_ICON | NIF_TIP;
    n.hIcon = make_icon(sh.icon);
    copy_into(&mut n.szTip, &sh.status);
    Shell_NotifyIconW(NIM_MODIFY, &n);
    DestroyIcon(n.hIcon);
    let dnd = sh.dnd_until > now();
    for i in std::mem::take(&mut sh.pending) {
        let crit = i["urgency"] == "critical";
        if dnd && !crit {
            continue;
        }
        let mut b = nid(hwnd);
        b.uFlags = NIF_INFO;
        copy_into(&mut b.szInfoTitle, i["title"].as_str().unwrap_or("netmon"));
        copy_into(&mut b.szInfo, i["detail"].as_str().unwrap_or(""));
        b.dwInfoFlags = if crit { NIIF_ERROR } else if i["severity"] == "warning" { NIIF_WARNING } else { NIIF_INFO };
        Shell_NotifyIconW(NIM_MODIFY, &b);
        sh.last_alert = i["id"].as_i64();
    }
}

fn bg(f: impl FnOnce(&App) -> Result<Value, String> + Send + 'static) {
    std::thread::spawn(move || {
        if let Some(app) = APP.get() {
            if let Err(e) = f(app) {
                eprintln!("netmon: {e}");
            }
        }
    });
}

const ID_OPEN: usize = 1;
const ID_ACK: usize = 2;
const ID_QUIT: usize = 3;
const ID_DND: usize = 4;
const ID_ALL: usize = 5;
const ID_NOTIFY: usize = 10; // 10..13
const ID_ALERT: usize = 100; // 100..

unsafe fn show_menu(hwnd: HWND, app: &App) {
    let m = CreatePopupMenu();
    let add = |id: usize, text: &str, flags: u32| {
        let w = wide(text);
        AppendMenuW(m, MF_STRING | flags, id, w.as_ptr());
    };
    let (alerts, notify, dnd, status, n) = {
        let sh = app.sh.lock().unwrap();
        (sh.alerts.clone(), sh.state.as_ref().and_then(|s| s["settings"]["notify"].as_str().map(String::from)),
            sh.dnd_until > now(), sh.status.clone(), sh.state.as_ref().and_then(|s| s["alerts_new"].as_i64()).unwrap_or(0))
    };
    add(0, &status, MF_GRAYED);
    AppendMenuW(m, MF_SEPARATOR, 0, std::ptr::null());
    for (k, a) in alerts.iter().take(5).enumerate() {
        let t: String = format!("{} — {}", a["title"].as_str().unwrap_or(""), a["name"].as_str().unwrap_or("")).chars().take(70).collect();
        add(ID_ALERT + k, &t, 0);
    }
    if n > 5 {
        add(ID_ALL, &netmon_i18n::tr!("Все тревоги ({})…", n), 0);
    }
    if !alerts.is_empty() {
        add(ID_ACK, tl("Отметить всё просмотренным"), 0);
        AppendMenuW(m, MF_SEPARATOR, 0, std::ptr::null());
    }
    add(ID_OPEN, tl("Открыть netmon"), MF_DEFAULT);
    if let Some(cur) = notify {
        let sub = CreatePopupMenu();
        for (i, (v, l)) in [("all", tl("Все")), ("critical", tl("Только критичные")), ("off", tl("Выключены"))].iter().enumerate() {
            let w = wide(l);
            AppendMenuW(sub, MF_STRING | if cur == *v { MF_CHECKED } else { 0 }, ID_NOTIFY + i, w.as_ptr());
        }
        let w = wide(tl("Уведомления"));
        AppendMenuW(m, MF_POPUP, sub as usize, w.as_ptr());
        add(ID_DND, tl("Не беспокоить 1 час (кроме критичных)"), if dnd { MF_CHECKED } else { 0 });
    }
    AppendMenuW(m, MF_SEPARATOR, 0, std::ptr::null());
    add(ID_QUIT, tl("Закрыть netmon (служба продолжит работу)"), 0);
    let mut pt = POINT { x: 0, y: 0 };
    GetCursorPos(&mut pt);
    SetForegroundWindow(hwnd);
    let cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, std::ptr::null()) as usize;
    DestroyMenu(m);
    match cmd {
        ID_OPEN => {
            desktop::open_window("");
        }
        ID_ALL => {
            desktop::open_window("alerts");
        }
        ID_ACK => bg(|a| a.api.post("/api/ack_all", json!({}))),
        ID_DND => {
            let mut sh = app.sh.lock().unwrap();
            sh.dnd_until = if sh.dnd_until > now() { 0.0 } else { now() + 3600.0 };
        }
        ID_QUIT => PostQuitMessage(0),
        c if (ID_NOTIFY..ID_NOTIFY + 3).contains(&c) => {
            let v = ["all", "critical", "off"][c - ID_NOTIFY];
            bg(move |a| a.api.post("/api/settings", json!({"notify": v})));
        }
        c if c >= ID_ALERT => {
            if let Some(id) = alerts.get(c - ID_ALERT).and_then(|a| a["id"].as_i64()) {
                desktop::open_window(&format!("alert-{id}"));
            }
        }
        _ => {}
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let Some(app) = APP.get() else { return DefWindowProcW(hwnd, msg, wp, lp) };
    match msg {
        WM_STATE => {
            apply(hwnd, app);
            0
        }
        WM_TRAY => {
            match (lp as u32) & 0xffff {
                WM_LBUTTONUP => {
                    desktop::open_window("");
                }
                WM_RBUTTONUP | WM_CONTEXTMENU => show_menu(hwnd, app),
                NIN_BALLOONUSERCLICK => {
                    let a = app.sh.lock().unwrap().last_alert;
                    desktop::open_window(&a.map(|a| format!("alert-{a}")).unwrap_or_default());
                }
                _ => {}
            }
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

fn poll(app: Arc<App>) {
    let mut since: Option<u64> = None;
    loop {
        let r = (|| -> Result<(Value, Vec<Value>, Vec<Value>), String> {
            if since.is_none() {
                since = app.api.post("/api/tray", json!({"since": 1u64 << 60}))?["seq"].as_u64();
            }
            let t = app.api.post("/api/tray", json!({"since": since.unwrap_or(0)}))?;
            let s = app.api.get("/api/summary")?;
            let alerts = app.api.get("/api/alerts?status=new&limit=6")?.as_array().map(|a| a.iter().take(6).cloned().collect())
                .unwrap_or_default();
            let items = t["items"].as_array().cloned().unwrap_or_default();
            if let Some(m) = items.iter().filter_map(|i| i["seq"].as_u64()).max() {
                since = Some(m);
            }
            Ok((s, items, alerts))
        })();
        {
            let mut sh = app.sh.lock().unwrap();
            match r {
                Ok((s, items, alerts)) => {
                    netmon_i18n::set_lang(s["settings"]["lang"].as_str().unwrap_or("auto"));
                    sh.state = Some(s);
                    sh.alerts = alerts;
                    sh.pending.extend(items);
                }
                Err(_) => {
                    since = None;
                    sh.state = None;
                    sh.alerts.clear();
                }
            }
            refresh(&mut sh);
        }
        let hwnd = *app.hwnd.lock().unwrap();
        unsafe { PostMessageW(hwnd, WM_STATE, 0, 0) };
        std::thread::sleep(Duration::from_secs(3));
    }
}

pub fn run() -> i32 {
    unsafe {
        // один значок на сеанс
        let mutex_name = wide("Local\\netmon-tray");
        let h = windows_sys::Win32::System::Threading::CreateMutexW(std::ptr::null(), 1, mutex_name.as_ptr());
        if h.is_null() || windows_sys::Win32::Foundation::GetLastError() == windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS {
            desktop::open_window("");
            return 0;
        }
        let inst = GetModuleHandleW(std::ptr::null());
        let cls = wide("netmon-tray");
        let wc = WNDCLASSW { lpfnWndProc: Some(wndproc), hInstance: inst, lpszClassName: cls.as_ptr(), ..std::mem::zeroed() };
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(0, cls.as_ptr(), cls.as_ptr(), 0, 0, 0, 0, 0, HWND_MESSAGE, std::ptr::null_mut(), inst,
            std::ptr::null());
        let app = Arc::new(App { api: Api::new(), sh: Mutex::new(Shared { icon: "off", status: "netmon".into(), ..Default::default() }),
            hwnd: Mutex::new(hwnd) });
        let _ = APP.set(app.clone());
        let mut n = nid(hwnd);
        n.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
        n.uCallbackMessage = WM_TRAY;
        n.hIcon = make_icon("off");
        copy_into(&mut n.szTip, tl("netmon: подключение к службе…"));
        Shell_NotifyIconW(NIM_ADD, &n);
        DestroyIcon(n.hIcon);
        std::thread::spawn(move || poll(app));
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        let n = nid(hwnd);
        Shell_NotifyIconW(NIM_DELETE, &n);
    }
    0
}
