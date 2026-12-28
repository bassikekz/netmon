//! USB: новые устройства, BadUSB (флешка/кабель, который притворяется клавиатурой), сетевые
//! USB-адаптеры. Linux: события ядра (netlink NETLINK_KOBJECT_UEVENT) будят опрос
//! /sys/bus/usb/devices; без событий — опрос раз в 2 с.
//!
//! При первом запуске все подключённые устройства считаются своими. Режим защиты (usb_guard):
//! новая клавиатура сразу отключается (authorized = 0) до разрешения в тревоге — до того, как
//! успеет «напечатать» команды. Запись в /sys требует root.
use crate::l10n::tl;

use super::add_row;
use crate::engine::Engine;
use crate::explain::Flag;
use crate::store::now;
use crate::sys::SourceStatus;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const BASE: &str = "/sys/bus/usb/devices";

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const NET_DRIVERS: &[&str] = &["cdc_ether", "rndis_host", "cdc_ncm", "ax88179_178a", "r8152", "asix", "cdc_mbim",
    "qmi_wwan", "ipheth", "usbnet", "mt7601u", "rtl8xxxu", "rt2800usb", "ath9k_htc", "mt76x0u", "mt76x2u",
    "rtw88_8822bu", "rtw88_8821cu", "88XXau", "8812au"];

pub fn class_name(c: &str) -> &str {
    match c {
        "01" => tl("звук"),
        "02" => tl("сеть (CDC)"),
        "03" => tl("ввод (HID)"),
        "06" => tl("камера/фото"),
        "07" => tl("принтер"),
        "08" => tl("накопитель"),
        "09" => tl("хаб"),
        "0a" => tl("данные (CDC)"),
        "0b" => tl("смарт-карта"),
        "0e" => tl("видео"),
        "e0" => tl("беспроводной адаптер"),
        "ef" => tl("составное"),
        "fe" => tl("служебное"),
        "ff" => tl("своё (vendor)"),
        "0d" => tl("безопасность"),
        "dc" => tl("диагностика"),
        x => x,
    }
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Dev {
    pub key: String,
    pub port: String,
    pub vid: String,
    pub pid: String,
    pub serial: String,
    pub maker: String,
    pub product: String,
    pub classes: Vec<String>,
    pub drivers: Vec<String>,
    pub keyboard: bool,
    pub authorized: bool,
}

impl Dev {
    pub fn name(&self) -> String {
        let n: Vec<&str> = [self.maker.as_str(), self.product.as_str()].into_iter().filter(|x| !x.is_empty()).collect();
        if n.is_empty() { format!("{}:{}", self.vid, self.pid) } else { n.join(" ") }
    }

    pub fn describe(&self) -> String {
        if self.classes.is_empty() {
            "?".into()
        } else {
            self.classes.iter().map(|c| class_name(c)).collect::<Vec<_>>().join(", ")
        }
    }
}

/// Что сказать о новом устройстве (без побочных действий).
pub struct Plan {
    pub sev: &'static str,
    pub title: &'static str,
    pub reasons: Vec<Flag>,
    /// Клавиатура: при включённой защите её надо отключить.
    pub keyboard: bool,
}

pub fn plan(d: &Dev) -> Plan {
    let has = |c: &str| d.classes.iter().any(|x| x == c);
    let net = d.drivers.iter().any(|x| NET_DRIVERS.contains(&x.as_str())) || has("e0") || (has("02") && has("0a"));
    let hid = has("03");
    let other: Vec<&str> = d.classes.iter().filter(|c| c.as_str() != "03").map(|c| class_name(c)).collect();
    let mut reasons: Vec<Flag> = Vec::new();
    let mut sev = "warning";
    let title;
    let mut keyboard = false;
    if hid && d.keyboard {
        keyboard = true;
        title = if other.is_empty() { tl("Подключена новая клавиатура") } else { tl("Устройство притворяется клавиатурой (BadUSB?)") };
        if !other.is_empty() {
            sev = "critical";
            reasons.push(("critical", tr!("Одно устройство — и клавиатура, и {}. Обычные клавиатуры так не делают.", other.join(", "))));
        }
        reasons.push(("serious", tl("Компьютер доверяет любой клавиатуре: устройство BadUSB (флешка, кабель зарядки, \
            «мышь») может за секунду напечатать и выполнить команды.").into()));
    } else if net {
        title = tl("Подключён сетевой USB-адаптер");
        reasons.push(("serious", tl("Трафик может пойти через этот адаптер в обход Wi-Fi. Атакующие используют такие \
            «флешки» (LAN Turtle, Bash Bunny), чтобы перехватить трафик или открыть доступ в вашу сеть.").into()));
        reasons.push(("info", tl("Телефон в режиме USB-модема выглядит так же.").into()));
    } else if has("08") {
        title = tl("Подключён USB-накопитель");
        sev = "info";
        reasons.push(("info", tl("Файлы с флешки могут быть заражены; не запускайте с неё программы и не открывайте \
            документы с макросами.").into()));
    } else {
        title = tl("Подключено новое USB-устройство");
        sev = "info";
    }
    let serial = if d.serial.is_empty() { String::new() } else { tr!(", серийный {}", d.serial) };
    let drivers = if d.drivers.is_empty() { "—".to_string() } else { d.drivers.join(", ") };
    reasons.push(("info", tr!("{} ({}:{}{}) — {}; драйверы: {}; порт {}.", d.name(), d.vid, d.pid, serial, d.describe(), drivers, d.port)));
    Plan { sev, title, reasons, keyboard }
}

/// Обойти /sys/bus/usb/devices (base — для тестов).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn scan(base: &str) -> BTreeMap<String, Dev> {
    use super::{fname, ls};
    let r = |p: &std::path::Path, f: &str| super::read(p.join(f)).map(|s| s.trim().to_string()).unwrap_or_default();
    let mut out = BTreeMap::new();
    for d in ls(base) {
        let name = fname(&d);
        if name.contains(':') || !d.join("idVendor").exists() {
            continue;
        }
        if r(&d, "bDeviceClass") == "09" {
            continue; // хабы
        }
        let (vid, pid, serial) = (r(&d, "idVendor"), r(&d, "idProduct"), r(&d, "serial"));
        let mut ifs: Vec<String> = Vec::new();
        let mut drivers: Vec<String> = Vec::new();
        let mut kbd = false;
        let pref = format!("{name}:");
        for i in ls(&d).into_iter().filter(|i| fname(i).starts_with(&pref)) {
            let c = r(&i, "bInterfaceClass");
            if c == "03" && r(&i, "bInterfaceProtocol") == "01" {
                kbd = true;
            }
            ifs.push(c);
            if let Ok(l) = std::fs::read_link(i.join("driver")) {
                drivers.push(fname(&l));
            }
        }
        ifs.sort();
        ifs.dedup();
        drivers.sort();
        drivers.dedup();
        let key = format!("{vid}:{pid}:{}", if serial.is_empty() { &name } else { &serial });
        out.insert(key.clone(), Dev {
            key,
            port: name.clone(),
            vid,
            pid,
            serial,
            maker: r(&d, "manufacturer"),
            product: r(&d, "product"),
            classes: ifs,
            drivers,
            keyboard: kbd,
            authorized: r(&d, "authorized") != "0",
        });
    }
    out
}

/// Включить/отключить устройство (нужен root). base — для тестов.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn set_authorized_in(base: &str, port: &str, on: bool) -> bool {
    if port.is_empty() || port.contains('/') || port.contains("..") {
        return false;
    }
    std::fs::write(std::path::Path::new(base).join(port).join("authorized"), if on { "1" } else { "0" }).is_ok()
}

#[cfg(target_os = "linux")]
fn set_authorized(port: &str, on: bool) -> bool {
    set_authorized_in(BASE, port, on)
}

#[cfg(not(target_os = "linux"))]
fn set_authorized(_port: &str, _on: bool) -> bool {
    false
}

#[derive(Default)]
pub struct Usb {
    present: Mutex<BTreeMap<String, Dev>>,
    active: AtomicBool,
    error: Mutex<Option<String>>,
}

impl Usb {
    pub fn start(self: Arc<Self>, e: Arc<Engine>) -> SourceStatus {
        #[cfg(target_os = "linux")]
        {
            if !std::path::Path::new(BASE).is_dir() {
                *self.error.lock().unwrap() = Some(tl("нет /sys/bus/usb").into());
                return SourceStatus { name: "usb", ok: false, error: Some(tl("USB: нет /sys/bus/usb").into()) };
            }
            let me = self.clone();
            std::thread::Builder::new().name("usb".into()).spawn(move || me.run(e)).ok();
            SourceStatus { name: "usb", ok: true, error: None }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = e;
            let msg = tl("USB-устройства в Windows пока не отслеживаются").to_string();
            *self.error.lock().unwrap() = Some(msg.clone());
            SourceStatus { name: "usb", ok: false, error: Some(msg) }
        }
    }

    #[cfg(target_os = "linux")]
    fn run(&self, e: Arc<Engine>) {
        let ev = uevent::Uevents::open();
        if let Err(er) = &ev {
            eprintln!("! usb: события ядра недоступны ({er}), опрос раз в 2 с");
        }
        let mut first = super::state_get(&e, "usb_known").as_object().is_none_or(|m| m.is_empty());
        loop {
            self.poll(&e, first);
            first = false;
            match &ev {
                // проснуться по событию USB (или раз в 30 с), затем дождаться тишины:
                // интерфейсы устройства приходят отдельными событиями сразу после него
                Ok(u) => {
                    if u.wait_usb(30_000) {
                        let t0 = std::time::Instant::now();
                        while u.wait_usb(300) && t0.elapsed().as_millis() < 2000 {}
                    }
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_secs(2)),
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn poll(&self, e: &Arc<Engine>, first: bool) {
        let now_devs = scan(BASE);
        self.active.store(true, Ordering::Relaxed);
        let old = self.present.lock().unwrap().clone();
        for (k, d) in &now_devs {
            if !old.contains_key(k) {
                self.new_device(e, d, first);
            }
        }
        for (k, d) in &old {
            if !now_devs.contains_key(k) {
                add_row(e, "usb_events", json!({"ts": now(), "key": k, "event": "removed", "name": d.name(),
                    "classes": "", "alert_id": null}));
            }
        }
        *self.present.lock().unwrap() = now_devs;
        if first {
            super::state_update(e, "usb_known", |_| ());
        }
    }

    fn remember(e: &Engine, key: &str, name: &str, classes: &[String]) {
        super::state_update(e, "usb_known", |m| {
            m[key] = json!({"name": name, "classes": classes, "ts": now()});
        });
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn new_device(&self, e: &Arc<Engine>, d: &Dev, silent: bool) {
        let name = d.name();
        let known = super::state_get(e, "usb_known").get(&d.key).is_some();
        let mut aid = None;
        if silent || known {
            if !known {
                Self::remember(e, &d.key, &name, &d.classes);
            }
        } else {
            aid = self.alert(e, d, &name);
        }
        add_row(e, "usb_events", json!({"ts": now(), "key": d.key, "event": "added", "name": name,
            "classes": d.describe(), "alert_id": aid}));
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn alert(&self, e: &Arc<Engine>, d: &Dev, name: &str) -> Option<i64> {
        let mut pl = plan(d);
        let mut blocked = false;
        if pl.keyboard && e.get_setting("usb_guard") == true {
            blocked = set_authorized(&d.port, false);
            if blocked {
                pl.reasons.insert(0, ("serious", tl("Защита USB включена: устройство отключено до вашего решения — \
                    оно ничего не напечатает.").into()));
            }
        }
        if pl.sev == "info" {
            Self::remember(e, &d.key, name, &d.classes);
            return None;
        }
        let mut acts = vec![json!({"label": tl("✅ Это моё устройство (разрешить)"), "type": "usb_allow", "key": d.key,
            "port": d.port})];
        if !blocked {
            acts.push(json!({"label": tl("⛔ Отключить устройство"), "type": "usb_block", "key": d.key, "port": d.port}));
        }
        e.raise(pl.sev, "usb", "(USB)", &format!("usb:{}", d.key), pl.title, name, pl.reasons, acts, None, None)
    }

    /// Действие тревоги «Это моё устройство».
    pub fn allow(&self, e: &Arc<Engine>, act: &Value) -> Result<(), String> {
        let key = act["key"].as_str().ok_or(tl("нет ключа устройства"))?;
        let d = self.present.lock().unwrap().get(key).cloned();
        let (name, classes) = match &d {
            Some(d) => (d.name(), d.classes.clone()),
            None => (key.to_string(), Vec::new()),
        };
        Self::remember(e, key, &name, &classes);
        set_authorized(act["port"].as_str().unwrap_or(""), true);
        Ok(())
    }

    /// Действие тревоги «Отключить устройство».
    pub fn block(&self, act: &Value) -> Result<(), String> {
        if !set_authorized(act["port"].as_str().unwrap_or(""), false) {
            return Err(tl("не удалось отключить устройство (нужен root)").into());
        }
        Ok(())
    }

    /// Сколько подключённых устройств ещё не разрешено (поле сводки usb_new).
    pub fn new_count(&self, e: &Engine) -> usize {
        let known = super::state_get(e, "usb_known");
        self.present.lock().unwrap().keys().filter(|k| known.get(k.as_str()).is_none()).count()
    }

    pub fn status(&self, e: &Engine) -> Value {
        let known = super::state_get(e, "usb_known");
        let present = self.present.lock().unwrap().clone();
        let mut devs: Vec<&Dev> = present.values().collect();
        devs.sort_by(|a, b| a.port.cmp(&b.port));
        let list: Vec<Value> = devs
            .iter()
            .map(|d| {
                let mut v = serde_json::to_value(d).unwrap_or(json!({}));
                v["name"] = json!(d.name());
                v["what"] = json!(d.describe());
                v["known"] = json!(known.get(&d.key).is_some());
                v
            })
            .collect();
        json!({"active": self.active.load(Ordering::Relaxed), "error": *self.error.lock().unwrap(),
            "devices": list, "guard": e.get_setting("usb_guard") == true})
    }
}

#[cfg(target_os = "linux")]
mod uevent {
    //! События ядра (как у udev): сокет NETLINK_KOBJECT_UEVENT, группа 1.
    use std::io;

    const NETLINK_KOBJECT_UEVENT: i32 = 15;

    pub struct Uevents {
        fd: i32,
    }

    impl Uevents {
        pub fn open() -> io::Result<Self> {
            let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let u = Uevents { fd };
            let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            sa.nl_family = libc::AF_NETLINK as u16;
            sa.nl_groups = 1;
            let r = unsafe {
                libc::bind(fd, &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32)
            };
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(u)
        }

        /// Ждать событие подсистемы usb до timeout мс. true — было.
        pub fn wait_usb(&self, timeout_ms: i32) -> bool {
            let mut buf = vec![0u8; 16384];
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms as u64);
            loop {
                let left = deadline.saturating_duration_since(std::time::Instant::now()).as_millis() as i32;
                if left <= 0 {
                    return false;
                }
                let mut pfd = libc::pollfd { fd: self.fd, events: libc::POLLIN, revents: 0 };
                let r = unsafe { libc::poll(&mut pfd, 1, left) };
                if r <= 0 {
                    if r < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return false;
                }
                let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut _, buf.len(), libc::MSG_DONTWAIT) };
                if n <= 0 {
                    continue;
                }
                if is_usb(&buf[..n as usize]) {
                    return true;
                }
            }
        }
    }

    /// Сообщение ядра: «действие@путь\0КЛЮЧ=значение\0…».
    pub fn is_usb(msg: &[u8]) -> bool {
        msg.split(|&b| b == 0).any(|f| f == b"SUBSYSTEM=usb")
    }

    impl Drop for Uevents {
        fn drop(&mut self) {
            unsafe { libc::close(self.fd) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(classes: &[&str], drivers: &[&str], kbd: bool) -> Dev {
        Dev {
            key: "1234:5678:SN".into(),
            port: "3-2".into(),
            vid: "1234".into(),
            pid: "5678".into(),
            serial: "SN".into(),
            maker: "ACME".into(),
            product: "Thing".into(),
            classes: classes.iter().map(|s| s.to_string()).collect(),
            drivers: drivers.iter().map(|s| s.to_string()).collect(),
            keyboard: kbd,
            authorized: true,
        }
    }

    #[test]
    fn plans() {
        let p = plan(&dev(&["03"], &["usbhid"], true));
        assert_eq!((p.sev, p.title, p.keyboard), ("warning", "Подключена новая клавиатура", true));
        let p = plan(&dev(&["03", "08"], &["usbhid", "usb-storage"], true));
        assert_eq!(p.sev, "critical");
        assert!(p.reasons[0].1.contains("накопитель"));
        let p = plan(&dev(&["ff"], &["r8152"], false));
        assert_eq!(p.title, "Подключён сетевой USB-адаптер");
        let p = plan(&dev(&["08"], &["usb-storage"], false));
        assert_eq!(p.sev, "info");
        let p = plan(&dev(&["03"], &["usbhid"], false)); // мышь
        assert_eq!(p.sev, "info");
        assert!(p.reasons.last().unwrap().1.contains("ACME Thing (1234:5678, серийный SN) — ввод (HID); драйверы: usbhid; порт 3-2."));
    }

    #[cfg(unix)]
    #[test]
    fn scan_fake_sysfs() {
        let base = std::env::temp_dir().join(format!("netmon-usb-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let w = |p: &str, v: &str| {
            let f = base.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, format!("{v}\n")).unwrap();
        };
        // хаб — пропускается
        w("usb1/idVendor", "1d6b");
        w("usb1/bDeviceClass", "09");
        // клавиатура + накопитель
        w("3-2/idVendor", "1234");
        w("3-2/idProduct", "abcd");
        w("3-2/manufacturer", "Evil");
        w("3-2/bDeviceClass", "00");
        w("3-2/authorized", "1");
        w("3-2/3-2:1.0/bInterfaceClass", "03");
        w("3-2/3-2:1.0/bInterfaceProtocol", "01");
        w("3-2/3-2:1.1/bInterfaceClass", "08");
        std::fs::create_dir_all(base.join("drv/usbhid")).unwrap();
        std::os::unix::fs::symlink(base.join("drv/usbhid"), base.join("3-2/3-2:1.0/driver")).unwrap();
        std::fs::create_dir_all(base.join("3-2:1.0")).unwrap(); // интерфейс в корне — пропуск
        let m = scan(base.to_str().unwrap());
        assert_eq!(m.len(), 1);
        let d = &m["1234:abcd:3-2"];
        assert!(d.keyboard);
        assert_eq!(d.classes, vec!["03", "08"]);
        assert_eq!(d.drivers, vec!["usbhid"]);
        assert_eq!(d.name(), "Evil");
        assert!(set_authorized_in(base.to_str().unwrap(), "3-2", false));
        assert!(!scan(base.to_str().unwrap())["1234:abcd:3-2"].authorized);
        assert!(!set_authorized_in(base.to_str().unwrap(), "../x", false));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uevent_parse() {
        assert!(uevent::is_usb(b"add@/devices/pci/usb3/3-2\0ACTION=add\0SUBSYSTEM=usb\0DEVTYPE=usb_device\0"));
        assert!(!uevent::is_usb(b"add@/devices/x\0ACTION=add\0SUBSYSTEM=usbmisc\0"));
    }
}
