//! Linux: значок через StatusNotifierItem (D-Bus; в GNOME — расширение AppIndicator, в Ubuntu
//! включено), уведомления через org.freedesktop.Notifications. Без GTK и Python.
use netmon_i18n::t as tl;

use crate::api::Api;
use crate::desktop::{self, APP_ID};
use ksni::blocking::TrayMethods;
use ksni::menu::{CheckmarkItem, RadioGroup, RadioItem, StandardItem, Submenu};
use ksni::MenuItem;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use futures_util::StreamExt;
use zbus::{block_on, Connection, Proxy, Variant};

const NOTIFY_LABEL: &[(&str, &str)] = &[("all", "Все"), ("critical", "Только критичные"), ("off", "Выключены")];
const ASK_LABEL: &[(&str, &str)] = &[("off", "Нет"), ("unpackaged", "Скачанные и собранные"), ("all", "Все новые")];

fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

fn sev_mark(s: &str) -> &'static str {
    match s {
        "critical" => "▲",
        "warning" => "●",
        _ => "·",
    }
}

/// Уведомление: тревога и кнопки (ключ действия, подпись).
type Note = (Option<i64>, Vec<(String, String)>);

struct Ctx {
    api: Api,
    bus: Option<Connection>,
    notes: Mutex<HashMap<u32, Note>>,
    dnd_until: Mutex<f64>,
}

impl Ctx {
    fn proxy(&self) -> Option<Proxy<'_>> {
        let bus = self.bus.as_ref()?;
        block_on(Proxy::new(bus, "org.freedesktop.Notifications", "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications")).ok()
    }

    /// Показать уведомление. urgency: 0 — низкая, 1 — обычная, 2 — критичная.
    fn popup(&self, title: &str, body: &str, urgency: u8, aid: Option<i64>, acts: Vec<(String, String)>) {
        let Some(p) = self.proxy() else {
            eprintln!("уведомление: нет сеансовой шины D-Bus");
            return;
        };
        let mut actions: Vec<String> = vec!["default".into(), tl("Открыть").into()];
        for (k, label) in &acts {
            let clean: String = label.trim_start_matches(|c: char| !(c.is_alphanumeric() || c == '«' || c == '('))
                .chars().take(40).collect();
            actions.push(k.clone());
            actions.push(clean);
        }
        let mut hints: HashMap<&str, Variant> = HashMap::new();
        hints.insert("urgency", Variant::U8(urgency));
        hints.insert("desktop-entry", Variant::from(APP_ID));
        let icon = desktop::icons_dir().join(match urgency {
            2 => "netmon-bad.svg",
            1 => "netmon-warn.svg",
            _ => "netmon-ok.svg",
        });
        let body: String = body.chars().take(600).collect();
        let body = body.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        let timeout: i32 = if urgency < 2 { -1 } else { 0 };
        let r: zbus::Result<u32> = block_on(p.call("Notify", &("netmon", 0u32, icon.to_string_lossy().as_ref(), title,
            body.as_str(), actions, hints, timeout)));
        match r {
            Ok(nid) => {
                let mut n = self.notes.lock().unwrap();
                n.insert(nid, (aid, acts));
                if n.len() > 200 {
                    if let Some(k) = n.keys().min().copied() {
                        n.remove(&k);
                    }
                }
            }
            Err(e) => eprintln!("уведомление: {e}"),
        }
    }

    /// Уведомление о тревоге из очереди службы (/api/tray).
    fn show_item(&self, i: &Value) {
        let crit = i["urgency"] == "critical";
        if *self.dnd_until.lock().unwrap() > now() && !crit {
            return;
        }
        let allow = i["actions"].as_array().cloned().unwrap_or_default();
        let ty = |a: &Value| a["type"].as_str().unwrap_or("").to_string();
        let prim = allow.iter().position(|a| {
            let t = ty(a);
            !["ack", "mute", "kill", "ask_keep"].contains(&t.as_str()) && !t.starts_with("block")
        });
        let danger = allow.iter().position(|a| {
            let t = ty(a);
            t.starts_with("block") || t == "kill" || t == "ask_keep"
        });
        let mut acts = Vec::new();
        let id = i["id"].as_i64();
        if let Some(id) = id {
            for n in [prim, danger].into_iter().flatten() {
                acts.push((format!("r:{id}:{n}"), allow[n]["label"].as_str().unwrap_or("").to_string()));
            }
            acts.push((format!("o:alert-{id}"), tl("Подробнее").into()));
        } else if let Some(f) = i["frag"].as_str() {
            acts.push((format!("o:{f}"), tl("Подробнее").into())); // тревога с другого компьютера
        }
        let urg = if crit { 2 } else if i["urgency"] == "low" { 0 } else { 1 };
        self.popup(i["title"].as_str().unwrap_or("netmon"), i["detail"].as_str().unwrap_or(""), urg, id, acts);
    }

    fn bg(self: &Arc<Self>, f: impl FnOnce(&Ctx) -> Result<Value, String> + Send + 'static,
        done: Option<Box<dyn FnOnce(&Ctx, Value) + Send>>) {
        let me = self.clone();
        std::thread::spawn(move || match f(&me) {
            Ok(v) => {
                if let Some(d) = done {
                    d(&me, v)
                }
            }
            Err(e) => me.popup(tl("netmon: не получилось"), &e.chars().take(200).collect::<String>(), 1, None, vec![]),
        });
    }

    /// Нажатия кнопок в уведомлениях.
    fn listen_actions(self: Arc<Self>) {
        let Some(p) = self.proxy() else { return };
        let Ok(mut closed) = block_on(p.receive_signal("NotificationClosed")) else { return };
        let me = self.clone();
        std::thread::spawn(move || {
            while let Some(m) = block_on(closed.next()) {
                if let Ok((nid, _reason)) = m.body().deserialize::<(u32, u32)>() {
                    me.notes.lock().unwrap().remove(&nid);
                }
            }
        });
        let Ok(mut sig) = block_on(p.receive_signal("ActionInvoked")) else { return };
        while let Some(m) = block_on(sig.next()) {
            let Ok((nid, key)) = m.body().deserialize::<(u32, String)>() else { continue };
            let Some((aid, acts)) = self.notes.lock().unwrap().remove(&nid) else { continue };
            if key == "default" {
                let frag = acts.iter().find_map(|(k, _)| k.strip_prefix("o:").map(String::from)).unwrap_or_default();
                desktop::open_window(&aid.map(|a| format!("alert-{a}")).unwrap_or(frag));
            } else if let Some(f) = key.strip_prefix("o:") {
                desktop::open_window(f);
            } else if let Some(rest) = key.strip_prefix("r:") {
                let mut it = rest.split(':');
                let (Some(a), Some(n)) = (it.next().and_then(|x| x.parse::<i64>().ok()), it.next().and_then(|x| x.parse::<u64>().ok()))
                else { continue };
                self.bg(move |c| c.api.post("/api/resolve", json!({"id": a, "action": n})),
                    Some(Box::new(|c: &Ctx, r: Value| {
                        let msg = match r["status"].as_str() {
                            Some("allowed") => tl("Разрешено и добавлено в профиль."),
                            Some("blocked") => tl("Заблокировано. Снять — во вкладке «Блокировки»."),
                            _ => tl("Выполнено."),
                        };
                        c.popup(tl("netmon: готово"), msg, 0, None, vec![]);
                    })));
            }
            let _: zbus::Result<()> = block_on(p.call("CloseNotification", &(nid,)));
        }
    }
}

struct NetTray {
    ctx: Arc<Ctx>,
    state: Option<Value>,
    alerts: Vec<Value>,
    status: String,
    icon: &'static str,
}

fn problems(s: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(e) = s["bpf_error"].as_str() {
        out.push(netmon_i18n::tr!("сбор данных не работает: {}", e));
    }
    if let Some(g) = s["bpf_groups"].as_object() {
        for (name, st) in g {
            if name != "ask" && st["ok"] == false {
                out.push(netmon_i18n::tr!("источник «{}» не работает", name));
            }
        }
    }
    out
}

fn hhmm(t: f64) -> String {
    // местное время без внешних библиотек: смещение пояса из localtime_r
    #[repr(C)]
    struct Tm {
        sec: i32, min: i32, hour: i32, mday: i32, mon: i32, year: i32, wday: i32, yday: i32, isdst: i32,
        gmtoff: i64, zone: *const i8,
    }
    extern "C" {
        fn localtime_r(t: *const i64, tm: *mut Tm) -> *mut Tm;
    }
    let tt = t as i64;
    let mut tm = Tm { sec: 0, min: 0, hour: 0, mday: 0, mon: 0, year: 0, wday: 0, yday: 0, isdst: 0, gmtoff: 0,
        zone: std::ptr::null() };
    unsafe { localtime_r(&tt, &mut tm) };
    format!("{:02}:{:02}", tm.hour, tm.min)
}

impl NetTray {
    fn refresh(&mut self) {
        let Some(s) = &self.state else {
            self.icon = "off";
            self.status = tl("Служба не отвечает").into();
            return;
        };
        let sev = &s["alerts_by_severity"];
        let crit = sev["critical"].as_i64().unwrap_or(0);
        let probs = problems(s);
        let n = s["alerts_new"].as_i64().unwrap_or(0);
        let learn = s["mode"] == "learn";
        self.icon = if !probs.is_empty() || crit > 0 {
            "bad"
        } else if n > 0 {
            "warn"
        } else if learn {
            "learn"
        } else {
            "ok"
        };
        let mut mode = if learn { tl("Обучение").to_string() } else { tl("Наблюдение").to_string() };
        if let (true, Some(u)) = (learn, s["until"].as_f64()) {
            mode += &netmon_i18n::tr!(" до {}", hhmm(u));
        }
        let mut status = if n > 0 {
            netmon_i18n::tr!("{} · новых тревог: {}{}", mode, n, if crit > 0 { netmon_i18n::tr!(", критичных {}", crit) } else { String::new() })
        } else {
            netmon_i18n::tr!("{} · тревог нет", mode)
        };
        if let Some(p) = probs.first() {
            status = format!("⚠ {p}\n{status}");
        }
        self.status = status;
    }

    fn set_setting(&self, k: &'static str, v: &'static str) {
        self.ctx.bg(move |c| c.api.post("/api/settings", json!({k: v})), None);
    }
}

fn item(label: impl Into<String>, act: Option<Box<dyn Fn(&mut NetTray, Option<String>) + Send>>) -> MenuItem<NetTray> {
    let enabled = act.is_some();
    StandardItem { label: label.into(), enabled, activate: act.unwrap_or_else(|| Box::new(|_, _| {})), ..Default::default() }
        .into()
}

fn open(frag: &'static str) -> Option<Box<dyn Fn(&mut NetTray, Option<String>) + Send>> {
    Some(Box::new(move |_, _| {
        desktop::open_window(frag);
    }))
}

fn radio(title: &str, options: &'static [(&'static str, &'static str)], cur: &str,
    key: &'static str) -> MenuItem<NetTray> {
    Submenu {
        label: title.into(),
        submenu: vec![RadioGroup {
            selected: options.iter().position(|(v, _)| *v == cur).unwrap_or(0),
            select: Box::new(move |t: &mut NetTray, i, _| {
                if let Some((v, _)) = options.get(i) {
                    if let Some(s) = t.state.as_mut() {
                        s["settings"][key] = json!(v);
                    }
                    t.set_setting(key, v);
                }
            }),
            options: options.iter().map(|(_, l)| RadioItem { label: tl(l).to_string(), ..Default::default() }).collect(),
        }
        .into()],
        ..Default::default()
    }
    .into()
}

impl ksni::Tray for NetTray {
    fn id(&self) -> String {
        "netmon".into()
    }
    fn title(&self) -> String {
        "netmon".into()
    }
    fn category(&self) -> ksni::Category {
        ksni::Category::SystemServices
    }
    fn icon_theme_path(&self) -> String {
        desktop::icons_dir().to_string_lossy().into_owned()
    }
    fn icon_name(&self) -> String {
        format!("netmon-{}", self.icon)
    }
    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip { title: "netmon".into(), description: self.status.clone(), ..Default::default() }
    }
    fn activate(&mut self, _x: i32, _y: i32, _token: Option<String>) {
        desktop::open_window("");
    }
    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut m: Vec<MenuItem<Self>> = self.status.lines().map(|l| item(l, None)).collect();
        m.push(MenuItem::Separator);
        if let Some(s) = &self.state {
            for a in self.alerts.iter().take(5) {
                let t = format!("{} {} — {}", sev_mark(a["severity"].as_str().unwrap_or("")), a["title"].as_str().unwrap_or(""),
                    a["name"].as_str().unwrap_or(""));
                let label = if t.chars().count() > 70 { format!("{}…", t.chars().take(70).collect::<String>()) } else { t };
                let aid = a["id"].as_i64().unwrap_or(0);
                m.push(item(label, Some(Box::new(move |_, _| {
                    desktop::open_window(&format!("alert-{aid}"));
                }))));
            }
            let n = s["alerts_new"].as_i64().unwrap_or(0);
            if n > 5 {
                m.push(item(netmon_i18n::tr!("Все тревоги ({})…", n), open("alerts")));
            }
            if !self.alerts.is_empty() {
                m.push(item(tl("Отметить всё просмотренным"), Some(Box::new(|t: &mut NetTray, _| {
                    t.ctx.bg(|c| c.api.post("/api/ack_all", json!({})), None);
                }))));
                m.push(MenuItem::Separator);
            }
        }
        m.push(item(tl("Открыть netmon"), open("")));
        if let Some(s) = &self.state {
            for (label, frag) in [(tl("Куда ходят программы"), "dests"), (tl("Устройства"), "devices"), (tl("Проверка системы"), "audit"),
                (tl("ИИ-разбор"), "ai"), (tl("Настройки"), "settings")] {
                m.push(item(format!("   {label}"), open(frag)));
            }
            m.push(MenuItem::Separator);
            let st = &s["settings"];
            m.push(radio(tl("Уведомления"), NOTIFY_LABEL, st["notify"].as_str().unwrap_or("all"), "notify"));
            m.push(radio(tl("Спрашивать о новых программах"), ASK_LABEL, st["ask_new"].as_str().unwrap_or("off"), "ask_new"));
            let dnd = *self.ctx.dnd_until.lock().unwrap() > now();
            m.push(CheckmarkItem {
                label: tl("Не беспокоить 1 час (кроме критичных)").into(),
                checked: dnd,
                activate: Box::new(|t: &mut NetTray, _| {
                    let mut d = t.ctx.dnd_until.lock().unwrap();
                    *d = if *d > now() { 0.0 } else { now() + 3600.0 };
                }),
                ..Default::default()
            }
            .into());
        }
        m.push(MenuItem::Separator);
        m.push(item(tl("Закрыть netmon (служба продолжит работу)"), Some(Box::new(|_, _| std::process::exit(0)))));
        m
    }
}

/// Один значок на сеанс: блокировка файла с pid.
fn single_instance() -> Option<std::fs::File> {
    use std::io::Write;
    use std::os::unix::io::AsRawFd;
    extern "C" {
        fn flock(fd: i32, op: i32) -> i32;
    }
    let path = desktop::pid_file();
    let mut f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&path).ok()?;
    if unsafe { flock(f.as_raw_fd(), 2 | 4) } != 0 {
        return None; // LOCK_EX | LOCK_NB не удалось — уже запущен
    }
    let _ = f.set_len(0);
    let _ = write!(f, "{}", std::process::id());
    Some(f)
}

pub fn run() -> i32 {
    let Some(_lock) = single_instance() else {
        // уже работает — как и раньше, второй запуск просто открывает окно
        desktop::open_window("");
        return 0;
    };
    desktop::write_icons();
    let ctx = Arc::new(Ctx { api: Api::new(), bus: block_on(Connection::session()).ok(), notes: Mutex::new(HashMap::new()),
        dnd_until: Mutex::new(0.0) });
    let tray = NetTray { ctx: ctx.clone(), state: None, alerts: vec![], status: tl("Подключение к службе…").into(), icon: "off" };
    let handle = match tray.spawn() {
        Ok(h) => Some(h),
        Err(e) => {
            eprintln!("значок у часов недоступен ({e}) — только уведомления");
            None
        }
    };
    {
        let c = ctx.clone();
        std::thread::spawn(move || c.listen_actions());
    }
    // опрос службы раз в 3 секунды
    let mut since: Option<u64> = None;
    let mut last_alerts = 0.0;
    let mut last_n: Option<i64> = None;
    let mut down_since: Option<f64> = None;
    let mut down_told = false;
    let mut had_state = false;
    loop {
        let r = (|| -> Result<(Value, Vec<Value>, Option<Vec<Value>>), String> {
            if since.is_none() {
                since = ctx.api.post("/api/tray", json!({"since": 1u64 << 60}))?["seq"].as_u64();
            }
            let t = ctx.api.post("/api/tray", json!({"since": since.unwrap_or(0)}))?;
            let s = ctx.api.get("/api/summary")?;
            let items = t["items"].as_array().cloned().unwrap_or_default();
            let n = s["alerts_new"].as_i64();
            let alerts = if n != last_n || now() - last_alerts > 30.0 || !items.is_empty() {
                last_alerts = now();
                last_n = n;
                Some(ctx.api.get("/api/alerts?status=new&limit=6")?.as_array().map(|a| a.iter().take(6).cloned().collect())
                    .unwrap_or_default())
            } else {
                None
            };
            if let Some(m) = items.iter().filter_map(|i| i["seq"].as_u64()).max() {
                since = Some(m);
            }
            Ok((s, items, alerts))
        })();
        match r {
            Ok((s, items, alerts)) => {
                if down_told {
                    ctx.popup(tl("netmon снова работает"), tl("Служба отвечает."), 1, None, vec![]);
                }
                down_since = None;
                down_told = false;
                had_state = true;
                for i in &items {
                    ctx.show_item(i);
                }
                if let Some(h) = &handle {
                    netmon_i18n::set_lang(s["settings"]["lang"].as_str().unwrap_or("auto"));
                    h.update(|t| {
                        t.state = Some(s);
                        if let Some(a) = alerts {
                            t.alerts = a;
                        }
                        t.refresh();
                    });
                }
            }
            Err(e) => {
                if std::env::var_os("NETMON_DEBUG").is_some() {
                    eprintln!("опрос: {e}");
                }
                since = None;
                let t = now();
                let ds = *down_since.get_or_insert(t);
                if t - ds > 15.0 {
                    if had_state && !down_told {
                        ctx.popup(tl("netmon не отвечает"), tl("Служба мониторинга не отвечает больше 15 секунд. Если вы её не \
                            останавливали — проверьте: systemctl status netmon"), 2, None, vec![]);
                        down_told = true;
                    }
                    had_state = false;
                    last_n = None;
                    if let Some(h) = &handle {
                        h.update(|t| {
                            t.state = None;
                            t.alerts.clear();
                            t.refresh();
                        });
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_secs(3));
    }
}
