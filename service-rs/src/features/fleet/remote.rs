//! Уведомления на телефон (Telegram-бот и/или ntfy) и сводка за день («пульс» — в hostsec/guard).
//! Отправка — из отдельного потока, не чаще 20 в минуту; тревоги только ставятся в очередь.
use crate::l10n::tl;

use crate::engine::Engine;
use crate::store::{now, p};
use serde_json::{json, Map, Value};
use std::collections::VecDeque;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const UA: &str = "netmon (local network monitor)";

/// Адрес API Telegram (для проверки на заглушке — переменная NETMON_TG_API).
fn tg_api() -> String {
    std::env::var("NETMON_TG_API").unwrap_or_else(|_| "https://api.telegram.org".into()).trim_end_matches('/').to_string()
}

fn sv<'a>(s: &'a Map<String, Value>, k: &str) -> &'a str {
    s.get(k).and_then(|v| v.as_str()).unwrap_or("")
}

/// Настроен ли хотя бы один способ.
pub fn configured(s: &Map<String, Value>) -> bool {
    (!sv(s, "tg_token").is_empty() && !sv(s, "tg_chat").is_empty()) || !sv(s, "ntfy_url").is_empty()
}

/// Слать ли тревогу на телефон (уровень remote, «стандартное», заглушённые программы).
pub fn wants(s: &Map<String, Value>, severity: &str, exe: &str, std: &str) -> bool {
    let level = s.get("remote").and_then(|v| v.as_str()).unwrap_or("critical");
    if !configured(s) || level == "off" || (level == "critical" && severity != "critical") {
        return false;
    }
    if !std.is_empty() && s.get("show_standard") != Some(&Value::Bool(true)) {
        return false;
    }
    !s.get("muted").and_then(|m| m.as_array()).is_some_and(|a| a.iter().any(|x| x == exe))
}

type Msg = (String, String, String);

pub struct Remote {
    tx: SyncSender<Msg>,
    rx: Mutex<Option<Receiver<Msg>>>,
    pub last_error: Mutex<Option<String>>,
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(Duration::from_secs(15)).user_agent(UA).build()
}

/// Текст ошибки HTTP: у Telegram — его description.
fn http_err(e: ureq::Error) -> String {
    match e {
        ureq::Error::Status(code, r) => {
            let body = r.into_string().unwrap_or_default();
            let desc = serde_json::from_str::<Value>(&body).ok()
                .and_then(|v| v["description"].as_str().or(v["error"].as_str()).map(String::from))
                .unwrap_or_else(|| body.chars().take(200).collect());
            format!("HTTP {code}: {desc}")
        }
        other => other.to_string(),
    }
}

fn post_json(url: &str, obj: &Value, auth: Option<&str>) -> Result<Value, String> {
    let mut req = agent().post(url).set("Content-Type", "application/json");
    if let Some(a) = auth {
        req = req.set("Authorization", a);
    }
    let r = req.send_string(&obj.to_string()).map_err(http_err)?;
    let body = r.into_string().map_err(|e| e.to_string())?;
    Ok(serde_json::from_str(if body.trim().is_empty() { "{}" } else { &body }).unwrap_or(json!({})))
}

/// ntfy: адрес вида https://ntfy.sh/тема → (https://ntfy.sh/, тема).
pub fn ntfy_split(url: &str) -> Result<(String, String), String> {
    let (scheme, rest) = url.split_once("://").ok_or(tl("адрес ntfy должен начинаться с https://"))?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let topic = path.split(['?', '#']).next().unwrap_or("").trim_matches('/').to_string();
    if topic.is_empty() {
        return Err(tl("в адресе ntfy нет темы: нужен вид https://ntfy.sh/моя-тема").into());
    }
    Ok((format!("{scheme}://{host}/"), topic))
}

/// Отправить сразу (из потока очереди или по кнопке «Отправить проверочное»).
pub fn send(s: &Map<String, Value>, sev: &str, title: &str, body: &str) -> Result<(), String> {
    let mark = match sev {
        "critical" => "🔴",
        "warning" => "🟡",
        _ => "ℹ️",
    };
    if !sv(s, "tg_token").is_empty() && !sv(s, "tg_chat").is_empty() {
        let r = post_json(&format!("{}/bot{}/sendMessage", tg_api(), sv(s, "tg_token")),
            &json!({"chat_id": sv(s, "tg_chat"), "text": format!("{mark} netmon: {title}\n{body}"),
                "disable_web_page_preview": true}), None)
            .map_err(|e| format!("Telegram: {e}"))?;
        if r["ok"] != true {
            return Err(format!("Telegram: {}", r["description"].as_str().unwrap_or(tl("ошибка"))));
        }
    }
    if !sv(s, "ntfy_url").is_empty() {
        let (base, topic) = ntfy_split(sv(s, "ntfy_url"))?;
        let tok = sv(s, "ntfy_token");
        let auth = (!tok.is_empty()).then(|| format!("Bearer {tok}"));
        post_json(&base, &json!({"topic": topic, "title": format!("netmon: {title}"), "message": body,
            "priority": if sev == "critical" { 5 } else { 3 },
            "tags": [if sev == "critical" { "rotating_light" } else { "warning" }]}), auth.as_deref())
            .map_err(|e| format!("ntfy: {e}"))?;
    }
    Ok(())
}

/// Найти chat_id: пользователь пишет боту /start, мы читаем getUpdates.
pub fn tg_chats(s: &Map<String, Value>) -> Result<Value, (u16, String)> {
    let tok = sv(s, "tg_token");
    if tok.is_empty() {
        return Err((400, tl("сначала укажите токен бота").into()));
    }
    let r = agent().get(&format!("{}/bot{tok}/getUpdates", tg_api())).call().map_err(|e| (500, http_err(e)))?;
    let data: Value = r.into_json().map_err(|e| (500, e.to_string()))?;
    if data["ok"] != true {
        return Err((500, data["description"].as_str().unwrap_or(tl("Telegram вернул ошибку")).to_string()));
    }
    let mut chats: Vec<(String, String)> = Vec::new();
    for u in data["result"].as_array().cloned().unwrap_or_default() {
        let msg = if u["message"].is_object() { &u["message"] } else { &u["channel_post"] };
        let c = &msg["chat"];
        let id = match &c["id"] {
            Value::Number(n) => n.to_string(),
            Value::String(s) if !s.is_empty() => s.clone(),
            _ => continue,
        };
        let name = ["username", "title", "first_name"].iter().find_map(|k| c[*k].as_str().filter(|x| !x.is_empty()))
            .unwrap_or("").to_string();
        match chats.iter_mut().find(|(i, _)| *i == id) {
            Some(x) => x.1 = name,
            None => chats.push((id, name)),
        }
    }
    Ok(json!(chats.into_iter().map(|(id, name)| json!({"id": id, "name": name})).collect::<Vec<_>>()))
}

/// Местное время в формате strftime (через SQLite — одинаково на Linux и Windows).
pub fn local_time(e: &Engine, fmt: &str) -> String {
    e.store.q("SELECT strftime(?, 'now', 'localtime') t", &[p(fmt)])
        .first().and_then(|r| r["t"].as_str().map(String::from)).unwrap_or_default()
}

/// Как human() прежней службы: 1.5 МБ, 12 КБ, 300 Б.
pub fn human(n: f64) -> String {
    for (unit, k) in [(tl("ГБ"), 1024f64.powi(3)), (tl("МБ"), 1024f64.powi(2)), (tl("КБ"), 1024.0)] {
        if n >= k {
            return format!("{:.1} {unit}", n / k).replace(".0 ", " ");
        }
    }
    tr!("{} Б", n as i64)
}

impl Remote {
    pub fn new() -> Self {
        let (tx, rx) = sync_channel(200);
        Remote { tx, rx: Mutex::new(Some(rx)), last_error: Mutex::new(None) }
    }

    /// Поставить в очередь (без ожидания; очередь полна — сообщение теряется, как и раньше).
    pub fn queue(&self, sev: &str, title: &str, body: &str) {
        let _ = self.tx.try_send((sev.into(), title.into(), body.into()));
    }

    /// Поток отправки.
    pub fn start(self: &Arc<Self>, e: Arc<Engine>) {
        let Some(rx) = self.rx.lock().unwrap().take() else { return };
        let me = self.clone();
        let e2 = e;
        std::thread::Builder::new().name("remote".into()).spawn(move || {
            let mut sent: VecDeque<f64> = VecDeque::new();
            for (sev, title, body) in rx {
                let t = now();
                while sent.front().is_some_and(|x| t - x >= 60.0) {
                    sent.pop_front();
                }
                if sent.len() >= 20 {
                    continue;
                }
                sent.push_back(t);
                let s = settings(&e2);
                let r = send(&s, &sev, &title, &body);
                *me.last_error.lock().unwrap() = r.err().map(|x| {
                    format!("{}: {x}", local_time(&e2, "%H:%M")).chars().take(300).collect()
                });
            }
        }).ok();
    }

    /// Сводка за день: после 21:00, раз в сутки (из tick — раз в 30 с).
    pub fn daily(&self, e: &Engine) {
        let (today, hour, last, on, s) = {
            let st = e.lock();
            let s = st.state["settings"].as_object().cloned().unwrap_or_default();
            let last = st.state.get("daily_sent").and_then(|v| v.as_str()).unwrap_or("").to_string();
            drop(st);
            let lt = local_time(e, "%Y-%m-%d %H");
            let (d, h) = lt.split_once(' ').unwrap_or(("", "0"));
            let on = s.get("daily_report") != Some(&Value::Bool(false));
            (d.to_string(), h.parse::<u32>().unwrap_or(0), last, on, s)
        };
        if today.is_empty() || hour < 21 || last == today || !on {
            return;
        }
        {
            let mut st = e.lock();
            st.state.insert("daily_sent".into(), json!(today));
            e.save_state(&st);
        }
        let text = day_text(e);
        if configured(&s) && sv(&s, "remote") != "off" {
            self.queue("info", tl("сводка за день"), &text);
        }
        if sv(&s, "notify") == "all" || s.get("notify").is_none() {
            crate::sys::notify(e.user.as_deref(), tl("Сводка за день"), &text, false);
        }
    }
}

fn settings(e: &Engine) -> Map<String, Value> {
    e.lock().state["settings"].as_object().cloned().unwrap_or_default()
}

/// Текст сводки за сегодня (как _daily_loop прежней службы).
pub fn day_text(e: &Engine) -> String {
    let st = &e.store;
    let start = st.n("SELECT CAST(strftime('%s', 'now', 'localtime', 'start of day', 'utc') AS REAL)", &[]);
    let (a, b) = (p(start), p(start + 86400.0));
    let mut total = 0i64;
    let mut crit = 0i64;
    for r in st.q("SELECT severity, COUNT(*) n FROM alerts WHERE ts BETWEEN ? AND ? AND (std IS NULL OR std = '') \
        GROUP BY severity", &[a.clone(), b.clone()]) {
        let n = r["n"].as_i64().unwrap_or(0);
        total += n;
        if r["severity"] == "critical" {
            crit += n;
        }
    }
    let newp = st.n("SELECT COUNT(*) FROM procs WHERE first_seen BETWEEN ? AND ?", &[a.clone(), b.clone()]) as i64;
    let tx = st.q("SELECT SUM(tx) tx, SUM(rx) rx FROM traffic WHERE ts BETWEEN ? AND ?", &[a.clone(), b.clone()]);
    let (txb, rxb) = tx.first().map(|r| (r["tx"].as_f64().unwrap_or(0.0), r["rx"].as_f64().unwrap_or(0.0))).unwrap_or((0.0, 0.0));
    let tops: Vec<String> = st.q("SELECT exe, SUM(tx) tx FROM traffic WHERE ts BETWEEN ? AND ? GROUP BY exe ORDER BY tx DESC LIMIT 3",
        &[a.clone(), b.clone()]).iter()
        .map(|r| format!("{} {}", crate::explain::short(r["exe"].as_str().unwrap_or("")), human(r["tx"].as_f64().unwrap_or(0.0))))
        .collect();
    let files = st.n("SELECT COUNT(*) FROM file_access WHERE allowed=0 AND ts BETWEEN ? AND ?", &[a, b]) as i64;
    let mut text = tr!("Тревог: {} (критичных {}). Новых программ: {}. Отправлено {}, получено {}", total, crit, newp, human(txb), human(rxb));
    if !tops.is_empty() {
        text += &tr!("; больше всех: {}", tops.join(", "));
    }
    if files > 0 {
        text += &tr!(". Чтений секретов чужими программами: {}", files);
    }
    text + "."
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(v: Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap()
    }

    #[test]
    fn decide() {
        let s = m(json!({"remote": "critical", "ntfy_url": "http://127.0.0.1:1/t", "muted": ["/bin/x"]}));
        assert!(configured(&s));
        assert!(wants(&s, "critical", "/bin/a", ""));
        assert!(!wants(&s, "warning", "/bin/a", ""));
        assert!(!wants(&s, "critical", "/bin/x", ""));
        assert!(!wants(&s, "critical", "/bin/a", "selftest"));
        let s2 = m(json!({"remote": "all", "tg_token": "t", "tg_chat": ""}));
        assert!(!configured(&s2));
        let s3 = m(json!({"remote": "all", "tg_token": "t", "tg_chat": "1", "show_standard": true}));
        assert!(wants(&s3, "info", "/bin/a", "std"));
    }

    #[test]
    fn ntfy_and_human() {
        assert_eq!(ntfy_split("https://ntfy.sh/my-topic").unwrap(), ("https://ntfy.sh/".into(), "my-topic".into()));
        assert_eq!(ntfy_split("http://127.0.0.1:9/t/").unwrap().1, "t");
        assert!(ntfy_split("https://ntfy.sh/").is_err());
        assert_eq!(human(1536.0), "1.5 КБ");
        assert_eq!(human(2.0 * 1048576.0), "2 МБ");
        assert_eq!(human(10.0), "10 Б");
    }
}
