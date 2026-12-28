//! Проверка хешей программ по VirusTotal (нужен бесплатный API-ключ, настройка vt_key).
//! Отправляется только SHA-256 файла — не сам файл. Проверяются программы не из пакетов
//! (скачанные, собранные, из /tmp, ~/go/bin, AppImage) при первом появлении в сети.
//! Ограничения бесплатного ключа: 4 запроса в минуту, 500 в сутки — очередь соблюдает их.
use crate::l10n::tl;

use crate::engine::Engine;
use crate::store::{now, p, Row};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub const API: &str = "https://www.virustotal.com/api/v3/files/";

#[derive(Debug, Default, PartialEq)]
pub struct VtResult {
    pub found: bool,
    pub malicious: i64,
    pub suspicious: i64,
    pub harmless: i64,
    pub undetected: i64,
    pub total: i64,
    pub name: Option<String>,
    pub label: Option<String>,
}

/// Разбор ответа /api/v3/files/{sha}.
pub fn parse(data: &Value) -> VtResult {
    let a = &data["data"]["attributes"];
    let st = &a["last_analysis_stats"];
    let g = |k: &str| st[k].as_i64().unwrap_or(0);
    let total = st.as_object().map(|m| m.values().filter_map(|v| v.as_i64()).sum()).unwrap_or(0);
    VtResult {
        found: true,
        malicious: g("malicious"),
        suspicious: g("suspicious"),
        harmless: g("harmless"),
        undetected: g("undetected"),
        total,
        name: a["meaningful_name"].as_str().or(a["names"][0].as_str()).map(String::from),
        label: a["popular_threat_classification"]["suggested_threat_label"].as_str().map(String::from),
    }
}

/// Тревога: None — не нужна; иначе уровень.
pub fn verdict(mal: i64, sus: i64) -> Option<&'static str> {
    if mal >= 2 || (mal >= 1 && sus >= 2) {
        Some(if mal >= 3 { "critical" } else { "warning" })
    } else {
        None
    }
}

#[derive(Default)]
struct Q {
    items: VecDeque<(String, String, String)>,
    pending: HashSet<String>,
    day: (i64, i64),
}

#[derive(Default)]
pub struct Vt {
    q: Mutex<Q>,
    cv: Condvar,
    pub error: Mutex<Option<String>>,
}

fn key_of(e: &Engine) -> String {
    e.get_setting("vt_key").as_str().unwrap_or("").to_string()
}

impl Vt {
    pub fn submit(&self, e: &Engine, exe: &str, real: &str, sha: &str) {
        if sha.is_empty() || key_of(e).is_empty() {
            return;
        }
        let mut q = self.q.lock().unwrap();
        if q.pending.contains(sha) {
            return;
        }
        if !e.store.q("SELECT 1 FROM vt WHERE sha=? AND ts > ?", &[p(sha), p(now() - 7.0 * 86400.0)]).is_empty() {
            return;
        }
        q.pending.insert(sha.to_string());
        q.items.push_back((exe.into(), real.into(), sha.into()));
        self.cv.notify_one();
    }

    pub fn run(self: Arc<Self>, e: Arc<Engine>) {
        loop {
            let (exe, real, sha) = {
                let mut q = self.q.lock().unwrap();
                while q.items.is_empty() {
                    q = self.cv.wait(q).unwrap();
                }
                let it = q.items.pop_front().unwrap();
                let d = (now() / 86400.0) as i64;
                if q.day.0 != d {
                    q.day = (d, 0);
                }
                if q.day.1 >= 480 {
                    q.items.push_back(it);
                    drop(q);
                    std::thread::sleep(Duration::from_secs(3600));
                    continue;
                }
                q.day.1 += 1;
                it
            };
            if let Err(ex) = self.check(&e, &exe, &real, &sha) {
                *self.error.lock().unwrap() = Some(ex);
            }
            self.q.lock().unwrap().pending.remove(&sha);
            std::thread::sleep(Duration::from_secs(16)); // 4 в минуту
        }
    }

    fn check(&self, e: &Engine, exe: &str, real: &str, sha: &str) -> Result<(), String> {
        let key = key_of(e);
        if key.is_empty() {
            return Ok(());
        }
        let r = super::intel::agent(20).get(&format!("{API}{sha}")).set("x-apikey", &key).set("User-Agent", "netmon").call();
        let res = match r {
            Ok(resp) => parse(&resp.into_json::<Value>().map_err(|e| e.to_string())?),
            Err(ureq::Error::Status(404, _)) => VtResult::default(),
            Err(ureq::Error::Status(401 | 403, _)) => return Err(tl("неверный API-ключ VirusTotal").into()),
            Err(ureq::Error::Status(429, _)) => {
                std::thread::sleep(Duration::from_secs(60));
                return Err(tl("превышен лимит запросов VirusTotal").into());
            }
            Err(ex) => return Err(ex.to_string()),
        };
        *self.error.lock().unwrap() = None;
        e.store.x("INSERT OR REPLACE INTO vt(sha, ts, found, malicious, suspicious, harmless, undetected, name, label, exe) \
            VALUES(?,?,?,?,?,?,?,?,?,?)", &[p(sha), p(now()), p(res.found as i64), p(res.malicious), p(res.suspicious),
            p(res.harmless), p(res.undetected), p(res.name.clone()), p(res.label.clone()), p(exe)]);
        if let Some(sev) = verdict(res.malicious, res.suspicious) {
            let lab = res.label.as_deref().map(|l| format!(" — {l}")).unwrap_or_default();
            let fam = res.label.as_deref().map(|l| tr!(" Семейство: {}.", l)).unwrap_or_default();
            e.raise(sev, "vt", exe, &format!("vt:{sha}"), tl("Файл известен как вредоносный"),
                &tr!("{}: {} антивирусов из {}{}", if real.is_empty() { exe } else { real }, res.malicious, res.total, lab),
                vec![("critical", tr!("VirusTotal: {} антивирусов считают файл вредоносным, {} — подозрительным.{}", res.malicious, res.suspicious, fam)),
                    ("info", tr!("SHA-256 {}. Подробно: https://www.virustotal.com/gui/file/{}", sha, sha)),
                    ("info", tl("1–2 срабатывания бывают ложными (особенно у инструментов пентеста — их антивирусы тоже ловят).").into())],
                vec![], None, None);
        }
        Ok(())
    }

    pub fn result(&self, e: &Engine, sha: &str) -> Value {
        if sha.is_empty() {
            return Value::Null;
        }
        e.store.q("SELECT * FROM vt WHERE sha=?", &[p(sha)]).into_iter().next().map(|r: Row| Value::Object(r)).unwrap_or(Value::Null)
    }

    pub fn status(&self, e: &Engine) -> Value {
        let q = self.q.lock().unwrap();
        json!({"enabled": !key_of(e).is_empty(), "error": *self.error.lock().unwrap(), "queue": q.items.len(), "today": q.day.1})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_and_verdict() {
        let d = json!({"data": {"attributes": {"last_analysis_stats": {"malicious": 5, "suspicious": 1, "harmless": 0,
            "undetected": 60, "timeout": 2}, "names": ["x.bin"], "popular_threat_classification":
            {"suggested_threat_label": "trojan.mirai"}}}});
        let r = parse(&d);
        assert_eq!((r.malicious, r.suspicious, r.undetected, r.total), (5, 1, 60, 68));
        assert_eq!(r.name.as_deref(), Some("x.bin"));
        assert_eq!(r.label.as_deref(), Some("trojan.mirai"));
        assert_eq!(verdict(5, 0), Some("critical"));
        assert_eq!(verdict(2, 0), Some("warning"));
        assert_eq!(verdict(1, 2), Some("warning"));
        assert_eq!(verdict(1, 1), None);
    }
}
