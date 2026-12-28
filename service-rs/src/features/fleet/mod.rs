//! Несколько компьютеров и уведомления на телефон (fleet.py, remote.py и сводка за день из engine.py
//! прежней службы; «пульс» heartbeat_url — в hostsec/guard).
//!
//! Сервер (настройка server_on): слушает TLS-порт (8788) на всех интерфейсах. Сертификат
//! самоподписанный (rcgen), клиент сверяет его отпечаток с кодом подключения — подменить сервер в
//! той же сети нельзя. Код подключения = адреса сервера + порт + ключ + отпечаток сертификата.
//! Ключ нужен только при первом подключении: сервер выдаёт клиенту личный токен.
//!
//! Клиент (настройка join_code): раз в несколько секунд отправляет новые строки своей базы и
//! снимок состояния. Сервер хранит их по компьютерам, отвечает окну на запросы с ?host=<hid>
//! и заново разбирает тревоги клиента (в том числе «стандартное поведение»).
//! Формат обмена совпадает с прежней службой: клиент на Python работает с сервером на Rust и наоборот.
use crate::l10n::tl;

mod code;
mod hostapi;
mod http;
mod remote;
mod server;
mod stdmark;
mod tls;
mod uplink;

use crate::engine::Engine;
use crate::features::{ApiResult, Feature, Qs};
use crate::store::{now, Row};
use crate::sys::SourceStatus;
use ::std::sync::{Arc, Mutex, OnceLock};
use remote::Remote;
use serde_json::{json, Map, Value};
use server::Server;
use uplink::Uplink;

struct Inner {
    e: Arc<Engine>,
    srv: Arc<Server>,
    up: Arc<Uplink>,
}

pub struct Fleet {
    remote: Arc<Remote>,
    inner: OnceLock<Inner>,
    last_prune: Mutex<f64>,
}

impl Fleet {
    pub fn new() -> Self {
        Fleet { remote: Arc::new(Remote::new()), inner: OnceLock::new(), last_prune: Mutex::new(now()) }
    }

    /// Запрос к основному движку (не к движку-тени компьютера-клиента).
    fn main(&self, e: &Arc<Engine>) -> Option<&Inner> {
        self.inner.get().filter(|i| Arc::ptr_eq(&i.e, e))
    }

    fn hosts_status(&self, i: &Inner) -> Value {
        i.srv.status(i.up.status())
    }
}

fn host_param(qs: &Qs) -> Option<&str> {
    qs.get("host").map(|s| s.as_str()).filter(|h| !h.is_empty() && *h != "local")
}

impl Feature for Fleet {
    fn name(&self) -> &'static str {
        "fleet"
    }

    fn start(&self, e: Arc<Engine>) -> Vec<SourceStatus> {
        let srv = Arc::new(Server::new(e.clone(), self.remote.clone()));
        let up = Arc::new(Uplink::new(e.clone()));
        if self.inner.set(Inner { e: e.clone(), srv: srv.clone(), up: up.clone() }).is_err() {
            return Vec::new();
        }
        self.remote.start(e.clone());
        let mut out = Vec::new();
        if e.get_setting("server_on") == true {
            srv.start_server();
            let err = srv.error.lock().unwrap().clone();
            out.push(SourceStatus { name: "fleet-server", ok: err.is_none(), error: err.map(|x| tr!("сервер netmon: {}", x)) });
        }
        up.start();
        let s2 = srv.clone();
        ::std::thread::Builder::new().name("fleet-std".into()).spawn(move || s2.backfill_all()).ok();
        out
    }

    fn get(&self, e: &Arc<Engine>, path: &str, qs: &Qs) -> Option<ApiResult> {
        let i = self.main(e)?;
        if path == "/api/hosts" {
            return Some(Ok(self.hosts_status(i)));
        }
        let hid = host_param(qs)?;
        Some(hostapi::get(&i.srv, hid, path, qs))
    }

    fn post(&self, e: &Arc<Engine>, path: &str, data: &Value, qs: &Qs) -> Option<ApiResult> {
        let i = self.main(e)?;
        if let Some(hid) = host_param(qs) {
            return Some(hostapi::post(&i.srv, hid, path, data));
        }
        let r = match path {
            "/api/server" => {
                let on = data.get("on").and_then(|v| v.as_bool().or_else(|| v.as_i64().map(|n| n != 0)));
                let port = data.get("port").and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())));
                if data.get("port").is_some_and(|v| !v.is_null()) && port.is_none() {
                    return Some(Err((400, tl("порт от 1024 до 65535").into())));
                }
                let regen = data.get("regen").is_some_and(|v| v == true || v.as_i64().is_some_and(|n| n != 0));
                i.srv.set_server(on, port, regen).map(|_| self.hosts_status(i))
            }
            "/api/join" => i.up.set_code(data["code"].as_str().unwrap_or("")).map(|_| self.hosts_status(i)).map_err(|m| (400, m)),
            "/api/host_forget" => match data["hid"].as_str() {
                Some(hid) => i.srv.forget(hid).map(|_| self.hosts_status(i)),
                None => Err((400, "hid".into())),
            },
            "/api/tg_chats" => remote::tg_chats(&settings(e)),
            "/api/notify_test" => {
                let s = settings(e);
                if !remote::configured(&s) {
                    return None; // телефон не настроен — проверка уведомлений на рабочем столе (api.rs)
                }
                remote::send(&s, "warning", tl("проверка"), tl("Уведомления netmon работают.")).map(|_| json!({"ok": true})).map_err(|m| (500, m))
            }
            _ => return None,
        };
        Some(r)
    }

    fn summary(&self, e: &Engine, out: &mut Map<String, Value>) {
        let Some(i) = self.inner.get().filter(|i| ::std::ptr::eq(Arc::as_ptr(&i.e), e)) else { return };
        let s = e.lock().state["settings"].as_object().cloned().unwrap_or_default();
        let has_hosts = !i.srv.hosts.lock().unwrap().is_empty();
        out.insert("fleet".into(), if has_hosts { i.srv.brief() } else { json!([]) });
        out.insert("host".into(), Value::Null);
        out.insert("remote_configured".into(), json!(remote::configured(&s)));
        out.insert("remote_error".into(), json!(self.remote.last_error.lock().unwrap().clone()));
    }

    fn on_alert(&self, _e: &Engine, alert: &Row, settings: &Map<String, Value>) {
        // под блокировкой движка: только в очередь
        let s = |k: &str| alert.get(k).and_then(|v| v.as_str()).unwrap_or("");
        if remote::wants(settings, s("severity"), s("exe"), s("std")) {
            self.remote.queue(s("severity"), s("title"), s("detail"));
        }
    }

    fn tick(&self, e: &Arc<Engine>) {
        let Some(i) = self.main(e) else { return };
        self.remote.daily(e);
        let mut lp = self.last_prune.lock().unwrap();
        if now() - *lp > 3600.0 {
            *lp = now();
            drop(lp);
            let n = i.srv.prune();
            if n > 0 {
                println!("netmon: удалено старых записей других компьютеров: {n}");
            }
        }
    }
}

fn settings(e: &Engine) -> Map<String, Value> {
    e.lock().state["settings"].as_object().cloned().unwrap_or_default()
}

#[cfg(test)]
mod tests;
