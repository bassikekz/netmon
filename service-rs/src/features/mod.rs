//! Дополнительные функции службы (блокировка, трафик, файлы, устройства, сбор с других
//! компьютеров, ИИ-разбор …). Каждая — отдельный модуль, который реализует `Feature`:
//! движок и API вызывают его крючки, и ни один модуль не правит общий код.

mod aiwatch;
pub mod block;
mod devices;
pub mod fleet;
pub mod hostsec;
mod insight;
mod netguard;
pub mod traffic;
pub mod update;
mod vulns;

use crate::engine::Engine;
use crate::store::Row;
use crate::sys::{ProcInfo, SourceStatus};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::Arc;

pub type Qs = HashMap<String, String>;

#[cfg(target_os = "linux")]
pub use netguard::tool_of as netguard_tool;

/// Тревога перед записью: модули могут дополнить действия, причины, заголовок
/// или отменить её (keep = false).
#[allow(dead_code)]
pub struct AlertDraft<'a> {
    pub severity: &'a str,
    pub kind: &'a str,
    pub exe: &'a str,
    pub key: &'a str,
    pub title: String,
    pub detail: String,
    pub reasons: Vec<crate::explain::Flag>,
    pub allows: Vec<Value>,
    pub pid: Option<u32>,
    pub keep: bool,
}
pub type ApiResult = Result<Value, (u16, String)>;

/// Соединение, которое движок только что записал в историю.
pub struct ConnCtx<'a> {
    /// out | in | listen
    pub kind: &'a str,
    /// tcp | udp
    pub proto: &'a str,
    pub info: &'a ProcInfo,
    /// Удалённый адрес (у listen — any/local).
    pub raddr: &'a str,
    pub rport: u16,
    pub lport: &'a str,
    /// Локальный порт сокета (у out — порт источника; у listen — 0).
    pub sport: u16,
    pub domain: Option<&'a str>,
    /// Адрес — этот компьютер (127.0.0.1, ::1 …).
    pub local: bool,
    /// Режим обучения.
    pub learning: bool,
}

#[allow(unused_variables)]
pub trait Feature: Send + Sync {
    fn name(&self) -> &'static str;
    /// Запустить свои потоки. Возвращает состояние источников для вкладки «Обзор».
    fn start(&self, e: Arc<Engine>) -> Vec<SourceStatus> {
        Vec::new()
    }
    /// GET /api/...: Some — запрос обработан этим модулем.
    fn get(&self, e: &Arc<Engine>, path: &str, qs: &Qs) -> Option<ApiResult> {
        None
    }
    /// POST /api/...
    fn post(&self, e: &Arc<Engine>, path: &str, data: &Value, qs: &Qs) -> Option<ApiResult> {
        None
    }
    /// Действие из тревоги (allow[i]): Some(Ok(новый статус: allowed|ack|blocked)).
    fn resolve(&self, e: &Arc<Engine>, act: &Value, alert: &Row) -> Option<Result<String, String>> {
        None
    }
    /// Дописать/заменить поля /api/summary.
    fn summary(&self, e: &Engine, out: &mut Map<String, Value>) {}
    /// Имя для исходящего соединения, у которого нет имени из DNS (например, SNI из TLS/QUIC).
    /// Вызывается до проверки соединения, вне блокировки движка; может коротко подождать.
    fn conn_domain(&self, proto: &str, sport: u16, raddr: &str, rport: u16) -> Option<String> {
        None
    }
    /// После записи соединения (вне блокировки движка).
    fn on_conn(&self, e: &Arc<Engine>, c: &ConnCtx) {}
    /// После записи запуска программы (строка таблицы execs, с id).
    fn on_exec(&self, e: &Arc<Engine>, row: &Row) {}
    /// Ответ DNS: адрес -> имя.
    fn on_dns(&self, e: &Arc<Engine>, ip: &str, name: &str) {}
    /// Пользователь изменил настройки (kw — что прислали).
    fn on_settings(&self, e: &Arc<Engine>, kw: &Map<String, Value>) {}
    /// Новая тревога записана (id, строка как в таблице alerts; settings — текущие настройки).
    /// Вызывается ПОД блокировкой движка: не вызывайте отсюда e.raise/get_setting/learning/
    /// set_settings — только поставьте задачу в свою очередь/поток.
    fn on_alert(&self, e: &Engine, alert: &Row, settings: &Map<String, Value>) {}
    /// Перед записью тревоги (ПОД блокировкой движка — те же ограничения, что у on_alert).
    fn amend_alert(&self, e: &Engine, d: &mut AlertDraft, settings: &Map<String, Value>) {}
    /// Дополнить ответ GET /api/... (свой или другого модуля) — например, полями своих данных.
    fn amend_get(&self, e: &Arc<Engine>, path: &str, qs: &Qs, out: &mut Value) {}
    /// Раз в 30 секунд.
    fn tick(&self, e: &Arc<Engine>) {}
}

/// Все модули. Порядок важен только для GET/POST: первый, кто ответил, побеждает.
pub fn all() -> Vec<Arc<dyn Feature>> {
    #[allow(unused_mut)]
    let mut v: Vec<Arc<dyn Feature>> = Vec::new();
    // FEATURES-REGISTRY (новые модули добавляются сюда)
    // fleet — первым: он перехватывает все запросы с ?host=
    v.push(Arc::new(fleet::Fleet::new()));
    v.push(Arc::new(block::Block::new()));
    v.push(Arc::new(devices::Devices::new()));
    v.push(Arc::new(hostsec::HostSec::new()));
    v.push(insight::new());
    v.push(traffic::new());
    v.push(Arc::new(update::new()));
    v.push(aiwatch::new());
    v.push(netguard::new());
    v.push(vulns::new());
    v
}
