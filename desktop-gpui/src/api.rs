//! Клиент локального API netmon (http://127.0.0.1:8787).
//! Каждый запрос несёт X-Netmon-Token: служба пишет его в /run/netmon/token
//! (доступен только владельцу рабочего стола) и меняет при каждом перезапуске.
use netmon_i18n::t as tl;

use anyhow::{anyhow, Result};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone)]
pub struct Client {
    base: String,
    agent: ureq::Agent,
    token: Arc<Mutex<Option<String>>>,
    /// Выбранный компьютер-клиент (на сервере netmon); None — этот компьютер.
    host: Arc<Mutex<Option<String>>>,
}

/// Запросы, которые относятся к выбранному компьютеру (остальное — настройки и действия
/// этого компьютера: блокировки, ключи, ИИ-разборы, список компьютеров).
fn per_host(path: &str, post: bool) -> bool {
    let p = path.split('?').next().unwrap_or("");
    if post {
        return p == "/api/resolve" || p == "/api/ack_all";
    }
    p.starts_with("/api/") && !matches!(p, "/api/hosts" | "/api/ai/jobs" | "/api/ai/job")
}

impl Client {
    pub fn new() -> Self {
        let base = std::env::var("NETMON_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8787".into())
            .trim_end_matches('/')
            .to_string();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(20)))
            .build()
            .into();
        Client { base, agent, token: Arc::new(Mutex::new(None)), host: Arc::new(Mutex::new(None)) }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn set_host(&self, hid: Option<String>) {
        *self.host.lock().unwrap() = hid;
    }

    fn url(&self, path: &str, post: bool) -> String {
        match self.host.lock().unwrap().as_deref() {
            Some(h) if per_host(path, post) => {
                format!("{}{}{}host={}", self.base, path, if path.contains('?') { '&' } else { '?' }, h)
            }
            _ => format!("{}{}", self.base, path),
        }
    }

    fn fetch_token(&self) -> Result<String> {
        let path = std::env::var("NETMON_TOKEN_FILE").unwrap_or_else(|_| default_token_path());
        let t = std::fs::read_to_string(&path)
            .map_err(|e| anyhow!("{}", netmon_i18n::tr!("нет доступа к {}: {}", path, e)))?
            .trim()
            .to_string();
        if t.is_empty() {
            return Err(anyhow!("{}", netmon_i18n::tr!("пустой токен в {}", path)));
        }
        *self.token.lock().unwrap() = Some(t.clone());
        Ok(t)
    }

    fn token(&self) -> Result<String> {
        if let Some(t) = self.token.lock().unwrap().clone() {
            return Ok(t);
        }
        self.fetch_token()
    }

    fn decode(status: u16, body: String) -> Result<Value> {
        let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        if status >= 400 {
            let msg = v.get("error").and_then(|e| e.as_str()).map(str::to_string)
                .unwrap_or_else(|| format!("HTTP {status}"));
            return Err(anyhow!(msg));
        }
        Ok(v)
    }

    pub fn get(&self, path: &str) -> Result<Value> {
        for attempt in 0..2 {
            let tok = if attempt == 0 { self.token()? } else { self.fetch_token()? };
            let mut r = self.agent.get(self.url(path, false)).header("X-Netmon-Token", &tok).call()?;
            let status = r.status().as_u16();
            let text = r.body_mut().read_to_string()?;
            if status == 403 && attempt == 0 {
                continue;
            }
            return Self::decode(status, text);
        }
        Err(anyhow!("{}", tl("служба отклонила токен")))
    }

    pub fn post(&self, path: &str, body: &Value) -> Result<Value> {
        for attempt in 0..2 {
            let tok = if attempt == 0 { self.token()? } else { self.fetch_token()? };
            let mut r = self
                .agent
                .post(self.url(path, true))
                .header("X-Netmon-Token", &tok)
                .header("Content-Type", "application/json")
                .send(serde_json::to_vec(body)?)?;
            let status = r.status().as_u16();
            let text = r.body_mut().read_to_string()?;
            // служба перезапустилась — у неё новый токен
            if status == 403 && attempt == 0 {
                continue;
            }
            return Self::decode(status, text);
        }
        Err(anyhow!("{}", tl("служба отклонила токен")))
    }
}

/// Файл токена службы: /run/netmon/token в Linux, %ProgramData%\netmon\token в Windows.
fn default_token_path() -> String {
    #[cfg(windows)]
    {
        let pd = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
        return format!("{pd}\\netmon\\token");
    }
    #[cfg(not(windows))]
    "/run/netmon/token".into()
}
