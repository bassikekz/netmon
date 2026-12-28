//! Связь со службой: http://127.0.0.1:8787, токен из файла (служба перезапустилась — перечитать).
#![cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]

use serde_json::Value;
use std::sync::Mutex;
use std::time::Duration;

pub struct Api {
    url: String,
    token_file: String,
    token: Mutex<Option<String>>,
    agent: ureq::Agent,
}

fn default_token_file() -> String {
    if cfg!(windows) {
        let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        format!(r"{pd}\netmon\token")
    } else {
        "/run/netmon/token".into()
    }
}

impl Api {
    pub fn new() -> Self {
        Api {
            url: std::env::var("NETMON_URL").unwrap_or_else(|_| "http://127.0.0.1:8787".into()),
            token_file: std::env::var("NETMON_TOKEN_FILE").unwrap_or_else(|_| default_token_file()),
            token: Mutex::new(None),
            agent: ureq::AgentBuilder::new().timeout(Duration::from_secs(4)).build(),
        }
    }

    fn read_token(&self) -> String {
        let t = std::fs::read_to_string(&self.token_file).map(|s| s.trim().to_string()).unwrap_or_default();
        *self.token.lock().unwrap() = Some(t.clone());
        t
    }

    fn once(&self, path: &str, data: Option<&Value>) -> Result<Value, (u16, String)> {
        let cached = self.token.lock().unwrap().clone(); // блокировку отпускаем до read_token
        let tok = cached.unwrap_or_else(|| self.read_token());
        let url = format!("{}{path}", self.url);
        let r = match data {
            Some(d) => self.agent.post(&url).set("X-Netmon-Token", &tok).send_json(d.clone()),
            None => self.agent.get(&url).set("X-Netmon-Token", &tok).call(),
        };
        match r {
            Ok(resp) => resp.into_json::<Value>().map_err(|e| (0, e.to_string())),
            Err(ureq::Error::Status(code, resp)) => {
                let msg = resp.into_json::<Value>().ok().and_then(|v| v["error"].as_str().map(String::from));
                Err((code, msg.unwrap_or_else(|| format!("HTTP {code}"))))
            }
            Err(e) => Err((0, e.to_string())),
        }
    }

    fn call(&self, path: &str, data: Option<&Value>) -> Result<Value, String> {
        match self.once(path, data) {
            Err((403, _)) => {
                self.read_token(); // служба перезапустилась — новый токен
                self.once(path, data).map_err(|e| e.1)
            }
            r => r.map_err(|e| e.1),
        }
    }

    pub fn get(&self, path: &str) -> Result<Value, String> {
        self.call(path, None)
    }

    pub fn post(&self, path: &str, data: Value) -> Result<Value, String> {
        self.call(path, Some(&data))
    }
}
