//! Один запрос к Claude для «ИИ-разбора» — как ai_worker.py, но через официальный Rust SDK
//! (крейт `anthropic`). SDK асинхронный (tokio), а служба — на обычных потоках, поэтому каждый
//! запрос идёт в своём потоке со своим маленьким рантаймом tokio (current_thread).
use crate::l10n::tl;

/// Итог запроса (то же, что JSON-строка ai_worker.py).
#[derive(Debug, Default, Clone)]
pub struct Outcome {
    pub ok: bool,
    pub text: Option<String>,
    pub error: Option<String>,
    pub model: Option<String>,
    pub tokens_in: Option<i64>,
    pub tokens_out: Option<i64>,
}

impl Outcome {
    pub fn err(e: impl Into<String>) -> Self {
        Outcome { error: Some(e.into()), ..Default::default() }
    }
}

/// SDK встроен в эту сборку (фича `ai`).
pub const AVAILABLE: bool = cfg!(feature = "ai");

#[cfg(not(feature = "ai"))]
pub fn ask(_key: Option<String>, _model: &str, _system: &str, _report: &str, _question: &str) -> Outcome {
    Outcome::err(tl("ИИ-разбор не встроен в эту сборку службы (собрана без фичи ai)"))
}

#[cfg(feature = "ai")]
pub fn ask(key: Option<String>, model: &str, system: &str, report: &str, question: &str) -> Outcome {
    use std::time::Duration;
    // rustls без встроенного провайдера: ставим ring (тот же, что у ureq; aws-lc с постквантовым
    // обменом ключей тянет тяжёлую сборку на C/cmake). Повторный вызов безвреден.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => return Outcome::err(tr!("не удалось запустить рантайм tokio: {}", e)),
    };
    rt.block_on(async {
        match tokio::time::timeout(Duration::from_secs(900), call(key, model, system, report, question)).await {
            Ok(o) => o,
            Err(_) => Outcome::err(tl("Claude не ответил за 15 минут")),
        }
    })
}

#[cfg(feature = "ai")]
async fn call(key: Option<String>, model: &str, system: &str, report: &str, question: &str) -> Outcome {
    use anthropic::types::beta::messages::{
        BetaContentBlock, BetaContentBlockParam, BetaEffortLevel, BetaFallbacksParam, BetaMessageParam,
        BetaOutputConfig, BetaStopDetails, BetaStopReason, BetaThinkingConfigAdaptive, MessageCreateParams,
    };
    use std::time::Duration;

    let mut b = anthropic::ClientBuilder::from_env().timeout(Duration::from_secs(600)).max_retries(2);
    if let Some(k) = key {
        b = b.api_key(k);
    }
    let client = match b.build() {
        Ok(c) => c,
        Err(e) => return Outcome::err(tr!("настройка клиента Claude: {}", e)),
    };
    let content = [
        BetaContentBlockParam::text(format!("<report>\n{report}\n</report>")),
        BetaContentBlockParam::text(question),
    ];
    let params = MessageCreateParams::new(model.to_string(), [BetaMessageParam::user(content)], 32000)
        .system(system.to_string())
        .thinking(BetaThinkingConfigAdaptive::new())
        .output_config(BetaOutputConfig::new().effort(BetaEffortLevel::High))
        // если модель откажется (тема безопасности) — запасная модель по выбору сервера
        .add_beta("server-side-fallback-2026-07-01")
        .fallbacks(BetaFallbacksParam::Default);
    let mut stream = match client.beta().messages().create_stream(params).accumulate().await {
        Ok(s) => s,
        Err(e) => return Outcome::err(describe(&e)),
    };
    let res = async {
        while stream.try_next().await?.is_some() {}
        stream.final_message().await
    }
    .await;
    let msg = match res {
        Ok(m) => m,
        Err(e) => return Outcome::err(describe_stream(&e)),
    };
    let mut text: String = msg
        .content
        .iter()
        .filter_map(|b| match b {
            BetaContentBlock::Text(t) => Some(t.text.as_str()),
            _ => None,
        })
        .collect();
    let model_used = msg.model.to_string();
    let (tin, tout) = (Some(msg.usage.input_tokens), Some(msg.usage.output_tokens));
    match msg.stop_reason {
        Some(BetaStopReason::Refusal) => {
            let why = match &msg.stop_details {
                Some(BetaStopDetails::Refusal(d)) => d
                    .explanation
                    .clone()
                    .or_else(|| d.category.as_ref().map(|c| format!("{c:?}")))
                    .unwrap_or_default(),
                _ => String::new(),
            };
            return Outcome {
                ok: false,
                error: Some(tr!("модель отказалась разбирать отчёт {}", why).trim().to_string()),
                model: Some(model_used),
                tokens_in: tin,
                tokens_out: tout,
                ..Default::default()
            };
        }
        Some(BetaStopReason::MaxTokens) => text.push_str(tl("\n\n_(ответ обрезан по длине)_")),
        _ => {}
    }
    Outcome { ok: true, text: Some(text), error: None, model: Some(model_used), tokens_in: tin, tokens_out: tout }
}

#[cfg(feature = "ai")]
fn describe(e: &anthropic::CallError) -> String {
    use anthropic::{ApiErrorKind, CallError};
    match e {
        CallError::Api(a) => {
            let m = a.message().unwrap_or("").to_string();
            match a.kind() {
                ApiErrorKind::Authentication => tl("неверный API-ключ Claude").into(),
                ApiErrorKind::PermissionDenied => tr!("нет доступа: {}", m),
                ApiErrorKind::RateLimit => tl("превышен лимит запросов Claude — попробуйте позже").into(),
                ApiErrorKind::BadRequest => tr!("запрос отклонён: {}", m),
                _ => tr!("ошибка Claude API ({}): {}", a.status().as_u16(), m),
            }
        }
        CallError::Connection(_) => tl("нет связи с api.anthropic.com").into(),
        CallError::Timeout(_) => tl("Claude не ответил вовремя (тайм-аут запроса)").into(),
        other => other.to_string().chars().take(500).collect(),
    }
}

/// Ошибка посреди потока ответа.
#[cfg(feature = "ai")]
fn describe_stream(e: &anthropic::StreamError) -> String {
    use anthropic::{ApiErrorKind, StreamError};
    match e {
        StreamError::Event(ev) => match ev.kind() {
            ApiErrorKind::RateLimit => tl("превышен лимит запросов Claude — попробуйте позже").into(),
            _ => tr!("ошибка Claude API: {}", ev.message().unwrap_or("")),
        },
        StreamError::Connection(_) => tl("нет связи с api.anthropic.com (ответ оборвался)").into(),
        StreamError::Timeout(_) => tl("Claude не ответил вовремя (тайм-аут запроса)").into(),
        other => other.to_string().chars().take(500).collect(),
    }
}
