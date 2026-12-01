// SPDX-FileCopyrightText: 2026 Valeria Fadeeva <valeria.fadeeva.me+melawy@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of ai-gateway; the full license text is in the LICENSE
// file and at <https://gnu.org>.

//! `ai-gateway` — процесс: axum-сервер 11440, фоновый discovery, power-цикл,
//! разграничение контуров доверия (`TrustTier`), двусторонний AI-файрвол и
//! CLI-флаг экспорта траекторий в JSONL.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use ai_gateway::{
    audit::{self, AuditRecord},
    config::{Config, EmbeddingsConfig, FirewallConfig, GatewayConfig, TrustTier},
    discovery::ServiceDiscovery,
    firewall,
    power::PowerManager,
    router::{Class, Router},
    sse::{SseText, Utf8Stream},
    stream_guard::{GuardAction, StreamGuard},
    telemetry::{self, MetricRow, MetricStatus, TrajectoryRow},
};
use axum::{
    Router as AxumRouter,
    body::{Body, Bytes},
    extract::{ConnectInfo, Json, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use clap::Parser;
use futures_util::stream::{self, StreamExt};
use serde_json::{Value, json};
use tokio::sync::{Mutex, Semaphore};
use tracing::{info, warn};

/// CLI `ai-gateway`.
#[derive(Parser, Debug)]
#[command(
    name = "ai-gateway",
    about = "OpenAI-compatible шлюз локального кластера llama-server"
)]
struct Cli {
    /// Путь к TOML-конфигу.
    #[arg(short, long, default_value = "config.toml")]
    config: PathBuf,
    /// Экспортировать чистые диалоги в JSONL (датасет QLoRA) и выйти.
    #[arg(long, value_name = "PATH")]
    export_jsonl: Option<PathBuf>,
    /// Фильтр контура доверия при экспорте JSONL (`trusted_dev`, `all`).
    #[arg(long, default_value = "trusted_dev")]
    trust_tier: String,
}

struct TierSemaphores {
    trusted_dev: Arc<Semaphore>,
    internal_service: Arc<Semaphore>,
    untrusted_persona: Arc<Semaphore>,
}

impl TierSemaphores {
    fn from_firewall(fw: &FirewallConfig) -> Self {
        Self {
            trusted_dev: Arc::new(Semaphore::new(
                fw.tiers.trusted_dev.max_concurrent_requests.max(1),
            )),
            internal_service: Arc::new(Semaphore::new(
                fw.tiers.internal_service.max_concurrent_requests.max(1),
            )),
            untrusted_persona: Arc::new(Semaphore::new(
                fw.tiers.untrusted_persona.max_concurrent_requests.max(1),
            )),
        }
    }

    fn for_tier(&self, tier: TrustTier) -> &Arc<Semaphore> {
        match tier {
            TrustTier::TrustedDev => &self.trusted_dev,
            TrustTier::InternalService => &self.internal_service,
            TrustTier::UntrustedPersona => &self.untrusted_persona,
        }
    }
}

struct AppState {
    discovery: Mutex<ServiceDiscovery>,
    router: Router,
    firewall: FirewallConfig,
    embeddings: EmbeddingsConfig,
    semaphores: TierSemaphores,
    power: Arc<PowerManager>,
    telemetry: telemetry::TelemetryHandle,
    http: reqwest::Client,
    docker_http: reqwest::Client,
    gateway_port: u16,
    notifier: AbortNotifier,
}

#[derive(Clone, Default)]
struct AbortNotifier {
    notify_send: bool,
    webhook: Option<(reqwest::Client, String)>,
}

impl AbortNotifier {
    fn from_config(cfg: &GatewayConfig) -> Self {
        let webhook = cfg
            .webhook
            .as_ref()
            .filter(|w| w.enabled)
            .map(|w| (cfg_http_client(), w.url()));
        Self {
            notify_send: cfg.notify_on_abort,
            webhook,
        }
    }

    async fn fire(&self, event: &str, reason: &str, model: &str) {
        if self.notify_send {
            let args = ["ai-gateway: Guard", &format!("{model}: {reason}")];
            if let Err(e) = tokio::process::Command::new("notify-send")
                .args(args)
                .status()
                .await
            {
                tracing::debug!("notify-send недоступен: {e}");
            }
        }
        if let Some((client, url)) = &self.webhook {
            let body = json!({
                "source": "ai-gateway",
                "event": event,
                "reason": reason,
                "model": model,
                "timestamp": now_iso(),
            });
            if let Err(e) = client.post(url).json(&body).send().await {
                tracing::debug!("webhook {url}: {e}");
            }
        }
    }
}

fn cfg_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap_or_default()
}
struct StreamState {
    guard: StreamGuard,
    utf8: Utf8Stream,
    sse: SseText,
    abort_reason: Option<&'static str>,
    first_token_ms: Option<u64>,
}

const TRAJECTORY_TEXT_LIMIT: usize = 128 * 1024;

type ApiError = (StatusCode, Json<Value>);

fn api_error(status: StatusCode, message: impl std::fmt::Display, kind: &str) -> ApiError {
    (
        status,
        Json(
            json!({"error": {"message": message.to_string(), "type": kind, "code": status.as_u16()}}),
        ),
    )
}

fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn extract_timings(payload: &Value) -> (Option<u64>, Option<u64>, Option<f64>, Option<f64>) {
    let usage = payload.get("usage");
    let timings = payload.get("timings");

    let prompt_tokens = usage
        .and_then(|u| u.get("prompt_tokens"))
        .and_then(Value::as_u64)
        .or_else(|| {
            timings
                .and_then(|t| t.get("prompt_n"))
                .and_then(Value::as_u64)
        });
    let completion_tokens = usage
        .and_then(|u| u.get("completion_tokens"))
        .and_then(Value::as_u64)
        .or_else(|| {
            timings
                .and_then(|t| t.get("predicted_n"))
                .and_then(Value::as_u64)
        });
    let prefill_tps = timings
        .and_then(|t| t.get("prompt_per_second"))
        .and_then(Value::as_f64);
    let decode_tps = timings
        .and_then(|t| t.get("predicted_per_second"))
        .and_then(Value::as_f64);

    (prompt_tokens, completion_tokens, prefill_tps, decode_tps)
}

fn log_audit(
    peer: &SocketAddr,
    user_agent: &Option<String>,
    trust_tier: TrustTier,
    requested: &str,
    resolved: Option<&str>,
    started: Instant,
    status: &str,
) {
    let rec = AuditRecord {
        client_ip: peer.ip().to_string(),
        user_agent: user_agent.clone(),
        trust_tier: trust_tier.as_str().to_string(),
        requested_model: requested.to_string(),
        resolved_model: resolved.map(str::to_owned),
        duration_ms: started.elapsed().as_millis(),
        status: status.to_string(),
    };
    info!("audit: {}", serde_json::to_string(&rec).unwrap_or_default());
}

/// Контур доверия по `Authorization: Bearer <ключ>`: совпавший ключ бьёт
/// по приоритету поверх IP-эвристики аудита. `None` — ключа нет, идём к эвристике.
fn resolve_auth_tier(
    headers: &HeaderMap,
    fw: &FirewallConfig,
) -> Result<Option<(TrustTier, String)>, ApiError> {
    let token = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (prefix, rest) = v.split_once(char::is_whitespace)?;
            if prefix.eq_ignore_ascii_case("bearer") {
                Some(rest.trim())
            } else {
                None
            }
        });
    match token {
        Some(tok) => match fw.api_keys.iter().find(|k| {
            k.resolve_token()
                .is_some_and(|t| !t.trim().is_empty() && t == tok)
        }) {
            Some(key) => Ok(Some((key.trust_tier, key.name.clone()))),
            None => Err(api_error(
                StatusCode::UNAUTHORIZED,
                "неверный API-ключ",
                "invalid_api_key",
            )),
        },
        None => {
            if fw.require_api_key {
                Err(api_error(
                    StatusCode::UNAUTHORIZED,
                    "требуется заголовок Authorization: Bearer <ключ>",
                    "missing_api_key",
                ))
            } else {
                Ok(None)
            }
        }
    }
}

async fn health() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

async fn status(State(st): State<Arc<AppState>>) -> Json<Value> {
    let discovery = st.discovery.lock().await;
    let backends: Vec<Value> = discovery
        .backends()
        .iter()
        .map(|b| {
            json!({
                "name": b.config.name,
                "host": b.config.host,
                "port": b.config.port,
                "healthy": b.healthy,
                "unit_active": b.unit_active,
                "models": discovery.effective_models(b),
            })
        })
        .collect();
    drop(discovery);
    Json(json!({"status": "ok", "active_requests": st.power.active_count(), "backends": backends}))
}

async fn models(State(st): State<Arc<AppState>>) -> Json<Value> {
    let discovery = st.discovery.lock().await;
    Json(json!({"object": "list", "data": discovery.aggregate_models()}))
}

#[allow(clippy::too_many_lines)]
async fn chat(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    let started = Instant::now();
    let _active = st.power.begin();

    let user_agent = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let auth = resolve_auth_tier(&headers, &st.firewall)?;
    let trust_header = headers
        .get("x-trust-tier")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let requested = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let want_stream = body.get("stream").and_then(Value::as_bool).unwrap_or(false);
    let session_id = headers
        .get("x-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());

    // Определяем клиента и контур доверия до маршрутизации.
    let identity = audit::identify(
        st.docker_http.clone(),
        st.gateway_port,
        peer,
        trust_header,
        st.firewall.default_trust_tier,
    )
    .await;
    // Контур из API-ключа имеет высший приоритет над IP-эвристикой аудита.
    let tier = auth
        .as_ref()
        .map(|(t, _)| *t)
        .unwrap_or(identity.trust_tier);
    let client_type = identity.client_type.as_str().to_string();
    let client_name = auth
        .as_ref()
        .map(|(_, n)| n.clone())
        .or_else(|| identity.name.clone());
    let policy = st.firewall.policy_for(tier);

    // Ограничение параллельных слотов для текущего контура.
    let _tier_permit = st
        .semaphores
        .for_tier(tier)
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "семафор закрыт",
                "internal",
            )
        })?;

    // Входной периметр безопасности (длина, tools, спецтокены, Base64, инъекции).
    if st.firewall.enabled
        && let Err(violation) = firewall::check_input(&body, policy)
    {
        warn!(
            "Firewall blocked ({}): {} [{}]",
            tier.as_str(),
            violation.code,
            violation.message
        );
        st.telemetry.metric(MetricRow {
            timestamp: now_iso(),
            client_ip: peer.ip().to_string(),
            client_type: client_type.clone(),
            client_name: client_name.clone(),
            trust_tier: tier.as_str().to_string(),
            requested_model: requested.clone(),
            resolved_model: None,
            backend_port: None,
            prompt_tokens: None,
            completion_tokens: None,
            ttft_ms: None,
            prefill_tps: None,
            decode_tps: None,
            status: MetricStatus::FirewallBlocked,
        });
        let notifier = st.notifier.clone();
        let code = violation.code;
        let req_m = requested.clone();
        tokio::spawn(async move {
            notifier.fire("firewall_blocked", code, &req_m).await;
        });
        let status = StatusCode::from_u16(violation.status_code).unwrap_or(StatusCode::BAD_REQUEST);
        return Err(api_error(status, violation.message, violation.code));
    }

    if st.firewall.enabled
        && !policy.allow_auto_routing
        && (requested == "auto" || requested.is_empty())
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "автоматическая маршрутизация (auto) запрещена для текущего контура доверия",
            "policy_violation",
        ));
    }

    // --- маршрутизация (короткая секция под локом discovery) ---
    let routed = {
        let discovery = st.discovery.lock().await;
        if discovery.live_candidates().is_empty() {
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "нет живых бэкендов",
                "backend_error",
            ));
        }
        let decision = if requested == "auto" || requested.is_empty() {
            st.router.resolve_auto(&st.http, &body, &discovery).await
        } else {
            st.router
                .resolve(&requested, &discovery)
                .map(|r| (r, Class::Fast))
        };
        decision.and_then(|(route, class)| {
            let backend = discovery.backend(route.backend_index)?;
            Some((route, class, backend.config.chat_url(), backend.config.port))
        })
    };
    let (route, _class, chat_url, backend_port) = match routed {
        Some(r) => r,
        None => {
            let shown = if requested.is_empty() {
                "auto"
            } else {
                &requested
            };
            return Err(api_error(
                StatusCode::NOT_FOUND,
                format!("модель '{shown}' не найдена среди запущенных"),
                "invalid_request_error",
            ));
        }
    };

    if st.firewall.enabled && !policy.is_model_allowed(&requested, Some(&route.model_id)) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            format!(
                "модель '{}' не разрешена для контура '{}'",
                route.model_id,
                tier.as_str()
            ),
            "model_not_allowed",
        ));
    }

    // --- пересылка исходного запроса с подменённым id модели ---
    let mut backend_body = body.clone();
    backend_body["model"] = Value::String(route.model_id.clone());
    if want_stream && backend_body.get("stream_options").is_none() {
        backend_body["stream_options"] = json!({"include_usage": true});
    }

    let mut req = st.http.post(&chat_url).json(&backend_body);
    if let Some(auth) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        req = req.header(AUTHORIZATION, auth);
    }
    let resp = req.send().await.map_err(|e| {
        api_error(
            StatusCode::BAD_GATEWAY,
            format!("бэкенд {}: {e}", chat_url),
            "backend_error",
        )
    })?;
    let http_status = resp.status();

    // --- нестримящий ответ: StreamGuard + Output DLP + телеметрия ---
    if !want_stream {
        let mut payload: Value = resp.json().await.unwrap_or_else(
            |_| json!({"error": {"message": "бэкенд вернул не-JSON", "type": "backend_error"}}),
        );
        let ok = http_status.is_success();
        let (prompt_tokens, completion_tokens, prefill_tps, decode_tps) = extract_timings(&payload);
        let raw_text = payload
            .get("choices")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("message"))
            .and_then(|m| m.get("content"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let use_guard =
            !(tier == TrustTier::TrustedDev && st.firewall.bypass_stream_guard_for_trusted);
        let enable_dlp = st.firewall.enabled && policy.enable_output_dlp;
        let mut guard_abort: Option<&'static str> = None;

        if ok && use_guard {
            let mut g = StreamGuard::with_dlp(enable_dlp);
            if let GuardAction::Abort { reason } = g.feed(&raw_text) {
                guard_abort = Some(reason);
            }
        }

        if let Some(reason) = guard_abort {
            warn!("Output Guard (non-stream): обрыв ответа — {reason}");
            let notifier = st.notifier.clone();
            let model = route.model_id.clone();
            tokio::spawn(async move {
                notifier.fire("output_guard_abort", reason, &model).await;
            });
            st.telemetry.metric(MetricRow {
                timestamp: now_iso(),
                client_ip: peer.ip().to_string(),
                client_type: client_type.clone(),
                client_name: client_name.clone(),
                trust_tier: tier.as_str().to_string(),
                requested_model: requested.clone(),
                resolved_model: Some(route.model_id.clone()),
                backend_port: Some(backend_port),
                prompt_tokens,
                completion_tokens,
                ttft_ms: Some(started.elapsed().as_millis() as u64),
                prefill_tps,
                decode_tps,
                status: MetricStatus::StreamGuardAborted,
            });
            return Err(api_error(
                StatusCode::BAD_GATEWAY,
                format!("Output Guard: {reason}"),
                "stream_guard_abort",
            ));
        }

        let (clean_text, _) = if ok && st.firewall.enabled {
            firewall::sanitize_output(&raw_text, enable_dlp)
        } else {
            (raw_text, false)
        };

        if let Some(msg) = payload
            .get_mut("choices")
            .and_then(|c| c.get_mut(0))
            .and_then(|c| c.get_mut("message"))
            && msg.get("content").is_some()
        {
            msg["content"] = Value::String(clean_text.clone());
        }

        let tool_calls = payload
            .get("choices")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("message"))
            .and_then(|m| m.get("tool_calls"))
            .map(|v| v.to_string());
        let status = if ok {
            MetricStatus::Ok
        } else {
            MetricStatus::BackendError
        };
        st.telemetry.metric(MetricRow {
            timestamp: now_iso(),
            client_ip: peer.ip().to_string(),
            client_type: client_type.clone(),
            client_name: client_name.clone(),
            trust_tier: tier.as_str().to_string(),
            requested_model: requested.clone(),
            resolved_model: Some(route.model_id.clone()),
            backend_port: Some(backend_port),
            prompt_tokens,
            completion_tokens,
            ttft_ms: Some(started.elapsed().as_millis() as u64),
            prefill_tps,
            decode_tps,
            status,
        });
        if ok && policy.record_to_training_dataset {
            st.telemetry.trajectory(TrajectoryRow {
                session_id,
                timestamp: now_iso(),
                trust_tier: tier.as_str().to_string(),
                model: route.model_id.clone(),
                messages_json: body
                    .get("messages")
                    .map(Value::to_string)
                    .unwrap_or_else(|| "[]".into()),
                tool_calls_json: tool_calls,
                response_text: clean_text,
                is_clean: true,
                user_feedback: None,
            });
        }
        log_audit(
            &peer,
            &user_agent,
            tier,
            &requested,
            Some(&route.model_id),
            started,
            status.as_str(),
        );
        return Ok((http_status, Json(payload)).into_response());
    }

    // --- стриминг: SSE насквозь через Stream Guard + DLP ---
    if !http_status.is_success() {
        let text: String = resp
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(300)
            .collect();
        warn!(
            "бэкенд {chat_url} ответил HTTP {} для стрима: {text}",
            http_status.as_u16()
        );
        st.telemetry.metric(MetricRow {
            timestamp: now_iso(),
            client_ip: peer.ip().to_string(),
            client_type: client_type.clone(),
            client_name: client_name.clone(),
            trust_tier: tier.as_str().to_string(),
            requested_model: requested.clone(),
            resolved_model: Some(route.model_id.clone()),
            backend_port: Some(backend_port),
            prompt_tokens: None,
            completion_tokens: None,
            ttft_ms: None,
            prefill_tps: None,
            decode_tps: None,
            status: MetricStatus::BackendError,
        });
        log_audit(
            &peer,
            &user_agent,
            tier,
            &requested,
            Some(&route.model_id),
            started,
            "backend_error",
        );
        return Err(api_error(
            StatusCode::BAD_GATEWAY,
            format!("бэкенд {chat_url}: HTTP {}", http_status.as_u16()),
            "backend_error",
        ));
    }

    let enable_dlp = st.firewall.enabled && policy.enable_output_dlp;
    let record_dataset = policy.record_to_training_dataset;
    let shared = Arc::new(std::sync::Mutex::new(StreamState {
        guard: StreamGuard::with_dlp(enable_dlp),
        utf8: Utf8Stream::new(),
        sse: SseText::new(),
        abort_reason: None,
        first_token_ms: None,
    }));
    let aborted = Arc::new(AtomicBool::new(false));
    let (s_map, s_fin) = (Arc::clone(&shared), Arc::clone(&shared));
    let (ab_map, ab_fin) = (Arc::clone(&aborted), Arc::clone(&aborted));
    let telemetry = st.telemetry.clone();
    let model_id = route.model_id.clone();

    let stream = resp.bytes_stream().then(move |item| {
        let s = Arc::clone(&s_map);
        let ab = Arc::clone(&ab_map);
        async move {
            match item {
                Ok(bytes) => {
                    if ab.load(Ordering::Relaxed) {
                        return Ok(Bytes::new());
                    }
                    let mut state = s.lock().unwrap_or_else(|e| e.into_inner());
                    let decoded = state.utf8.feed(&bytes);
                    if decoded.is_empty() {
                        return Ok(bytes);
                    }
                    if state.first_token_ms.is_none() && decoded.contains("\"content\"") {
                        state.first_token_ms = Some(started.elapsed().as_millis() as u64);
                    }
                    if let GuardAction::Abort { reason } = state.guard.feed(&decoded) {
                        ab.store(true, Ordering::Relaxed);
                        warn!("Stream Guard: обрыв стрима — {reason}");
                        state.abort_reason = Some(reason);
                        let ev = json!({"error": {"message": format!("Stream Guard: {reason}"), "type": "stream_guard_abort", "code": 502}});
                        return Ok(Bytes::from(format!("data: {ev}\n\ndata: [DONE]\n\n")));
                    }
                    state.sse.feed(&decoded);
                    Ok(bytes)
                }
                Err(e) => Err(axum_core::Error::new(e)),
            }
        }
    });

    let st_notifier = st.notifier.clone();
    let finalizer = stream::once(async move {
        let was_aborted = ab_fin.load(Ordering::Relaxed);
        let (mut text, abort_reason, ttft_ms) = {
            let mut state = s_fin.lock().unwrap_or_else(|e| e.into_inner());
            let rest = state.utf8.finish();
            if !rest.is_empty() {
                state.sse.feed(&rest);
            }
            (state.sse.finish(), state.abort_reason, state.first_token_ms)
        };
        if let Some(reason) = abort_reason {
            text.push_str(&format!(" [stream_guard:{reason}]"));
            let notifier = st_notifier.clone();
            let model = model_id.clone();
            tokio::spawn(async move {
                notifier.fire("stream_guard_abort", reason, &model).await;
            });
        }
        if text.len() > TRAJECTORY_TEXT_LIMIT {
            let mut cut = TRAJECTORY_TEXT_LIMIT;
            while !text.is_char_boundary(cut) {
                cut -= 1;
            }
            text.truncate(cut);
        }
        let status = if was_aborted {
            MetricStatus::StreamGuardAborted
        } else {
            MetricStatus::Ok
        };
        telemetry.metric(MetricRow {
            timestamp: now_iso(),
            client_ip: peer.ip().to_string(),
            client_type: client_type.clone(),
            client_name: client_name.clone(),
            trust_tier: tier.as_str().to_string(),
            requested_model: requested.clone(),
            resolved_model: Some(model_id.clone()),
            backend_port: Some(backend_port),
            prompt_tokens: None,
            completion_tokens: None,
            ttft_ms,
            prefill_tps: None,
            decode_tps: None,
            status,
        });
        if record_dataset {
            telemetry.trajectory(TrajectoryRow {
                session_id,
                timestamp: now_iso(),
                trust_tier: tier.as_str().to_string(),
                model: model_id.clone(),
                messages_json: body
                    .get("messages")
                    .map(Value::to_string)
                    .unwrap_or_else(|| "[]".into()),
                tool_calls_json: None,
                response_text: text,
                is_clean: !was_aborted,
                user_feedback: None,
            });
        }
        log_audit(
            &peer,
            &user_agent,
            tier,
            &requested,
            Some(&model_id),
            started,
            status.as_str(),
        );
        Ok::<Bytes, axum_core::Error>(Bytes::new())
    });

    let response = Response::builder()
        .status(StatusCode::OK)
        .header(axum::http::header::CONTENT_TYPE, "text/event-stream")
        .header(axum::http::header::CACHE_CONTROL, "no-cache")
        .body(Body::from_stream(stream.chain(finalizer)))
        .map_err(|e| api_error(StatusCode::INTERNAL_SERVER_ERROR, e, "internal"))?;
    Ok(response)
}

/// Прокси `POST /v1/embeddings`: держит `PowerManager` занятым на всё время
/// генерации, доступ только `trusted_dev` / `internal_service`.
async fn embeddings(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> Result<Response, ApiError> {
    let started = Instant::now();
    let _active = st.power.begin();

    let user_agent = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let requested = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let auth = resolve_auth_tier(&headers, &st.firewall)?;
    let trust_header = headers
        .get("x-trust-tier")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let identity = audit::identify(
        st.docker_http.clone(),
        st.gateway_port,
        peer,
        trust_header,
        st.firewall.default_trust_tier,
    )
    .await;
    let tier = auth
        .as_ref()
        .map(|(t, _)| *t)
        .unwrap_or(identity.trust_tier);
    let client_type = identity.client_type.as_str().to_string();
    let client_name = auth
        .as_ref()
        .map(|(_, n)| n.clone())
        .or_else(|| identity.name.clone());

    if st.firewall.enabled && tier == TrustTier::UntrustedPersona {
        log_audit(
            &peer,
            &user_agent,
            tier,
            &requested,
            None,
            started,
            "forbidden",
        );
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "эмбеддинги доступны только контурам trusted_dev и internal_service",
            "policy_violation",
        ));
    }

    let _tier_permit = st
        .semaphores
        .for_tier(tier)
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "семафор закрыт",
                "internal",
            )
        })?;

    if !st.embeddings.enabled {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "прокси эмбеддингов отключён (embeddings.enabled = false)",
            "embeddings_disabled",
        ));
    }

    let model_used = {
        let cur = body
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        if cur.is_empty() {
            st.embeddings.model_name.clone()
        } else {
            cur
        }
    };
    body["model"] = Value::String(model_used.clone());

    let url = st.embeddings.url();
    let mut req = st
        .http
        .post(&url)
        .json(&body)
        .timeout(Duration::from_secs(st.embeddings.timeout_sec.max(1)));
    if let Some(auth_hdr) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        req = req.header(AUTHORIZATION, auth_hdr);
    }
    let resp = req.send().await.map_err(|e| {
        st.telemetry.metric(MetricRow {
            timestamp: now_iso(),
            client_ip: peer.ip().to_string(),
            client_type: client_type.clone(),
            client_name: client_name.clone(),
            trust_tier: tier.as_str().to_string(),
            requested_model: requested.clone(),
            resolved_model: Some(model_used.clone()),
            backend_port: Some(st.embeddings.port),
            prompt_tokens: None,
            completion_tokens: None,
            ttft_ms: Some(started.elapsed().as_millis() as u64),
            prefill_tps: None,
            decode_tps: None,
            status: MetricStatus::BackendError,
        });
        log_audit(
            &peer,
            &user_agent,
            tier,
            &requested,
            Some(&model_used),
            started,
            "backend_error",
        );
        api_error(
            StatusCode::BAD_GATEWAY,
            format!("бэкенд эмбеддингов {url}: {e}"),
            "backend_error",
        )
    })?;

    let http_status = resp.status();
    let payload: Value = resp.json().await.unwrap_or_else(|_| {
        json!({"error": {"message": "бэкенд эмбеддингов вернул не-JSON", "type": "backend_error"}})
    });
    let ok = http_status.is_success();
    let status = if ok {
        MetricStatus::Ok
    } else {
        MetricStatus::BackendError
    };
    st.telemetry.metric(MetricRow {
        timestamp: now_iso(),
        client_ip: peer.ip().to_string(),
        client_type,
        client_name,
        trust_tier: tier.as_str().to_string(),
        requested_model: requested.clone(),
        resolved_model: Some(model_used.clone()),
        backend_port: Some(st.embeddings.port),
        prompt_tokens: extract_timings(&payload).0,
        completion_tokens: None,
        ttft_ms: Some(started.elapsed().as_millis() as u64),
        prefill_tps: None,
        decode_tps: None,
        status,
    });
    log_audit(
        &peer,
        &user_agent,
        tier,
        &requested,
        Some(&model_used),
        started,
        status.as_str(),
    );
    Ok((http_status, Json(payload)).into_response())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let config = Config::load(&cli.config)?;
    if let Some(out) = &cli.export_jsonl {
        let tier_filter = if cli.trust_tier.eq_ignore_ascii_case("all") {
            None
        } else {
            Some(cli.trust_tier.as_str())
        };
        let n =
            telemetry::export_jsonl(Path::new(&config.gateway.db_path), out, tier_filter).await?;
        println!("экспортировано траекторий: {n} -> {}", out.display());
        return Ok(());
    }
    let telemetry = telemetry::spawn(Path::new(&config.gateway.db_path)).await?;
    let semaphores = TierSemaphores::from_firewall(&config.firewall);
    let state = Arc::new(AppState {
        discovery: Mutex::new(ServiceDiscovery::new(&config.backends)),
        router: Router::new(&config.router),
        firewall: config.firewall.clone(),
        embeddings: config.embeddings.clone(),
        semaphores,
        power: Arc::new(PowerManager::new(
            config.power.idle_timeout_sec,
            config.power.suspend_enabled,
        )),
        telemetry,
        http: reqwest::Client::new(),
        docker_http: reqwest::Client::builder()
            .unix_socket(config.gateway.docker_socket.as_path())
            .timeout(Duration::from_millis(500))
            .build()
            .unwrap_or_default(),
        gateway_port: config.gateway.port,
        notifier: AbortNotifier::from_config(&config.gateway),
    });

    {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                state.discovery.lock().await.refresh().await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }
    {
        let power = Arc::clone(&state.power);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                power.suspend_if_idle().await;
            }
        });
    }

    let app = AxumRouter::new()
        .route("/health", get(health))
        .route("/status", get(status))
        .route("/v1/models", get(models))
        .route("/v1/chat/completions", post(chat))
        .route("/v1/embeddings", post(embeddings))
        .with_state(state);

    let addrs = tokio::net::lookup_host((config.gateway.host.as_str(), config.gateway.port))
        .await
        .map_err(|e| format!("не разрешить '{}': {e}", config.gateway.host))?;
    let addr: SocketAddr = addrs
        .into_iter()
        .next()
        .ok_or("пустой DNS-ответ для gateway.host")?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!("ai-gateway слушает http://{addr}");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
