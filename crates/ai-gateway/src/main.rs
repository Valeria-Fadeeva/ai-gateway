// SPDX-FileCopyrightText: 2026 Valeria Fadeeva <valeria.fadeeva.me+melawy@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of ai-gateway; the full license text is in the LICENSE
// file and at <https://www.gnu.org/licenses/agpl-3.0.html>.

//! `ai-gateway` — процесс: axum-сервер 11440, фоновый discovery, power-цикл,
//! CLI-флаг экспорта траекторий в JSONL.

use std::{
    net::SocketAddr,
    path::Path,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use ai_gateway::{
    audit::{self, AuditRecord},
    config::{Config, GatewayConfig},
    discovery::ServiceDiscovery,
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
use tokio::sync::Mutex;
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
}

struct AppState {
    discovery: Mutex<ServiceDiscovery>,
    router: Router,
    power: Arc<PowerManager>,
    telemetry: telemetry::TelemetryHandle,
    http: reqwest::Client,
    /// HTTP-клиент поверх `/var/run/docker.sock` для аудита контейнеров.
    docker_http: reqwest::Client,
    /// Порт прослушивания гейтвея — для поиска клиентского сокета в /proc.
    gateway_port: u16,
    /// Оповещения при обрыве Stream Guard'ом (notify-send / webhook).
    notifier: AbortNotifier,
}

/// Оповещение об аварии инференса: `notify-send` и/или POST JSON на webhook.
#[derive(Clone, Default)]
struct AbortNotifier {
    notify_send: bool,
    webhook: Option<(reqwest::Client, String)>,
}

impl AbortNotifier {
    fn from_config(cfg: &GatewayConfig) -> Self {
        Self {
            notify_send: cfg.notify_on_abort,
            webhook: cfg.webhook_url.clone().map(|url| (cfg_http_client(), url)),
        }
    }

    async fn fire(&self, reason: &str, model: &str) {
        if self.notify_send {
            let args = ["ai-gateway: Stream Guard", &format!("{model}: {reason}")];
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
                "event": "stream_guard_abort",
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

/// Короткоживущий клиент для уведомлений (отдельный от прокси-трафика).
fn cfg_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap_or_default()
}

/// Состояние одной стримящейся передачи: guard + инкрементальный collector
/// текста ассистента (для траектории пишем ответ, а не сырые SSE-кадры).
struct StreamState {
    guard: StreamGuard,
    utf8: Utf8Stream,
    sse: SseText,
    abort_reason: Option<&'static str>,
}

/// Лимит накапливаемого текста стрима для траектории.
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

fn log_audit(
    peer: &SocketAddr,
    user_agent: &Option<String>,
    requested: &str,
    resolved: Option<&str>,
    started: Instant,
    status: &str,
) {
    let rec = AuditRecord {
        client_ip: peer.ip().to_string(),
        user_agent: user_agent.clone(),
        requested_model: requested.to_string(),
        resolved_model: resolved.map(str::to_owned),
        duration_ms: started.elapsed().as_millis(),
        status: status.to_string(),
    };
    info!("audit: {}", serde_json::to_string(&rec).unwrap_or_default());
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
    // Идентификация клиента идёт параллельно инференсу и не задерживает токены.
    let docker = st.docker_http.clone();
    let ident = tokio::spawn(audit::identify(docker.clone(), st.gateway_port, peer));
    let user_agent = headers
        .get(axum::http::header::USER_AGENT)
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
            Some((route, class, backend.config.base_url(), backend.config.port))
        })
    };
    let (route, _class, base_url, backend_port) = match routed {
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

    // --- пересылка исходного запроса с подменённым id модели ---
    let mut backend_body = body.clone();
    backend_body["model"] = Value::String(route.model_id.clone());
    let mut req = st
        .http
        .post(format!("{base_url}/v1/chat/completions"))
        .json(&backend_body);
    if let Some(auth) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        req = req.header(AUTHORIZATION, auth);
    }
    let resp = req.send().await.map_err(|e| {
        api_error(
            StatusCode::BAD_GATEWAY,
            format!("бэкенд {}: {e}", base_url),
            "backend_error",
        )
    })?;
    let http_status = resp.status();

    // --- нестримящий ответ: читаем целиком, пишем телеметрию ---
    if !want_stream {
        let payload: Value = resp.json().await.unwrap_or_else(
            |_| json!({"error": {"message": "бэкенд вернул не-JSON", "type": "backend_error"}}),
        );
        let ok = http_status.is_success();
        let usage = payload.get("usage");
        let text = payload
            .get("choices")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("message"))
            .and_then(|m| m.get("content"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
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
        let identity = ident.await.unwrap_or_else(|_| audit::fallback(peer.ip()));
        st.telemetry.metric(MetricRow {
            timestamp: now_iso(),
            client_ip: peer.ip().to_string(),
            client_type: identity.client_type.as_str().to_string(),
            client_name: identity.name.clone(),
            requested_model: requested.clone(),
            resolved_model: Some(route.model_id.clone()),
            backend_port: Some(backend_port),
            prompt_tokens: usage
                .and_then(|u| u.get("prompt_tokens"))
                .and_then(Value::as_u64),
            completion_tokens: usage
                .and_then(|u| u.get("completion_tokens"))
                .and_then(Value::as_u64),
            ttft_ms: None,
            prefill_tps: None,
            decode_tps: None,
            status,
        });
        if ok {
            st.telemetry.trajectory(TrajectoryRow {
                session_id,
                timestamp: now_iso(),
                model: route.model_id.clone(),
                messages_json: body
                    .get("messages")
                    .map(Value::to_string)
                    .unwrap_or_else(|| "[]".into()),
                tool_calls_json: tool_calls,
                response_text: text,
                is_clean: true,
                user_feedback: None,
            });
        }
        log_audit(
            &peer,
            &user_agent,
            &requested,
            Some(&route.model_id),
            started,
            status.as_str(),
        );
        return Ok((http_status, Json(payload)).into_response());
    }

    // --- стриминг: SSE насквозь через Stream Guard ---
    if !http_status.is_success() {
        let text: String = resp
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(300)
            .collect();
        warn!(
            "бэкенд {base_url} ответил HTTP {} для стрима: {text}",
            http_status.as_u16()
        );
        let identity = ident.await.unwrap_or_else(|_| audit::fallback(peer.ip()));
        st.telemetry.metric(MetricRow {
            timestamp: now_iso(),
            client_ip: peer.ip().to_string(),
            client_type: identity.client_type.as_str().to_string(),
            client_name: identity.name.clone(),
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
            &requested,
            Some(&route.model_id),
            started,
            "backend_error",
        );
        return Err(api_error(
            StatusCode::BAD_GATEWAY,
            format!("бэкенд {base_url}: HTTP {}", http_status.as_u16()),
            "backend_error",
        ));
    }

    let shared = Arc::new(std::sync::Mutex::new(StreamState {
        guard: StreamGuard::new(),
        utf8: Utf8Stream::new(),
        sse: SseText::new(),
        abort_reason: None,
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
                    // Инкрементное UTF-8: байты разорванного на границе куска
                    // символа дождутся продолжения; U+FFFD — только на реальный мусор.
                    let decoded = state.utf8.feed(&bytes);
                    if decoded.is_empty() {
                        return Ok(bytes);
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

    // После закрытия потока — метрики и траектория (не блокируя отдачу).
    let st_notifier = st.notifier.clone();
    let finalizer = stream::once(async move {
        let was_aborted = ab_fin.load(Ordering::Relaxed);
        let identity = ident.await.unwrap_or_else(|_| audit::fallback(peer.ip()));
        let (mut text, abort_reason) = {
            let mut state = s_fin.lock().unwrap_or_else(|e| e.into_inner());
            let rest = state.utf8.finish();
            if !rest.is_empty() {
                state.sse.feed(&rest);
            }
            (state.sse.finish(), state.abort_reason)
        };
        if let Some(reason) = abort_reason {
            text.push_str(&format!(" [stream_guard:{reason}]"));
            // Уведомления — отдельной задачей, чтобы не задерживать финализацию стрима.
            let notifier = st_notifier.clone();
            let model = model_id.clone();
            tokio::spawn(async move {
                notifier.fire(reason, &model).await;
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
            client_type: identity.client_type.as_str().to_string(),
            client_name: identity.name.clone(),
            requested_model: requested.clone(),
            resolved_model: Some(model_id.clone()),
            backend_port: Some(backend_port),
            prompt_tokens: None,
            completion_tokens: None,
            ttft_ms: None,
            prefill_tps: None,
            decode_tps: None,
            status,
        });
        telemetry.trajectory(TrajectoryRow {
            session_id,
            timestamp: now_iso(),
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
        log_audit(
            &peer,
            &user_agent,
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
        let n = telemetry::export_jsonl(Path::new(&config.gateway.db_path), out).await?;
        println!("экспортировано траекторий: {n} -> {}", out.display());
        return Ok(());
    }
    let telemetry = telemetry::spawn(Path::new(&config.gateway.db_path)).await?;
    let state = Arc::new(AppState {
        discovery: Mutex::new(ServiceDiscovery::new(&config.backends)),
        router: Router::new(&config.router),
        power: Arc::new(PowerManager::new(
            config.power.idle_timeout_sec,
            config.power.suspend_enabled,
        )),
        telemetry,
        http: reqwest::Client::new(),
        docker_http: reqwest::Client::builder()
            .unix_socket(config.gateway.docker_socket.as_path())
            .timeout(std::time::Duration::from_millis(500))
            .build()
            .unwrap_or_default(),
        gateway_port: config.gateway.port,
        notifier: AbortNotifier::from_config(&config.gateway),
    });

    // Фоновый discovery-цикл (2 с): /health + /v1/models всех бэкендов.
    {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                state.discovery.lock().await.refresh().await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }
    // Фоновый power-цикл (10 с): проверка простоя.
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
