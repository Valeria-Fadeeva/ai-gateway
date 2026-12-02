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
    compat,
    config::{Config, EmbeddingsConfig, FirewallConfig, GatewayConfig, OmniConfig, TrustTier},
    discovery::{BackendState, ServiceDiscovery, capabilities_from_props},
    firewall, guardian, matcher,
    power::PowerManager,
    router::{Class, Router},
    sse::{SseText, Utf8Stream},
    stream_guard::{GuardAction, StreamGuard},
    telemetry::{self, EventRow, MetricRow, MetricStatus, TrajectoryRow},
    watchdog::{ActivityLedger, BackendWatchdog, NotifyEvent},
};
use axum::{
    Router as AxumRouter,
    body::{Body, Bytes},
    extract::{
        ConnectInfo, Json, Path as ExtractPath, Request, State,
        ws::{Message as WsMessage, WebSocket, WebSocketUpgrade},
    },
    http::{
        HeaderMap, HeaderValue, Method, StatusCode,
        header::{AUTHORIZATION, CONTENT_TYPE},
    },
    middleware::{Next, from_fn_with_state},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use clap::Parser;
use futures_util::sink::SinkExt;
use futures_util::stream::{self, StreamExt};
use serde_json::{Value, json};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio_tungstenite::{connect_async, tungstenite::Message as UpMessage};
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
    omni: OmniConfig,
    semaphores: TierSemaphores,
    power: Arc<PowerManager>,
    telemetry: telemetry::TelemetryHandle,
    http: reqwest::Client,
    docker_http: reqwest::Client,
    gateway_port: u16,
    notifier: AbortNotifier,
    /// Активность по портам бэкендов для `BackendWatchdog` (спека §3.1).
    ledger: Arc<ActivityLedger>,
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
        // fix_1 §1c: systemd-сервис без пользовательской сессии не может
        // показать уведомление («Невозможно автоматически запустить D-Bus без
        // X11 $DISPLAY» в логе на каждом рестарте) — шлём notify-send только
        // при наличии дисплея и сессионного D-Bus.
        let session_gui = (std::env::var_os("DISPLAY").is_some()
            || std::env::var_os("WAYLAND_DISPLAY").is_some())
            && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some();
        if cfg.notify_on_abort && !session_gui {
            tracing::info!(
                "notify-send отключён: нет пользовательской GUI-сессии \
                 (DISPLAY/WAYLAND_DISPLAY + DBUS_SESSION_BUS_ADDRESS); \
                 события идут в лог, telemetry и webhook"
            );
        }
        Self {
            notify_send: cfg.notify_on_abort && session_gui,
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

/// Результат резервирования маршрута: (route с leases, класс сложности,
/// chat URL, порт бэкенда, алиас модели, capabilities из `/props`).
type Routed = (ai_gateway::router::Route, Class, String, u16, String, Value);

/// Максимальное ожидание готовности бэкенда (загрузка GGUF после рестарта)
/// вместо мгновенного 404 (fix_1 §2).
const WARMUP_TIMEOUT_SEC: u64 = 30;

#[derive(Debug, PartialEq, Eq)]
enum Warmup {
    /// Запрошенная модель не относится к лежащим бэкендам — это 404, не прогрев.
    NotOurs,
    /// Дождавшиеся бэкенды живы, каталог моделей обновлён.
    Ready,
    /// `/health` так и не ответил за `WARMUP_TIMEOUT_SEC`.
    TimedOut,
}

/// Запрос адресован бэкенду напрямую: совпали имя сервиса, `models_hint` или
/// отдаваемая модель (та же нормализация, что у матчера).
fn request_bound_to_backend(
    requested: &str,
    backend: &BackendState,
    disc: &ServiceDiscovery,
) -> bool {
    if requested.is_empty() || requested == "auto" {
        return true;
    }
    let want = matcher::normalize(requested);
    if want.is_empty() {
        return false;
    }
    std::iter::once(backend.config.name.clone())
        .chain(backend.config.models_hint.iter().cloned())
        .chain(disc.effective_models(backend))
        .flat_map(|c| matcher::normalize(&c))
        .any(|c| want.contains(&c))
}

async fn health_ok(st: &AppState, url: &str) -> bool {
    tokio::time::timeout(Duration::from_secs(2), st.http.get(url).send())
        .await
        .ok()
        .and_then(|res| res.ok())
        .is_some_and(|r| r.status().is_success())
}

/// Модель не зарезолвилась, но её бэкенд сконфигурирован и молчит (юнит
/// перезапускался watchdog'ом и грузит GGUF) — ждём `/health` шагами по 1 с
/// до `WARMUP_TIMEOUT_SEC` (fix_1 §2) и освежаем каталог.
async fn warmup_backends(st: &AppState, requested: &str) -> Warmup {
    let urls: Vec<String> = {
        let disc = st.discovery.lock().await;
        disc.backends()
            .iter()
            .filter(|b| !b.healthy)
            // Юнит остановлен пользователем — греть бессмысленно, fail fast.
            .filter(|b| b.unit_active)
            .filter(|b| request_bound_to_backend(requested, b, &disc))
            .map(|b| b.config.health_url())
            .collect()
    };
    if urls.is_empty() {
        return Warmup::NotOurs;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(WARMUP_TIMEOUT_SEC);
    for url in &urls {
        info!("греем бэкенд {url}: модель '{requested}' может загружаться");
    }
    // Достаточно, чтобы ОДИН из привязанных бэкендов отдал /health — резервирование
    // пойдёт по живым; ждать все (в т.ч. лежачий сосед по имени модели) незачем.
    loop {
        for url in &urls {
            if health_ok(st, url).await {
                st.discovery.lock().await.refresh().await;
                return Warmup::Ready;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            warn!("ни один привязанный бэкенд не отдал /health за {WARMUP_TIMEOUT_SEC} с");
            return Warmup::TimedOut;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Первая попытка резервирования (короткая секция под локом discovery).
async fn attempt_resolve(st: &AppState, body: &Value, requested: &str) -> Option<Routed> {
    let discovery = st.discovery.lock().await;
    let decision = if requested == "auto" || requested.is_empty() {
        st.router.resolve_auto(&st.http, body, &discovery).await
    } else {
        st.router
            .resolve(requested, &discovery)
            .map(|r| (r, Class::Fast))
    };
    decision.and_then(|(route, class)| {
        let backend = discovery.backend(route.backend_index)?;
        let model_alias = backend.config.name.clone();
        // Ответственность за отрисовку мультимодальности (спека §5.3).
        let supports = backend
            .props
            .as_ref()
            .map_or_else(std::default::Default::default, capabilities_from_props);
        Some((
            route,
            class,
            backend.config.chat_url(),
            backend.config.port,
            model_alias,
            supports,
        ))
    })
}

/// 404/503 при неудачной маршрутизации с протоколом причин (fix_1: такие
/// отказы раньше были безликими): в лог пишутся живые кандидаты, чтобы видно
/// было, матчер ли промахнулся или бэкенды лежат.
async fn resolve_failure(st: &AppState, shown: &str) -> ApiError {
    let cands = {
        let disc = st.discovery.lock().await;
        disc.live_candidates()
            .into_iter()
            .map(|(_, m)| m)
            .collect::<Vec<_>>()
    };
    if cands.is_empty() {
        warn!("модель '{shown}': живых бэкендов нет — все /health мертвы");
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "нет живых бэкендов",
            "backend_error",
        );
    }
    warn!(
        "модель '{shown}' не сопоставилась ни с одной запущенной моделью; \
         живые модели: {cands:?}"
    );
    api_error(
        StatusCode::NOT_FOUND,
        format!("модель '{shown}' не найдена среди запущенных"),
        "invalid_request_error",
    )
}

/// Резервирование маршрута с прогревом: при промахе матчера проверяем, не
/// грузится ли нужный бэкенд, и только потом выдаём 404/503 (fix_1 §2).
async fn resolve_route(st: &AppState, body: &Value, requested: &str) -> Result<Routed, ApiError> {
    let shown = if requested.is_empty() {
        "auto"
    } else {
        requested
    };
    if let Some(r) = attempt_resolve(st, body, requested).await {
        return Ok(r);
    }
    match warmup_backends(st, requested).await {
        Warmup::NotOurs => Err(resolve_failure(st, shown).await),
        Warmup::TimedOut => match attempt_resolve(st, body, requested).await {
            Some(r) => Ok(r),
            None => Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                format!(
                    "модель '{shown}' загружается: бэкенд не отдал /health за \
                     {WARMUP_TIMEOUT_SEC} с"
                ),
                "model_loading",
            )),
        },
        Warmup::Ready => match attempt_resolve(st, body, requested).await {
            Some(r) => Ok(r),
            None => Err(resolve_failure(st, shown).await),
        },
    }
}

struct StreamState {
    guard: StreamGuard,
    utf8: Utf8Stream,
    sse: SseText,
    abort_reason: Option<&'static str>,
    first_token_ms: Option<u64>,
    /// Инкрементальная нарезка на строки SSE для ретранслятора форматов
    /// (`/v1/completions`, `/v1/responses`); для `ApiShape::Chat` не используется.
    lines: compat::SseLines,
    /// `usage` из последнего чанка (`stream_options.include_usage`) — для
    /// финального события `response.completed`.
    usage: Option<Value>,
    /// Спека §6: Tool-Call Guardian для Chat-стрима. Пока `g_ctx` задан,
    /// байты начиная с первого признака `tool_calls` копятся в `g_buf`
    /// и не уходят клиенту, пока не накопится полный вызов и `finish_reason`;
    /// `data:`-события, разорванные по границе сетевых ридов, склеиваются
    /// внутри буфера (`g_parsed` — граница уже разобранных целых строк).
    g_ctx: Option<Arc<guardian::GuardianContext>>,
    g_acc: guardian::StreamTc,
    g_buf: Vec<u8>,
    g_parsed: usize,
    /// Решения гардиана: `true` — вызовы заблокированы, всё после — тишина.
    g_blocked: bool,
    g_note: Option<String>,
}

/// Форма ответа клиента, обслуживаемая общим конвейером чата (спека §1.2).
#[derive(Clone)]
enum ApiShape {
    /// `POST /v1/chat/completions` — ничего не переупаковываем.
    Chat,
    /// `POST /v1/completions` — `chat.completion(.chunk)` → `text_completion`.
    Legacy,
    /// `POST /v1/responses` — обёртка Responses API с SSE-событиями.
    Responses { id: String },
}

const TRAJECTORY_TEXT_LIMIT: usize = 128 * 1024;
/// Потолок буфера Tool-Call Guardian в стриме: дольше ждать не имеет смысла.
const GUARD_HELD_LIMIT: usize = 128 * 1024;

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

const CORS_ALLOW_METHODS: &str = "GET, POST, PUT, DELETE, OPTIONS, HEAD";
const CORS_ALLOW_HEADERS: &str =
    "Authorization, Content-Type, X-Trust-Tier, X-Session-Id, OpenAI-Organization, OpenAI-Project";

fn hv_num(v: u64) -> HeaderValue {
    HeaderValue::from(v)
}

fn insert_static(h: &mut HeaderMap, name: &'static str, value: &'static str) {
    if let Ok(v) = HeaderValue::from_str(value) {
        h.insert(name, v);
    }
}

/// Мягкое определение контура по API-ключу (для заголовков §2.1 и `/v1/usage`):
/// неизвестный ключ не отклоняем — валидацию делает обработчик.
fn lenient_tier(headers: &HeaderMap, fw: &FirewallConfig) -> TrustTier {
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
    token
        .and_then(|tok| {
            fw.api_keys.iter().find(|k| {
                k.resolve_token()
                    .is_some_and(|t| !t.trim().is_empty() && t == tok)
            })
        })
        .map_or(fw.default_trust_tier, |k| k.trust_tier)
}

/// Глобальный слой: CORS-preflight `204` (§1.1) и заголовки квот/нагрузки с
/// `x-request-id` в каждом ответе (§2.1). Заголовок `x-ai-gateway-backend-port`
/// добавляет сам обработчик — он знает порт только после маршрутизации.
async fn gateway_headers(State(st): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    if req.method() == Method::OPTIONS {
        return Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header("access-control-allow-origin", "*")
            .header("access-control-allow-methods", CORS_ALLOW_METHODS)
            .header("access-control-allow-headers", CORS_ALLOW_HEADERS)
            .header("access-control-max-age", "86400")
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::NO_CONTENT.into_response());
    }
    let rid = format!("req_{}", uuid::Uuid::now_v7());
    let tier = lenient_tier(req.headers(), &st.firewall);
    let policy = st.firewall.policy_for(tier);
    let remaining = st.semaphores.for_tier(tier).available_permits() as u64;
    let active = st.power.active_count() as u64;
    let mut resp = next.run(req).await;
    {
        let h = resp.headers_mut();
        if let Ok(v) = HeaderValue::from_str(&rid) {
            h.insert("x-request-id", v);
        }
        h.insert(
            "x-ratelimit-limit-requests",
            hv_num(policy.max_concurrent_requests as u64),
        );
        h.insert("x-ratelimit-remaining-requests", hv_num(remaining));
        h.insert("x-ratelimit-reset-requests", HeaderValue::from_static("1s"));
        h.insert(
            "x-ratelimit-limit-tokens",
            hv_num(policy.max_prompt_chars as u64),
        );
        h.insert(
            "x-ratelimit-remaining-tokens",
            hv_num(policy.max_prompt_chars as u64),
        );
        h.insert("x-ratelimit-reset-tokens", HeaderValue::from_static("1s"));
        insert_static(h, "x-ai-gateway-trust-tier", tier.as_str());
        h.insert("x-ai-gateway-active-requests", hv_num(active));
        insert_static(h, "access-control-allow-origin", "*");
        insert_static(h, "access-control-allow-methods", CORS_ALLOW_METHODS);
        insert_static(h, "access-control-allow-headers", CORS_ALLOW_HEADERS);
    }
    resp
}

/// Ответ `501 Not Implemented` в формате OpenAI Error (спека §1.3).
fn not_implemented(message: &str) -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({"error": {"message": message, "type": "not_implemented_error", "code": 501}})),
    )
        .into_response()
}

/// Превращает накопленные целые SSE-строки upstream в строки нужного формата
/// (спека §1.2: legacy-`text`, Responses-события); `Chat` не вызывается.
fn rewrite_sse_lines(
    lines: &[String],
    shape: &ApiShape,
    usage_slot: &mut Option<Value>,
    out: &mut String,
) {
    for line in lines {
        let Some(payload) = line.strip_prefix("data:").map(str::trim) else {
            if !line.is_empty() {
                out.push_str(line);
                out.push('\n');
            }
            continue;
        };
        if payload == "[DONE]" {
            // Для Responses `[DONE]` отдаёт финальный хвост — не дублируем.
            if !matches!(shape, ApiShape::Responses { .. }) {
                out.push_str("data: [DONE]\n\n");
            }
            continue;
        }
        let Ok(chunk) = serde_json::from_str::<Value>(payload) else {
            out.push_str(line);
            out.push('\n');
            continue;
        };
        if let Some(u) = chunk.get("usage").filter(|u| !u.is_null()) {
            *usage_slot = Some(u.clone());
        }
        match shape {
            ApiShape::Chat => {}
            ApiShape::Legacy => {
                let mapped = compat::chat_chunk_to_completion_chunk(&chunk);
                out.push_str(&format!("data: {mapped}\n\n"));
            }
            ApiShape::Responses { id } => {
                let delta = chunk
                    .get("choices")
                    .and_then(|c| c.get(0))
                    .and_then(|c| c.get("delta"))
                    .and_then(|d| d.get("content"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !delta.is_empty() {
                    out.push_str(&compat::sse_event(
                        "response.output_text.delta",
                        &json!({
                            "type": "response.output_text.delta",
                            "response_id": id,
                            "item_id": format!("{id}_msg"),
                            "output_index": 0,
                            "content_index": 0,
                            "delta": delta,
                        }),
                    ));
                }
            }
        }
    }
}

/// Начальные SSE-события Responses API перед первыми дельтами (спека §1.2).
fn responses_prefix(id: &str) -> String {
    let mut out = String::new();
    out.push_str(&compat::sse_event(
        "response.created",
        &json!({"type": "response.created", "response": {"id": id, "object": "response", "status": "in_progress", "output": []}}),
    ));
    out.push_str(&compat::sse_event(
        "response.in_progress",
        &json!({"type": "response.in_progress", "response": {"id": id, "object": "response", "status": "in_progress", "output": []}}),
    ));
    out.push_str(&compat::sse_event(
        "response.output_item.added",
        &json!({"type": "response.output_item.added", "response_id": id, "output_index": 0, "item": {"id": format!("{id}_msg"), "type": "message", "role": "assistant", "content": []}}),
    ));
    out.push_str(&compat::sse_event(
        "response.content_part.added",
        &json!({"type": "response.content_part.added", "response_id": id, "item_id": format!("{id}_msg"), "output_index": 0, "content_index": 0, "part": {"type": "output_text", "text": "", "annotations": []}}),
    ));
    out
}

/// Перезапись usage chat→responses: `prompt_tokens` → `input_tokens` и т.д.
fn remap_usage(usage: Option<&Value>) -> Value {
    usage.map_or_else(
        || json!({"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}),
        |u| {
            let p = u.get("prompt_tokens").cloned().unwrap_or(json!(0));
            let c = u.get("completion_tokens").cloned().unwrap_or(json!(0));
            let t = u
                .get("total_tokens")
                .cloned()
                .unwrap_or_else(|| json!(p.as_u64().unwrap_or(0) + c.as_u64().unwrap_or(0)));
            json!({"input_tokens": p, "output_tokens": c, "total_tokens": t})
        },
    )
}

/// Финальные SSE-события Responses API по всему накопленному тексту.
fn responses_tail(id: &str, text: &str, usage: Option<&Value>) -> String {
    let item = json!({
        "id": format!("{id}_msg"),
        "type": "message",
        "role": "assistant",
        "content": [{"type": "output_text", "text": text, "annotations": []}],
    });
    let mut out = String::new();
    out.push_str(&compat::sse_event(
        "response.output_text.done",
        &json!({"type": "response.output_text.done", "response_id": id, "item_id": format!("{id}_msg"), "output_index": 0, "content_index": 0, "text": text}),
    ));
    out.push_str(&compat::sse_event(
        "response.content_part.done",
        &json!({"type": "response.content_part.done", "response_id": id, "item_id": format!("{id}_msg"), "output_index": 0, "content_index": 0, "part": {"type": "output_text", "text": text, "annotations": []}}),
    ));
    out.push_str(&compat::sse_event(
        "response.output_item.done",
        &json!({"type": "response.output_item.done", "response_id": id, "output_index": 0, "item": item}),
    ));
    out.push_str(&compat::sse_event(
        "response.completed",
        &json!({"type": "response.completed", "response": {"id": id, "object": "response", "status": "completed", "output": [item], "usage": remap_usage(usage)}}),
    ));
    out.push_str("data: [DONE]\n\n");
    out
}

/// Есть ли у `messages` вложения указанного типа (спека §5.3 А).
fn has_attachment(body: &Value, part_type: &str) -> bool {
    body.get("messages")
        .and_then(Value::as_array)
        .is_some_and(|msgs| {
            msgs.iter().any(|m| {
                m.get("content")
                    .and_then(Value::as_array)
                    .is_some_and(|parts| {
                        parts
                            .iter()
                            .any(|p| p.get("type").and_then(Value::as_str) == Some(part_type))
                    })
            })
        })
}

/// §5.3 А: прогнать одно вложение через omni и вернуть текстовое описание.
async fn bridge_describe(st: &Arc<AppState>, kind: &str, part: &Value) -> Result<String, String> {
    let (prompt, attach) = if kind == "image_url" {
        (
            "Extract all text, code, error messages, UI elements and visual details from the image concisely.",
            json!({"type": "image_url", "image_url": part.get("image_url").cloned().unwrap_or(json!({}))}),
        )
    } else {
        (
            "Perform accurate ASR transcription and note speaker tone.",
            json!({"type": "input_audio", "input_audio": part.get("input_audio").cloned().unwrap_or(json!({}))}),
        )
    };
    let body = json!({
        "model": st.omni.model_name,
        "messages": [{"role": "user", "content": [{"type": "text", "text": prompt}, attach]}],
        "max_tokens": 1024,
        "stream": false,
    });
    let res = tokio::time::timeout(
        Duration::from_secs(120),
        st.http.post(st.omni.chat_url()).json(&body).send(),
    )
    .await
    .map_err(|_| "таймаут omni-моста".to_string())?
    .map_err(|e| e.to_string())?;
    if !res.status().is_success() {
        return Err(format!("omni HTTP {}", res.status().as_u16()));
    }
    let payload: Value = res.json().await.map_err(|e| e.to_string())?;
    payload
        .get("choices")
        .and_then(|c| c.get(0))
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| "omni вернул пустое описание".to_string())
}

/// §5.3 А: заменить вложения `backend_body` на текстовые блоки `[Attached ...]`,
/// если omni доступен; при ошибке описания — оставить как есть (пусть бэкенд
/// сам решает, что с этим делать).
async fn apply_bridge_a(st: &Arc<AppState>, backend_body: &mut Value) {
    let Some(msgs) = backend_body
        .get_mut("messages")
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    for msg in msgs.iter_mut() {
        let Some(parts) = msg.get_mut("content").and_then(Value::as_array_mut) else {
            continue;
        };
        for part in parts.iter_mut() {
            let (kind, is_image) = match part.get("type").and_then(Value::as_str) {
                Some("image_url") => ("image_url", true),
                Some("input_audio") => ("input_audio", false),
                _ => continue,
            };
            let part_owned = part.clone();
            match bridge_describe(st, kind, &part_owned).await {
                Ok(text) => {
                    let label = if is_image {
                        format!("[Attached image description: {text}]")
                    } else {
                        format!("[Audio transcript: {text}]")
                    };
                    *part = json!({"type": "text", "text": label});
                }
                Err(e) => warn!("Multimodal Bridge A ({kind}): {e}"),
            }
        }
    }
}

/// §5.3 Б: синтез речи через omni; возвращает base64 WAV.
async fn omni_tts(st: &Arc<AppState>, text: &str, voice: &str) -> Result<String, String> {
    let body = json!({
        "model": st.omni.model_name,
        "input": text,
        "voice": voice,
        "response_format": "wav",
    });
    let res = tokio::time::timeout(
        Duration::from_secs(120),
        st.http.post(st.omni.speech_url()).json(&body).send(),
    )
    .await
    .map_err(|_| "таймаут omni TTS".to_string())?
    .map_err(|e| e.to_string())?;
    if !res.status().is_success() {
        return Err(format!("omni TTS HTTP {}", res.status().as_u16()));
    }
    let bytes = res.bytes().await.map_err(|e| e.to_string())?;
    Ok(B64.encode(bytes))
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
async fn run_chat_request(
    st: &Arc<AppState>,
    peer: SocketAddr,
    headers: &HeaderMap,
    body: Value,
    shape: ApiShape,
) -> Result<Response, ApiError> {
    let started = Instant::now();
    let _active = st.power.begin();

    let user_agent = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let auth = resolve_auth_tier(headers, &st.firewall)?;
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

    // Ограничение параллельных слотов для текущего контура; ожидание
    // ограничено, вместо зависания отдаём 429 с Retry-After (спека §2.1).
    let _tier_permit = match tokio::time::timeout(
        Duration::from_secs(3),
        st.semaphores.for_tier(tier).clone().acquire_owned(),
    )
    .await
    {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) => {
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "семафор закрыт",
                "internal",
            ));
        }
        Err(_) => {
            let mut resp = api_error(
                StatusCode::TOO_MANY_REQUESTS,
                format!(
                    "превышен лимит одновременных запросов контура '{}' ({})",
                    tier.as_str(),
                    policy.max_concurrent_requests
                ),
                "rate_limit_exceeded",
            )
            .into_response();
            resp.headers_mut()
                .insert("retry-after", HeaderValue::from_static("3"));
            return Ok(resp);
        }
    };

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

    // --- маршрутизация с прогревом бэкенда после рестарта (fix_1 §2) ---
    let (route, _class, chat_url, backend_port, _model_alias, supports) =
        resolve_route(st, &body, &requested).await?;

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
    compat::inject_stream_options(&mut backend_body);

    // §5.3 А: текстовая модель + мультимодальные вложения + omni включён —
    // сначала описание через LFM3-Omni, затем запрос уходит в текстовую модель.
    let wants_mm =
        has_attachment(&backend_body, "image_url") || has_attachment(&backend_body, "input_audio");
    let bridge_a = st.omni.enabled
        && st.omni.bridge_for_text_models
        && wants_mm
        && !(supports
            .get("vision")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || supports
                .get("audio")
                .and_then(Value::as_bool)
                .unwrap_or(false));
    if bridge_a {
        apply_bridge_a(st, &mut backend_body).await;
    }

    // §5.3 Б: запрос audio-модальности без поддержки у целевой модели —
    // генерируем текст штатно, озвучку доделывает omni после ответа.
    let tts_wanted = st.omni.enabled
        && body
            .get("modalities")
            .and_then(Value::as_array)
            .is_some_and(|mods| mods.iter().any(|m| m.as_str() == Some("audio")))
        && !supports
            .get("audio")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let voice = body
        .get("audio")
        .and_then(|a| a.get("voice"))
        .and_then(Value::as_str)
        .unwrap_or("alloy")
        .to_string();
    if tts_wanted {
        // Целевому бэкенду audio-модальность не передаём — он её не понимает.
        if let Some(obj) = backend_body.as_object_mut() {
            obj.remove("modalities");
            obj.remove("audio");
        }
    }
    // Активность шлюза у конкретного бэкенда — входное питание для watchdog.
    st.ledger.request_started(backend_port);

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
        st.ledger.request_finished(backend_port);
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

        let (mut clean_text, _) = if ok && st.firewall.enabled {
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

        // §5.3 Б: озвучка ответа через LFM3-Omni, если целевая модель немая.
        if ok && tts_wanted && !clean_text.is_empty() {
            match omni_tts(st, &clean_text, &voice).await {
                Ok(data) => {
                    if let Some(msg) = payload
                        .get_mut("choices")
                        .and_then(|c| c.get_mut(0))
                        .and_then(|c| c.get_mut("message"))
                        .and_then(Value::as_object_mut)
                    {
                        msg["audio"] = json!({
                            "id": format!("audio_{}", uuid::Uuid::now_v7()),
                            "data": data,
                            "transcript": clean_text,
                            "expires_at": chrono::Utc::now()
                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                        });
                    }
                }
                Err(e) => warn!("Multimodal Bridge B (TTS): {e}"),
            }
        }

        // Спека §6: Tool-Call Guardian — детерминированная проверка
        // исходящих tool_calls до отдачи клиенту и записи в траекторию.
        if ok && st.firewall.enabled && st.firewall.guardian.enabled {
            let calls: Vec<Value> = payload
                .get("choices")
                .and_then(|c| c.get(0))
                .and_then(|c| c.get("message"))
                .and_then(|m| m.get("tool_calls"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if !calls.is_empty() {
                let gctx = guardian::build_context(
                    &body,
                    tier,
                    policy.allow_tool_calls,
                    &st.firewall.guardian,
                );
                let blocks = guardian::check(&gctx, &calls);
                if !blocks.is_empty() {
                    for b in &blocks {
                        warn!(
                            "Tool-Call Guardian [{}]: '{}' заблокирован — {}",
                            tier.as_str(),
                            b.name,
                            b.reason
                        );
                        st.telemetry.event(EventRow {
                            timestamp: now_iso(),
                            kind: "ToolCallBlocked".into(),
                            port: Some(backend_port),
                            unit: None,
                            detail: Some(format!("{}: {}", b.name, b.reason)),
                        });
                    }
                    let note = guardian::guard_note(&blocks);
                    if gctx.hard {
                        // untrusted_persona / soft_block=false: жёсткая чистка.
                        clean_text = note;
                        if let Some(choice) = payload.get_mut("choices").and_then(|c| c.get_mut(0))
                        {
                            if let Some(msg) =
                                choice.get_mut("message").and_then(Value::as_object_mut)
                            {
                                msg.remove("tool_calls");
                                msg["content"] = Value::String(clean_text.clone());
                            }
                            choice["finish_reason"] = Value::String("stop".into());
                        }
                    } else {
                        let blocked: std::collections::HashSet<usize> =
                            blocks.iter().map(|b| b.index).collect();
                        let kept: Vec<Value> = calls
                            .iter()
                            .enumerate()
                            .filter(|(i, _)| !blocked.contains(i))
                            .map(|(_, c)| c.clone())
                            .collect();
                        let merged = if clean_text.is_empty() {
                            note.clone()
                        } else {
                            format!("{clean_text}\n{note}")
                        };
                        clean_text = merged;
                        let kept_empty = kept.is_empty();
                        if let Some(choice) = payload.get_mut("choices").and_then(|c| c.get_mut(0))
                        {
                            if let Some(msg) =
                                choice.get_mut("message").and_then(Value::as_object_mut)
                            {
                                if kept_empty {
                                    msg.remove("tool_calls");
                                } else {
                                    msg["tool_calls"] = Value::Array(kept);
                                }
                                msg["content"] = Value::String(clean_text.clone());
                            }
                            // Клиент исполняет только оставшиеся вызовы; если
                            // гардиан срезал все — это уже обычный останов.
                            if kept_empty {
                                choice["finish_reason"] = Value::String("stop".into());
                            }
                        }
                    }
                }
            }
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
        // Переупаковка ответа под форму API клиента (спека §1.2).
        let out_payload = match &shape {
            ApiShape::Chat => payload,
            ApiShape::Legacy => compat::chat_to_completion(&payload),
            ApiShape::Responses { id } => compat::chat_to_response(&payload, id),
        };
        let mut resp = (http_status, Json(out_payload)).into_response();
        resp.headers_mut()
            .insert("x-ai-gateway-backend-port", hv_num(backend_port as u64));
        return Ok(resp);
    }

    // --- стриминг: SSE насквозь через Stream Guard + DLP ---
    if !http_status.is_success() {
        st.ledger.request_finished(backend_port);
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
    // Спека §6: guardian для Chat-стрима (Legacy/Responses проверяются на
    // нестримовой ветке; их SSE переупаковывается целиком в другом конвейере).
    let guard_ctx =
        if st.firewall.enabled && st.firewall.guardian.enabled && matches!(shape, ApiShape::Chat) {
            Some(Arc::new(guardian::build_context(
                &body,
                tier,
                policy.allow_tool_calls,
                &st.firewall.guardian,
            )))
        } else {
            None
        };
    let shared = Arc::new(std::sync::Mutex::new(StreamState {
        guard: StreamGuard::with_dlp(enable_dlp),
        utf8: Utf8Stream::new(),
        sse: SseText::new(),
        abort_reason: None,
        first_token_ms: None,
        lines: compat::SseLines::new(),
        usage: None,
        g_ctx: guard_ctx,
        g_acc: guardian::StreamTc::default(),
        g_buf: Vec::new(),
        g_parsed: 0,
        g_blocked: false,
        g_note: None,
    }));
    let aborted = Arc::new(AtomicBool::new(false));
    let (s_map, s_fin) = (Arc::clone(&shared), Arc::clone(&shared));
    let (ab_map, ab_fin) = (Arc::clone(&aborted), Arc::clone(&aborted));
    let telemetry = st.telemetry.clone();
    let telemetry_map = telemetry.clone();
    let model_id = route.model_id.clone();
    let (ledger_map, ledger_fin) = (Arc::clone(&st.ledger), Arc::clone(&st.ledger));
    let (port_map, port_fin) = (backend_port, backend_port);
    let (shape_map, shape_fin) = (shape.clone(), shape.clone());

    let stream = resp.bytes_stream().then(move |item| {
        let s = Arc::clone(&s_map);
        let ab = Arc::clone(&ab_map);
        let ledger = Arc::clone(&ledger_map);
        let shape_l = shape_map.clone();
        let tel = telemetry_map.clone();
        async move {
            match item {
                Ok(bytes) => {
                    if ab.load(Ordering::Relaxed) {
                        return Ok(Bytes::new());
                    }
                    ledger.chunk(port_map);
                    let mut state = s.lock().unwrap_or_else(|e| e.into_inner());
                    let decoded = state.utf8.feed(&bytes);
                    if decoded.is_empty() {
                        // Незавершённый многобайтовый символ: форматы-обёртки
                        // копят байты в SseLines; чат пропускает как есть, но
                        // при активном буфере гардиана байты-продолжение
                        // принадлежат буферу, а не клиенту.
                        if !matches!(shape_l, ApiShape::Chat) {
                            return Ok(Bytes::new());
                        }
                        if state.g_ctx.is_some()
                            && !state.g_blocked
                            && !state.g_buf.is_empty()
                        {
                            if state.g_buf.len() + bytes.len() > GUARD_HELD_LIMIT {
                                let buf = std::mem::take(&mut state.g_buf);
                                state.g_parsed = 0;
                                state.g_ctx = None;
                                state.g_acc = guardian::StreamTc::default();
                                return Ok(Bytes::from(buf));
                            }
                            state.g_buf.extend_from_slice(&bytes);
                            return Ok(Bytes::new());
                        }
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
                    if matches!(shape_l, ApiShape::Chat) {
                        // Спека §6.2: копим чанки в склеенный буфер, пока не
                        // накопится полный вызов с finish_reason. Решение
                        // принимается по ЦЕЛЫМ `data:`-строкам буфера: событие,
                        // разорванное по границе сетевых ридов, доказывается в
                        // следующем чанке (g_parsed — куда буфер уже разобран).
                        if state.g_blocked {
                            return Ok(Bytes::new());
                        }
                        let trigger =
                            !state.g_buf.is_empty() || decoded.contains("\"tool_calls\"");
                        if trigger && let Some(gctx) = state.g_ctx.clone() {
                            state.g_buf.extend_from_slice(&bytes);
                            if state.g_buf.len() > GUARD_HELD_LIMIT {
                                // Подозрительный поток разросся — отдаём как есть.
                                let buf = std::mem::take(&mut state.g_buf);
                                state.g_parsed = 0;
                                state.g_ctx = None;
                                state.g_acc = guardian::StreamTc::default();
                                return Ok(Bytes::from(buf));
                            }
                            let end = state.g_buf.len();
                            let mut pos = state.g_parsed;
                            let mut decided: Option<Bytes> = None;
                            while pos < end {
                                let Some(nl_rel) =
                                    state.g_buf[pos..end].iter().position(|&b| b == b'\n')
                                else {
                                    break;
                                };
                                let line_start = pos;
                                pos += nl_rel + 1;
                                let raw = String::from_utf8_lossy(&state.g_buf[line_start..pos]);
                                let line = raw.trim_end_matches(['\r', '\n']);
                                let Some(data) = line.strip_prefix("data:") else {
                                    continue;
                                };
                                let data = data.trim_start();
                                if data == "[DONE]" {
                                    continue;
                                }
                                let Ok(chunk) = serde_json::from_str::<Value>(data) else {
                                    continue;
                                };
                                state.g_acc.absorb(&chunk);
                                let fin = chunk
                                    .get("choices")
                                    .and_then(|c| c.get(0))
                                    .and_then(|c| c.get("finish_reason"))
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                if fin.is_empty() {
                                    continue;
                                }
                                let calls = state.g_acc.snapshot();
                                let blocks = guardian::check(&gctx, &calls);
                                if blocks.is_empty() {
                                    // Разрешено — освободить буфер целиком,
                                    // включая чанк решения (сырые байты).
                                    let buf = std::mem::take(&mut state.g_buf);
                                    state.g_parsed = 0;
                                    state.g_ctx = None;
                                    state.g_acc = guardian::StreamTc::default();
                                    decided = Some(Bytes::from(buf));
                                } else {
                                    for b in &blocks {
                                        warn!(
                                            "Tool-Call Guardian [{}]: '{}' заблокирован — {}",
                                            gctx.tier.as_str(),
                                            b.name,
                                            b.reason
                                        );
                                        tel.event(EventRow {
                                            timestamp: now_iso(),
                                            kind: "ToolCallBlocked".into(),
                                            port: Some(port_map),
                                            unit: None,
                                            detail: Some(format!("{}: {}", b.name, b.reason)),
                                        });
                                    }
                                    let note = guardian::guard_note(&blocks);
                                    let blocked_idx: std::collections::HashSet<usize> =
                                        blocks.iter().map(|b| b.index).collect();
                                    // Soft: разрешённые вызовы остаются клиенту
                                    // (как в нестриме); hard: вся пачка в note.
                                    let kept: Vec<&Value> = if gctx.hard {
                                        Vec::new()
                                    } else {
                                        calls
                                            .iter()
                                            .enumerate()
                                            .filter(|(i, _)| !blocked_idx.contains(i))
                                            .map(|(_, c)| c)
                                            .collect()
                                    };
                                    // Строки до чанка решения: content-дельты
                                    // цели, дельты tool_calls и finish_reason
                                    // вычищаются (по разбору JSON, не по подстроке).
                                    let held_pre: Vec<u8> =
                                        state.g_buf.drain(..line_start).collect();
                                    let mut buf = String::new();
                                    for seg in held_pre.split_inclusive(|b: &u8| *b == b'\n') {
                                        let s =
                                            String::from_utf8_lossy(seg).trim_end().to_string();
                                        let Some(d) = s.strip_prefix("data:") else {
                                            buf.push_str(&s);
                                            buf.push('\n');
                                            continue;
                                        };
                                        let d = d.trim_start();
                                        if d == "[DONE]" {
                                            continue;
                                        }
                                        match serde_json::from_str::<Value>(d) {
                                            Ok(v) => {
                                                let ch0 = v.get("choices").and_then(|c| c.get(0));
                                                let is_tc = ch0
                                                    .and_then(|c| c.get("delta"))
                                                    .and_then(|d| d.get("tool_calls"))
                                                    .is_some();
                                                let is_fin =
                                                    ch0.and_then(|c| c.get("finish_reason")).is_some();
                                                if !is_tc && !is_fin {
                                                    buf.push_str("data: ");
                                                    buf.push_str(
                                                        &serde_json::to_string(&v)
                                                            .unwrap_or_default(),
                                                    );
                                                    buf.push_str("\n\n");
                                                }
                                            }
                                            Err(_) => {
                                                buf.push_str("data: ");
                                                buf.push_str(d);
                                                buf.push_str("\n\n");
                                            }
                                        }
                                    }
                                    state.g_parsed = 0;
                                    state.g_ctx = None;
                                    state.g_blocked = true;
                                    state.g_note = Some(note.clone());
                                    state.g_acc = guardian::StreamTc::default();
                                    if kept.is_empty() {
                                        let ev = json!({"choices": [{
                                            "index": 0,
                                            "delta": {"content": note},
                                            "finish_reason": "stop",
                                        }]});
                                        buf.push_str(&format!("data: {ev}\n\ndata: [DONE]\n\n"));
                                    } else {
                                        let ev_note = json!({"choices": [{
                                            "index": 0,
                                            "delta": {"content": note},
                                        }]});
                                        let ev_calls = json!({"choices": [{
                                            "index": 0,
                                            "delta": {"tool_calls": kept},
                                        }]});
                                        let ev_fin = json!({"choices": [{
                                            "index": 0,
                                            "delta": {},
                                            "finish_reason": "tool_calls",
                                        }]});
                                        for ev in [&ev_note, &ev_calls, &ev_fin] {
                                            buf.push_str("data: ");
                                            buf.push_str(
                                                &serde_json::to_string(ev).unwrap_or_default(),
                                            );
                                            buf.push_str("\n\n");
                                        }
                                        buf.push_str("data: [DONE]\n\n");
                                    }
                                    decided = Some(Bytes::from(buf));
                                }
                                break;
                            }
                            // Решения нет — зафиксировать границу разбора и
                            // удерживать остаток буфера до следующих чанков.
                            if state.g_ctx.is_some() {
                                state.g_parsed = pos;
                            }
                            if let Some(b) = decided {
                                return Ok(b);
                            }
                            return Ok(Bytes::new());
                        }
                        return Ok(bytes);
                    }
                    let lines = state.lines.push(&decoded);
                    let mut out = String::new();
                    rewrite_sse_lines(&lines, &shape_l, &mut state.usage, &mut out);
                    Ok(Bytes::from(out))
                }
                Err(e) => Err(axum_core::Error::new(e)),
            }
        }
    });

    let st_notifier = st.notifier.clone();
    let finalizer = stream::once(async move {
        let was_aborted = ab_fin.load(Ordering::Relaxed);
        let (mut text, abort_reason, ttft_ms, (tail_lines, usage), g_flush, g_note) = {
            let mut state = s_fin.lock().unwrap_or_else(|e| e.into_inner());
            let rest = state.utf8.finish();
            if !rest.is_empty() {
                state.sse.feed(&rest);
            }
            let pending = state.lines.finish();
            // Guardian так и не получил finish_reason — отдаём накопленное
            // клиенту в хвосте, иначе байты tool_calls потеряются.
            let held_flush: Vec<u8> = if state.g_ctx.is_some() && !state.g_blocked {
                std::mem::take(&mut state.g_buf)
            } else {
                Vec::new()
            };
            (
                state.sse.finish(),
                state.abort_reason,
                state.first_token_ms,
                (pending, state.usage.take()),
                held_flush,
                state.g_note.take(),
            )
        };
        ledger_fin.request_finished(port_fin);
        if let Some(reason) = abort_reason {
            text.push_str(&format!(" [stream_guard:{reason}]"));
            let notifier = st_notifier.clone();
            let model = model_id.clone();
            tokio::spawn(async move {
                notifier.fire("stream_guard_abort", reason, &model).await;
            });
        }
        // Спека §6: заметка гардиана попадает в траекторию, чтобы future
        // тренировки не видели «успешный» tool_call, который клиент не получил.
        if let Some(note) = g_note {
            if text.is_empty() {
                text = note;
            } else {
                text = format!("{text}\n{note}");
            }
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
            backend_port: Some(port_fin),
            prompt_tokens: usage
                .as_ref()
                .and_then(|u| u.get("prompt_tokens"))
                .and_then(Value::as_u64),
            completion_tokens: usage
                .as_ref()
                .and_then(|u| u.get("completion_tokens"))
                .and_then(Value::as_u64),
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
                response_text: text.clone(),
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
        // Хвост формата-обёртки: недосланные строки legacy + события Responses.
        let tail = match &shape_fin {
            ApiShape::Chat => String::from_utf8_lossy(&g_flush).into_owned(),
            ApiShape::Legacy => {
                let mut out = String::new();
                let mut unused = None;
                rewrite_sse_lines(&tail_lines, &ApiShape::Legacy, &mut unused, &mut out);
                out
            }
            ApiShape::Responses { id } => responses_tail(id, &text, usage.as_ref()),
        };
        Ok::<Bytes, axum_core::Error>(Bytes::from(tail))
    });

    let body_stream: futures_util::stream::BoxStream<'static, _> = match shape {
        ApiShape::Responses { id } => Box::pin(
            stream::once(async move {
                Ok::<Bytes, axum_core::Error>(Bytes::from(responses_prefix(&id)))
            })
            .chain(stream)
            .chain(finalizer),
        ),
        _ => Box::pin(stream.chain(finalizer)),
    };

    let response = Response::builder()
        .status(StatusCode::OK)
        .header(axum::http::header::CONTENT_TYPE, "text/event-stream")
        .header(axum::http::header::CACHE_CONTROL, "no-cache")
        .header("x-ai-gateway-backend-port", hv_num(backend_port as u64))
        .body(Body::from_stream(body_stream))
        .map_err(|e| api_error(StatusCode::INTERNAL_SERVER_ERROR, e, "internal"))?;
    Ok(response)
}

/// `POST /v1/chat/completions` — базовая форма, без переупаковки.
async fn chat(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    run_chat_request(&st, peer, &headers, body, ApiShape::Chat).await
}

/// `POST /v1/completions` — legacy-форма `prompt`/`text` поверх чат-конвейера
/// (спека §1.2).
async fn completions(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    let chat_body = compat::completions_to_chat(&body)
        .map_err(|e| api_error(StatusCode::BAD_REQUEST, e, "invalid_request_error"))?;
    run_chat_request(&st, peer, &headers, chat_body, ApiShape::Legacy).await
}

/// `POST /v1/responses` — обёртка Responses API поверх чат-конвейера
/// (спека §1.2): принимает `input`, отдаёт `output`/SSE-события.
async fn responses(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    let id = format!("resp_{}", uuid::Uuid::now_v7());
    let chat_body = compat::responses_to_chat(&body)
        .map_err(|e| api_error(StatusCode::BAD_REQUEST, e, "invalid_request_error"))?;
    run_chat_request(&st, peer, &headers, chat_body, ApiShape::Responses { id }).await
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

// ============================================================================
// Вспомогательные эндпоинты OpenAI API (спека §1.3) и квот (спека §2.2)
// ============================================================================

/// `GET /v1/models/{id}` — карточка одной модели; имя ищется тем же нечётким
/// резолвером, что и при маршрутизации (спека §1.3).
async fn models_one(
    State(st): State<Arc<AppState>>,
    ExtractPath(id): ExtractPath<String>,
) -> Result<Json<Value>, ApiError> {
    let discovery = st.discovery.lock().await;
    if discovery.live_candidates().is_empty() {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "нет здоровых бэкендов",
            "no_backends",
        ));
    }
    let not_found = || {
        api_error(
            StatusCode::NOT_FOUND,
            format!("модель '{id}' не найдена среди запущенных"),
            "model_not_found",
        )
    };
    let route = st
        .router
        .resolve_named(&id, &discovery)
        .ok_or_else(not_found)?;
    let entry = discovery
        .aggregate_models()
        .into_iter()
        .find(|m| m.id == route.model_id)
        .ok_or_else(not_found)?;
    Ok(Json(json!(entry)))
}

/// `GET /v1/usage`, `GET /v1/dashboard/billing/usage` — квоты контура доверия
/// и суточные агрегаты из SQLite (спека §2.2).
async fn usage_stats(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let auth = resolve_auth_tier(&headers, &st.firewall)?;
    let tier = auth
        .map(|(t, _)| t)
        .unwrap_or(st.firewall.default_trust_tier);
    let policy = st.firewall.policy_for(tier);
    let totals = st.telemetry.totals_24h().await.unwrap_or_default();
    let active: u64 = {
        let discovery = st.discovery.lock().await;
        discovery
            .backends()
            .iter()
            .map(|b| st.ledger.active_requests(b.config.port) as u64)
            .sum()
    };
    Ok(Json(json!({
        "object": "usage",
        "trust_tier": tier.as_str(),
        "limits": {
            "max_concurrent_requests": policy.max_concurrent_requests,
            "available_slots": st.semaphores.for_tier(tier).available_permits(),
            "max_prompt_chars": policy.max_prompt_chars,
        },
        "current": {"active_requests": active},
        "totals_24h": {
            "requests": totals.requests,
            "prompt_tokens": totals.prompt_tokens,
            "completion_tokens": totals.completion_tokens,
            "avg_decode_tps": totals.avg_decode_tps,
        },
    })))
}

/// Общий конвейер `POST /v1/tokenize` и `POST /v1/detokenize`: резолвер модели
/// (или первый здоровый бэкенд без `model`), прозрачный прокси на нативный
/// llama.cpp эндпоинт, OpenAI-ошибки 404/503 (спека §1.3).
async fn tokenize_or_detokenize(
    st: &Arc<AppState>,
    headers: &HeaderMap,
    mut body: Value,
    detokenize: bool,
) -> Result<Response, ApiError> {
    resolve_auth_tier(headers, &st.firewall)?;
    let requested = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let (url, port) = {
        let discovery = st.discovery.lock().await;
        let idx = if requested.is_empty() || requested == "auto" {
            discovery.backends().iter().position(|b| b.healthy)
        } else {
            st.router
                .resolve(&requested, &discovery)
                .map(|r| r.backend_index)
        };
        let idx = idx.ok_or_else(|| {
            if requested.is_empty() || requested == "auto" {
                api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "нет здоровых бэкендов",
                    "no_backends",
                )
            } else {
                api_error(
                    StatusCode::NOT_FOUND,
                    format!("модель '{requested}' не найдена среди запущенных"),
                    "model_not_found",
                )
            }
        })?;
        let b = &discovery.backends()[idx];
        (
            if detokenize {
                b.config.detokenize_url()
            } else {
                b.config.tokenize_url()
            },
            b.config.port,
        )
    };
    // OpenAI-псевдонимы входного поля → llama.cpp `content`; `model` бэкенду не нужен.
    if !detokenize
        && body.get("content").is_none()
        && let Some(prompt) = body.get("prompt").or(body.get("input")).cloned()
        && prompt.is_string()
    {
        body["content"] = prompt;
    }
    if let Some(obj) = body.as_object_mut() {
        obj.remove("model");
        obj.remove("stream");
    }
    st.ledger.request_started(port);
    let sent = st.http.post(&url).json(&body).send().await;
    st.ledger.request_finished(port);
    let resp = sent.map_err(|e| {
        api_error(
            StatusCode::BAD_GATEWAY,
            format!("бэкенд {url}: {e}"),
            "backend_error",
        )
    })?;
    let status = resp.status();
    let mut payload: Value = resp.json().await.unwrap_or_else(|_| {
        json!({"error": {"message": "бэкенд вернул не-JSON", "type": "backend_error", "code": 502}})
    });
    if !detokenize {
        if let Some(toks) = payload.get("tokens").and_then(Value::as_array) {
            payload["token_count"] = json!(toks.len());
        }
        if let Some(s) = body.get("content").and_then(Value::as_str) {
            payload["chars"] = json!(s.chars().count());
        }
    }
    Ok((status, Json(payload)).into_response())
}

async fn tokenize(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    tokenize_or_detokenize(&st, &headers, body, false).await
}

async fn detokenize(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    tokenize_or_detokenize(&st, &headers, body, true).await
}

/// `POST /v1/rerank` — llama.cpp-бэкенды не отдают rerank-эндпоинт.
async fn rerank() -> Response {
    not_implemented("reranking недоступен: бэкенды не публикуют rerank-эндпоинт")
}

/// Прозрачная пересылка ответа бэкенда (статус + content-type + байты).
async fn passthrough_upstream(resp: reqwest::Response) -> Result<Response, ApiError> {
    let status = resp.status();
    let ct = resp.headers().get(CONTENT_TYPE).cloned();
    let bytes = resp.bytes().await.map_err(|e| {
        api_error(
            StatusCode::BAD_GATEWAY,
            format!("чтение ответа бэкенда: {e}"),
            "backend_error",
        )
    })?;
    let mut out = Response::new(Body::from(bytes));
    *out.status_mut() = status;
    if let Some(ct) = ct {
        out.headers_mut().insert(CONTENT_TYPE, ct);
    }
    Ok(out)
}

/// `POST /v1/audio/transcriptions` — multipart-passthrough на omni (спека §5.3.2);
/// при отключённом `[omni]` — 501 в формате OpenAI.
async fn audio_transcriptions(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    raw: Request,
) -> Result<Response, ApiError> {
    resolve_auth_tier(&headers, &st.firewall)?;
    if !st.omni.enabled {
        return Err(api_error(
            StatusCode::NOT_IMPLEMENTED,
            "распознавание речи требует включённой секции [omni]",
            "not_implemented",
        ));
    }
    let bytes = axum::body::to_bytes(raw.into_body(), 64 * 1024 * 1024)
        .await
        .map_err(|e| {
            api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("чтение тела запроса: {e}"),
                "payload_too_large",
            )
        })?;
    let url = st.omni.transcriptions_url();
    let mut req = st
        .http
        .post(&url)
        .header(
            CONTENT_TYPE,
            headers
                .get(CONTENT_TYPE)
                .cloned()
                .unwrap_or_else(|| HeaderValue::from_static("multipart/form-data")),
        )
        .body(bytes);
    if let Some(auth) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        req = req.header(AUTHORIZATION, auth);
    }
    let resp = req.send().await.map_err(|e| {
        api_error(
            StatusCode::BAD_GATEWAY,
            format!("omni-бэкенд {url}: {e}"),
            "backend_error",
        )
    })?;
    passthrough_upstream(resp).await
}

/// `POST /v1/audio/speech` — JSON-passthrough на omni TTS (спека §5.3.2);
/// пустое `model` заменяется на `omni.model_name`, ответ — байты аудио.
async fn audio_speech(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> Result<Response, ApiError> {
    resolve_auth_tier(&headers, &st.firewall)?;
    if !st.omni.enabled {
        return Err(api_error(
            StatusCode::NOT_IMPLEMENTED,
            "синтез речи требует включённой секции [omni]",
            "not_implemented",
        ));
    }
    if body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("")
        .is_empty()
    {
        body["model"] = json!(st.omni.model_name);
    }
    let url = st.omni.speech_url();
    let resp = st.http.post(&url).json(&body).send().await.map_err(|e| {
        api_error(
            StatusCode::BAD_GATEWAY,
            format!("omni-бэкенд {url}: {e}"),
            "backend_error",
        )
    })?;
    passthrough_upstream(resp).await
}

/// `POST /v1/images/generations` — генерации изображений в кластере нет.
async fn images_generations() -> Response {
    not_implemented("генерация изображений не настроена: бэкенды текстовые")
}

/// `GET /v1/files` — пустой CRUD спецификации (файлы не хранятся).
async fn files_list() -> Json<Value> {
    Json(json!({"object": "list", "data": [], "has_more": false}))
}

/// `POST /v1/files` — принимаем загрузку, отвечаем стабовым объектом без хранения.
async fn files_upload(raw: Request) -> Result<Json<Value>, ApiError> {
    let bytes = axum::body::to_bytes(raw.into_body(), 64 * 1024 * 1024)
        .await
        .map_err(|e| {
            api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("чтение тела запроса: {e}"),
                "payload_too_large",
            )
        })?;
    Ok(Json(json!({
        "id": format!("file_{}", uuid::Uuid::now_v7().simple()),
        "object": "file",
        "bytes": bytes.len(),
        "created_at": chrono::Utc::now().timestamp(),
        "filename": "upload",
        "purpose": "file",
        "status": "uploaded",
    })))
}

/// `GET /v1/files/{id}` — загрузками не управляем (спека §1.3).
async fn files_get(ExtractPath(id): ExtractPath<String>) -> Result<Json<Value>, ApiError> {
    Err(api_error(
        StatusCode::NOT_FOUND,
        format!("файл '{id}' не найден: шлюз не хранит загрузки"),
        "file_not_found",
    ))
}

/// `DELETE /v1/files/{id}` — идемпотентный success-ответ.
async fn files_delete(ExtractPath(id): ExtractPath<String>) -> Json<Value> {
    Json(json!({"id": id, "object": "file", "deleted": true}))
}

// ============================================================================
// WebSocket-эндпоинты (спека §1.4, §5.3.2)
// ============================================================================

/// `GET /ws/v1/chat/completions` — JSON стандартного chat-запроса в текстовом
/// WS-фрейме; ответ — один JSON-фрейм (нестриминговый режим).
async fn ws_chat(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    ws: WebSocketUpgrade,
    raw: Request,
) -> Response {
    let headers = raw.headers().clone();
    ws.on_upgrade(move |socket| ws_chat_session(socket, st, headers, peer))
}

async fn ws_chat_session(
    mut socket: WebSocket,
    st: Arc<AppState>,
    headers: HeaderMap,
    peer: SocketAddr,
) {
    while let Some(msg) = socket.recv().await {
        let text = match msg {
            Ok(WsMessage::Text(t)) => t,
            Ok(WsMessage::Close(_)) | Err(_) => break,
            Ok(_) => continue,
        };
        let Ok(mut body) = serde_json::from_str::<Value>(text.as_str()) else {
            let _ = socket
                .send(WsMessage::Text(
                    json!({"error": {"message": "ожидался JSON-объект чат-запроса", "type": "invalid_request", "code": 400}})
                        .to_string()
                        .into(),
                ))
                .await;
            continue;
        };
        body["stream"] = json!(false);
        match run_chat_request(&st, peer, &headers, body, ApiShape::Chat).await {
            Err((_, Json(err))) => {
                let _ = socket.send(WsMessage::Text(err.to_string().into())).await;
            }
            Ok(resp) => {
                let bytes = axum::body::to_bytes(resp.into_body(), 32 * 1024 * 1024)
                    .await
                    .unwrap_or_default();
                let reply = String::from_utf8_lossy(&bytes).into_owned();
                if socket.send(WsMessage::Text(reply.into())).await.is_err() {
                    break;
                }
            }
        }
    }
}

/// `GET /v1/realtime` — OpenAI Realtime. При включённом `[omni]` — прозрачный
/// WS-прокси на omni-бэкенд (спека §5.3.2); иначе — шлюзовый мост: события
/// Realtime → внутренний `/v1/chat/completions` со стримингом, обратно —
/// `response.text.delta` / `response.done` (спека §1.4).
async fn realtime_ws(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    ws: WebSocketUpgrade,
    raw: Request,
) -> Response {
    let headers = raw.headers().clone();
    ws.on_upgrade(move |socket| realtime_session(socket, st, headers, peer))
}

async fn realtime_session(
    mut socket: WebSocket,
    st: Arc<AppState>,
    headers: HeaderMap,
    peer: SocketAddr,
) {
    if let Err((_, Json(err))) = resolve_auth_tier(&headers, &st.firewall) {
        let _ = socket
            .send(WsMessage::Text(
                json!({"type": "error", "error": err}).to_string().into(),
            ))
            .await;
        let _ = socket.send(WsMessage::Close(None)).await;
        return;
    }
    if st.omni.enabled {
        realtime_proxy(socket, &st).await;
    } else {
        realtime_bridge(socket, &st, &headers, peer).await;
    }
}

/// Двусторонняя ретрансляция кадров между клиентом и omni realtime-эндпоинтом.
async fn realtime_proxy(mut socket: WebSocket, st: &Arc<AppState>) {
    let url = st.omni.realtime_ws_url();
    let upstream = match connect_async(&url).await {
        Ok((ws, _)) => ws,
        Err(e) => {
            let _ = socket
                .send(WsMessage::Text(
                    json!({"type": "error", "error": {"message": format!("омни realtime {url}: {e}"), "type": "backend_error"}})
                        .to_string()
                        .into(),
                ))
                .await;
            return;
        }
    };
    let (mut up_tx, mut up_rx) = upstream.split();
    let (mut ws_tx, mut ws_rx) = socket.split();
    loop {
        tokio::select! {
            maybe = up_rx.next() => match maybe {
                Some(Ok(UpMessage::Text(t))) => {
                    if ws_tx.send(WsMessage::Text(t.as_str().to_owned().into())).await.is_err() {
                        break;
                    }
                }
                Some(Ok(UpMessage::Binary(b))) => {
                    if ws_tx.send(WsMessage::Binary(b)).await.is_err() {
                        break;
                    }
                }
                Some(Ok(UpMessage::Ping(p))) => {
                    let _ = ws_tx.send(WsMessage::Ping(p)).await;
                }
                Some(Ok(UpMessage::Pong(p))) => {
                    let _ = ws_tx.send(WsMessage::Pong(p)).await;
                }
                _ => {
                    let _ = ws_tx.send(WsMessage::Close(None)).await;
                    break;
                }
            },
            maybe = ws_rx.next() => match maybe {
                Some(Ok(WsMessage::Text(t))) => {
                    if up_tx.send(UpMessage::Text(t.as_str().to_owned().into())).await.is_err() {
                        break;
                    }
                }
                Some(Ok(WsMessage::Binary(b))) => {
                    if up_tx.send(UpMessage::Binary(b)).await.is_err() {
                        break;
                    }
                }
                Some(Ok(WsMessage::Close(_))) | Some(Err(_)) | None => {
                    let _ = up_tx.send(UpMessage::Close(None)).await;
                    break;
                }
                Some(Ok(WsMessage::Ping(_) | WsMessage::Pong(_))) => {}
            },
        }
    }
}

async fn realtime_bridge(
    mut socket: WebSocket,
    st: &Arc<AppState>,
    headers: &HeaderMap,
    peer: SocketAddr,
) {
    let _ = socket
        .send(WsMessage::Text(
            json!({"type": "session.created", "session": {"object": "realtime.session", "modalities": ["text"]}})
                .to_string()
                .into(),
        ))
        .await;
    let mut messages: Vec<Value> = Vec::new();
    let mut model = String::new();
    let mut seq: u64 = 0;
    while let Some(msg) = socket.recv().await {
        let text = match msg {
            Ok(WsMessage::Text(t)) => t,
            Ok(WsMessage::Close(_)) | Err(_) => break,
            Ok(_) => continue,
        };
        let Ok(ev) = serde_json::from_str::<Value>(text.as_str()) else {
            continue;
        };
        match compat::parse_realtime_event(&ev) {
            compat::RealtimeAction::SessionUpdate(session) => {
                if let Some(m) = session.get("model").and_then(Value::as_str) {
                    model = m.to_string();
                }
                if let Some(instructions) = session.get("instructions").and_then(Value::as_str) {
                    messages.retain(|m| m.get("role").and_then(Value::as_str) != Some("system"));
                    messages.insert(0, json!({"role": "system", "content": instructions}));
                }
            }
            compat::RealtimeAction::ItemAdd { role, content } => {
                if !content.is_empty() {
                    messages.push(json!({"role": role, "content": content}));
                }
            }
            compat::RealtimeAction::CreateResponse => {
                seq += 1;
                let body = json!({
                    "model": if model.is_empty() { "auto" } else { &model },
                    "messages": messages,
                    "stream": true,
                });
                match run_chat_request(st, peer, headers, body, ApiShape::Chat).await {
                    Err((_, Json(err))) => {
                        let _ = socket
                            .send(WsMessage::Text(
                                json!({"type": "error", "error": err}).to_string().into(),
                            ))
                            .await;
                    }
                    Ok(resp) => {
                        let (transcript, usage) =
                            pump_realtime_deltas(resp, seq, &mut socket).await;
                        if !transcript.is_empty() {
                            messages.push(json!({"role": "assistant", "content": transcript}));
                        }
                        let done = compat::realtime_done(seq, &transcript, usage.as_ref());
                        if socket
                            .send(WsMessage::Text(done.to_string().into()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            compat::RealtimeAction::Ignore => {}
        }
    }
}

/// Разбор SSE-стрима внутреннего запроса в WS-события `response.text.delta`
/// (спека §1.4); возвращает полный транскрипт и `usage` для `response.done`.
async fn pump_realtime_deltas(
    resp: Response,
    seq: u64,
    socket: &mut WebSocket,
) -> (String, Option<Value>) {
    use http_body_util::BodyExt;
    let mut body = resp.into_body();
    let mut buf: Vec<u8> = Vec::new();
    let mut transcript = String::new();
    let mut usage: Option<Value> = None;
    let mut ended = false;
    let mut client_gone = false;
    while !ended && !client_gone {
        match BodyExt::frame(&mut body).await {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    buf.extend_from_slice(&data);
                }
            }
            _ => {
                buf.push(b'\n');
                ended = true;
            }
        }
        while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let raw: Vec<u8> = buf.drain(..=pos).collect();
            let line = String::from_utf8_lossy(&raw).trim_end().to_string();
            let Some(payload) = line.strip_prefix("data:").map(str::trim_start) else {
                continue;
            };
            if payload == "[DONE]" {
                ended = true;
                continue;
            }
            let Ok(chunk) = serde_json::from_str::<Value>(payload) else {
                continue;
            };
            if let Some(u) = chunk.get("usage").filter(|u| !u.is_null()) {
                usage = Some(u.clone());
            }
            if let Some(delta) = chunk
                .get("choices")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|c| c.get("delta"))
                .and_then(|d| d.get("content"))
                .and_then(Value::as_str)
                && !delta.is_empty()
            {
                transcript.push_str(delta);
                let ev = compat::realtime_delta(seq, delta);
                if socket
                    .send(WsMessage::Text(ev.to_string().into()))
                    .await
                    .is_err()
                {
                    client_gone = true;
                    break;
                }
            }
        }
    }
    (transcript, usage)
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
    let ledger = Arc::new(ActivityLedger::default());
    let state = Arc::new(AppState {
        discovery: Mutex::new(ServiceDiscovery::new(&config.backends)),
        router: Router::new(&config.router),
        firewall: config.firewall.clone(),
        embeddings: config.embeddings.clone(),
        omni: config.omni.clone(),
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
        ledger: Arc::clone(&ledger),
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
    // Watchdog зависших бэкендов (спека §4) + переадресация его уведомлений
    // в общий `AbortNotifier` (notify-send / webhook).
    {
        let (notify_tx, mut notify_rx) = mpsc::unbounded_channel::<NotifyEvent>();
        if config.watchdog.enabled {
            let watchdog = BackendWatchdog::new(
                config.watchdog.clone(),
                config.backends.clone(),
                Arc::clone(&ledger),
                state.telemetry.clone(),
                notify_tx,
            );
            tokio::spawn(watchdog.run());
            info!(
                "watchdog запущен (интервал {} с)",
                config.watchdog.check_interval_sec
            );
        }
        let notifier = state.notifier.clone();
        tokio::spawn(async move {
            while let Some((event, reason, model)) = notify_rx.recv().await {
                notifier.fire(&event, &reason, &model).await;
            }
        });
    }

    let app = AxumRouter::new()
        .route("/health", get(health))
        .route("/status", get(status))
        .route("/v1/models", get(models))
        .route("/v1/models/{id}", get(models_one))
        .route("/v1/chat/completions", post(chat))
        .route("/v1/completions", post(completions))
        .route("/v1/responses", post(responses))
        .route("/v1/embeddings", post(embeddings))
        .route("/v1/tokenize", post(tokenize))
        .route("/v1/detokenize", post(detokenize))
        .route("/v1/rerank", post(rerank))
        .route("/v1/audio/transcriptions", post(audio_transcriptions))
        .route("/v1/audio/speech", post(audio_speech))
        .route("/v1/images/generations", post(images_generations))
        .route("/v1/files", get(files_list).post(files_upload))
        .route("/v1/files/{id}", get(files_get).delete(files_delete))
        .route("/v1/usage", get(usage_stats))
        .route("/v1/dashboard/billing/usage", get(usage_stats))
        .route("/v1/realtime", get(realtime_ws))
        .route("/ws/v1/chat/completions", get(ws_chat))
        .with_state(state.clone())
        .layer(from_fn_with_state(state, gateway_headers));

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
