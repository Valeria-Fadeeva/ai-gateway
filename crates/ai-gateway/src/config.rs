// SPDX-FileCopyrightText: 2026 Valeria Fadeeva <valeria.fadeeva.me+melawy@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of ai-gateway; the full license text is in the LICENSE
// file and at <https://gnu.org>.

//! Конфигурация `ai-gateway` (и секции `[wake]` для внешнего узла `ai-wake-proxy`).
//! Хост, порт и эндпоинты — отдельные поля, не слитые в URL.

use std::{fs, path::Path};

use serde::{Deserialize, Serialize};

/// Полный конфиг из TOML (`config.example.toml`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub gateway: GatewayConfig,
    #[serde(default)]
    pub backends: Vec<BackendConfig>,
    #[serde(default)]
    pub router: RouterConfig,
    #[serde(default)]
    pub firewall: FirewallConfig,
    #[serde(default)]
    pub power: PowerConfig,
    #[serde(default)]
    pub embeddings: EmbeddingsConfig,
    /// Watchdog зависших/зацикленных бэкендов (`docs/OPENAI_COMPAT_AND_WATCHDOG.md` §4.2).
    #[serde(default)]
    pub watchdog: WatchdogConfig,
    /// Omni-бэкенд модальностей и Multimodal Bridge (§5.2).
    #[serde(default)]
    pub omni: OmniConfig,
    /// Используется `ai-wake-proxy` на внешнем узле; разбирается здесь для валидации.
    #[serde(default)]
    pub wake: WakeConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    /// Адрес прослушивания шлюза.
    pub host: String,
    /// Порт OpenAI-compatible API (по контракту 11440).
    pub port: u16,
    /// Путь к базе SQLite телеметрии (WAL).
    #[serde(default = "default_db_path")]
    pub db_path: String,
    /// Unix-socket Docker-демона для аудита контейнеров.
    #[serde(default = "default_docker_socket")]
    pub docker_socket: std::path::PathBuf,
    /// При срабатывании Stream Guard / Firewall — системное уведомление `notify-send`.
    #[serde(default)]
    pub notify_on_abort: bool,
    /// Настройки webhook-уведомлений (раздельные host / port / endpoint).
    #[serde(default)]
    pub webhook: Option<WebhookConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    #[serde(default = "default_webhook_endpoint")]
    pub endpoint: String,
}

impl WebhookConfig {
    /// Собрать полный URL только в момент HTTP-вызова.
    pub fn url(&self) -> String {
        let ep = if self.endpoint.starts_with('/') {
            self.endpoint.as_str()
        } else {
            "/"
        };
        format!("http://{}:{}{}", self.host, self.port, ep)
    }
}

fn default_webhook_endpoint() -> String {
    "/api/notify".into()
}

fn default_db_path() -> String {
    "db/gateway.db".into()
}

fn default_docker_socket() -> std::path::PathBuf {
    "/var/run/docker.sock".into()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendConfig {
    /// Человекочитаемое имя бэкенда (владелец моделей в `/v1/models`).
    pub name: String,
    pub host: String,
    pub port: u16,
    #[serde(default = "default_health_endpoint")]
    pub health_endpoint: String,
    #[serde(default = "default_models_endpoint")]
    pub models_endpoint: String,
    #[serde(default = "default_chat_endpoint")]
    pub chat_endpoint: String,
    /// Нативный llama.cpp `/tokenize` — прокси `POST /v1/tokenize`.
    #[serde(default = "default_tokenize_endpoint")]
    pub tokenize_endpoint: String,
    /// Нативный llama.cpp `/detokenize` — прокси `POST /v1/detokenize`.
    #[serde(default = "default_detokenize_endpoint")]
    pub detokenize_endpoint: String,
    /// systemd-юнит, чьё состояние опрашивает discovery.
    #[serde(default)]
    pub systemd_unit: Option<String>,
    /// Ожидаемые модели — подсказка, пока `/v1/models` недоступен.
    #[serde(default)]
    pub models_hint: Vec<String>,
    /// Таймаут проб `/health` и `/v1/models`.
    #[serde(default = "default_probe_timeout_ms")]
    pub probe_timeout_ms: u64,
}

fn default_models_endpoint() -> String {
    "/v1/models".into()
}

fn default_chat_endpoint() -> String {
    "/v1/chat/completions".into()
}

fn default_tokenize_endpoint() -> String {
    "/tokenize".into()
}

fn default_detokenize_endpoint() -> String {
    "/detokenize".into()
}

fn default_probe_timeout_ms() -> u64 {
    300
}

impl BackendConfig {
    /// Базовый URL бэкенда (`http://host:port`).
    pub fn base_url(&self) -> String {
        format!("http://{}:{}", self.host, self.port)
    }

    pub fn health_url(&self) -> String {
        format!("{}{}", self.base_url(), self.health_endpoint)
    }

    pub fn models_url(&self) -> String {
        format!("{}{}", self.base_url(), self.models_endpoint)
    }

    pub fn chat_url(&self) -> String {
        format!("{}{}", self.base_url(), self.chat_endpoint)
    }

    pub fn tokenize_url(&self) -> String {
        format!("{}{}", self.base_url(), self.tokenize_endpoint)
    }

    pub fn detokenize_url(&self) -> String {
        format!("{}{}", self.base_url(), self.detokenize_endpoint)
    }

    /// llama.cpp управление слотами (фиксированный путь сервера, §4.1).
    pub fn slots_url(&self) -> String {
        format!("{}/slots", self.base_url())
    }

    /// llama.cpp `/props` — capabilities бэкенда (§5.1, таймаут 2 с по спеке).
    pub fn props_url(&self) -> String {
        format!("{}/props", self.base_url())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterConfig {
    /// Лёгкая модель-классификатор `auto` и таргет ветки FAST (Gemma 4).
    #[serde(default = "default_fast_model")]
    pub fast_model: String,
    /// Таргет ветки HEAVY (Qwen 3.8 Flash Next).
    #[serde(default = "default_heavy_model")]
    pub heavy_model: String,
    /// Модель для fallback-классификации (`max_tokens: 1`, ответ `FAST`/`HEAVY`).
    #[serde(default = "default_fast_model")]
    pub classifier_model: String,
    /// Таймаут LLM-классификации; по истечении решает эвристика.
    #[serde(default = "default_classify_timeout_sec")]
    pub classify_timeout_sec: u64,
}

fn default_fast_model() -> String {
    "gemma 4 26b".into()
}

fn default_heavy_model() -> String {
    "qwen 3.8 flash next".into()
}

fn default_classify_timeout_sec() -> u64 {
    10
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            fast_model: default_fast_model(),
            heavy_model: default_heavy_model(),
            classifier_model: default_fast_model(),
            classify_timeout_sec: default_classify_timeout_sec(),
        }
    }
}

/// Уровень доверия входящего запроса (`X-Trust-Tier` или эвристика аудита).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    /// Разработчик, CLI, OMP, cargo на локальной машине.
    TrustedDev,
    /// Внутренние сервисы (Hindsight, melawy-doc-indexer).
    InternalService,
    /// Публичный трафик (persona-chat-platform: Web <-> Telegram).
    UntrustedPersona,
}

impl TrustTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TrustedDev => "trusted_dev",
            Self::InternalService => "internal_service",
            Self::UntrustedPersona => "untrusted_persona",
        }
    }

    pub fn from_header(val: &str) -> Option<Self> {
        match val.trim().to_ascii_lowercase().as_str() {
            "trusted_dev" => Some(Self::TrustedDev),
            "internal_service" => Some(Self::InternalService),
            "untrusted_persona" => Some(Self::UntrustedPersona),
            _ => None,
        }
    }
}

/// Конфигурация двустороннего AI-файрвола и политик контуров доверия (`[firewall]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_trust_tier")]
    pub default_trust_tier: TrustTier,
    #[serde(default)]
    pub bypass_stream_guard_for_trusted: bool,
    /// Требовать `Authorization: Bearer <ключ>` от каждого запроса
    /// (по умолчанию false — обратная совместимость с IP-эвристикой).
    #[serde(default)]
    pub require_api_key: bool,
    /// API-ключи с привязкой к контурам доверия; токены — из env, не из Git.
    #[serde(default)]
    pub api_keys: Vec<ApiKeyConfig>,
    #[serde(default)]
    pub tiers: FirewallTiers,
    /// Tool-Call Guardian (спека §6.3).
    #[serde(default)]
    pub guardian: GuardianConfig,
}

/// API-ключ Bearer с привязкой к контуру доверия (`[[firewall.api_keys]]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKeyConfig {
    /// Имя клиента для аудита и телеметрии (`omp-dev`, `persona-web`, ...).
    pub name: String,
    /// Имя переменной окружения с токеном (`AI_GW_KEY_DEV`) — секрет вне Git.
    #[serde(default)]
    pub token_env: Option<String>,
    /// Прямой токен для локальных тестов; env имеет приоритет.
    #[serde(default)]
    pub token: Option<String>,
    pub trust_tier: TrustTier,
}

impl ApiKeyConfig {
    /// Живой токен ключа: сначала `token_env` (если непустая), иначе `token`.
    pub fn resolve_token(&self) -> Option<String> {
        self.token_env
            .as_deref()
            .and_then(|env_name| std::env::var(env_name).ok())
            .filter(|v| !v.trim().is_empty())
            .or_else(|| self.token.clone())
    }

    /// Ключ настроен: имеет непустое имя и источник токена (env или прямой).
    /// Статическая проверка — env может появиться только к моменту запуска.
    pub fn is_configured(&self) -> bool {
        !self.name.trim().is_empty()
            && (self
                .token_env
                .as_deref()
                .is_some_and(|e| !e.trim().is_empty())
                || self.token.as_deref().is_some_and(|t| !t.trim().is_empty()))
    }
}

fn default_trust_tier() -> TrustTier {
    TrustTier::InternalService
}

/// SafeAgents Tool-Call Guardian (спека §6): детерминированная проверка
/// `tool_calls` в исходящем ответе LLM за 10–20 мс, без лишнего инференса.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GuardianConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Подмена заблокированного вызова текстовым предупреждением вместо HTTP-ошибки.
    #[serde(default = "default_true")]
    pub soft_block: bool,
    /// Разрешены только инструменты, объявленные клиентом в `tools[*].function.name`.
    #[serde(default = "default_true")]
    pub enforce_declared_tools: bool,
    #[serde(default = "default_true")]
    pub block_secret_paths: bool,
    #[serde(default = "default_true")]
    pub block_proxy_bypass_flags: bool,
    /// Сетевые инструменты ходят только на домены из `allowed_domains` либо
    /// упомянутые в тексте входящих сообщений.
    #[serde(default = "default_true")]
    pub enforce_context_hosts: bool,
    /// Статический белый список доменов; запись вида `://github.com` допустима
    /// (префикс схемы игнорируется), поддомены разрешаются суффиксным матчем.
    #[serde(default = "default_guardian_domains")]
    pub allowed_domains: Vec<String>,
}

fn default_guardian_domains() -> Vec<String> {
    [
        "127.0.0.1",
        "localhost",
        "github.com",
        "githubusercontent.com",
        "huggingface.co",
        "crates.io",
        "docs.rs",
    ]
    .map(String::from)
    .to_vec()
}

impl Default for GuardianConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            soft_block: true,
            enforce_declared_tools: true,
            block_secret_paths: true,
            block_proxy_bypass_flags: true,
            enforce_context_hosts: true,
            allowed_domains: default_guardian_domains(),
        }
    }
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_trust_tier: default_trust_tier(),
            bypass_stream_guard_for_trusted: false,
            require_api_key: false,
            api_keys: Vec::new(),
            tiers: FirewallTiers::default(),
            guardian: GuardianConfig::default(),
        }
    }
}

impl FirewallConfig {
    /// Получить политику доступа для конкретного контура доверия.
    pub fn policy_for(&self, tier: TrustTier) -> &TierPolicy {
        match tier {
            TrustTier::TrustedDev => &self.tiers.trusted_dev,
            TrustTier::InternalService => &self.tiers.internal_service,
            TrustTier::UntrustedPersona => &self.tiers.untrusted_persona,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallTiers {
    #[serde(default = "TierPolicy::default_trusted_dev")]
    pub trusted_dev: TierPolicy,
    #[serde(default = "TierPolicy::default_internal_service")]
    pub internal_service: TierPolicy,
    #[serde(default = "TierPolicy::default_untrusted_persona")]
    pub untrusted_persona: TierPolicy,
}

impl Default for FirewallTiers {
    fn default() -> Self {
        Self {
            trusted_dev: TierPolicy::default_trusted_dev(),
            internal_service: TierPolicy::default_internal_service(),
            untrusted_persona: TierPolicy::default_untrusted_persona(),
        }
    }
}

/// Нечувствительное к разделителям (пробел/дефис/подчёркивание) вхождение
/// подстроки: «qwen 3.8 flash next» разрешает полный id шардов вида
/// `Qwen3.8-Flash-Next-00001-of-00002-F16.gguf`.
fn normalized_contains(haystack: &str, needle: &str) -> bool {
    let norm = |s: &str| -> String {
        s.chars()
            .filter(|c| !matches!(c, ' ' | '-' | '_'))
            .collect()
    };
    let n = norm(needle);
    !n.is_empty() && norm(haystack).contains(&n)
}

/// Правила доступа, лимиты и фильтры для одного уровня доверия.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierPolicy {
    pub allow_auto_routing: bool,
    pub allow_tool_calls: bool,
    pub allowed_models: Vec<String>,
    pub enable_input_guard: bool,
    pub enable_output_dlp: bool,
    #[serde(default = "default_true")]
    pub block_base64_obfuscation: bool,
    #[serde(default = "default_true")]
    pub block_template_tokens: bool,
    pub max_prompt_chars: usize,
    pub max_concurrent_requests: usize,
    pub record_to_training_dataset: bool,
}

impl TierPolicy {
    pub fn default_trusted_dev() -> Self {
        Self {
            allow_auto_routing: true,
            allow_tool_calls: true,
            allowed_models: vec!["*".into()],
            enable_input_guard: false,
            enable_output_dlp: false,
            block_base64_obfuscation: false,
            block_template_tokens: false,
            max_prompt_chars: 524_288,
            max_concurrent_requests: 4,
            record_to_training_dataset: true,
        }
    }

    pub fn default_internal_service() -> Self {
        Self {
            allow_auto_routing: true,
            allow_tool_calls: true,
            allowed_models: vec![
                "gemma 4 26b".into(),
                "qwen 3.8 flash next".into(),
                "auto".into(),
            ],
            enable_input_guard: false,
            enable_output_dlp: false,
            block_base64_obfuscation: false,
            block_template_tokens: false,
            max_prompt_chars: 131_072,
            max_concurrent_requests: 2,
            record_to_training_dataset: false,
        }
    }

    pub fn default_untrusted_persona() -> Self {
        Self {
            allow_auto_routing: false,
            allow_tool_calls: false,
            allowed_models: vec![
                "WaifuGemma4-26b-a4b-v1.i1-Q4_K_M.gguf".into(),
                "gemma 4 26b".into(),
            ],
            enable_input_guard: true,
            enable_output_dlp: true,
            block_base64_obfuscation: true,
            block_template_tokens: true,
            max_prompt_chars: 16_384,
            max_concurrent_requests: 2,
            record_to_training_dataset: false,
        }
    }
    /// Разрешена ли запрошенная или разрешённая модель в этом контуре.
    pub fn is_model_allowed(&self, requested: &str, resolved: Option<&str>) -> bool {
        if self.allowed_models.iter().any(|m| m == "*") {
            return true;
        }
        let req_lower = requested.trim().to_ascii_lowercase();
        let res_lower = resolved.map(|r| r.trim().to_ascii_lowercase());
        self.allowed_models.iter().any(|allowed| {
            let a = allowed.trim().to_ascii_lowercase();
            a == req_lower
                || res_lower.as_deref() == Some(a.as_str())
                || res_lower
                    .as_deref()
                    .is_some_and(|r| normalized_contains(r, &a))
        })
    }
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PowerConfig {
    /// Простой без активных запросов дольше этого времени → Suspend.
    #[serde(default = "default_idle_timeout_sec")]
    pub idle_timeout_sec: u64,
    /// Разрешение на перевод хоста в сон.
    #[serde(default = "default_suspend_enabled")]
    pub suspend_enabled: bool,
}
fn default_idle_timeout_sec() -> u64 {
    900
}
fn default_suspend_enabled() -> bool {
    true
}
impl Default for PowerConfig {
    fn default() -> Self {
        Self {
            idle_timeout_sec: default_idle_timeout_sec(),
            suspend_enabled: default_suspend_enabled(),
        }
    }
}

/// Прокси `POST /v1/embeddings` на отдельный llama.cpp-сервис эмбеддингов
/// (`[embeddings]`, по контракту bge-large-en-v1.5 на 8081).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmbeddingsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_embeddings_host")]
    pub host: String,
    #[serde(default = "default_embeddings_port")]
    pub port: u16,
    #[serde(default = "default_embeddings_endpoint")]
    pub endpoint: String,
    /// Модель подставляется в запрос, если клиент её не указал.
    #[serde(default = "default_embeddings_model")]
    pub model_name: String,
    /// Таймаут проксируемого POST-запроса.
    #[serde(default = "default_embeddings_timeout_sec")]
    pub timeout_sec: u64,
}

fn default_embeddings_host() -> String {
    "127.0.0.1".into()
}

fn default_embeddings_port() -> u16 {
    8081
}

fn default_embeddings_endpoint() -> String {
    "/v1/embeddings".into()
}

fn default_embeddings_model() -> String {
    "bge-large-en-v1.5-f16.gguf".into()
}

fn default_embeddings_timeout_sec() -> u64 {
    30
}

impl Default for EmbeddingsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            host: default_embeddings_host(),
            port: default_embeddings_port(),
            endpoint: default_embeddings_endpoint(),
            model_name: default_embeddings_model(),
            timeout_sec: default_embeddings_timeout_sec(),
        }
    }
}

impl EmbeddingsConfig {
    /// Полный URL вызова только в момент HTTP-запроса; кривой endpoint → корень.
    pub fn url(&self) -> String {
        let ep = if self.endpoint.starts_with('/') {
            self.endpoint.as_str()
        } else {
            "/"
        };
        format!("http://{}:{}{}", self.host, self.port, ep)
    }
}

/// Watchdog зависших/зацикленных LLM-бэкендов (`[watchdog]`, спека §3–§4).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchdogConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Период проверки состояния бэкендов.
    #[serde(default = "default_wd_check_interval_sec")]
    pub check_interval_sec: u64,
    /// Пауза между SSE-чанками при активном запросе → token stall (§3.1.1).
    #[serde(default = "default_wd_token_stall_sec")]
    pub token_stall_timeout_sec: u64,
    /// Слот с `is_processing: true` без прогресса токенов дольше этого срока (§3.1.2).
    #[serde(default = "default_wd_slot_stall_sec")]
    pub slot_stall_timeout_sec: u64,
    /// Порог загрузки CPU процессом бэкенда, процентов ядра.
    #[serde(default = "default_wd_cpu_spin_percent")]
    pub cpu_spin_threshold_percent: f64,
    /// Как долго спинlock держится, прежде чем эскалировать (§4.1.2).
    #[serde(default = "default_wd_cpu_spin_timeout_sec")]
    pub cpu_spin_timeout_sec: u64,
    /// Circuit breaker: не перезапускать юнит чаще (§4.1).
    #[serde(default = "default_wd_restart_cooldown_sec")]
    pub restart_cooldown_sec: u64,
    /// Не считать `cpu spinlock` аварийным в течение этого срока после запуска
    /// юнита — загрузка большого GGUF с диска грузит CPU на минуты (fix_1 §1a).
    #[serde(default = "default_wd_startup_grace_sec")]
    pub startup_grace_sec: u64,
}

fn default_wd_check_interval_sec() -> u64 {
    5
}
fn default_wd_token_stall_sec() -> u64 {
    60
}
fn default_wd_slot_stall_sec() -> u64 {
    45
}
fn default_wd_cpu_spin_percent() -> f64 {
    95.0
}
fn default_wd_cpu_spin_timeout_sec() -> u64 {
    30
}
fn default_wd_restart_cooldown_sec() -> u64 {
    120
}
fn default_wd_startup_grace_sec() -> u64 {
    90
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            check_interval_sec: default_wd_check_interval_sec(),
            token_stall_timeout_sec: default_wd_token_stall_sec(),
            slot_stall_timeout_sec: default_wd_slot_stall_sec(),
            cpu_spin_threshold_percent: default_wd_cpu_spin_percent(),
            cpu_spin_timeout_sec: default_wd_cpu_spin_timeout_sec(),
            restart_cooldown_sec: default_wd_restart_cooldown_sec(),
            startup_grace_sec: default_wd_startup_grace_sec(),
        }
    }
}

/// Omni-бэкенд модальностей (`[omni]`, спека §5.2): ASR/TTS/realtime и
/// двусторонний Multimodal Bridge для текстовых моделей.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OmniConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_omni_host")]
    pub host: String,
    #[serde(default = "default_omni_port")]
    pub port: u16,
    #[serde(default = "default_chat_endpoint")]
    pub chat_endpoint: String,
    #[serde(default = "default_omni_asr_endpoint")]
    pub audio_transcriptions_endpoint: String,
    #[serde(default = "default_omni_tts_endpoint")]
    pub audio_speech_endpoint: String,
    #[serde(default = "default_omni_realtime_endpoint")]
    pub realtime_endpoint: String,
    /// Модель omni, подставляется в extract/ASR/TTS-вызовы.
    #[serde(default = "default_omni_model")]
    pub model_name: String,
    /// Подменять медиа-вложения текстовым описанием для моделей без vision/audio.
    #[serde(default = "default_true")]
    pub bridge_for_text_models: bool,
}

fn default_omni_host() -> String {
    "127.0.0.1".into()
}
fn default_omni_port() -> u16 {
    11443
}
fn default_omni_asr_endpoint() -> String {
    "/v1/audio/transcriptions".into()
}
fn default_omni_tts_endpoint() -> String {
    "/v1/audio/speech".into()
}
fn default_omni_realtime_endpoint() -> String {
    "/v1/realtime".into()
}
fn default_omni_model() -> String {
    "LFM3-Omni-2B-Q8_0.gguf".into()
}

impl Default for OmniConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: default_omni_host(),
            port: default_omni_port(),
            chat_endpoint: default_chat_endpoint(),
            audio_transcriptions_endpoint: default_omni_asr_endpoint(),
            audio_speech_endpoint: default_omni_tts_endpoint(),
            realtime_endpoint: default_omni_realtime_endpoint(),
            model_name: default_omni_model(),
            bridge_for_text_models: true,
        }
    }
}

impl OmniConfig {
    fn join(&self, endpoint: &str) -> String {
        let ep = if endpoint.starts_with('/') {
            endpoint
        } else {
            "/"
        };
        format!("http://{}:{}{}", self.host, self.port, ep)
    }

    pub fn chat_url(&self) -> String {
        self.join(&self.chat_endpoint)
    }
    pub fn transcriptions_url(&self) -> String {
        self.join(&self.audio_transcriptions_endpoint)
    }
    pub fn speech_url(&self) -> String {
        self.join(&self.audio_speech_endpoint)
    }
    /// WS-URL realtime-моста (`ws://` вместо `http://`).
    pub fn realtime_ws_url(&self) -> String {
        self.join(&self.realtime_endpoint)
            .replacen("http://", "ws://", 1)
    }
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WakeConfig {
    /// MAC-адрес LLM-сервера для Magic Packet.
    #[serde(default)]
    pub mac: String,
    /// Адрес шлюза для health-проб с внешнего узла.
    #[serde(default = "default_wake_gateway_host")]
    pub gateway_host: String,
    #[serde(default = "default_wake_gateway_port")]
    pub gateway_port: u16,
    #[serde(default = "default_health_endpoint")]
    pub health_endpoint: String,
    /// Таймаут пробуждения (удержание соединения клиента).
    #[serde(default = "default_wake_timeout_sec")]
    pub wake_timeout_sec: u64,
    /// Таймаут одиночного health-запроса (контракт — 300 мс).
    #[serde(default = "default_health_probe_timeout_ms")]
    pub health_probe_timeout_ms: u64,
    /// Интервал polling /health при пробуждении (контракт — 500 мс).
    #[serde(default = "default_wake_poll_interval_ms")]
    pub wake_poll_interval_ms: u64,
    /// Широковещательный адрес Magic Packet и порт (обычно 9).
    #[serde(default = "default_broadcast_host")]
    pub broadcast_host: String,
    #[serde(default = "default_wake_port")]
    pub wake_port: u16,
    /// Адрес и порт, которые ai-wake-proxy слушает на внешнем узле.
    #[serde(default = "default_listen_host")]
    pub listen_host: String,
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
}
fn default_listen_host() -> String {
    "0.0.0.0".into()
}
fn default_listen_port() -> u16 {
    11440
}
fn default_wake_gateway_host() -> String {
    "127.0.0.1".into()
}
fn default_wake_gateway_port() -> u16 {
    11440
}
fn default_health_endpoint() -> String {
    "/health".into()
}
fn default_wake_timeout_sec() -> u64 {
    120
}
fn default_health_probe_timeout_ms() -> u64 {
    300
}
fn default_wake_poll_interval_ms() -> u64 {
    500
}
fn default_broadcast_host() -> String {
    "255.255.255.255".into()
}
fn default_wake_port() -> u16 {
    9
}
impl Default for WakeConfig {
    fn default() -> Self {
        Self {
            mac: String::new(),
            gateway_host: default_wake_gateway_host(),
            gateway_port: default_wake_gateway_port(),
            health_endpoint: default_health_endpoint(),
            wake_timeout_sec: default_wake_timeout_sec(),
            health_probe_timeout_ms: default_health_probe_timeout_ms(),
            wake_poll_interval_ms: default_wake_poll_interval_ms(),
            broadcast_host: default_broadcast_host(),
            wake_port: default_wake_port(),
            listen_host: default_listen_host(),
            listen_port: default_listen_port(),
        }
    }
}
/// Разбор MAC aa:bb:cc:dd:ee:ff / aa-bb-... в байты.
pub fn parse_mac(mac: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = mac.split([':', '-']).collect();
    if parts.len() != 6 {
        return Err(format!("MAC '{mac}': ожидается 6 групп"));
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] =
            u8::from_str_radix(p, 16).map_err(|_| format!("MAC '{mac}': неверная группа '{p}'"))?;
    }
    Ok(out)
}
impl Config {
    /// Прочитать и валидировать TOML-конфиг.
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("не удалось прочитать конфиг '{}': {e}", path.display()))?;
        let cfg: Self = toml::from_str(&raw).map_err(|e| format!("ошибка разбора конфига: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.gateway.port == 0 {
            return Err("gateway.port равен нулю".into());
        }
        if let Some(wh) = &self.gateway.webhook
            && wh.enabled
            && wh.port == 0
        {
            return Err("gateway.webhook.port равен нулю".into());
        }
        if self.backends.is_empty() {
            return Err("не задан ни один бэкенд [[backends]]".into());
        }
        for b in &self.backends {
            if b.port == 0 {
                return Err(format!("бэкенд '{}': port равен нулю", b.name));
            }
            if !b.health_endpoint.starts_with('/')
                || !b.models_endpoint.starts_with('/')
                || !b.chat_endpoint.starts_with('/')
            {
                return Err(format!(
                    "бэкенд '{}': endpoint должен начинаться с '/'",
                    b.name
                ));
            }
        }
        if self.firewall.enabled {
            for (name, policy) in [
                ("trusted_dev", &self.firewall.tiers.trusted_dev),
                ("internal_service", &self.firewall.tiers.internal_service),
                ("untrusted_persona", &self.firewall.tiers.untrusted_persona),
            ] {
                if policy.max_prompt_chars == 0 {
                    return Err(format!(
                        "firewall.tiers.{name}: max_prompt_chars равен нулю"
                    ));
                }
                if policy.max_concurrent_requests == 0 {
                    return Err(format!(
                        "firewall.tiers.{name}: max_concurrent_requests равен нулю"
                    ));
                }
            }
        }
        if self.embeddings.enabled {
            if self.embeddings.port == 0 {
                return Err("embeddings.port равен нулю".into());
            }
            if !self.embeddings.endpoint.starts_with('/') {
                return Err("embeddings.endpoint должен начинаться с '/'".into());
            }
        }
        if self.firewall.require_api_key
            && !self
                .firewall
                .api_keys
                .iter()
                .any(ApiKeyConfig::is_configured)
        {
            return Err(
                "firewall.require_api_key = true, но ни один [[firewall.api_keys]] не имеет токена"
                    .into(),
            );
        }
        if self.watchdog.enabled {
            if self.watchdog.check_interval_sec == 0 {
                return Err("watchdog.check_interval_sec равен нулю".into());
            }
            if self.watchdog.token_stall_timeout_sec == 0
                || self.watchdog.slot_stall_timeout_sec == 0
                || self.watchdog.cpu_spin_timeout_sec == 0
            {
                return Err("watchdog: таймауты stall/spin должны быть больше нуля".into());
            }
            if self.watchdog.restart_cooldown_sec == 0 {
                return Err("watchdog.restart_cooldown_sec равен нулю".into());
            }
            if !(0.0..=100.0).contains(&self.watchdog.cpu_spin_threshold_percent) {
                return Err("watchdog.cpu_spin_threshold_percent вне диапазона 0..=100".into());
            }
        }
        if self.omni.enabled {
            if self.omni.port == 0 {
                return Err("omni.port равен нулю".into());
            }
            for (field, ep) in [
                ("chat_endpoint", &self.omni.chat_endpoint),
                (
                    "audio_transcriptions_endpoint",
                    &self.omni.audio_transcriptions_endpoint,
                ),
                ("audio_speech_endpoint", &self.omni.audio_speech_endpoint),
                ("realtime_endpoint", &self.omni.realtime_endpoint),
            ] {
                if !ep.starts_with('/') {
                    return Err(format!("omni.{field} должен начинаться с '/'"));
                }
            }
        }
        if !self.wake.mac.is_empty() {
            parse_mac(&self.wake.mac)?;
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mac_parses_both_separators() {
        assert_eq!(
            parse_mac("aa:bb:cc:dd:ee:ff").unwrap(),
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]
        );
        assert_eq!(
            parse_mac("AA-BB-CC-DD-EE-FF").unwrap(),
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]
        );
        assert!(parse_mac("aa:bb:cc").is_err());
    }
    #[test]
    fn defaults_and_firewall_policies_apply() {
        let cfg: Config = toml::from_str("[gateway]\nhost=\"127.0.0.1\"\nport=11440\n[[backends]]\nname=\"x\"\nhost=\"127.0.0.1\"\nport=11441\n",).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.gateway.db_path, "db/gateway.db");
        assert!(cfg.firewall.enabled);
        assert_eq!(cfg.firewall.default_trust_tier, TrustTier::InternalService);
        let untrusted = cfg.firewall.policy_for(TrustTier::UntrustedPersona);
        assert!(!untrusted.allow_auto_routing);
        assert!(!untrusted.allow_tool_calls);
        assert!(untrusted.enable_input_guard);
        assert!(untrusted.enable_output_dlp);
        assert!(untrusted.is_model_allowed("gemma 4 26b", None));
        assert!(!untrusted.is_model_allowed("qwen 3.8 flash next", None));
        let trusted = cfg.firewall.policy_for(TrustTier::TrustedDev);
        assert!(trusted.is_model_allowed("qwen 3.8 flash next", None));
    }
    #[test]
    fn parses_explicit_firewall_section() {
        let toml_str = r#"
[gateway]
host = "127.0.0.1"
port = 11440
[gateway.webhook]
enabled = true
host = "127.0.0.1"
port = 8085
endpoint = "/api/notify"
[[backends]]
name = "gemma-light"
host = "127.0.0.1"
port = 11441
[firewall]
enabled = true
default_trust_tier = "internal_service"
bypass_stream_guard_for_trusted = false
[firewall.tiers.untrusted_persona]
allow_auto_routing = false
allow_tool_calls = false
allowed_models = ["gemma 4 26b"]
enable_input_guard = true
enable_output_dlp = true
max_prompt_chars = 8192
max_concurrent_requests = 1
record_to_training_dataset = false
"#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        cfg.validate().unwrap();
        assert_eq!(
            cfg.gateway.webhook.as_ref().unwrap().url(),
            "http://127.0.0.1:8085/api/notify"
        );

        let policy = cfg.firewall.policy_for(TrustTier::UntrustedPersona);
        assert_eq!(policy.max_prompt_chars, 8192);
        assert_eq!(policy.max_concurrent_requests, 1);
    }
    #[test]
    fn example_config_loads() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config.example.toml");
        let cfg = Config::load(&path).expect("config.example.toml не загружается");
        assert_eq!(cfg.gateway.port, 11440);
        assert!(!cfg.backends.is_empty());
        assert!((1..=65535).contains(&cfg.wake.listen_port));
        // Секция [firewall.guardian] из примера совпадает с дефолтами спеки §6.3.
        assert_eq!(cfg.firewall.guardian, GuardianConfig::default());
    }

    #[test]
    fn guardian_defaults_applied() {
        let cfg: Config = toml::from_str(
            "[gateway]\nhost=\"127.0.0.1\"\nport=11440\n[[backends]]\nname=\"x\"\nhost=\"127.0.0.1\"\nport=11441\n",
        )
        .unwrap();
        let g = &cfg.firewall.guardian;
        assert!(g.enabled && g.soft_block && g.enforce_declared_tools);
        assert!(g.block_secret_paths && g.block_proxy_bypass_flags && g.enforce_context_hosts);
        assert!(g.allowed_domains.iter().any(|d| d == "huggingface.co"));
        assert!(g.allowed_domains.iter().any(|d| d == "127.0.0.1"));
        // Отключение по флагу и unknown-поле отвергаются.
        let off: Config = toml::from_str(
            "[gateway]\nhost=\"127.0.0.1\"\nport=11440\n[[backends]]\nname=\"x\"\nhost=\"127.0.0.1\"\nport=11441\n[firewall.guardian]\nenabled=false\nsoft_block=false\n",
        )
        .unwrap();
        assert!(!off.firewall.guardian.enabled);
        assert!(!off.firewall.guardian.soft_block);
        let bad = toml::from_str::<Config>(
            "[gateway]\nhost=\"127.0.0.1\"\nport=11440\n[[backends]]\nname=\"x\"\nhost=\"127.0.0.1\"\nport=11441\n[firewall.guardian]\nnope=1\n",
        );
        assert!(bad.is_err());
    }

    #[test]
    fn embeddings_defaults_and_url() {
        let cfg: Config = toml::from_str(
            "[gateway]\nhost=\"127.0.0.1\"\nport=11440\n[[backends]]\nname=\"x\"\nhost=\"127.0.0.1\"\nport=11441\n",
        )
        .unwrap();
        cfg.validate().unwrap();
        assert!(cfg.embeddings.enabled);
        assert_eq!(cfg.embeddings.port, 8081);
        assert_eq!(cfg.embeddings.model_name, "bge-large-en-v1.5-f16.gguf");
        assert_eq!(cfg.embeddings.url(), "http://127.0.0.1:8081/v1/embeddings");

        // endpoint без ведущего '/' валидация отвергает
        let bad: Config = toml::from_str(
            "[gateway]\nhost=\"127.0.0.1\"\nport=11440\n[[backends]]\nname=\"x\"\nhost=\"127.0.0.1\"\nport=11441\n[embeddings]\nhost=\"10.0.0.5\"\nport=9000\nendpoint=\"v1/embeddings\"\n",
        )
        .unwrap();
        assert!(bad.validate().is_err());
        assert_eq!(bad.embeddings.url(), "http://10.0.0.5:9000/");
    }

    #[test]
    fn api_keys_env_priority_and_validate() {
        // Имя переменной уникально для изоляции от параллельных тестов.
        unsafe {
            std::env::set_var("AI_GW_TEST_KEY_ENV", "secret-from-env");
        }
        let toml_str = r#"
[gateway]
host = "127.0.0.1"
port = 11440
[[backends]]
name = "x"
host = "127.0.0.1"
port = 11441
[firewall]
require_api_key = true
[[firewall.api_keys]]
name = "omp-dev"
token_env = "AI_GW_TEST_KEY_ENV"
trust_tier = "trusted_dev"
[[firewall.api_keys]]
name = "persona-web"
token = "inline-token"
trust_tier = "untrusted_persona"
"#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        cfg.validate().unwrap();
        assert!(cfg.firewall.require_api_key);
        assert_eq!(cfg.firewall.api_keys.len(), 2);
        let dev = &cfg.firewall.api_keys[0];
        assert_eq!(dev.resolve_token().as_deref(), Some("secret-from-env"));
        assert_eq!(dev.trust_tier, TrustTier::TrustedDev);
        assert_eq!(
            cfg.firewall.api_keys[1].resolve_token().as_deref(),
            Some("inline-token")
        );

        // require_api_key без единого настроенного ключа — ошибка валидации
        let bare: Config = toml::from_str(
            "[gateway]\nhost=\"127.0.0.1\"\nport=11440\n[[backends]]\nname=\"x\"\nhost=\"127.0.0.1\"\nport=11441\n[firewall]\nrequire_api_key=true\n",
        )
        .unwrap();
        assert!(bare.validate().is_err());
    }

    #[test]
    fn model_allowed_by_normalized_substring() {
        let policy = TierPolicy::default_internal_service();
        // Полный id шарда разрешается человекочитающей подсказкой контура
        assert!(policy.is_model_allowed(
            "qwen 3.8 flash next",
            Some("Qwen3.8-Flash-Next-00001-of-00002-F16.gguf")
        ));
        assert!(!policy.is_model_allowed("llama 3.2", Some("Llama-3.2-3B-Instruct.gguf")));
        // WaifuGemma содержит разрешённую "gemma 4 26b" как подстроку
        assert!(
            policy.is_model_allowed("gemma 4 26b", Some("WaifuGemma4-26b-a4b-v1.i1-Q4_K_M.gguf"))
        );
    }

    const BASE: &str = "[gateway]\nhost = \"127.0.0.1\"\nport = 11440\n[[backends]]\nname = \"big\"\nhost = \"127.0.0.1\"\nport = 11441\nsystemd_unit = \"llama-server.service\"\n";

    #[test]
    fn watchdog_omni_defaults_applied() {
        let cfg: Config = toml::from_str(BASE).unwrap();
        assert!(cfg.watchdog.enabled);
        assert_eq!(cfg.watchdog.check_interval_sec, 5);
        assert_eq!(cfg.watchdog.token_stall_timeout_sec, 60);
        assert_eq!(cfg.watchdog.slot_stall_timeout_sec, 45);
        assert!((cfg.watchdog.cpu_spin_threshold_percent - 95.0).abs() < f64::EPSILON);
        assert_eq!(cfg.watchdog.cpu_spin_timeout_sec, 30);
        assert_eq!(cfg.watchdog.restart_cooldown_sec, 120);
        assert_eq!(cfg.watchdog.startup_grace_sec, 90);
        // Omni выключен по умолчанию, но с дефолтным профилем.
        assert!(!cfg.omni.enabled);
        assert_eq!(cfg.omni.port, 11443);
        assert!(cfg.omni.bridge_for_text_models);
        assert_eq!(
            cfg.omni.transcriptions_url(),
            "http://127.0.0.1:11443/v1/audio/transcriptions"
        );
        assert_eq!(
            cfg.omni.realtime_ws_url(),
            "ws://127.0.0.1:11443/v1/realtime"
        );
    }

    #[test]
    fn watchdog_and_omni_sections_parse_and_validate() {
        let extra = "
[watchdog]
enabled = true
check_interval_sec = 2
token_stall_timeout_sec = 30
cpu_spin_threshold_percent = 99.0
cpu_spin_timeout_sec = 15
restart_cooldown_sec = 60

[omni]
enabled = true
port = 11443
model_name = \"Omni-2B.gguf\"
";
        let cfg: Config = toml::from_str(&format!("{BASE}{extra}")).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.watchdog.token_stall_timeout_sec, 30);
        assert!(cfg.omni.enabled);
        assert_eq!(cfg.omni.model_name, "Omni-2B.gguf");

        // Деградации ловятся валидацией.
        let bad: Config =
            toml::from_str(&format!("{BASE}\n[watchdog]\ncheck_interval_sec = 0\n")).unwrap();
        assert!(bad.validate().is_err());
        let bad: Config = toml::from_str(&format!(
            "{BASE}\n[watchdog]\ncpu_spin_threshold_percent = 150.0\n"
        ))
        .unwrap();
        assert!(bad.validate().is_err());
        let bad: Config = toml::from_str(&format!(
            "{BASE}\n[omni]\nenabled = true\nchat_endpoint = \"no-slash\"\n"
        ))
        .unwrap();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn backend_tokenize_detokenize_urls() {
        let cfg: Config = toml::from_str(BASE).unwrap();
        let b = &cfg.backends[0];
        assert_eq!(b.tokenize_url(), "http://127.0.0.1:11441/tokenize");
        assert_eq!(b.detokenize_url(), "http://127.0.0.1:11441/detokenize");
        assert_eq!(b.slots_url(), "http://127.0.0.1:11441/slots");
        assert_eq!(b.props_url(), "http://127.0.0.1:11441/props");
    }
}
