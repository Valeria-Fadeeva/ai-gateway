// SPDX-FileCopyrightText: 2026 Valeria Fadeeva <valeria.fadeeva.me+melawy@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of ai-gateway; the full license text is in the LICENSE
// file and at <https://www.gnu.org/licenses/agpl-3.0.html>.

//! Конфигурация `ai-gateway` (и секции `[wake]` для внешнего узла `ai-wake-proxy`).
//! Хост, порт и эндпоинты — отдельные поля, не слитые в URL.

use std::{fs, path::Path};

use serde::Deserialize;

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
    pub power: PowerConfig,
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
    /// При срабатывании Stream Guard — системное уведомление `notify-send`.
    #[serde(default)]
    pub notify_on_abort: bool,
    /// При срабатывании Stream Guard — POST JSON на webhook (URL строкой).
    #[serde(default)]
    pub webhook_url: Option<String>,
}

fn default_db_path() -> String {
    "db/gateway.db".into()
}

fn default_docker_socket() -> std::path::PathBuf {
    "/var/run/docker.sock".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendConfig {
    /// Человекочитаемое имя бэкенда (владелец моделей в `/v1/models`).
    pub name: String,
    pub host: String,
    pub port: u16,
    /// systemd-юнит, чьё состояние опрашивает discovery (фаза 3, zbus).
    #[serde(default)]
    pub systemd_unit: Option<String>,
    /// Ожидаемые модели — подсказка, пока `/v1/models` недоступен.
    #[serde(default)]
    pub models_hint: Vec<String>,
    /// Таймаут проб `/health` и `/v1/models`.
    #[serde(default = "default_probe_timeout_ms")]
    pub probe_timeout_ms: u64,
}

fn default_probe_timeout_ms() -> u64 {
    300
}

impl BackendConfig {
    /// Базовый URL бэкенда (`http://host:port`).
    pub fn base_url(&self) -> String {
        format!("http://{}:{}", self.host, self.port)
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

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PowerConfig {
    /// Простой без активных запросов дольше этого времени → Suspend (фаза 4).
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
    /// Интервал polling `/health` при пробуждении (контракт — 500 мс).
    #[serde(default = "default_wake_poll_interval_ms")]
    pub wake_poll_interval_ms: u64,
    /// Широко-вещательный адрес Magic Packet и порт (обычно 9).
    #[serde(default = "default_broadcast_host")]
    pub broadcast_host: String,
    #[serde(default = "default_wake_port")]
    pub wake_port: u16,
    /// Адрес и порт, которые `ai-wake-proxy` слушает на внешнем узле.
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
        // Deserialize с дефолтами даёт тот же результат, что и Default.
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

/// Разбор MAC `aa:bb:cc:dd:ee:ff` / `aa-bb-...` в байты.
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
        if self.backends.is_empty() {
            return Err("не задан ни один бэкенд [[backends]]".into());
        }
        for b in &self.backends {
            if b.port == 0 {
                return Err(format!("бэкенд '{}': port равен нулю", b.name));
            }
        }
        // Wake-секция опциональна для гейтвея, но если MAC задан — он должен быть валиден
        // (его использует ai-wake-proxy из общего config.toml).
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
    fn defaults_apply() {
        let cfg: Config = toml::from_str(
            "[gateway]\nhost=\"127.0.0.1\"\nport=11440\n[[backends]]\nname=\"x\"\nhost=\"127.0.0.1\"\nport=11441\n",
        )
        .unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.gateway.db_path, "db/gateway.db");
        assert_eq!(cfg.router.classify_timeout_sec, 10);
        assert_eq!(cfg.power.idle_timeout_sec, 900);
        assert_eq!(cfg.wake.wake_poll_interval_ms, 500);
    }

    /// Поставляемый `config.example.toml` обязан загружаться этим парсером как есть.
    #[test]
    fn example_config_loads() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config.example.toml");
        let cfg = Config::load(&path).expect("config.example.toml не загружается");
        assert_eq!(cfg.gateway.port, 11440);
        assert!(!cfg.backends.is_empty());
        // Порт wake-прокси — произвольный в валидном диапазоне (пример правится без правки теста).
        assert!((1..=65535).contains(&cfg.wake.listen_port));
    }
}
