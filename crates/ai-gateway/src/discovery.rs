// SPDX-FileCopyrightText: 2026 Valeria Fadeeva <valeria.fadeeva.me+melawy@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of ai-gateway; the full license text is in the LICENSE
// file and at <https://www.gnu.org/licenses/agpl-3.0.html>.

//! Service Discovery: опрос systemd-юнитов (фаза 3, zbus) и эндпоинтов `/health`
//! и `/v1/models` бэкендов; агрегация только реально работающих моделей.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::BackendConfig;

/// Состояние юнита по D-Bus: `Manager.GetUnit` → свойство
/// `org.freedesktop.systemd1.Unit.ActiveState`.
async fn unit_active_dbus(
    conn: &zbus::Connection,
    unit: &str,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let path: zbus::OwnedObjectPath = conn
        .call_method(
            Some("org.freedesktop.systemd1"),
            "/org/freedesktop/systemd1",
            Some("org.freedesktop.systemd1.Manager"),
            "GetUnit",
            &(unit),
        )
        .await?
        .body()
        .deserialize()?;
    let value: zbus::OwnedVariant = conn
        .call_method(
            Some("org.freedesktop.systemd1"),
            path.as_ref(),
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &("org.freedesktop.systemd1.Unit", "ActiveState"),
        )
        .await?
        .body()
        .deserialize()?;
    let state: String = value.try_into()?;
    Ok(state == "active")
}

/// Fallback: `systemctl is-active <unit>` (exit 0 ⇔ active).
async fn unit_active_cli(unit: &str) -> bool {
    tokio::process::Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .await
        .map(|st| st.success())
        .unwrap_or(false)
}

/// Виртуальная модель единой точки входа.
pub const VIRTUAL_MODEL_AUTO: &str = "auto";

/// Объект модели в ответе `GET /v1/models` (OpenAI-совместимый;
/// `capabilities` — из llama.cpp `/props`, см. спеку §5.1).
#[derive(Debug, Clone, Serialize)]
pub struct ModelEntry {
    pub id: String,
    pub object: &'static str,
    pub created: u64,
    pub owned_by: String,
    /// `{"vision": bool, "audio": bool, "tools": bool}` либо `null`, если
    /// `/props` недоступен (старый llama.cpp без эндпоинта).
    pub capabilities: Option<serde_json::Value>,
}

/// `GET /props` llama.cpp → компактный набор capabilities (спека §5.1).
pub fn capabilities_from_props(props: &serde_json::Value) -> serde_json::Value {
    let vision = props
        .get("modalities")
        .and_then(|m| m.get("vision"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let audio = props
        .get("modalities")
        .and_then(|m| m.get("audio"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    // use_tools: непустой массив режимов (`["none","auto","required"]`) = tools есть.
    let tools = props
        .get("use_tools")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|modes| !modes.is_empty());
    serde_json::json!({ "vision": vision, "audio": audio, "tools": tools })
}

#[derive(Debug, Deserialize)]
struct ModelsResponse {
    #[serde(default)]
    data: Vec<ModelId>,
}

#[derive(Debug, Deserialize)]
struct ModelId {
    id: String,
}

/// Живое состояние одного бэкенда.
#[derive(Debug, Clone)]
pub struct BackendState {
    pub config: BackendConfig,
    /// Состояние systemd-юнита (`active` → true; см. `unit_active`).
    pub unit_active: bool,
    /// `/health` отвечает 2xx.
    pub healthy: bool,
    /// Подряд идущие провалы `/health` (сброс при успехе) — питает watchdog,
    /// порог 3 по спеке §3.1.3.
    pub health_failures: u32,
    /// Модели, полученные с `/v1/models` (пусто → используется `models_hint`).
    pub models: Vec<String>,
    /// Сырой JSON `GET /props` либо `None` (эндпоинт недоступен).
    pub props: Option<serde_json::Value>,
}

/// Агрегатор состояния всех бэкендов (общий через `Arc<Mutex<..>>`).
#[derive(Debug, Clone)]
pub struct ServiceDiscovery {
    backends: Vec<BackendState>,
    http: reqwest::Client,
    /// Кэш D-Bus-подключения к systemd (None — ещё не подключались либо ошибка).
    dbus: Option<zbus::Connection>,
    /// D-Bus недоступен — дальше только `systemctl` CLI.
    dbus_failed: bool,
}

impl ServiceDiscovery {
    pub fn new(backends: &[BackendConfig]) -> Self {
        Self {
            backends: backends
                .iter()
                .cloned()
                .map(|config| BackendState {
                    config,
                    unit_active: false,
                    healthy: false,
                    health_failures: 0,
                    models: Vec::new(),
                    props: None,
                })
                .collect(),
            http: reqwest::Client::new(),
            dbus: None,
            dbus_failed: false,
        }
    }

    /// Состояние systemd-юнита: D-Bus (`GetUnit` + свойство `ActiveState`),
    /// при сбое шины — `systemctl is-active` как fallback.
    async fn unit_active(&mut self, unit: &str) -> bool {
        if let Some(conn) = self.dbus.take() {
            match unit_active_dbus(&conn, unit).await {
                Ok(active) => {
                    self.dbus = Some(conn);
                    return active;
                }
                Err(err) => {
                    tracing::debug!("systemd D-Bus ({unit}): {err} — откат на systemctl");
                }
            }
        }
        if !self.dbus_failed {
            match zbus::Connection::system().await {
                Ok(conn) => {
                    let res = unit_active_dbus(&conn, unit).await;
                    match res {
                        Ok(active) => {
                            self.dbus = Some(conn);
                            return active;
                        }
                        Err(err) => {
                            tracing::debug!("systemd D-Bus ({unit}): {err} — откат на systemctl");
                        }
                    }
                }
                Err(err) => {
                    tracing::debug!("D-Bus system недоступен: {err} — только systemctl");
                    self.dbus_failed = true;
                }
            }
        }
        unit_active_cli(unit).await
    }

    /// Один цикл опроса: systemd-юнит + HTTP `/health` + `/v1/models`.
    pub async fn refresh(&mut self) {
        // 1. Состояния systemd-юнитов (метод требует &mut self — отдельный проход).
        let units: Vec<Option<String>> = self
            .backends
            .iter()
            .map(|b| b.config.systemd_unit.clone())
            .collect();
        for (i, unit) in units.iter().enumerate() {
            self.backends[i].unit_active = match unit.as_deref() {
                Some(u) => self.unit_active(u).await,
                None => true,
            };
        }
        // 2. HTTP-пробы.
        for backend in &mut self.backends {
            let timeout = Duration::from_millis(backend.config.probe_timeout_ms.max(1));
            let healthy = match tokio::time::timeout(
                timeout,
                self.http.get(backend.config.health_url()).send(),
            )
            .await
            {
                Ok(Ok(r)) => r.status().is_success(),
                _ => false,
            };
            if healthy {
                backend.health_failures = 0;
            } else {
                backend.health_failures += 1;
            }
            backend.healthy = healthy;
            if healthy {
                backend.models = match tokio::time::timeout(
                    timeout,
                    self.http.get(backend.config.models_url()).send(),
                )
                .await
                {
                    Ok(Ok(r)) => match r.json::<ModelsResponse>().await {
                        Ok(m) => m.data.into_iter().map(|m| m.id).collect(),
                        Err(_) => Vec::new(),
                    },
                    _ => Vec::new(),
                };
                // /props с таймаутом 2 с по спеке §5.1; недоступен → None.
                backend.props = match tokio::time::timeout(
                    Duration::from_secs(2),
                    self.http.get(backend.config.props_url()).send(),
                )
                .await
                {
                    Ok(Ok(r)) if r.status().is_success() => {
                        r.json::<serde_json::Value>().await.ok()
                    }
                    _ => None,
                };
            } else {
                backend.models.clear();
                backend.props = None;
            }
        }
    }

    pub fn live_backends(&self) -> impl Iterator<Item = &BackendState> {
        self.backends.iter().filter(|b| b.healthy)
    }

    /// Все бэкенды с текущим состоянием — для `GET /status`.
    pub fn backends(&self) -> &[BackendState] {
        &self.backends
    }

    pub fn backend(&self, index: usize) -> Option<&BackendState> {
        self.backends.get(index)
    }

    /// Эффективный список моделей бэкенда: живой `/v1/models` либо подсказка.
    pub fn effective_models(&self, backend: &BackendState) -> Vec<String> {
        if backend.models.is_empty() {
            backend.config.models_hint.clone()
        } else {
            backend.models.clone()
        }
    }

    /// Только живые кандидаты `(индекс бэкенда, id модели)` для маршрутизации.
    pub fn live_candidates(&self) -> Vec<(usize, String)> {
        self.backends
            .iter()
            .enumerate()
            .filter(|(_, b)| b.healthy)
            .flat_map(|(i, b)| self.effective_models(b).into_iter().map(move |m| (i, m)))
            .collect()
    }

    /// Единый ответ `GET /v1/models`: все живые модели + виртуальная `auto`.
    pub fn aggregate_models(&self) -> Vec<ModelEntry> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for backend in self.live_backends() {
            let capabilities = backend.props.as_ref().map(capabilities_from_props);
            for id in self.effective_models(backend) {
                if seen.insert(id.clone()) {
                    out.push(ModelEntry {
                        id,
                        object: "model",
                        created: 0,
                        owned_by: backend.config.name.clone(),
                        capabilities: capabilities.clone(),
                    });
                }
            }
        }
        if seen.insert(VIRTUAL_MODEL_AUTO.to_string()) {
            out.push(ModelEntry {
                id: VIRTUAL_MODEL_AUTO.to_string(),
                object: "model",
                created: 0,
                owned_by: "ai-gateway".into(),
                capabilities: Some(serde_json::json!({
                    "vision": true, "audio": true, "tools": true
                })),
            });
        }
        out
    }
}

#[cfg(test)]
mod live {
    use super::*;

    #[test]
    fn props_map_to_capabilities() {
        let full = serde_json::json!({
            "modalities": {"vision": true, "audio": false},
            "use_tools": ["none", "auto", "required"]
        });
        let caps = capabilities_from_props(&full);
        assert_eq!(caps["vision"], true);
        assert_eq!(caps["audio"], false);
        assert_eq!(caps["tools"], true);
        // llama.cpp без /props-полей → всё false, поля присутствуют.
        let caps = capabilities_from_props(&serde_json::json!({"chat_template": "chatml"}));
        assert_eq!(
            caps,
            serde_json::json!({"vision": false, "audio": false, "tools": false})
        );
        // Пустой use_tools = tools нет.
        let caps = capabilities_from_props(&serde_json::json!({"use_tools": []}));
        assert_eq!(caps["tools"], false);
    }

    /// Живая сверка D-Bus и CLI путей на юните, активном в любой systemd-системе.
    #[tokio::test]
    #[ignore = "нужен живой systemd"]
    async fn dbus_state_matches_systemctl() {
        let c = zbus::Connection::system().await.unwrap();
        let dbus = unit_active_dbus(&c, "sysinit.target").await.unwrap();
        let cli = unit_active_cli("sysinit.target").await;
        println!("sysinit.target: dbus={dbus} cli={cli}");
        assert!(dbus && cli);
    }
}
