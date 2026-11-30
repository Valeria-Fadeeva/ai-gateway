// SPDX-FileCopyrightText: 2026 Valeria Fadeeva <valeria.fadeeva.me+melawy@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of ai-gateway; the full license text is in the LICENSE
// file and at <https://www.gnu.org/licenses/agpl-3.0.html>.

//! Smart Router: прямая маршрутизация по имени модели + режим `auto`
//! (эвристики + fallback-классификация лёгкой моделью).

use std::time::Duration;

use serde_json::{Value, json};

use crate::config::RouterConfig;
use crate::discovery::{ServiceDiscovery, VIRTUAL_MODEL_AUTO};
use crate::matcher;

/// Класс запроса для `auto`: лёгкая (Gemma) или тяжёлая (Qwen) ветка.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Fast,
    Heavy,
}

/// Итог маршрутизации: индекс живого бэкенда + id модели на этом бэкенде.
#[derive(Debug, Clone)]
pub struct Route {
    pub backend_index: usize,
    pub model_id: String,
}

#[derive(Debug, Clone)]
pub struct Router {
    config: RouterConfig,
}

impl Router {
    pub fn new(config: &RouterConfig) -> Self {
        Self {
            config: config.clone(),
        }
    }

    /// Разрешить запрошенную модель в живой конкретный бэкенд
    /// (точное совпадение id, затем нечёткое сопоставление). `auto` — не здесь.
    pub fn resolve(&self, requested: &str, discovery: &ServiceDiscovery) -> Option<Route> {
        if requested == VIRTUAL_MODEL_AUTO || requested.is_empty() {
            return None;
        }
        let candidates = discovery.live_candidates();
        if let Some((_, id)) = candidates.iter().find(|(_, id)| id == requested) {
            let idx = candidates.iter().position(|(_, mid)| mid == id)?;
            let (backend_index, model_id) = candidates[idx].clone();
            return Some(Route {
                backend_index,
                model_id,
            });
        }
        let (backend_index, model_id) = matcher::resolve_model(requested, &candidates)?;
        Some(Route {
            backend_index,
            model_id,
        })
    }

    /// Разрешить имя модели из конфига (`fast_model`/`heavy_model`) в бэкенд.
    pub fn resolve_named(&self, name: &str, discovery: &ServiceDiscovery) -> Option<Route> {
        self.resolve(name, discovery)
    }

    /// Эвристики `auto`: изображение → FAST; огромный контекст / трейсбеки ошибок → HEAVY;
    /// иначе None — решает LLM-классификатор.
    pub fn classify_heuristic(request: &Value) -> Option<Class> {
        let messages = request.get("messages")?.as_array()?;
        let raw = serde_json::to_string(messages).unwrap_or_default();
        // Картинки понимает лёгкая vision-модель.
        if messages.iter().any(|m| {
            m.get("content")
                .and_then(Value::as_array)
                .is_some_and(|parts| parts.iter().any(|p| p.get("image_url").is_some()))
        }) {
            return Some(Class::Fast);
        }
        // Длинные трейсы ошибок и большой контекст — тяжёлая модель.
        // Реестр не учитываем: трейсбеки часто капсятся харнессами/логообёртками.
        let lower = raw.to_lowercase();
        let has_trace = lower.contains("traceback")
            || lower.contains("panic[")
            || lower.contains("stack backtrace");
        if has_trace || raw.len() > 24_000 {
            return Some(Class::Heavy);
        }
        None
    }

    /// Fallback-классификация: запрос к лёгкой модели с `max_tokens: 1`,
    /// ожидаемый ответ `FAST` или `HEAVY`. Ошибка/таймаут → None (выбирает вызывающий).
    pub async fn classify_llm(
        &self,
        http: &reqwest::Client,
        base_url: &str,
        model_id: &str,
        request: &Value,
    ) -> Option<Class> {
        let snippet = request
            .get("messages")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .rev()
                    .find(|m| m.get("role").and_then(Value::as_str) == Some("user"))
            })
            .and_then(|m| m.get("content"))
            .and_then(|c| {
                c.as_str()
                    .map(str::to_owned)
                    .or_else(|| serde_json::to_string(c).ok())
            })
            .unwrap_or_default();
        let snippet: String = snippet.chars().take(600).collect();
        let body = json!({
            "model": model_id,
            "max_tokens": 1,
            "temperature": 0.0,
            "messages": [
                {"role": "system", "content": "Классифицируй запрос пользователя. Ответь ровно одним словом FAST или HEAVY. HEAVY — сложное рассуждение, код, большой контекст. Иначе FAST."},
                {"role": "user", "content": snippet},
            ],
        });
        let res = tokio::time::timeout(
            Duration::from_secs(self.config.classify_timeout_sec),
            http.post(format!("{base_url}/v1/chat/completions"))
                .json(&body)
                .send(),
        )
        .await
        .ok()?
        .ok()?
        .json::<Value>()
        .await
        .ok()?;
        let answer = res
            .get("choices")?
            .get(0)?
            .get("message")?
            .get("content")?
            .as_str()?
            .to_uppercase();
        if answer.contains("HEAVY") {
            Some(Class::Heavy)
        } else if answer.contains("FAST") {
            Some(Class::Fast)
        } else {
            None
        }
    }

    /// Полный разбор `auto`: эвристика, затем LLM-классификатор, иначе FAST-ветка.
    pub async fn resolve_auto(
        &self,
        http: &reqwest::Client,
        request: &Value,
        discovery: &ServiceDiscovery,
    ) -> Option<(Route, Class)> {
        let class = match Self::classify_heuristic(request) {
            Some(c) => c,
            None => {
                // Классификатор живёт на FAST-бэкенде (лёгкая модель).
                let fast = self.resolve_named(&self.config.classifier_model, discovery)?;
                let base = discovery.backend(fast.backend_index)?.config.base_url();
                self.classify_llm(http, &base, &fast.model_id, request)
                    .await
                    .unwrap_or(Class::Fast)
            }
        };
        let target_name = match class {
            Class::Fast => &self.config.fast_model,
            Class::Heavy => &self.config.heavy_model,
        };
        let route = self
            .resolve_named(target_name, discovery)
            .or_else(|| self.resolve_named(&self.config.fast_model, discovery))
            .or_else(|| self.resolve_named(&self.config.heavy_model, discovery))?;
        Some((route, class))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn heuristic_image_fast() {
        let req = json!({"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"x"}},{"type":"text","text":"что на картинке"}]}]});
        assert_eq!(Router::classify_heuristic(&req), Some(Class::Fast));
    }

    #[test]
    fn heuristic_traceback_heavy() {
        let req = json!({"messages":[{"role":"user","content":"Traceback (most recent call last): ..."}]});
        assert_eq!(Router::classify_heuristic(&req), Some(Class::Heavy));
    }

    #[test]
    fn heuristic_uppercase_traceback_heavy() {
        // Харнессы/логообёртки капают заголовок трейсбека.
        let req =
            json!({"messages":[{"role":"user","content":"TRACEBACK (ошибка): panic in f()"}]});
        assert_eq!(Router::classify_heuristic(&req), Some(Class::Heavy));
    }

    #[test]
    fn heuristic_plain_defers_to_llm() {
        let req = json!({"messages":[{"role":"user","content":"переведи фразу на английский"}]});
        assert_eq!(Router::classify_heuristic(&req), None);
    }
}
