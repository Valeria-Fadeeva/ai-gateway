//! `ai-gateway` — OpenAI-compatible единая точка входа (порт 11440) для локального
//! кластера `llama-server`: discovery, fuzzy matcher, smart router, аудит,
//! stream guard, телеметрия, idle power.

pub mod audit;
pub mod config;
pub mod discovery;
pub mod matcher;
pub mod power;
pub mod router;
pub mod sse;
pub mod stream_guard;
pub mod telemetry;
