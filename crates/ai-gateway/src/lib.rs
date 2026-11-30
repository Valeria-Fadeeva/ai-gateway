// SPDX-FileCopyrightText: 2026 Valeria Fadeeva <valeria.fadeeva.me+melawy@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of ai-gateway; the full license text is in the LICENSE
// file and at <https://www.gnu.org/licenses/agpl-3.0.html>.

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
