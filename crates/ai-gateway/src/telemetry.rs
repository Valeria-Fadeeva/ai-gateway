// SPDX-FileCopyrightText: 2026 Valeria Fadeeva <valeria.fadeeva.me+melawy@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of ai-gateway; the full license text is in the LICENSE
// file and at <https://gnu.org>.

//! Асинхронная телеметрия: SQLite (WAL) + фоновый воркер записи через `mpsc`,
//! безопасная миграция `trust_tier` и экспорт чистых диалогов в JSONL для датасетов QLoRA/DPO.

use std::path::Path;

use sqlx::{
    Row,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions},
};
use tokio::sync::mpsc;

/// Статус обработки запроса (колонка `status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricStatus {
    Ok,
    StreamGuardAborted,
    BackendError,
    FirewallBlocked,
}

impl MetricStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::StreamGuardAborted => "stream_guard_aborted",
            Self::BackendError => "backend_error",
            Self::FirewallBlocked => "firewall_blocked",
        }
    }
}

/// Строка `inference_metrics`.
#[derive(Debug, Clone)]
pub struct MetricRow {
    pub timestamp: String,
    pub client_ip: String,
    pub client_type: String,
    pub client_name: Option<String>,
    pub trust_tier: String,
    pub requested_model: String,
    pub resolved_model: Option<String>,
    pub backend_port: Option<u16>,
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub ttft_ms: Option<u64>,
    pub prefill_tps: Option<f64>,
    pub decode_tps: Option<f64>,
    pub status: MetricStatus,
}

/// Строка `dialog_trajectories`.
#[derive(Debug, Clone)]
pub struct TrajectoryRow {
    pub session_id: String,
    pub timestamp: String,
    pub trust_tier: String,
    pub model: String,
    /// Полный массив messages в формате OpenAI (JSON-строка).
    pub messages_json: String,
    pub tool_calls_json: Option<String>,
    pub response_text: String,
    /// false при срабатывании Stream Guard или Firewall.
    pub is_clean: bool,
    /// Для фильтрации лучших траекторий при экспорте.
    pub user_feedback: Option<i64>,
}

/// Событие инфраструктуры шлюза (`gateway_events`): срабатывания watchdog,
/// перезапуски бэкендов и т. п. — для `/v1/usage` и постмортем-анализа.
#[derive(Debug, Clone)]
pub struct EventRow {
    pub timestamp: String,
    /// `BackendRestarted`, `SlotErase`, `TokenStall`, `HealthFail`, ...
    pub kind: String,
    pub port: Option<u16>,
    pub unit: Option<String>,
    pub detail: Option<String>,
}

/// Агрегаты `inference_metrics` за последние 24 часа (`/v1/usage.totals_24h`).
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Totals24h {
    pub requests: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub avg_decode_tps: Option<f64>,
}

enum TelemetryMsg {
    Metric(MetricRow),
    Trajectory(TrajectoryRow),
    Event(EventRow),
}

/// Отправитель в фоновый воркер записи (клон дёшев, не блокирует инференс)
/// + пул для лёгких read-запросов (`/v1/usage`).
#[derive(Debug, Clone)]
pub struct TelemetryHandle {
    tx: mpsc::UnboundedSender<TelemetryMsg>,
    pool: SqlitePool,
}

impl TelemetryHandle {
    pub fn metric(&self, row: MetricRow) {
        let _res = self.tx.send(TelemetryMsg::Metric(row));
    }

    pub fn trajectory(&self, row: TrajectoryRow) {
        let _res = self.tx.send(TelemetryMsg::Trajectory(row));
    }

    /// Асинхронная запись события инфраструктуры (через тот же воркер).
    pub fn event(&self, row: EventRow) {
        let _res = self.tx.send(TelemetryMsg::Event(row));
    }

    /// Суммарные токены/запросы/скорость за последние 24 часа.
    pub async fn totals_24h(&self) -> Result<Totals24h, String> {
        let cutoff = (chrono::Utc::now() - chrono::Duration::hours(24))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let row: Option<(i64, i64, i64, Option<f64>)> = sqlx::query_as(
            "SELECT COUNT(*), \
             COALESCE(SUM(prompt_tokens), 0), \
             COALESCE(SUM(completion_tokens), 0), \
             AVG(decode_tps) \
             FROM inference_metrics WHERE timestamp >= ?1",
        )
        .bind(&cutoff)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("totals_24h: {e}"))?;
        let totals = match row {
            Some((requests, prompt_tokens, completion_tokens, avg_decode_tps)) => Totals24h {
                requests: requests.max(0) as u64,
                prompt_tokens: prompt_tokens.max(0) as u64,
                completion_tokens: completion_tokens.max(0) as u64,
                avg_decode_tps,
            },
            None => Totals24h::default(),
        };
        Ok(totals)
    }
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS inference_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    client_ip TEXT NOT NULL,
    client_type TEXT NOT NULL,
    client_name TEXT,
    trust_tier TEXT NOT NULL DEFAULT 'trusted_dev',
    requested_model TEXT NOT NULL,
    resolved_model TEXT,
    backend_port INTEGER,
    prompt_tokens INTEGER,
    completion_tokens INTEGER,
    ttft_ms INTEGER,
    prefill_tps REAL,
    decode_tps REAL,
    status TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_metrics_ts ON inference_metrics (timestamp);
CREATE TABLE IF NOT EXISTS dialog_trajectories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    trust_tier TEXT NOT NULL DEFAULT 'trusted_dev',
    model TEXT NOT NULL,
    messages_json TEXT NOT NULL,
    tool_calls_json TEXT,
    response_text TEXT NOT NULL,
    is_clean INTEGER NOT NULL,
    user_feedback INTEGER
);
CREATE INDEX IF NOT EXISTS idx_traj_session ON dialog_trajectories (session_id);
CREATE INDEX IF NOT EXISTS idx_traj_trust ON dialog_trajectories (trust_tier, is_clean);
CREATE TABLE IF NOT EXISTS gateway_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    kind TEXT NOT NULL,
    port INTEGER,
    unit TEXT,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON gateway_events (timestamp);
";

async fn ensure_column(
    pool: &SqlitePool,
    pragma_sql: &'static str,
    column: &str,
    alter_sql: &'static str,
) -> Result<(), String> {
    let rows = sqlx::query(pragma_sql)
        .fetch_all(pool)
        .await
        .map_err(|e| format!("pragma {pragma_sql}: {e}"))?;
    let exists = rows
        .iter()
        .any(|r| r.try_get::<String, _>("name").is_ok_and(|n| n == column));
    if !exists {
        sqlx::raw_sql(alter_sql)
            .execute(pool)
            .await
            .map_err(|e| format!("миграция {column}: {e}"))?;
    }
    Ok(())
}

/// Открыть базу (WAL), поднять схему, применить миграции, запустить фоновый воркер записи.
pub async fn spawn(db_path: &Path) -> Result<TelemetryHandle, String> {
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("не создать каталог '{}': {e}", parent.display()))?;
    }
    let options = SqliteConnectOptions::new()
        .filename(db_path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal);
    let pool: SqlitePool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .map_err(|e| format!("sqlite '{}': {e}", db_path.display()))?;
    sqlx::raw_sql(SCHEMA)
        .execute(&pool)
        .await
        .map_err(|e| format!("схема telemetry: {e}"))?;

    ensure_column(
        &pool,
        "PRAGMA table_info(inference_metrics);",
        "trust_tier",
        "ALTER TABLE inference_metrics ADD COLUMN trust_tier TEXT NOT NULL DEFAULT 'trusted_dev';",
    )
    .await?;
    ensure_column(
        &pool,
        "PRAGMA table_info(dialog_trajectories);",
        "trust_tier",
        "ALTER TABLE dialog_trajectories ADD COLUMN trust_tier TEXT NOT NULL DEFAULT 'trusted_dev';",
    )
    .await?;

    let (tx, mut rx) = mpsc::unbounded_channel::<TelemetryMsg>();
    let read_pool = pool.clone();
    tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let res = match msg {
                TelemetryMsg::Metric(m) => {
                    sqlx::query(
                        "INSERT INTO inference_metrics (timestamp, client_ip, client_type, \
                         client_name, trust_tier, requested_model, resolved_model, backend_port, \
                         prompt_tokens, completion_tokens, ttft_ms, prefill_tps, decode_tps, status) \
                         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                    )
                    .bind(&m.timestamp)
                    .bind(&m.client_ip)
                    .bind(&m.client_type)
                    .bind(&m.client_name)
                    .bind(&m.trust_tier)
                    .bind(&m.requested_model)
                    .bind(&m.resolved_model)
                    .bind(m.backend_port.map(i64::from))
                    .bind(m.prompt_tokens.map(|v| v as i64))
                    .bind(m.completion_tokens.map(|v| v as i64))
                    .bind(m.ttft_ms.map(|v| v as i64))
                    .bind(m.prefill_tps)
                    .bind(m.decode_tps)
                    .bind(m.status.as_str())
                    .execute(&pool)
                    .await
                }
                TelemetryMsg::Trajectory(t) => {
                    sqlx::query(
                        "INSERT INTO dialog_trajectories (session_id, timestamp, trust_tier, model, \
                         messages_json, tool_calls_json, response_text, is_clean, user_feedback) \
                         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                    )
                    .bind(&t.session_id)
                    .bind(&t.timestamp)
                    .bind(&t.trust_tier)
                    .bind(&t.model)
                    .bind(&t.messages_json)
                    .bind(&t.tool_calls_json)
                    .bind(&t.response_text)
                    .bind(i64::from(t.is_clean))
                    .bind(t.user_feedback)
                    .execute(&pool)
                    .await
                }
                TelemetryMsg::Event(ev) => {
                    sqlx::query(
                        "INSERT INTO gateway_events (timestamp, kind, port, unit, detail) \
                         VALUES (?1,?2,?3,?4,?5)",
                    )
                    .bind(&ev.timestamp)
                    .bind(&ev.kind)
                    .bind(ev.port.map(i64::from))
                    .bind(&ev.unit)
                    .bind(&ev.detail)
                    .execute(&pool)
                    .await
                }
            };
            if let Err(e) = res {
                tracing::warn!("telemetry: ошибка записи: {e}");
            }
        }
    });
    Ok(TelemetryHandle {
        tx,
        pool: read_pool,
    })
}

type ExportRow = (
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    Option<i64>,
);

/// Экспорт траекторий в JSONL: только чистые, с фильтром по `trust_tier`.
pub async fn export_jsonl(
    db_path: &Path,
    out: &Path,
    trust_tier_filter: Option<&str>,
) -> Result<u64, String> {
    let options = SqliteConnectOptions::new()
        .filename(db_path)
        .read_only(true)
        .journal_mode(SqliteJournalMode::Wal);
    let pool: SqlitePool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .map_err(|e| format!("sqlite '{}' для экспорта: {e}", db_path.display()))?;

    let rows: Vec<ExportRow> = if let Some(tier) = trust_tier_filter {
        sqlx::query_as(
            "SELECT session_id, timestamp, trust_tier, model, messages_json, tool_calls_json, response_text, user_feedback \
             FROM dialog_trajectories WHERE is_clean = 1 AND trust_tier = ?1 \
             AND (user_feedback IS NULL OR user_feedback >= 1) ORDER BY id",
        )
        .bind(tier)
        .fetch_all(&pool)
        .await
        .map_err(|e| format!("запрос экспорта: {e}"))?
    } else {
        sqlx::query_as(
            "SELECT session_id, timestamp, trust_tier, model, messages_json, tool_calls_json, response_text, user_feedback \
             FROM dialog_trajectories WHERE is_clean = 1 \
             AND (user_feedback IS NULL OR user_feedback >= 1) ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .map_err(|e| format!("запрос экспорта: {e}"))?
    };
    drop(pool);

    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("не создать каталог '{}': {e}", parent.display()))?;
    }
    let mut file = std::io::BufWriter::new(
        std::fs::File::create(out).map_err(|e| format!("создать '{}': {e}", out.display()))?,
    );
    use std::io::Write as _;
    let mut count = 0u64;
    for (
        session_id,
        timestamp,
        trust_tier,
        model,
        messages_json,
        tool_calls_json,
        response_text,
        feedback,
    ) in rows
    {
        let messages: serde_json::Value = serde_json::from_str(&messages_json)
            .unwrap_or_else(|_| serde_json::Value::String(messages_json.clone()));
        let tool_calls: Option<serde_json::Value> =
            tool_calls_json.and_then(|s| serde_json::from_str(&s).ok());
        let line = serde_json::json!({
            "session_id": session_id,
            "timestamp": timestamp,
            "trust_tier": trust_tier,
            "model": model,
            "messages": messages,
            "tool_calls": tool_calls,
            "response": response_text,
            "user_feedback": feedback,
        });
        serde_json::to_writer(&mut file, &line).map_err(|e| format!("сериализация JSONL: {e}"))?;
        file.write_all(b"\n")
            .map_err(|e| format!("запись JSONL: {e}"))?;
        count += 1;
    }
    file.flush().map_err(|e| format!("flush JSONL: {e}"))?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn totals_24h_and_events_roundtrip() {
        let path =
            std::env::temp_dir().join(format!("aigw-telemetry-test-{}.db", uuid::Uuid::new_v4()));
        let handle = spawn(&path).await.unwrap();
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        handle.metric(MetricRow {
            timestamp: now.clone(),
            client_ip: "127.0.0.1".into(),
            client_type: "host_pid".into(),
            client_name: None,
            trust_tier: "trusted_dev".into(),
            requested_model: "auto".into(),
            resolved_model: Some("m".into()),
            backend_port: Some(11441),
            prompt_tokens: Some(100),
            completion_tokens: Some(50),
            ttft_ms: Some(10),
            prefill_tps: Some(1000.0),
            decode_tps: Some(40.0),
            status: MetricStatus::Ok,
        });
        handle.event(EventRow {
            timestamp: now,
            kind: "BackendRestarted".into(),
            port: Some(11441),
            unit: Some("llama-server.service".into()),
            detail: None,
        });
        // Воркер записи асинхронный: ждём, пока строка появится в БД.
        let mut totals = Totals24h::default();
        for _ in 0..100 {
            totals = handle.totals_24h().await.unwrap();
            if totals.requests > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(totals.requests, 1);
        assert_eq!(totals.prompt_tokens, 100);
        assert_eq!(totals.completion_tokens, 50);
        assert!(totals.avg_decode_tps.is_some());
        drop(handle);
        let wal = format!("{}-wal", path.display());
        let shm = format!("{}-shm", path.display());
        // Закрытие пула асинхронное (пул у воркера в клоне): ждём, пока SQLite
        // сам чекпоинтит и снесёт WAL-сателлиты, иначе в /tmp остаются сироты.
        for _ in 0..100 {
            if !std::path::Path::new(&wal).exists() && !std::path::Path::new(&shm).exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let _res = std::fs::remove_file(&path);
        let _res = std::fs::remove_file(&wal);
        let _res = std::fs::remove_file(&shm);
    }
}
