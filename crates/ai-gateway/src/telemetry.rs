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

enum TelemetryMsg {
    Metric(MetricRow),
    Trajectory(TrajectoryRow),
}

/// Отправитель в фоновый воркер записи (клон дёшев, не блокирует инференс).
#[derive(Debug, Clone)]
pub struct TelemetryHandle {
    tx: mpsc::UnboundedSender<TelemetryMsg>,
}

impl TelemetryHandle {
    pub fn metric(&self, row: MetricRow) {
        let _res = self.tx.send(TelemetryMsg::Metric(row));
    }

    pub fn trajectory(&self, row: TrajectoryRow) {
        let _res = self.tx.send(TelemetryMsg::Trajectory(row));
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
            };
            if let Err(e) = res {
                tracing::warn!("telemetry: ошибка записи: {e}");
            }
        }
    });
    Ok(TelemetryHandle { tx })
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
