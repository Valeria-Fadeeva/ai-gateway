// SPDX-FileCopyrightText: 2026 Valeria Fadeeva <valeria.fadeeva.me+melawy@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of ai-gateway; the full license text is in the LICENSE
// file and at <https://www.gnu.org/licenses/agpl-3.0.html>.

//! BackendWatchdog (`docs/OPENAI_COMPAT_AND_WATCHDOG.md` §3–§4): детекция
//! token stall / CPU spinlock / зависших слотов / мёртвого `/health` и
//! двухступенчатое восстановление — L1 `erase` слота, L2 `RestartUnit`
//! с cooldown, уведомлением и событием `BackendRestarted` в `gateway_events`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;
use tokio::sync::mpsc;

use crate::config::{BackendConfig, WatchdogConfig};
use crate::telemetry::{EventRow, TelemetryHandle};

/// Событие уведомления для диспетчера в `main` (тот вызывает `AbortNotifier`):
/// `(event, reason, model)` — тот же контракт, что у Stream Guard.
pub type NotifyEvent = (String, String, String);

/// Активность одного бэкенда: счётчик живых запросов и момент последнего
/// SSE-чанка — источник симптома Token Generation Stall (§3.1.1).
#[derive(Debug, Default)]
struct BackendActivity {
    active: u32,
    last_chunk: Option<Instant>,
}

/// Реестр активности по портам бэкендов; обновляется конвейером `/v1/chat/completions`
/// (`request_started` / `chunk` / `request_finished`), читается watchdog-циклом.
#[derive(Debug, Default, Clone)]
pub struct ActivityLedger {
    inner: Arc<Mutex<HashMap<u16, BackendActivity>>>,
}

impl ActivityLedger {
    pub fn request_started(&self, port: u16) {
        let mut map = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let e = map.entry(port).or_default();
        e.active += 1;
        e.last_chunk = Some(Instant::now());
    }

    pub fn chunk(&self, port: u16) {
        let mut map = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        map.entry(port).or_default().last_chunk = Some(Instant::now());
    }

    pub fn request_finished(&self, port: u16) {
        let mut map = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(e) = map.get_mut(&port) {
            e.active = e.active.saturating_sub(1);
        }
    }

    /// (активные запросы, пауза с последнего чанка) — `None`, если запросов нет.
    pub fn stall_gap(&self, port: u16, now: Instant) -> Option<(u32, Duration)> {
        let map = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let e = map.get(&port)?;
        if e.active == 0 {
            return None;
        }
        let gap = e
            .last_chunk
            .map(|t| now.duration_since(t))
            .unwrap_or(Duration::ZERO);
        Some((e.active, gap))
    }

    pub fn active_requests(&self, port: u16) -> u32 {
        let map = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        map.get(&port).map(|e| e.active).unwrap_or(0)
    }
}

/// Строка `GET /slots` llama.cpp (насе пропущены).
#[derive(Debug, Deserialize)]
struct SlotInfo {
    #[serde(default)]
    id: i64,
    #[serde(default)]
    is_processing: bool,
    #[serde(default)]
    n_tokens: Option<u64>,
}

fn parse_slots(body: &str) -> Result<Vec<SlotInfo>, String> {
    serde_json::from_str(body).map_err(|e| format!("/slots: {e}"))
}

/// URL мягкого сброса слота §4.1.1: `POST /slots/{id}?action=erase`.
fn slot_erase_url(backend: &BackendConfig, slot_id: i64) -> String {
    format!("{}/{}?action=erase", backend.slots_url(), slot_id)
}

/// Загрузка CPU как процент одного ядра по дельте `utime + stime` (`/proc/<pid>/stat`, поля 14–15, USER_HZ).
fn cpu_percent_from_delta(prev_ticks: u64, cur_ticks: u64, elapsed: Duration, hz: u64) -> f64 {
    let secs = elapsed.as_secs_f64();
    if secs <= 0.0 || hz == 0 {
        return 0.0;
    }
    let ticks = cur_ticks.saturating_sub(prev_ticks) as f64;
    ticks * 100.0 / (hz as f64) / secs
}

/// Парсинг полей 14–15 `utime`/`stime` из `/proc/<pid>/stat` (comm в скобках — с пробелами,
/// потому отсчёт от закрывающей скобки).
fn proc_cpu_ticks(stat: &str) -> Option<u64> {
    let rest = stat.split(')').next_back()?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // после ')' идут поля 3..: поле 3 = индекс 0, поэтому utime (поле 14) = индекс 11,
    // stime (поле 15) = индекс 12.
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    Some(utime + stime)
}

/// Срабатывать ли на спин при дельте: порог превышен дольше `timeout`.
fn spin_escalate(spin_since: Option<Instant>, now: Instant, timeout: Duration) -> bool {
    spin_since.is_some_and(|t| now.duration_since(t) >= timeout)
}

/// Cooldown-предохранитель §4.1: рестарт разрешён, если предыдущего не было
/// либо с него прошло не меньше `cooldown`.
fn cooldown_ok(last: Option<Instant>, now: Instant, cooldown: Duration) -> bool {
    last.is_none_or(|t| now.duration_since(t) >= cooldown)
}

/// Возраст последнего запуска юнита по `systemctl show -p
/// ExecMainStartTimestamp` (fix_1 §1a); `None` — юнит не задан, команда
/// недоступна или timestamp пуст (юнит не запускался).
async fn unit_start_age(unit: Option<&str>) -> Option<Duration> {
    let unit = unit?;
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::process::Command::new("systemctl")
            .args(["show", unit, "-p", "ExecMainStartTimestamp"])
            .env("LC_ALL", "C")
            .output(),
    )
    .await
    .ok()?;
    let out = res.ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let ts = parse_systemd_ts(&text, "ExecMainStartTimestamp")?;
    (chrono::Utc::now() - ts.with_timezone(&chrono::Utc))
        .to_std()
        .ok()
}

/// Разбор строки `KEY=Wed 2026-12-02 08:22:25 +05` (и варианта с аббревиатурой
/// часового пояса перед смещением, как печатает `systemctl show` c нативной
/// локалью: `... 08:22:25 MSK +03`) в абсолютный момент времени.
fn parse_systemd_ts(out: &str, key: &str) -> Option<chrono::DateTime<chrono::FixedOffset>> {
    let val = out
        .lines()
        .find(|l| l.starts_with(key))?
        .split_once('=')?
        .1
        .trim();
    if val.is_empty() {
        return None;
    }
    let mut it = val.split_whitespace();
    let (Some(_weekday), Some(date), Some(time)) = (it.next(), it.next(), it.next()) else {
        return None;
    };
    // Остаток — необязательная аббревиатура TZ и смещение `+HH`/`+HHMM`/`+HH:MM`.
    let mut offset_secs: Option<i32> = None;
    for tok in it {
        let Some(rest) = tok.strip_prefix('+').or(tok.strip_prefix('-')) else {
            continue;
        };
        let digits: String = rest.chars().filter(char::is_ascii_digit).collect();
        let (h, m): (i32, i32) = match digits.len() {
            2 => (digits.parse().ok()?, 0),
            4 | 6 => (digits[..2].parse().ok()?, digits[2..4].parse().ok()?),
            _ => return None,
        };
        let secs = h * 3600 + m * 60;
        offset_secs = Some(if tok.starts_with('-') { -secs } else { secs });
    }
    let offset = chrono::FixedOffset::east_opt(offset_secs?)?;
    let naive =
        chrono::NaiveDateTime::parse_from_str(&format!("{date} {time}"), "%Y-%m-%d %H:%M:%S")
            .ok()?;
    naive.and_local_timezone(offset).single()
}

/// Порог срабатывания watchdog: 3 последовательных провала `/health` (§3.1.3).
const HEALTH_FAIL_THRESHOLD: u32 = 3;

/// Наблюдатель за зависаниями всех сконфигурированных бэкендов.
pub struct BackendWatchdog {
    cfg: WatchdogConfig,
    backends: Vec<BackendConfig>,
    http: reqwest::Client,
    ledger: Arc<ActivityLedger>,
    telemetry: TelemetryHandle,
    notify_tx: mpsc::UnboundedSender<NotifyEvent>,
}

/// Внутрицикловое состояние одного бэкенда.
#[derive(Default)]
struct WatchState {
    /// Кэш `MainPID` юнита и предыдущая выборка CPU.
    pid: Option<u32>,
    prev_ticks: Option<u64>,
    prev_sample: Option<Instant>,
    spin_since: Option<Instant>,
    health_fails: u32,
    /// (port, slot id) → (n_tokens, момент последнего прогресса).
    slots: HashMap<(u16, i64), (Option<u64>, Instant)>,
}

impl BackendWatchdog {
    pub fn new(
        cfg: WatchdogConfig,
        backends: Vec<BackendConfig>,
        ledger: Arc<ActivityLedger>,
        telemetry: TelemetryHandle,
        notify_tx: mpsc::UnboundedSender<NotifyEvent>,
    ) -> Self {
        Self {
            cfg,
            backends,
            // Без общего таймаута клиента: каждый запрос оборачивается в
            // tokio::time::timeout со своим порогом.
            http: reqwest::Client::new(),
            ledger,
            telemetry,
            notify_tx,
        }
    }

    /// Фоновый цикл: один проход раз в `check_interval_sec` (spawn в `main`).
    pub async fn run(self) {
        let period = Duration::from_secs(self.cfg.check_interval_sec.max(1));
        let mut states: Vec<WatchState> = self
            .backends
            .iter()
            .map(|_| WatchState::default())
            .collect();
        let mut last_restart: HashMap<String, Instant> = HashMap::new();
        let mut dbus = DbusHandle::default();
        loop {
            tokio::time::sleep(period).await;
            for (i, backend) in self.backends.iter().enumerate() {
                self.tick(backend, &mut states[i], &mut last_restart, &mut dbus)
                    .await;
            }
        }
    }

    async fn tick(
        &self,
        backend: &BackendConfig,
        st: &mut WatchState,
        last_restart: &mut HashMap<String, Instant>,
        dbus: &mut DbusHandle,
    ) {
        let now = Instant::now();
        let probe = Duration::from_millis(backend.probe_timeout_ms.max(1000));

        // 1. /health → счётчик последовательных провалов (§3.1.3).
        let health_ok = tokio::time::timeout(probe, self.http.get(backend.health_url()).send())
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_some_and(|r| r.status().is_success());
        if health_ok {
            st.health_fails = 0;
        } else {
            st.health_fails += 1;
        }

        // 2. /slots → прогресс слотов и L1 erase (§3.1.2, §4.1.1).
        let slots =
            match tokio::time::timeout(probe, self.http.get(backend.slots_url()).send()).await {
                Ok(Ok(r)) if r.status().is_success() => {
                    r.text().await.ok().and_then(|b| parse_slots(&b).ok())
                }
                _ => None,
            };
        let slots_ok = slots.is_some();
        // fix_1 §1b: любой слот с `is_processing: true` = бэкенд занят
        // прямой генерацией (запросы могут идти мимо шлюза) — спинлок мнимый.
        let slots_busy = slots
            .as_ref()
            .is_some_and(|s| s.iter().any(|x| x.is_processing));
        if let Some(slots) = slots {
            for slot in slots.iter().filter(|s| s.is_processing) {
                let key = (backend.port, slot.id);
                let stalled = match st.slots.get_mut(&key) {
                    Some((prev_tokens, since)) => {
                        if *prev_tokens != slot.n_tokens {
                            *prev_tokens = slot.n_tokens;
                            *since = now;
                            false
                        } else {
                            now.duration_since(*since)
                                >= Duration::from_secs(self.cfg.slot_stall_timeout_sec)
                        }
                    }
                    None => {
                        st.slots.insert(key, (slot.n_tokens, now));
                        false
                    }
                };
                if stalled {
                    self.erase_slot(backend, slot.id).await;
                }
            }
            // Ушедшие слоты убираем из реестра прогресса.
            st.slots
                .retain(|(port, id), _| *port != backend.port || slots.iter().any(|s| s.id == *id));
        } else {
            st.slots.retain(|(port, _), _| *port != backend.port);
        }

        // 3. Token stall: активный запрос молчит дольше token_stall_timeout_sec (§3.1.1).
        let token_stall = self
            .ledger
            .stall_gap(backend.port, now)
            .is_some_and(|(_, gap)| gap >= Duration::from_secs(self.cfg.token_stall_timeout_sec));

        // 4. CPU spinlock по MainPID + /proc/<pid>/stat (§3.1.2).
        if let Some(unit) = backend.systemd_unit.as_deref() {
            self.sample_cpu(backend, unit, st, now, dbus).await;
        } else {
            st.spin_since = None;
        }
        let spin_ready = spin_escalate(
            st.spin_since,
            now,
            Duration::from_secs(self.cfg.cpu_spin_timeout_sec),
        );

        // 5. Эскалация L2 (§4.1.2): спин при нулевой нагрузке, мёртвый /health,
        //    либо token stall при недоступном /slots. Спинлок дополнительно
        //    гасится grace-периодом после старта юнита и занятыми слотами
        //    (fix_1 §1a/§1b) — загрузка 100+ ГБ GGUF даёт 100 % CPU без
        //    запросов через шлюз, это не зависание.
        let active = self.ledger.active_requests(backend.port);
        let spin_trip = spin_ready && active == 0;
        let spin_skip = if spin_trip {
            self.spin_skip_reason(backend.systemd_unit.as_deref(), slots_busy)
                .await
        } else {
            None
        };
        let reason = if spin_trip && spin_skip.is_none() {
            Some("cpu spinlock при отсутствии активных запросов")
        } else if spin_trip {
            tracing::info!(
                "watchdog: cpu spinlock на :{} пропущен — {}",
                backend.port,
                spin_skip.as_deref().unwrap_or("")
            );
            st.spin_since = None;
            None
        } else if st.health_fails >= HEALTH_FAIL_THRESHOLD {
            Some("несколько последовательных провалов /health")
        } else if token_stall && !slots_ok {
            Some("token stall при недоступном /slots")
        } else {
            None
        };
        if let Some(reason) = reason {
            st.health_fails = 0;
            st.spin_since = None;
            self.restart_unit(backend, reason, last_restart, dbus).await;
        } else if token_stall && slots_ok {
            // Слоты уже чистит L1; событие пишем раз за эпизод — при переходе
            // из «не залип» в «залип» состояние слотов видно по st.slots.
            tracing::debug!(
                "watchdog: token stall на :{} — L1 erase слотов уже отправлен",
                backend.port
            );
        }
    }

    /// L1: `POST /slots/{id}?action=erase` — мягкая очистка слота без выгрузки модели.
    async fn erase_slot(&self, backend: &BackendConfig, slot_id: i64) {
        let url = slot_erase_url(backend, slot_id);
        let res = tokio::time::timeout(Duration::from_secs(2), self.http.post(&url).send()).await;
        match res {
            Ok(Ok(r)) if r.status().is_success() => {
                tracing::warn!("watchdog: L1 erase слота #{slot_id} на :{}", backend.port);
                self.telemetry.event(EventRow {
                    timestamp: chrono::Utc::now()
                        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                    kind: "SlotErase".into(),
                    port: Some(backend.port),
                    unit: backend.systemd_unit.clone(),
                    detail: Some(format!("slot #{slot_id} stalled")),
                });
                let _res = self.notify_tx.send((
                    "BackendSlotErase".into(),
                    format!("слот #{slot_id} залип, отправлен erase"),
                    backend.name.clone(),
                ));
            }
            Ok(Ok(r)) => tracing::debug!("watchdog: erase {url} → HTTP {}", r.status()),
            Ok(Err(e)) => tracing::debug!("watchdog: erase {url}: {e}"),
            Err(_) => tracing::debug!("watchdog: erase {url} — таймаут"),
        }
    }

    /// fix_1 §1a/§1b: причины пропустить L2-перезапуск по cpu spinlock —
    /// юнит запущен недавно (загрузка большого GGUF грузит CPU на минуты)
    /// либо слоты заняты прямой генерацией (запросы идут мимо шлюза).
    async fn spin_skip_reason(&self, unit: Option<&str>, slots_busy: bool) -> Option<String> {
        if let Some(age) = unit_start_age(unit).await
            && age < Duration::from_secs(self.cfg.startup_grace_sec)
        {
            return Some(format!(
                "юнит запущен {} с назад — прогрев модели (startup_grace_sec={})",
                age.as_secs(),
                self.cfg.startup_grace_sec
            ));
        }
        slots_busy.then(|| "слоты заняты прямой генерацией (/slots is_processing=true)".to_string())
    }

    /// L2: D-Bus `Manager.RestartUnit(unit, "replace")` c cooldown,
    /// уведомлением и событием `BackendRestarted`; fallback — `systemctl restart`.
    async fn restart_unit(
        &self,
        backend: &BackendConfig,
        reason: &str,
        last_restart: &mut HashMap<String, Instant>,
        dbus: &mut DbusHandle,
    ) {
        let Some(unit) = backend.systemd_unit.as_deref() else {
            tracing::warn!(
                "watchdog: :{} завис ({reason}), но systemd_unit не задан — перезапуск невозможен",
                backend.port
            );
            return;
        };
        let cooldown = Duration::from_secs(self.cfg.restart_cooldown_sec);
        let now = Instant::now();
        if !cooldown_ok(last_restart.get(unit).copied(), now, cooldown) {
            tracing::debug!("watchdog: {unit} в cooldown — перезапуск отложен");
            return;
        }
        // Порядок по спеке §4.1: уведомление → событие → RestartUnit.
        tracing::error!("watchdog: L2 перезапуск {unit} — {reason}");
        let _res = self.notify_tx.send((
            "BackendRestarted".into(),
            reason.to_string(),
            backend.name.clone(),
        ));
        self.telemetry.event(EventRow {
            timestamp: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            kind: "BackendRestarted".into(),
            port: Some(backend.port),
            unit: Some(unit.to_string()),
            detail: Some(reason.to_string()),
        });
        last_restart.insert(unit.to_string(), now);

        match dbus.restart_unit(unit).await {
            Ok(()) => tracing::info!("watchdog: RestartUnit({unit}) выполнен"),
            Err(e) => {
                tracing::warn!("watchdog: D-Bus RestartUnit({unit}): {e} — откат на systemctl");
                let res = tokio::process::Command::new("systemctl")
                    .args(["restart", unit])
                    .status()
                    .await;
                match res {
                    Ok(st) if st.success() => {
                        tracing::info!("watchdog: systemctl restart {unit} выполнен")
                    }
                    Ok(st) => tracing::error!("watchdog: systemctl restart {unit} → {st}"),
                    Err(e) => tracing::error!("watchdog: systemctl restart {unit}: {e}"),
                }
            }
        }
    }

    /// Выборка `utime+stime` MainPID юнита; при превышении порога дольше
    /// `cpu_spin_timeout_sec` фиксирует `spin_since` для эскалации.
    async fn sample_cpu(
        &self,
        backend: &BackendConfig,
        unit: &str,
        st: &mut WatchState,
        now: Instant,
        dbus: &mut DbusHandle,
    ) {
        let hz: u64 = 100; // USER_HZ в /proc/stat у Linux фиксирован
        let pid = match st.pid {
            Some(p) => p,
            None => match dbus.main_pid(unit).await {
                Ok(p) if p > 0 => p,
                Ok(_) | Err(_) => {
                    st.spin_since = None;
                    return;
                }
            },
        };
        let path = format!("/proc/{pid}/stat");
        let Ok(stat) = tokio::fs::read_to_string(&path).await else {
            // Процесс умер (например, перезапускается) — сбрасываем кэш.
            st.pid = None;
            st.prev_ticks = None;
            st.spin_since = None;
            return;
        };
        let Some(ticks) = proc_cpu_ticks(&stat) else {
            st.spin_since = None;
            return;
        };
        let percent = match (st.prev_ticks, st.prev_sample) {
            (Some(prev), Some(ts)) => cpu_percent_from_delta(prev, ticks, now - ts, hz),
            _ => 0.0,
        };
        st.pid = Some(pid);
        st.prev_ticks = Some(ticks);
        st.prev_sample = Some(now);
        if percent >= self.cfg.cpu_spin_threshold_percent {
            st.spin_since = Some(st.spin_since.unwrap_or(now));
            tracing::debug!(
                "watchdog: pid {pid} (:{}): {percent:.0}% CPU ≥ порога",
                backend.port
            );
        } else {
            st.spin_since = None;
        }
    }
}

/// Лёгкий кэш D-Bus-подключения к systemd + методы watchdog (паттерн discovery).
#[derive(Default)]
struct DbusHandle {
    conn: Option<zbus::Connection>,
    failed: bool,
}

impl DbusHandle {
    async fn conn(&mut self) -> Option<&zbus::Connection> {
        if self.conn.is_none() && !self.failed {
            match zbus::Connection::system().await {
                Ok(c) => self.conn = Some(c),
                Err(e) => {
                    tracing::debug!("watchdog: D-Bus system недоступен: {e}");
                    self.failed = true;
                }
            }
        }
        self.conn.as_ref()
    }

    /// `MainPID` сервиса: `Manager.GetUnit` → `Service.MainPID`.
    async fn main_pid(
        &mut self,
        unit: &str,
    ) -> Result<u32, Box<dyn std::error::Error + Send + Sync>> {
        let Some(conn) = self.conn().await else {
            return Err("нет D-Bus".into());
        };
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
                &("org.freedesktop.systemd1.Service", "MainPID"),
            )
            .await?
            .body()
            .deserialize()?;
        let pid: u32 = value.try_into()?;
        Ok(pid)
    }

    /// `Manager.RestartUnit(unit, "replace")`.
    async fn restart_unit(
        &mut self,
        unit: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let Some(conn) = self.conn().await else {
            return Err("нет D-Bus".into());
        };
        conn.call_method(
            Some("org.freedesktop.systemd1"),
            "/org/freedesktop/systemd1",
            Some("org.freedesktop.systemd1.Manager"),
            "RestartUnit",
            &(unit, "replace"),
        )
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_parse_and_stall_predicates() {
        let slots = parse_slots(
            r#"[{"id":0,"is_processing":true,"n_tokens":512},{"id":1,"is_processing":false}]"#,
        )
        .unwrap();
        assert_eq!(slots.len(), 2);
        assert!(slots[0].is_processing);
        assert_eq!(slots[0].n_tokens, Some(512));
        assert!(parse_slots("не json").is_err());

        let t0 = Instant::now();
        assert!(!spin_escalate(None, t0, Duration::from_secs(30)));
        assert!(!spin_escalate(Some(t0), t0, Duration::from_secs(30)));
        assert!(spin_escalate(
            Some(t0 - Duration::from_secs(31)),
            t0,
            Duration::from_secs(30)
        ));
        assert!(cooldown_ok(None, t0, Duration::from_secs(120)));
        assert!(!cooldown_ok(
            Some(t0 - Duration::from_secs(119)),
            t0,
            Duration::from_secs(120)
        ));
        assert!(cooldown_ok(
            Some(t0 - Duration::from_secs(121)),
            t0,
            Duration::from_secs(120)
        ));
    }

    #[test]
    fn slot_erase_url_shape() {
        let backend: BackendConfig =
            toml::from_str("name = \"x\"\nhost = \"127.0.0.1\"\nport = 11441\n").unwrap();
        assert_eq!(
            slot_erase_url(&backend, 3),
            "http://127.0.0.1:11441/slots/3?action=erase"
        );
    }

    #[test]
    fn cpu_delta_and_proc_stat_parse() {
        // 100 тиков за секунду при hz=100 = 100% ядра.
        assert!((cpu_percent_from_delta(0, 100, Duration::from_secs(1), 100) - 100.0).abs() < 1e-9);
        assert!((cpu_percent_from_delta(0, 50, Duration::from_secs(1), 100) - 50.0).abs() < 1e-9);
        assert_eq!(
            cpu_percent_from_delta(10, 5, Duration::from_secs(1), 100),
            0.0
        );
        assert_eq!(cpu_percent_from_delta(0, 0, Duration::ZERO, 100), 0.0);

        // Формат поля 2 — comm в скобках; считаем от ')'.
        let stat = "1234 (llama-server) S 1 1234 1234 0 -1 0 100 0 0 0 4211 989 0 0 20 0 32 0 99999 123456";
        assert_eq!(proc_cpu_ticks(stat), Some(4211 + 989));
        // comm со скобками и пробелами внутри не ломает парсинг.
        let tricky = "1 (my (weird) server) R 0 1 1 0 -1 0 0 0 0 0 7 3 0 0";
        assert_eq!(proc_cpu_ticks(tricky), Some(10));
        assert_eq!(proc_cpu_ticks("мусор"), None);
    }

    #[test]
    fn ledger_tracks_active_and_gap() {
        let l = ActivityLedger::default();
        assert_eq!(l.active_requests(11441), 0);
        assert!(l.stall_gap(11441, Instant::now()).is_none());
        l.request_started(11441);
        l.request_started(11441);
        let (active, gap) = l.stall_gap(11441, Instant::now()).unwrap();
        assert_eq!(active, 2);
        assert!(gap < Duration::from_secs(1));
        l.request_finished(11441);
        assert_eq!(l.active_requests(11441), 1);
        l.request_finished(11441);
        l.request_finished(11441); // saturating — не уходит в минус
        assert_eq!(l.active_requests(11441), 0);
        assert!(l.stall_gap(11441, Instant::now()).is_none());
    }

    #[test]
    fn parses_systemd_start_timestamp() {
        let ts = parse_systemd_ts(
            "ExecMainStartTimestamp=Wed 2026-12-02 08:22:25 +05\n",
            "ExecMainStartTimestamp",
        )
        .expect("формат systemctl должен разбираться");
        assert_eq!(ts.to_rfc3339(), "2026-12-02T08:22:25+05:00");
        // Вариант с аббревиатурой TZ и смещением +HHMM.
        let ts = parse_systemd_ts(
            "ExecMainStartTimestamp=Fri 2026-12-04 12:00:00 MSK +0300\n",
            "ExecMainStartTimestamp",
        )
        .expect("формат с аббревиатурой TZ должен разбираться");
        assert_eq!(ts.to_rfc3339(), "2026-12-04T12:00:00+03:00");
        // Пустое значение (юнит не запускался) и отсутствие ключа — None.
        assert!(parse_systemd_ts("ExecMainStartTimestamp=\n", "ExecMainStartTimestamp").is_none());
        assert!(parse_systemd_ts("MainPID=1\n", "ExecMainStartTimestamp").is_none());
    }
}
