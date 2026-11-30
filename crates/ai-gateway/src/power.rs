// SPDX-FileCopyrightText: 2026 Valeria Fadeeva <valeria.fadeeva.me+melawy@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of ai-gateway; the full license text is in the LICENSE
// file and at <https://www.gnu.org/licenses/agpl-3.0.html>.

//! Idle Power Manager: атомарный счётчик активных запросов по всем бэкендам;
//! простой дольше `idle_timeout_sec` без интерактивных сессий → Suspend
//! (login1 `Suspend(false)`, fallback — `systemctl suspend`).

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

/// Держатель активного запроса (RAII): снимает счётчик при drop.
#[derive(Debug)]
pub struct ActiveGuard {
    pm: Arc<PowerManager>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        if self.pm.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            // Последний запрос ушёл — отсчёт простоя заново.
            *self.pm.idle_since.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
        }
    }
}

#[derive(Debug)]
pub struct PowerManager {
    active: AtomicUsize,
    idle_since: Mutex<Instant>,
    idle_timeout: Duration,
    suspend_enabled: bool,
    /// Кэш D-Bus-подключения к `org.freedesktop.login1` (None — ещё нет/сброс).
    logind: Mutex<Option<zbus::Connection>>,
    /// Системная шина недоступна — дальше только `loginctl`/`systemctl` CLI.
    dbus_failed: std::sync::atomic::AtomicBool,
}

impl PowerManager {
    pub fn new(idle_timeout_sec: u64, suspend_enabled: bool) -> Self {
        Self {
            active: AtomicUsize::new(0),
            idle_since: Mutex::new(Instant::now()),
            idle_timeout: Duration::from_secs(idle_timeout_sec),
            suspend_enabled,
            logind: Mutex::new(None),
            dbus_failed: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Начать активный запрос (вызывать на каждый входящий запрос).
    pub fn begin(self: &Arc<Self>) -> ActiveGuard {
        if self.active.fetch_add(1, Ordering::AcqRel) == 0 {
            // Активный трафик — таймер простоя не должен тикать.
            *self.idle_since.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
            tracing::debug!("power: первый активный запрос — таймер простоя сброшен");
        }
        ActiveGuard {
            pm: Arc::clone(self),
        }
    }

    pub fn active_count(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    /// Есть ли интерактивные сессии: локальные (не Remote) сессии
    /// `Type` ∈ {wayland, x11, tty} — по logind; при сбое шины `loginctl` CLI.
    async fn has_interactive_sessions(&self) -> bool {
        let cached = self.logind.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(conn) = cached {
            match interactive_sessions_dbus(&conn).await {
                Ok(v) => {
                    *self.logind.lock().unwrap_or_else(|e| e.into_inner()) = Some(conn);
                    return v;
                }
                Err(err) => {
                    tracing::debug!("login1 D-Bus: {err} — откат на loginctl");
                }
            }
        }
        if !self.dbus_failed.load(Ordering::Acquire) {
            match zbus::Connection::system().await {
                Ok(conn) => match interactive_sessions_dbus(&conn).await {
                    Ok(v) => {
                        *self.logind.lock().unwrap_or_else(|e| e.into_inner()) = Some(conn);
                        return v;
                    }
                    Err(err) => {
                        tracing::debug!("login1 D-Bus: {err} — откат на loginctl");
                    }
                },
                Err(err) => {
                    tracing::debug!("D-Bus system недоступен: {err} — только loginctl");
                    self.dbus_failed.store(true, Ordering::Release);
                }
            }
        }
        interactive_sessions_cli().await
    }

    /// Уснуть: login1 `Suspend(interactive=false)` (синхронный ответ, отказ при
    /// ингибиторах), fallback — `systemctl suspend`.
    async fn suspend(&self) -> bool {
        let conn = self
            .logind
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(conn) = conn {
            let res = conn
                .call_method(
                    Some("org.freedesktop.login1"),
                    "/org/freedesktop/login1",
                    Some("org.freedesktop.login1.Manager"),
                    "Suspend",
                    &(false,),
                )
                .await;
            match res {
                Ok(_) => return true,
                Err(err) => tracing::debug!("login1 Suspend: {err} — откат на systemctl"),
            }
        }
        tokio::process::Command::new("systemctl")
            .arg("suspend")
            .status()
            .await
            .map(|st| st.success())
            .unwrap_or(false)
    }

    /// Проверить условие сна; при совпадении — `Suspend`.
    pub async fn suspend_if_idle(&self) -> bool {
        if !self.suspend_enabled || self.active_count() > 0 {
            return false;
        }
        let idle = self
            .idle_since
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .elapsed();
        if idle < self.idle_timeout {
            return false;
        }
        if self.has_interactive_sessions().await {
            return false;
        }
        tracing::info!("power: хост простаивает {idle:?}, сессий нет — Suspend");
        let done = self.suspend().await;
        if done {
            // После пробуждения не даём уснуть повторно в тот же тик.
            *self.idle_since.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
        }
        done
    }
}

/// Интерактивная сессия = локальная graphical/tty (удалённые ssh-сессии
/// не удерживают сервер от сна: на пробуждённой машине они не в фокусе).
fn is_interactive(session_type: &str, remote: bool) -> bool {
    matches!(session_type, "wayland" | "x11" | "tty") && !remote
}

async fn session_prop(
    conn: &zbus::Connection,
    path: zbus::ObjectPath<'_>,
    name: &str,
) -> Result<zbus::OwnedVariant, Box<dyn std::error::Error + Send + Sync>> {
    Ok(conn
        .call_method(
            Some("org.freedesktop.login1"),
            path,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &("org.freedesktop.login1.Session", name),
        )
        .await?
        .body()
        .deserialize()?)
}

/// Список сессий logind по D-Bus (`Manager.ListSessions` + свойства).
async fn interactive_sessions_dbus(
    conn: &zbus::Connection,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    // В systemd 258+ поле seat в ListSessions — имя строкой (ранее object path).
    let sessions: Vec<(String, u32, String, String, zbus::OwnedObjectPath)> = conn
        .call_method(
            Some("org.freedesktop.login1"),
            "/org/freedesktop/login1",
            Some("org.freedesktop.login1.Manager"),
            "ListSessions",
            &(),
        )
        .await?
        .body()
        .deserialize()?;
    for (_id, _uid, _user, _seat, session_path) in sessions {
        let session_type: String = session_prop(conn, session_path.as_ref(), "Type")
            .await?
            .try_into()?;
        let remote: bool = session_prop(conn, session_path.as_ref(), "Remote")
            .await?
            .try_into()?;
        if is_interactive(&session_type, remote) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Fallback: `loginctl list-sessions` + `loginctl show-session`.
async fn interactive_sessions_cli() -> bool {
    let Ok(out) = tokio::process::Command::new("loginctl")
        .args(["list-sessions", "--no-legend", "--no-pager"])
        .output()
        .await
    else {
        return false;
    };
    let ids: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().next().map(str::to_owned))
        .collect();
    for id in ids {
        let Ok(out) = tokio::process::Command::new("loginctl")
            .args([
                "show-session",
                &id,
                "-p",
                "Type",
                "-p",
                "Remote",
                "--no-pager",
            ])
            .output()
            .await
        else {
            continue;
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let session_type = text
            .lines()
            .find_map(|line| line.strip_prefix("Type="))
            .unwrap_or("");
        let remote = text.contains("Remote=yes");
        if is_interactive(session_type, remote) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::is_interactive;

    #[test]
    fn interactive_predicate() {
        assert!(is_interactive("wayland", false));
        assert!(is_interactive("x11", false));
        assert!(is_interactive("tty", false));
        // Удалённая (ssh) сессия сна не блокирует.
        assert!(!is_interactive("tty", true));
        // Служебная user-сессия systemd (--user instance) не интерактивна.
        assert!(!is_interactive("unspecified", false));
        assert!(!is_interactive("mirrored", false));
    }
}

#[cfg(test)]
mod live {
    use super::*;

    /// Живая сверка D-Bus и CLI путей к logind на реальном хосте.
    #[tokio::test]
    #[ignore = "нужен живой logind"]
    async fn dbus_sessions_match_cli() {
        let c = zbus::Connection::system().await.unwrap();
        let dbus = interactive_sessions_dbus(&c).await.unwrap();
        let cli = interactive_sessions_cli().await;
        println!("interactive: dbus={dbus} cli={cli}");
        assert_eq!(dbus, cli);
    }
}
