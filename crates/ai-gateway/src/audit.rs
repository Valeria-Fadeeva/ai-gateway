// SPDX-FileCopyrightText: 2026 Valeria Fadeeva <valeria.fadeeva.me+melawy@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of ai-gateway; the full license text is in the LICENSE
// file and at <https://gnu.org>.

//! Клиентский и процессный аудит: IP, User-Agent, модель, длительность;
//! локальные PID/cmdline через `/proc`, docker-контейнеры через `/var/run/docker.sock`,
//! автоматическое назначение контура доверия (`TrustTier`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::IpAddr;

use crate::config::TrustTier;

/// Имена бинарников публичного чат-контура (всегда получают `UntrustedPersona`).
const UNTRUSTED_PROCESS_NAMES: &[&str] = &["persona-web", "persona-tg-bot"];

/// Тип клиента (колонка `client_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientType {
    /// Loopback: клиент — процесс на сервере (идентификация по /proc).
    HostPid,
    /// Подсеть docker0/br-*: контейнер (идентификация по docker.sock).
    DockerContainer,
    /// Остальное — локальная сеть/VPN.
    LanVpn,
}

impl ClientType {
    /// Значение колонки `client_type`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HostPid => "host_pid",
            Self::DockerContainer => "docker_container",
            Self::LanVpn => "lan_vpn",
        }
    }
}

/// Итог идентификации клиента для метрик и политик файрвола.
#[derive(Debug, Clone)]
pub struct ClientIdentity {
    pub client_type: ClientType,
    /// cmdline процесса / имя и образ контейнера / hostname узла.
    pub name: Option<String>,
    /// Контур доверия запроса.
    pub trust_tier: TrustTier,
}

/// Определить контур доверия на основе процесса, типа клиента и заголовка `X-Trust-Tier`.
pub fn resolve_trust_tier(
    header_val: Option<&str>,
    client_type: ClientType,
    proc_basename: Option<&str>,
    default_tier: TrustTier,
) -> TrustTier {
    if let Some(proc) = proc_basename {
        let lower = proc.to_ascii_lowercase();
        if UNTRUSTED_PROCESS_NAMES.iter().any(|&p| lower == p) {
            return TrustTier::UntrustedPersona;
        }
    }

    if let Some(hdr) = header_val
        && let Some(tier) = TrustTier::from_header(hdr)
    {
        return tier;
    }

    match client_type {
        ClientType::HostPid => TrustTier::TrustedDev,
        ClientType::DockerContainer => TrustTier::InternalService,
        ClientType::LanVpn => default_tier,
    }
}

/// Предварительная классификация по подсети.
pub fn classify_peer(ip: IpAddr) -> ClientType {
    if ip.is_loopback() {
        return ClientType::HostPid;
    }
    if let IpAddr::V4(v4) = ip {
        let o = v4.octets();
        // docker0/br-*: 172.16.0.0/12 (172.17–172.31 типовые мосты Docker).
        if o[0] == 172 && (16..=31).contains(&o[1]) {
            return ClientType::DockerContainer;
        }
    }
    ClientType::LanVpn
}

/// Имя процесса из NUL-разделённого `/proc/[pid]/cmdline` (basename argv[0]).
fn proc_name(cmdline: &[u8]) -> Option<String> {
    let argv0 = cmdline.split(|b| *b == 0).find(|a| !a.is_empty())?;
    let s = String::from_utf8_lossy(argv0);
    let base = s.rsplit('/').next().filter(|p| !p.is_empty())?;
    Some(base.to_string())
}

/// Разбор `hex_ip:hex_port` из полей `/proc/net/tcp{,6}`.
fn parse_hex_addr(s: &str) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = s.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let octets_hex: Vec<u8> = (0..ip_hex.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(&ip_hex[i..i + 2], 16).ok())
        .collect();
    if !matches!(octets_hex.len(), 4 | 16) {
        return None;
    }
    let bytes: Vec<u8> = octets_hex
        .chunks(4)
        .flat_map(|w| w.iter().rev().copied())
        .collect();
    let ip = if bytes.len() == 4 {
        IpAddr::from(<[u8; 4]>::try_from(&bytes[..]).ok()?)
    } else {
        IpAddr::from(<[u8; 16]>::try_from(&bytes[..]).ok()?)
    };
    Some((ip, port))
}

/// Разбор строки `/proc/net/tcp{,6}`: для ESTABLISHED-соединений
/// `(локальный порт, удалённый IP, удалённый порт, inode сокета)`.
fn parse_net_tcp_line(line: &str) -> Option<(u16, IpAddr, u16, u64)> {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 10 || f[3] != "01" {
        return None;
    }
    let (_, local_port) = parse_hex_addr(f[1])?;
    let (rem_ip, rem_port) = parse_hex_addr(f[2])?;
    Some((local_port, rem_ip, rem_port, f[9].parse().ok()?))
}

/// Поиск PID владельца TCP-соединения `peer` (блокирующий обход /proc).
fn local_socket_owner(peer: &std::net::SocketAddr, gateway_port: u16) -> Option<(u32, String)> {
    let mut wanted: Vec<u64> = Vec::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let Some((local_port, rem_ip, rem_port, inode)) = parse_net_tcp_line(line) else {
                continue;
            };
            let matches = local_port == peer.port()
                && rem_port == gateway_port
                && (rem_ip == peer.ip()
                    || matches!(rem_ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().map(IpAddr::from) == Some(peer.ip())));
            if matches {
                wanted.push(inode);
            }
        }
    }
    if wanted.is_empty() {
        return None;
    }
    let mut pids: Vec<_> = std::fs::read_dir("/proc").ok()?.flatten().collect();
    pids.sort_by_key(|e| e.file_name());
    for entry in pids {
        let name = entry.file_name();
        let Some(pid): Option<u32> = name.to_str().and_then(|s| s.parse().ok()) else {
            continue;
        };
        let Ok(fd_dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fd_dir.flatten() {
            let Ok(link) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let link = link.to_string_lossy();
            if wanted.iter().any(|ino| link == format!("socket:[{ino}]")) {
                let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
                let proc = proc_name(&cmdline).or_else(|| {
                    std::fs::read_to_string(format!("/proc/{pid}/comm"))
                        .ok()
                        .map(|s| s.trim().to_string())
                })?;
                return Some((pid, proc));
            }
        }
    }
    None
}
/// Имя и образ контейнера с IP `ip` из ответа `GET /containers/json`.
fn container_for_ip(list: &serde_json::Value, ip: IpAddr) -> Option<String> {
    for c in list.as_array()? {
        let networks = c.get("NetworkSettings")?.get("Networks")?.as_object()?;
        let hit = networks.values().any(|net| {
            net.get("IPAddress")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<IpAddr>().ok())
                == Some(ip)
        });
        if hit {
            let name = c
                .get("Names")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .unwrap_or("?")
                .trim_start_matches('/');
            let image = c.get("Image").and_then(Value::as_str).unwrap_or("?");
            return Some(format!("{name} ({image})"));
        }
    }
    None
}

/// Идентификация без точного сопоставления (запас при сбое lookup'ов).
pub fn fallback(
    peer_ip: IpAddr,
    trust_header: Option<&str>,
    default_tier: TrustTier,
) -> ClientIdentity {
    let client_type = classify_peer(peer_ip);
    let trust_tier = resolve_trust_tier(trust_header, client_type, None, default_tier);
    ClientIdentity {
        client_type,
        name: None,
        trust_tier,
    }
}

/// Полная идентификация: локальный сокет → PID/cmdline (`/proc/net/tcp` +
/// `/proc/[pid]/fd`), иначе IP ищется в контейнерной сети через docker.sock;
/// остальные — `lan_vpn`. Сбои lookup'ов не валят запрос: имя просто None.
pub async fn identify(
    docker: reqwest::Client,
    gateway_port: u16,
    peer: std::net::SocketAddr,
    trust_header: Option<String>,
    default_tier: TrustTier,
) -> ClientIdentity {
    let owned = tokio::task::spawn_blocking(move || local_socket_owner(&peer, gateway_port))
        .await
        .ok()
        .flatten();
    if let Some((pid, proc)) = owned {
        let trust_tier = resolve_trust_tier(
            trust_header.as_deref(),
            ClientType::HostPid,
            Some(&proc),
            default_tier,
        );
        return ClientIdentity {
            client_type: ClientType::HostPid,
            name: Some(format!("{proc} (pid {pid})")),
            trust_tier,
        };
    }
    if !peer.ip().is_loopback() {
        let docker = docker.clone();
        let ip = peer.ip();
        let found = async move {
            let resp = docker
                .get("http://localhost/v1/containers/json")
                .send()
                .await?
                .error_for_status()?
                .json::<Value>()
                .await?;
            Ok::<_, reqwest::Error>(container_for_ip(&resp, ip))
        }
        .await
        .unwrap_or(None);
        if let Some(name) = found {
            let trust_tier = resolve_trust_tier(
                trust_header.as_deref(),
                ClientType::DockerContainer,
                None,
                default_tier,
            );
            return ClientIdentity {
                client_type: ClientType::DockerContainer,
                name: Some(name),
                trust_tier,
            };
        }
    }
    fallback(peer.ip(), trust_header.as_deref(), default_tier)
}

/// Запись аудита одного запроса (логируется tracing, поля идут в метрики).
#[derive(Debug, Clone, Serialize)]
pub struct AuditRecord {
    pub client_ip: String,
    pub user_agent: Option<String>,
    pub trust_tier: String,
    pub requested_model: String,
    pub resolved_model: Option<String>,
    pub duration_ms: u128,
    pub status: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_established_line() {
        let line = "  123: 0100007F:D591 0100007F:2CB0 01 00000000:00000000 00:00000000 00000000  1000        0 987654 3 0000000000000000 100 0 0 1 0";
        let (local_port, ip, rem_port, inode) = parse_net_tcp_line(line).unwrap();
        assert_eq!(local_port, 0xD591);
        assert_eq!(ip, "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(rem_port, 11440);
        assert_eq!(inode, 987654);
    }

    #[test]
    fn resolves_trust_tiers_strictly() {
        // Процесс persona-web всегда UntrustedPersona, даже если пытается передать trusted_dev
        assert_eq!(
            resolve_trust_tier(
                Some("trusted_dev"),
                ClientType::HostPid,
                Some("persona-web"),
                TrustTier::InternalService
            ),
            TrustTier::UntrustedPersona
        );

        // Локальный omp без заголовка получает TrustedDev
        assert_eq!(
            resolve_trust_tier(
                None,
                ClientType::HostPid,
                Some("omp"),
                TrustTier::InternalService
            ),
            TrustTier::TrustedDev
        );

        // Docker-контейнер по умолчанию получает InternalService
        assert_eq!(
            resolve_trust_tier(
                None,
                ClientType::DockerContainer,
                None,
                TrustTier::TrustedDev
            ),
            TrustTier::InternalService
        );
    }

    #[test]
    fn proc_name_takes_basename_of_first_arg() {
        let cmdline = b"/usr/local/bin/omp\0--serve\0--port\0\x31\x31\x34\x34\x30\0";
        assert_eq!(proc_name(cmdline).as_deref(), Some("omp"));
        assert_eq!(proc_name(b"\0\0").as_deref(), None);
    }

    #[test]
    fn container_lookup_matches_network_ip() {
        let list = serde_json::json!([
            {"Id": "aaa", "Names": ["/hindsight"], "Image": "vectorize/hindsight:latest",
             "NetworkSettings": {"Networks": {"bridge": {"IPAddress": "172.17.0.5"}}}},
        ]);
        assert_eq!(
            container_for_ip(&list, "172.17.0.5".parse().unwrap()).as_deref(),
            Some("hindsight (vectorize/hindsight:latest)")
        );
    }
}
