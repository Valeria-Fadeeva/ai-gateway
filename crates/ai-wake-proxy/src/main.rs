// SPDX-FileCopyrightText: 2026 Valeria Fadeeva <valeria.fadeeva.me+melawy@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of ai-wake-proxy; the full license text is in the LICENSE
// file and at <https://www.gnu.org/licenses/agpl-3.0.html>.

//! `ai-wake-proxy` — минимальный прозрачный TCP-прокси с Wake-on-LAN для
//! внешнего узла 24/7 (роутер/второй ПК). Никаких тяжёлых зависимостей.
//!
//! Поток (контракт AGENTS.md §2): health-пробa гейтвея с таймаутом 300 мс →
//! если сервер спит, Magic Packet на MAC из конфига и удержание соединения
//! клиента с polling `/health` каждые 500 мс до `wake_timeout_sec` → затем
//! прозрачное проксирование исходного HTTP-запроса.

use std::{path::PathBuf, time::Duration};

use serde::Deserialize;
use tokio::{
    io::copy_bidirectional,
    net::{TcpStream, UdpSocket},
};

/// Секция `[wake]` общего config.toml (структура зеркалит ai-gateway::config::WakeConfig).
#[derive(Debug, Deserialize)]
struct WakeSection {
    mac: String,
    #[serde(default = "d_gateway_host")]
    gateway_host: String,
    #[serde(default = "d_gateway_port")]
    gateway_port: u16,
    #[serde(default = "d_health_endpoint")]
    health_endpoint: String,
    #[serde(default = "d_wake_timeout_sec")]
    wake_timeout_sec: u64,
    #[serde(default = "d_health_probe_timeout_ms")]
    health_probe_timeout_ms: u64,
    #[serde(default = "d_wake_poll_interval_ms")]
    wake_poll_interval_ms: u64,
    #[serde(default = "d_broadcast_host")]
    broadcast_host: String,
    #[serde(default = "d_wake_port")]
    wake_port: u16,
    #[serde(default = "d_listen_host")]
    listen_host: String,
    #[serde(default = "d_listen_port")]
    listen_port: u16,
}

#[derive(Debug, Deserialize)]
struct Config {
    wake: WakeSection,
}

fn d_gateway_host() -> String {
    "127.0.0.1".into()
}
fn d_gateway_port() -> u16 {
    11440
}
fn d_health_endpoint() -> String {
    "/health".into()
}
fn d_wake_timeout_sec() -> u64 {
    120
}
fn d_health_probe_timeout_ms() -> u64 {
    300
}
fn d_wake_poll_interval_ms() -> u64 {
    500
}
fn d_broadcast_host() -> String {
    "255.255.255.255".into()
}
fn d_wake_port() -> u16 {
    9
}
fn d_listen_host() -> String {
    "0.0.0.0".into()
}
fn d_listen_port() -> u16 {
    11440
}

/// Magic Packet: 0xFFFFFFFFFF + MAC, повторённый 16 раз.
fn magic_packet(mac: &[u8; 6]) -> Vec<u8> {
    let mut pkt = vec![0xFFu8; 6];
    for _ in 0..16 {
        pkt.extend_from_slice(mac);
    }
    pkt
}

fn parse_mac(mac: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = mac.split([':', '-']).collect();
    if parts.len() != 6 {
        return Err(format!("MAC '{mac}': ожидается 6 групп"));
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] =
            u8::from_str_radix(p, 16).map_err(|_| format!("MAC '{mac}': группа '{p}' не hex"))?;
    }
    Ok(out)
}

/// GET /health примитивным HTTP/1.0 по TCP; true при 2xx.
async fn gateway_alive(cfg: &WakeSection) -> bool {
    let addr = format!("{}:{}", cfg.gateway_host, cfg.gateway_port);
    let timeout = Duration::from_millis(cfg.health_probe_timeout_ms.max(1));
    let Ok(Ok(mut stream)) = tokio::time::timeout(timeout, TcpStream::connect(&addr)).await else {
        return false;
    };
    let req = format!(
        "GET {} HTTP/1.0\r\nHost: {addr}\r\nConnection: close\r\n\r\n",
        cfg.health_endpoint
    );
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if tokio::time::timeout(timeout, stream.write_all(req.as_bytes()))
        .await
        .is_err()
    {
        return false;
    }
    let mut head = [0u8; 15];
    let read = match tokio::time::timeout(timeout, stream.read(&mut head)).await {
        Ok(Ok(n)) => n,
        _ => return false,
    };
    let head = &head[..read.min(head.len())];
    head.starts_with(b"HTTP/1.1 2") || head.starts_with(b"HTTP/1.0 2")
}

async fn send_wol(cfg: &WakeSection, mac: &[u8; 6]) -> Result<(), String> {
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| e.to_string())?;
    sock.set_broadcast(true).ok();
    let dst = format!("{}:{}", cfg.broadcast_host, cfg.wake_port);
    sock.writable().await.map_err(|e| e.to_string())?;
    sock.send_to(&magic_packet(mac), &dst)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

async fn handle_client(mut client: TcpStream, cfg: &WakeSection) -> Result<(), String> {
    if !gateway_alive(cfg).await {
        send_wol(cfg, &parse_mac(&cfg.mac)?).await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(cfg.wake_timeout_sec);
        let poll = Duration::from_millis(cfg.wake_poll_interval_ms.max(50));
        let mut woke = false;
        while tokio::time::Instant::now() < deadline {
            tokio::time::sleep(poll).await;
            if gateway_alive(cfg).await {
                woke = true;
                break;
            }
        }
        if !woke {
            let body = format!(
                "HTTP/1.1 504 Gateway Timeout\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{{\"error\":{{\"message\":\"LLM-сервер не проснулся за {} с\",\"type\":\"wake_timeout\",\"code\":504}}}}",
                cfg.wake_timeout_sec
            );
            use tokio::io::AsyncWriteExt;
            let _ = client.write_all(body.as_bytes()).await;
            return Err("wake timeout".into());
        }
    }
    let upstream_addr = format!("{}:{}", cfg.gateway_host, cfg.gateway_port);
    let mut upstream = TcpStream::connect(&upstream_addr)
        .await
        .map_err(|e| format!("connect {upstream_addr}: {e}"))?;
    // Прозрачное двунаправленное копирование исходного HTTP-запроса.
    let _ = copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "config.toml".to_string());
    let raw = std::fs::read_to_string(PathBuf::from(&config_path))
        .map_err(|e| format!("не прочитать '{config_path}': {e}"))?;
    let cfg: Config = toml::from_str(&raw).map_err(|e| format!("разбор конфига: {e}"))?;
    let cfg = std::sync::Arc::new(cfg.wake);
    parse_mac(&cfg.mac)?;

    let listen = format!("{}:{}", cfg.listen_host, cfg.listen_port);
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    eprintln!(
        "ai-wake-proxy слушает {listen}, будит {} (MAC {})",
        cfg.gateway_host, cfg.mac
    );
    loop {
        let (client, peer) = listener.accept().await?;
        let cfg = std::sync::Arc::clone(&cfg);
        tokio::spawn(async move {
            if let Err(e) = handle_client(client, &cfg).await {
                eprintln!("wake-proxy: {peer}: {e}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wol_packet_shape() {
        let pkt = magic_packet(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert_eq!(pkt.len(), 6 + 16 * 6);
        assert!(pkt[..6].iter().all(|b| *b == 0xFF));
        assert_eq!(&pkt[6..12], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    }

    #[test]
    fn example_wake_section_parses() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../config.example.toml");
        let raw = std::fs::read_to_string(path).expect("config.example.toml");
        let cfg: Config = toml::from_str(&raw).expect("[wake] должен разбираться");
        assert_eq!(cfg.wake.gateway_port, 11440);
        assert!((1..=65535).contains(&cfg.wake.listen_port));
        assert_eq!(cfg.wake.wake_poll_interval_ms, 500);
        parse_mac(&cfg.wake.mac).unwrap();
    }
}
