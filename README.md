# ai-gateway

**English | [Русский](README.ru.md)**

OpenAI-compatible gateway for a local `llama-server` (llama.cpp) cluster, plus a
Wake-on-LAN front proxy. One entry point on port **11440** aggregates all
locally running GGUF models, routes requests by (fuzzy) model name, guards
broken streams, records training-ready telemetry, and suspends the host when
idle.

Two binaries in one Cargo workspace (Rust edition 2024, AGPL-3.0-or-later):

| Binary | Runs on | Role |
|---|---|---|
| `ai-gateway` | LLM server (systemd-managed llama.cpp instances) | Single API entry point, discovery, routing, audit, stream guard, power management |
| `ai-wake-proxy` | Always-on external node (router / second PC) | Probes gateway health, sends the WoL magic packet, holds client connections until the server wakes |

## HTTP API (`ai-gateway`)

| Endpoint | Description |
|---|---|
| `GET /v1/models` | Live model list: union of all healthy backends (GGUF shards/quant tags normalized) + virtual `auto` |
| `POST /v1/chat/completions` | OpenAI-compatible chat, streaming (SSE) and non-streaming |
| `GET /health` | Liveness probe (used by `ai-wake-proxy`) |
| `GET /status` | Per-backend diagnostics: systemd unit state, `/health`, models, last probe |

## Features

- **Service discovery** — systemd unit state over D-Bus (`zbus`, falls back to
  `systemctl is-active`) plus live probes of `/health` and `/v1/models` on each
  configured backend.
- **Fuzzy model matcher** — GGUF name normalization (strips `.gguf`, shards
  `-00001-of-00002`, quant/edition tags such as `Q4_K_M`, `IQ3_S`, `abliterated`)
  with subset/Jaccard/Levenshtein matching: `qwen 3.8 flash next`,
  `gemma 4 26b` route to the right instance.
- **Smart router** — explicit model names proxy directly; `"model": "auto"`
  uses heuristics (images → fast vision model; error tracebacks or >24 kB
  context → heavy model, case-insensitive) with an LLM fallback classifier
  (`max_tokens: 1`, answer `FAST`/`HEAVY`) against the light model.
- **Client & process audit** — every request logs client IP, User-Agent,
  target model and latency; local callers are resolved to PID + command line
  via `/proc/net/tcp` + `/proc/[pid]/fd`, Docker callers to container name and
  image over `/var/run/docker.sock`.
- **Stream Guard** — sliding 200-character window over SSE chunks detects
  inference degradation (symbol runs like `//////`, NaN-token mush, n-gram
  loops, broken UTF-8). On a hit the stream is cut with a structured
  `502` error event, the dump is logged, the trajectory is marked dirty, and an
  optional desktop (`notify-send`) / webhook notification fires.
- **Idle power manager** — atomic in-flight request counter; after
  `idle_timeout_sec` with no requests **and** no interactive local sessions
  (logind over D-Bus, `loginctl` fallback) the host is suspended
  (`login1 Suspend(false)`, `systemctl suspend` fallback).
- **Telemetry** — async (channel + background worker, never blocks token
  streaming) SQLite (WAL) storage: `inference_metrics` and
  `dialog_trajectories`, ready for QLoRA/DPO dataset export.

## Quick start

```sh
cargo build --workspace --release
cp config.example.toml config.toml   # then edit: backends, ports, MAC
./target/release/ai-gateway --config config.toml
```

Requirements: Linux with systemd (D-Bus access), `llama-server` instances
started as systemd services. `ai-wake-proxy` shares the same TOML file
(section `[wake]`) and is meant for the always-on external node:

```sh
./target/release/ai-wake-proxy --config config.toml
```

### CLI

```text
ai-gateway -c, --config <PATH>       TOML config (default: config.toml)
ai-gateway     --export-jsonl <PATH> export clean trajectories as JSONL (QLoRA dataset) and exit
```

## Configuration

Single TOML shared by both binaries (unknown fields are rejected). See
[`config.example.toml`](config.example.toml) for the annotated reference.

| Section | Owner | Key fields |
|---|---|---|
| `[gateway]` | `ai-gateway` | `host`, `port`, `db_path`, `docker_socket`, `notify_on_abort`, `webhook_url` |
| `[[backends]]` | `ai-gateway` | `name`, `host`, `port`, `systemd_unit`, `models_hint`, `probe_timeout_ms` |
| `[router]` | `ai-gateway` | `fast_model`, `heavy_model`, `classifier_model`, `classify_timeout_sec` |
| `[power]` | `ai-gateway` | `idle_timeout_sec`, `suspend_enabled` |
| `[wake]` | `ai-wake-proxy` | `mac`, `gateway_host`, `gateway_port`, `wake_timeout_sec`, probe/poll intervals, `listen_host/port` |

## Telemetry & dataset export

Every chat request appends a row to `inference_metrics` (client identification,
requested/resolved model, backend port, status: `ok` | `stream_guard_aborted` |
`backend_error`) and to `dialog_trajectories` (full message array, response,
tool calls, `is_clean` flag, nullable `user_feedback`).

```sh
ai-gateway --export-jsonl dataset.jsonl   # clean dialogues only
```

## systemd deployment

Unit templates live in [`deploy/`](deploy/):

```sh
# LLM server (per-user service):
cp deploy/ai-gateway.service ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now ai-gateway

# External node (system or user unit, binary + config under /opt/ai-wake-proxy):
cp deploy/ai-wake-proxy.service /etc/systemd/system/   # adjust paths
```

## Tests

```sh
cargo test --workspace                     # 30 unit tests, hermetic
cargo test --workspace -- --ignored        # live D-Bus cross-checks against systemctl/loginctl
```

The ignored tests compare the D-Bus code paths with `systemctl is-active` and
`loginctl` on the current host and require a systemd machine.

## License

AGPL-3.0-or-later — see [LICENSE](LICENSE).
