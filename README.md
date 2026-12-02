# `ai-gateway` & `ai-wake-proxy`

> 🌐 **Language:** **English** | [Русский (`README.ru.md`)](./README.ru.md) · **Ecosystem:** [Main Overview](../README.md) · [`persona-chat-platform`](../persona-chat-platform/README.md) · [`melawy-doc-indexer`](../melawy-doc-indexer/README.md)
>
> **License:** `AGPL-3.0-or-later` · **Stack:** Rust (`edition = "2024"`)

Unified OpenAI-compatible routing gateway (`127.0.0.1`, port `11440`) and transparent Wake-on-LAN edge proxy for local `llama.cpp` inference clusters.

## Architecture (`Mermaid`)

```mermaid
flowchart LR
    Edge["⏰ ai-wake-proxy<br/>(WoL Magic Packet)"] --> GW["🔀 ai-gateway (:11440)"]
    Client["👤 Dev / Persona Core"] --> GW
    GW --> Audit["🔍 Audit (/proc & Docker)<br/>+ TrustTier Policy"]
    Audit --> FW["🛡️ Input/Output Firewall<br/>(Unicode, Base64, DLP)"]
    FW --> Router["🧠 Fuzzy Matcher & Router<br/>(auto / explicit)"]
    Router --> Fast["🤖 llama-small (:11441)"]
    Router --> Heavy["🔥 llama-server (:11442)"]
    Fast & Heavy --> Guard["⚡ SSE Stream Guard (200ch)"]
    Guard --> Telemetry[("💾 SQLite WAL (Btrfs +C)")]
```

## API Endpoints

Auth: `Authorization: Bearer <key>` (trust tiers, `[firewall.api_keys]`); a gateway middleware adds CORS and `x-ratelimit-*` headers.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health`, `/status` | Liveness and backend summary |
| `GET` | `/v1/models`, `/v1/models/{model}` | Aggregated catalog (incl. `auto`, `embeddings`) |
| `POST` | `/v1/chat/completions` | Chat Completions (SSE streaming, Stream Guard) |
| `POST` | `/v1/completions` | Legacy completions: prompt ⇄ messages, reverse SSE rewrap |
| `POST` | `/v1/responses` | Responses API: incremental `instructions`/`input`, `response.*` stream |
| `POST` | `/v1/embeddings` | Proxied to the embeddings backend (`[embeddings]`) |
| `POST` | `/v1/tokenize`, `/v1/detokenize` | llama-server tokenizer endpoints |
| `POST` | `/v1/audio/transcriptions`, `/v1/audio/speech` | ASR/TTS via LFM3-Omni (`[omni]`; `501` when `enabled = false`) |
| `GET`/`POST` | `/v1/files`, `/v1/files/{id}` | Stub CRUD for client compatibility |
| `POST` | `/v1/rerank`, `/v1/images/generations` | `501 Not Implemented` (no backend) |
| `GET` | `/v1/usage`, `/v1/dashboard/billing/usage` | Active requests and 24 h counters |
| `GET` | `/v1/realtime` (Upgrade) | Transparent WS proxy when `omni.enabled`, otherwise §1.4 bridge (`response.text.delta`/`response.done`) |
| `GET` | `/ws/v1/chat/completions` (Upgrade) | One JSON message ⇄ one `chat.completion` |

Multimodal bridge: `image_url`/`input_audio` in text-model requests are described via the omni backend before dispatch (A); text-model replies are TTS-rendered when `audio` modality is requested (B). The backend watchdog (§3-§4 of the spec) first soft-clears a stalled llama-server slot via `?action=erase`, then `RestartUnit` with a circuit breaker; events land in `gateway_events`.

## Key Features & CLI
* **Trust-Zone Isolation (`X-Trust-Tier`):** Enforces strict model allowlists, disables `auto` routing and `tools` for `untrusted_persona`, and isolates QLoRA training trajectories.
* **Two-Way Guardrails:** Blocks template control tokens (`<|turn>`, `<|channel>`), Base64 payloads, NaN token loops, broken UTF-8, and internal IP/port leaks.
* **Dataset Export:**
  ```bash
  ai-gateway --config /etc/ai-gateway/config.toml --export-jsonl ./dataset.jsonl --trust-tier trusted_dev
  ```
* **Packaging (Arch / Melawy Linux):** `cd packaging && makepkg -si`
