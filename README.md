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

## Key Features & CLI
* **Trust-Zone Isolation (`X-Trust-Tier`):** Enforces strict model allowlists, disables `auto` routing and `tools` for `untrusted_persona`, and isolates QLoRA training trajectories.
* **Two-Way Guardrails:** Blocks template control tokens (`<|turn>`, `<|channel>`), Base64 payloads, NaN token loops, broken UTF-8, and internal IP/port leaks.
* **Dataset Export:**
  ```bash
  ai-gateway --config /etc/ai-gateway/config.toml --export-jsonl ./dataset.jsonl --trust-tier trusted_dev
  ```
* **Packaging (Arch / Melawy Linux):** `cd packaging && makepkg -si`
