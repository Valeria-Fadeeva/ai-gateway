# `ai-gateway` и `ai-wake-proxy`

> 🌐 **Язык:** [English (`README.md`)](./README.md) | **Русский** · **Экосистема:** [Общий обзор](../README.ru.md) · [`persona-chat-platform`](../persona-chat-platform/README.ru.md) · [`melawy-doc-indexer`](../melawy-doc-indexer/README.ru.md)
>
> **Лицензия:** `AGPL-3.0-or-later` · **Стек:** Rust (`edition = "2024"`)

Единый OpenAI-совместимый шлюз маршрутизации (`127.0.0.1`, порт `11440`) и прозрачный Wake-on-LAN прокси пробуждения для локального кластера `llama.cpp`.

## Архитектура (`Mermaid`)

```mermaid
flowchart LR
    Edge["⏰ ai-wake-proxy<br/>(WoL Magic Packet)"] --> GW["🔀 ai-gateway (:11440)"]
    Client["👤 Dev / Persona Core"] --> GW
    GW --> Audit["🔍 Аудит (/proc и Docker)<br/>+ Политики TrustTier"]
    Audit --> FW["🛡️ Input/Output Файрвол<br/>(Unicode, Base64, DLP)"]
    FW --> Router["🧠 Fuzzy Matcher и Роутер<br/>(auto / явная модель)"]
    Router --> Fast["🤖 llama-small (:11441)"]
    Router --> Heavy["🔥 llama-server (:11442)"]
    Fast & Heavy --> Guard["⚡ SSE Stream Guard (200 симв.)"]
    Guard --> Telemetry[("💾 SQLite WAL (Btrfs +C)")]
```

## Основные возможности и CLI
* **Изоляция контуров (`X-Trust-Tier`):** жёсткий белый список моделей, запрет `auto`-роутинга и `tools` для `untrusted_persona`, разделение обучающего датасета QLoRA.
* **Двусторонний файрвол:** блокировка спецтокенов шаблонов (`<|turn>`, `<|channel>`), Base64-обфускации, NaN-кашки, битого UTF-8 и утечек внутренних IP/портов.
* **Экспорт траекторий:**
  ```bash
  ai-gateway --config /etc/ai-gateway/config.toml --export-jsonl ./dataset.jsonl --trust-tier trusted_dev
  ```
* **Сборка пакета (Arch / Melawy Linux):** `cd packaging && makepkg -si`
