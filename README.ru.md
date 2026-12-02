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

## Эндпоинты API

Аутентификация — `Authorization: Bearer <ключ>` (контуры доверия, `[firewall.api_keys]`); CORS и лимитные заголовки `x-ratelimit-*` добавляет middleware шлюза.

| Метод | Путь | Назначение |
|---|---|---|
| `GET` | `/health`, `/status` | Живость и сводка бэкендов |
| `GET` | `/v1/models`, `/v1/models/{model}` | Агрегированный каталог (включая `auto`, `embeddings`) |
| `POST` | `/v1/chat/completions` | Chat Completions (SSE-стриминг, Stream Guard) |
| `POST` | `/v1/completions` | Legacy completions: промпт ⇄ сообщения, обратный реврап SSE |
| `POST` | `/v1/responses` | Responses API: инкрементальный ввод `instructions`/`input`, стрим `response.*` |
| `POST` | `/v1/embeddings` | Проксирование на эмбеддинг-бэкенд (`[embeddings]`) |
| `POST` | `/v1/tokenize`, `/v1/detokenize` | Токенизация tokenizer-эндпоинтов llama-server |
| `POST` | `/v1/audio/transcriptions`, `/v1/audio/speech` | ASR/TTS через LFM3-Omni (`[omni]`; `501` при `enabled = false`) |
| `GET`/`POST` | `/v1/files`, `/v1/files/{id}` | Заглушка CRUD файлов (совместимость клиентов) |
| `POST` | `/v1/rerank`, `/v1/images/generations` | `501 Not Implemented` (нет бэкенда) |
| `GET` | `/v1/usage`, `/v1/dashboard/billing/usage` | Активные запросы и счётчики за 24 ч |
| `GET` | `/v1/realtime` (Upgrade) | При `omni.enabled` — прозрачный WS-прокси; иначе мост §1.4 (`response.text.delta`/`response.done`) |
| `GET` | `/ws/v1/chat/completions` (Upgrade) | Одна JSON-сессия ⇄ один `chat.completion` |

Мультимодальный мост: `image_url`/`input_audio` в запросах текстовых моделей описываются через omni-бэкенд перед отправкой (A), а ответы текстовых моделей озвучиваются TTS при `audio`-модальности (B). Watchdog (§3-§4 спеки) при зависании слота llama-server сначала делает `?action=erase`, затем `RestartUnit` юнита с circuit breaker; события пишутся в `gateway_events`.

## Основные возможности и CLI
* **Изоляция контуров (`X-Trust-Tier`):** жёсткий белый список моделей, запрет `auto`-роутинга и `tools` для `untrusted_persona`, разделение обучающего датасета QLoRA.
* **Двусторонний файрвол:** блокировка спецтокенов шаблонов (`<|turn>`, `<|channel>`), Base64-обфускации, NaN-кашки, битого UTF-8 и утечек внутренних IP/портов.
* **Экспорт траекторий:**
  ```bash
  ai-gateway --config /etc/ai-gateway/config.toml --export-jsonl ./dataset.jsonl --trust-tier trusted_dev
  ```
* **Сборка пакета (Arch / Melawy Linux):** `cd packaging && makepkg -si`
