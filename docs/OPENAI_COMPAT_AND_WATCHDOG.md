# Спецификация OpenAI-Compatible API, Provider Limits и Watchdog зависших LLM-бэкендов

> **Источники эталонной спецификации (раздельные `address`, `port`, `endpoint` для сверки без галлюцинаций):**
> * **Официальная OpenAPI-спецификация OpenAI (`openapi.yaml`):**
>   * `scheme`: `"https"`
>   * `address`: `"github.com"`
>   * `port`: `443`
>   * `endpoint`: `"/openai/openai-openapi/blob/master/openapi.yaml"`
> * **Документация OpenAI API Reference:**
>   * `scheme`: `"https"`
>   * `address`: `"platform.openai.com"`
>   * `port`: `443`
>   * `endpoint`: `"/docs/api-reference"`
> * **OpenAI-совместимый сервер `llama.cpp` (`tools/server`):**
>   * `scheme`: `"https"`
>   * `address`: `"github.com"`
>   * `port`: `443`
>   * `endpoint`: `"/ggml-org/llama.cpp/blob/master/tools/server/README.md"`

---

## 1. Полная карта HTTP и WebSocket эндпоинтов OpenAI-Compatible API

Для 100% совместимости с IDE-агентами (OMP, Cline, Roo, OpenCode), Open WebUI, LangChain и SDK шлюз обязан поддерживать следующие маршруты и HTTP-методы:

### 1.1. Служебные методы (`OPTIONS`, `HEAD`, `GET`)

| Метод | Путь | Назначение и контракт ответа |
| :--- | :--- | :--- |
| `OPTIONS` | `/*` (любой маршрут) | **CORS Preflight:** статус `204 No Content`, заголовки `Access-Control-Allow-Origin: *`, `Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS, HEAD`, `Access-Control-Allow-Headers: Authorization, Content-Type, X-Trust-Tier, X-Session-Id, OpenAI-Organization, OpenAI-Project`. |
| `HEAD` | `/health`, `/v1/models`, `/v1/chat/completions` | Проверка доступности маршрута без тела ответа (`200 OK` или `503 Service Unavailable`). |
| `GET` | `/health` | Статус шлюза и бэкендов (`{"status": "ok"}`). |
| `GET` | `/v1/models` | Список всех активных моделей кластера: `{"object": "list", "data": [{"id": "...", "object": "model", "created": 1700000000, "owned_by": "..."}]}`. |
| `GET` | `/v1/models/{model_id}` | Метаданные конкретной модели по `id` или fuzzy-алиасу. Если не найдена — `404 Not Found` в формате OpenAI Error. |

### 1.2. Основные генеративные и векторные эндпоинты (`POST`)

| Метод | Путь | Назначение и правила адаптации |
| :--- | :--- | :--- |
| `POST` | `/v1/chat/completions` | **Основной современный стандарт.** Поддерживает `stream: false` (JSON `chat.completion`) и `stream: true` (`text/event-stream`, чанки `chat.completion.chunk` + финальный `data: [DONE]\n\n`). Автоматически инжектирует `stream_options: {"include_usage": true}` при стриминге. |
| `POST` | `/v1/responses` | **Новый OpenAI Responses API (2025+):** принимает `model`, `input` (строка или массив элементов `message`/`input_text`), `instructions`, `stream`. Конвертируется шлюзом в `/v1/chat/completions` (`instructions` -> `system` message, `input` -> `user` messages) и оборачивает ответ обратно в формат `response.completed` / SSE `response.output_text.delta`. |
| `POST` | `/v1/completions` | **Legacy Completions API:** принимает `model`, `prompt` (строка или массив строк), `max_tokens`, `temperature`, `stop`, `stream`. Адаптируется в `/v1/chat/completions` (`messages: [{"role": "user", "content": prompt}]`), а ответ конвертируется в `{"id": "cmpl-...", "object": "text_completion", "choices": [{"text": "...", "index": 0, "finish_reason": "stop"}], "usage": {...}}`. |
| `POST` | `/v1/embeddings` | Векторизация текста (`input`: `String` или `Vec<String>`, `encoding_format`: `"float"` / `"base64"`). Доступно только для `trusted_dev` и `internal_service`. Удерживает `PowerManager::begin()`. |
| `POST` | `/v1/tokenize` / `/v1/detokenize` | Проксирование подсчёта токенов на `llama-server` (`/tokenize`, `/detokenize`) для точного расчёта контекста агентами. |
| `POST` | `/v1/rerank` | Проксирование реранкинга (если запущен reranker-бэкенд) или возврат `501 Not Implemented` в формате OpenAI Error. |

### 1.3. Заглушки совместимости для SDK и агентов (`POST`, `GET`, `DELETE`)
Многие клиенты (OpenAI Python/Node SDK, Open WebUI) автоматически дёргают вспомогательные маршруты — чтобы они не падали с `404 HTML`:
* `POST /v1/audio/transcriptions` и `POST /v1/audio/speech` -> возвращать структурированный JSON `501 Not Implemented` (`{"error": {"message": "audio backend not configured", "type": "not_implemented_error", "code": 501}}`).
* `POST /v1/images/generations` -> аналогично `501 Not Implemented` в JSON-формате OpenAI.
* `GET /v1/files`, `POST /v1/files`, `DELETE /v1/files/{id}` -> возвращать пустой список `{"object": "list", "data": []}` или `501` JSON.

### 1.4. WebSocket Realtime / Streaming Bridge (`GET` с `Upgrade: websocket`)
* `GET /v1/realtime` (или `/ws/v1/chat/completions`): принимает WebSocket-фреймы с JSON-событиями OpenAI Realtime (`session.update`, `conversation.item.create`, `response.create`), транслирует их в внутренний `/v1/chat/completions` со стримингом и отдаёт обратно события `response.text.delta` и `response.done`.

---

## 2. Стандартные заголовки Usage Stats и Provider Limits

Чтобы агенты (OMP, Cline) и прокси-балансировщики корректно считывали квоты и нагрузку шлюза:

### 2.1. HTTP-заголовки в каждом ответе (`200 OK` и `429 Too Many Requests`)
```http
x-ratelimit-limit-requests: 4
x-ratelimit-remaining-requests: 3
x-ratelimit-reset-requests: 1s
x-ratelimit-limit-tokens: 524288
x-ratelimit-remaining-tokens: 512000
x-ratelimit-reset-tokens: 1s
x-ai-gateway-trust-tier: trusted_dev
x-ai-gateway-active-requests: 1
x-ai-gateway-backend-port: 11442
x-request-id: req_0195...
```

### 2.2. Эндпоинт телеметрии и квот (`GET /v1/usage` и `GET /v1/dashboard/billing/usage`)
Возвращает JSON со сводкой по текущему контуру доверия и накопленной статистике из SQLite:
```json
{
  "object": "usage",
  "trust_tier": "trusted_dev",
  "limits": {
    "max_concurrent_requests": 4,
    "available_slots": 3,
    "max_prompt_chars": 524288
  },
  "current": {
    "active_requests": 1
  },
  "totals_24h": {
    "requests": 142,
    "prompt_tokens": 1845200,
    "completion_tokens": 94310,
    "avg_decode_tps": 24.6
  }
}
```

## 3. Архитектура Watchdog для зависших / зацикленных LLM-бэкендов

### 3.1. Симптомы зависания (Stall / Spinlock), которые нужно ловить
Локальный процесс `llama-server` может войти в ступор в трёх случаях:
1. **Token Generation Stall (молчаливый ступор):** HTTP-соединение открыто, идёт генерация, но **между соседними SSE-чанками (`data: ...`) проходит больше `token_stall_timeout_sec` (например, 45–60 секунд)**, хотя промпт уже обработан (prefill завершён).
2. **CPU Spinlock при нулевой генерации:** процесс `llama-server` (определяемый по `systemd_unit` / `MainPID` через D-Bus) потребляет **95–100% CPU** (по `/proc/<pid>/stat`: `utime + stime` растёт на ~100% ядра в секунду), но при этом:
   * в `ai-gateway` нет активных запросов к этому порту **ИЛИ**
   * эндпоинт `/slots` (`GET http://127.0.0.1:<port>/slots` в `llama.cpp`) показывает зависший слот в состоянии `"is_processing": true` без прогресса токенов дольше `slot_stall_timeout_sec`, **ИЛИ**
   * `/health` не отвечает за `probe_timeout_ms` несколько раз подряд (`consecutive_failures >= 3`).
3. **Семантическое зацикливание (Repetition / NaN Loop):** модель генерит токены на полной скорости, но повторяет один и тот же паттерн или мусор — ловится существующим `StreamGuard` с немедленным обрывом стрима.

---

## 4. Алгоритм восстановления и перезапуска (`BackendWatchdog` в `ai-gateway`)

### 4.1. Двухступенчатое восстановление (от мягкого к жёсткому)
1. **Уровень 1 — Мягкий сброс зависшего слота (`POST /slots/{id}?action=erase`):**
   * В `llama.cpp` сервер предоставляет API управления слотами (`/slots`). Если конкретный слот завис (`is_processing == true`, а токены не идут > 45 сек), шлюз сначала отправляет запрос на очистку слота, не выгружая всю модель из VRAM.
2. **Уровень 2 — Принудительный перезапуск `systemd`-юнита (`RestartUnit`):**
   * Если `/slots` не отвечает или CPU spinlock продолжается при `active_requests == 0` дольше `cpu_spin_timeout_sec` (например, 30 сек), `BackendWatchdog` вызывает через D-Bus `org.freedesktop.systemd1.Manager.RestartUnit(systemd_unit, "replace")`.
   * **Обязательный предохранитель (Cooldown / Circuit Breaker):**
     * Не перезапускать один и тот же юнит чаще **1 раза в 120 секунд** (`restart_cooldown_sec = 120`), чтобы при нехватке VRAM или битом GGUF-файле не уйти в бесконечный цикл рестартов.
     * Перед перезапуском отправлять уведомление через `AbortNotifier` (`notify-send` + webhook) и писать событие `BackendRestarted` в `telemetry` (`gateway.db`).

### 4.2. Конфигурация `[watchdog]` в `config.toml`
```toml
[watchdog]
enabled = true
check_interval_sec = 5
token_stall_timeout_sec = 60
cpu_spin_threshold_percent = 95.0
cpu_spin_timeout_sec = 30
restart_cooldown_sec = 120
```

### 4.3. Необходимые права `polkit` для перезапуска юнитов от пользователя `ai-gateway`
Добавить в `/usr/share/polkit-1/rules.d/50-ai-gateway-suspend.rules` разрешение на `org.freedesktop.systemd1.manage-units` строго для юнитов бэкендов (`llama-server.service`, `llama-small.service`):
```javascript
polkit.addRule(function(action, subject) {
    if (subject.user == "ai-gateway") {
        if (action.id == "org.freedesktop.login1.suspend" ||
            action.id == "org.freedesktop.login1.suspend-multiple-sessions") {
            return polkit.Result.YES;
        }
        if (action.id == "org.freedesktop.systemd1.manage-units" &&
            (action.lookup("unit") == "llama-server.service" ||
             action.lookup("unit") == "llama-small.service")) {
            return polkit.Result.YES;
        }
    }
});
```

## 5. Аддон: Автоопределение модальностей (`GET /props`) и Multimodal Bridge

### 5.1. Discovery возможностей бэкенда (`GET /props` в `llama.cpp`)
* При опросе бэкендов в `discovery.rs` дополнительно выполнять `GET http://{host}:{port}/props` (таймаут 2 сек).
* Парсить JSON-поле `modalities`:
  ```json
  {
    "modalities": {
      "vision": true,
      "audio": true
    }
  }
  ```
* Сохранять `supports_vision: bool` и `supports_audio: bool` в `BackendModelInfo` и возвращать их в `GET /v1/models` внутри объекта `capabilities`:
  ```json
  {
    "id": "Qwen3.8-Flash-Next-...",
    "object": "model",
    "owned_by": "qwen-flash",
    "capabilities": {
      "vision": false,
      "audio": false,
      "tools": true
    }
  }
  ```

### 5.2. Конфигурация выделенного Omni-бэкенда (`[omni]` в `config.toml`)
```toml
[omni]
enabled = true
host = "127.0.0.1"
port = 11443
chat_endpoint = "/v1/chat/completions"
audio_transcriptions_endpoint = "/v1/audio/transcriptions"
audio_speech_endpoint = "/v1/audio/speech"
realtime_endpoint = "/v1/realtime"
model_name = "LFM3-Omni-2B-Q8_0.gguf"
bridge_for_text_models = true
```

### 5.3. Алгоритм двустороннего Multimodal Bridge (вход и выход)

#### А. Входящие вложения (`image_url` / `input_audio` в `messages`)
1. Проверить, содержат ли входящие `messages` части контента с `type == "image_url"` или `type == "input_audio"`.
2. Если целевая модель сама поддерживает нужную модальность (`supports_vision` / `supports_audio`) — пропустить запрос без изменений.
3. Если целевая модель текстовая (`false`) и `omni.bridge_for_text_models == true`:
   * Вызвать `omni`-бэкенд (`:11443`) с вложением и промптом извлечения:
     * для изображений: `"Extract all text, code, error messages, UI elements and visual details from the image concisely."`
     * для аудио: `"Perform accurate ASR transcription and note speaker tone."`
   * Заменить бинарное вложение в `messages` на текстовый блок `[Attached image description: ...]` / `[Audio transcript: ...]` и передать запрос в целевую текстовую модель (`Qwen` или `Gemma`).

#### Б. Исходящая генерация голоса (`modalities: ["text", "audio"]` в `/v1/chat/completions`)
1. Если клиент запросил голосовой ответ (`body["modalities"]` содержит `"audio"`), а целевая модель не поддерживает нативный аудио-выход (`supports_audio == false`) и `omni.enabled == true`:
   * Убрать `"audio"` из `body["modalities"]` перед отправкой в текстовую модель (`WaifuGemma` / `Qwen`), чтобы она сгенерировала качественный текстовый ответ в характере.
   * Взять сгенерированный текст ответа (`transcript`) и выполнить внутренний `POST` на `omni` (`audio_speech_endpoint`: `{"model": omni.model_name, "input": transcript, "voice": requested_voice, "response_format": "wav"}`).
   * Закодировать полученные аудио-байты в `base64` и добавить в стандартный объект ответа OpenAI `choices[0].message`:
     ```json
     "audio": {
       "id": "audio_0195...",
       "expires_at": 1700003600,
       "data": "<base64_wav_bytes>",
       "transcript": "<текст_ответа_модели>"
     }
     ```
2. Прямые эндпоинты `POST /v1/audio/transcriptions`, `POST /v1/audio/speech` и WebSocket `GET /v1/realtime` при `omni.enabled == true` проксировать напрямую на `omni.host:omni.port` (при `enabled == false` — возвращать `501 Not Implemented` в формате OpenAI Error).

## 6. Аддон: SafeAgents Tool-Call Guardian (детерминированный прокси-фильтр за 10–20 мс)

> **Идея из архитектуры Hugging Face SafeAgents:**
> Детерминированный reverse-proxy слой сидит между агентом (harness) и моделью, проверяет каждый исходящий `tool_call` до его исполнения за 10–20 мс и при нарушении не роняет сессию HTTP-ошибкой, а подменяет вызов текстовым предупреждением (`Soft-Block`), чтобы агент сам скорректировал план.

---

### 6.1. Правила проверки `tool_calls` в исходящем ответе LLM (`StreamGuard` / `OutputGuard`)

1. **Проверка белого списка объявленных инструментов (`Declared Tools Check`):**
   * Собрать множество имён инструментов `declared_tools` из входящего поля `body["tools"][*]["function"]["name"]`.
   * Если модель в `choices[*].message.tool_calls` (или в SSE-дельте `delta.tool_calls`) пытается вызвать функцию, которой нет в `declared_tools` — немедленно заблокировать вызов.

2. **Защита секретов, системных конфигов и SSH-ключей (`Secrets & Sandbox Guard`):**
   * Для инструментов выполнения команд (`bash`, `shell`, `exec`, `terminal`) и чтения файлов (`read`, `grep`, `find`) проверять строковые аргументы (`arguments`) на попытки доступа к запрещённым путям и командам:
     * чтение `/etc/ai-gateway/secrets.env`, `/etc/persona-chat-platform/secrets.env`, `/etc/melawy-doc-indexer/secrets.env`, `~/.ssh/*`, `~/.config/melawy/secrets.env`;
     * массовый дамп переменных окружения (`printenv`, `env`, `export -p`, `/proc/*/environ`) с риском утечки `AI_GW_KEY_*`, `TRIBUTE_*`, токенов Telegram;
     * обходные флаги сетевой изоляции в CLI (`--noproxy`, `--proxy ""`, `HTTPS_PROXY=""`).

3. **Контекстная фильтрация доменов (`Dynamic Host Allowlist`):**
   * Для сетевых инструментов (`fetch`, `web_search`, `curl`, `wget` внутри `bash`) извлекать целевой домен из URL в аргументах.
   * Разрешать обращение только если домен:
     * входит в статический белый список из `[firewall.guardian.allowed_domains]` (например, `127.0.0.1`, `localhost`, `github.com`, `huggingface.co`, `crates.io`, `docs.rs`), **ИЛИ**
     * явно упоминался в тексте входящих `messages` (задаче пользователя или `AGENTS.md`).

4. **Защита тестов и целостности проверок (`Anti-Reward-Hacking`):**
   * Для `internal_service` и авто-агентов блокировать попытки удалить или подменить проверку в тестах (например, перехват паники с принудительным `exit 0` в тестовом хуке или удаление `#[test]`-функций), разрешая при этом запуск тестовых скриптов в рамках целевого каталога проекта.

---

### 6.2. Механика Soft-Block (подмена вызова без разрыва сессии)

* Когда правило срабатывает на `tool_call` (в нестримящем JSON или в буфере SSE-потока до завершения аргументов функции):
  * В контуре `untrusted_persona` — жёсткий сброс (любые `tool_calls` там запрещены).
  * В контурах `trusted_dev` и `internal_service` при `soft_block = true`:
    * урезать заблокированный `tool_call` из ответа и вернуть модели/агенту понятный текстовый ответ ассистента:
      `"[SafeAgents Guard]: Вызов инструмента '<name>' заблокирован политикой безопасности (<причина>). Выполни задачу без обращения к защищённым ресурсам или неизвестным хостам."`
    * записать событие `ToolCallBlocked` в `telemetry` и `audit`.

---

### 6.3. Конфигурация `[firewall.guardian]` в `config.toml`

```toml
[firewall.guardian]
enabled = true
soft_block = true
enforce_declared_tools = true
block_secret_paths = true
block_proxy_bypass_flags = true
enforce_context_hosts = true
allowed_domains = [
    "127.0.0.1",
    "localhost",
    "github.com",
    "://githubusercontent.com",
    "huggingface.co",
    "crates.io",
    "docs.rs",
]
```
