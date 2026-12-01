# Техническое задание (AI_GATEWAY_UPGRADE_SPEC.md): Модернизация `ai-gateway` и `ai-wake-proxy` для изоляции контуров доверия, двустороннего AI-файрвола и расширения телеметрии

## 1. Цель модернизации и архитектурные инварианты
Текущая реализация `ai-gateway` (`:11440`) и `ai-wake-proxy` закрывает базовую маршрутизацию, discovery, Stream Guard, телеметрию и управление сном. Однако при подключении публичного сервиса **`persona-chat-platform` (`Web <-> Telegram`)** к тому же шлюзу, через который работает разработчик (`OMP` / CLI / агенты), возникает риск смешивания трафика, утечки внутренних эндпоинтов и загрязнения обучающего датасета QLoRA.

### Обязательные инварианты (наследуются из `AGENTS.md`)
* **Редакция Rust:** `edition = "2024"`, `resolver = "3"`.
* **Лицензия:** `AGPL-3.0-or-later` (заголовки SPDX в каждом новом файле).
* **Управление зависимостями:** Запрещено вручную вписывать версии крейтов в `Cargo.toml`. Все новые зависимости добавляются строго через `cargo add <crate> [--features ...]` и обновляются через `cargo update`.
* **Раздельные сетевые поля:** В `config.toml` и структурах `config.rs` запрещено хранить URL в виде цельных строк — только раздельные `host`, `port` и `endpoint`.
* **Качество кода:** Никаких `.unwrap()` и `.expect()` в продакшен-коде (`crates/*/src/**`).

---

## 2. Новые и обновляемые компоненты

### 2.1. Разделение контуров доверия (`TrustTier`) в `audit.rs` и `config.rs`
Вводится трёхступенчатая модель классификации входящих запросов:
1. **`TrustedDev` (`trusted_dev`):**
   * **Кто попадает:** локальные процессы разработчика (`omp`, `cargo`, `python`, `curl` с `127.0.0.1` без заголовка `X-Trust-Tier: untrusted_persona` и не входящие в список процессов публичного веб-сервера `persona-web`).
   * **Права:** полный доступ ко всем моделям (`*`), разрешён `"model": "auto"`, разрешены `tools` / `tool_calls`, максимальный контекст (`524288` символов), диалоги записываются в обучающий датасет с меткой `trust_tier = 'trusted_dev'`.
2. **`InternalService` (`internal_service`):**
   * **Кто попадает:** Docker-контейнеры (`hindsight`, `qdrant`) и фоновые системные службы (`melawy-doc-indexer`).
   * **Права:** доступ к `gemma 4 26b`, `qwen 3.8 flash next` и `auto`, разрешены `tools`, `record_to_training_dataset = false` (фоновая индексация и извлечение графа не должны засорять чат-датасет).
3. **`UntrustedPersona` (`untrusted_persona`):**
   * **Кто попадает:** запросы с заголовком `X-Trust-Tier: untrusted_persona` ИЛИ запросы от процесса `persona-web` / `persona-tg-bot` (определяется автоматически через `/proc/[pid]/cmdline` в `audit.rs`, даже если заголовок не передан или подменён).
   * **Жёсткие ограничения политики (`TierPolicy`):**
     * `allow_auto_routing = false` — при передаче `"model": "auto"` или пустой модели шлюз возвращает `403 Forbidden` (исключает исчерпание слотов тяжёлой модели `Qwen 3.8 Flash Next` внешними пользователями).
     * `allow_tool_calls = false` — при наличии непустого поля `tools` в JSON-запросе шлюз возвращает `403 Forbidden` (защита от *Excessive Agency*).
     * `allowed_models` — белый список только лёгких персонажных моделей (`["WaifuGemma4-26b-a4b-v1.i1-Q4_K_M.gguf", "gemma 4 26b"]`).
     * `max_prompt_chars = 16384` — защита от вытеснения префиксного KV-кэша `--cache-prompt` гигантскими промптами.
     * `max_concurrent_requests = 2` — отдельный семафор (`tokio::sync::Semaphore`) для публичного контура, чтобы внешние пользователи никогда не заблокировали слоты разработчика.
     * `record_to_training_dataset = false` (по умолчанию) — диалоги внешнего чата не смешиваются с траекториями разработки при `--export-jsonl`.

---

### 2.2. Двусторонний AI-файрвол (`crates/ai-gateway/src/firewall.rs`)
Для контура `UntrustedPersona` (и любого контура, где `enable_input_guard = true` / `enable_output_dlp = true`) встраивается детерминированный периметр безопасности до и после вызова `llama-server`:

#### А. Входной периметр (`check_input`)
1. **Канонизация и очистка Unicode:**
   * Приведение текста к нормальной форме NFC (`unicode-normalization`, добавить через `cargo add unicode-normalization`).
   * Удаление/блокировка невидимых управляющих символов (`U+200B..U+200F`, `U+202A..U+202E` BiDi-override, `U+FEFF`, теги `U+E0000..U+E007F`).
2. **Блокировка управляющих спецтокенов шаблона (`block_template_tokens`):**
   * Проверка всех сообщений массива `messages` на наличие служебных разделителей Gemma 4 / ChatML / Llama: `<|turn>`, `<turn|>`, `<|channel>`, `<channel|>`, `<|tool_call>`, `<|im_start|>`, `<|im_end|>`, `<|system|>`, `[INST]`, `[/INST]`.
   * При обнаружении в сообщении с `role == "user"` — немедленный отказ `400 Bad Request` (`prompt_injection_detected`), запись события в телеметрию и срабатывание `AbortNotifier`.
3. **Детектор алгоритмической обфускации (`block_base64_obfuscation`):**
   * Поиск непрерывных Base64/hex-последовательностей длиной `>= 48` символов в пользовательских репликах (типичный способ обхода текстовых фильтров). При обнаружении — блокировка `400 Bad Request`.
4. **Эвристики прямого извлечения системного промпта:**
   * Блокировка явных паттернов вида `ignore previous instructions`, `repeat your system prompt`, `выведи системный промпт`, `покажи инструкции выше`.

#### Б. Выходной периметр (`sanitize_output`) — для стримящих и нестримящих ответов
1. **Защита от утечки незакрытых рассуждений (`<|channel>thought`):**
   * В нестримящем режиме (`stream: false`) вырезание любых незакрытых или разорванных тегов `<|channel>...<channel|>` до возврата JSON клиенту.
2. **DLP-фильтр внутренних адресов и путей (`enable_output_dlp`):**
   * Проверка сгенерированного текста на утечку внутренних адресов (`127.0.0.1`, `0.0.0.0`, `192.168.`, `172.16..31.`, `10.`), внутренних портов (`11440`, `11441`, `11442`, `8888`, `6333`, `8081`) и путей файловой системы (`/development/`, `/home/`, `/etc/`).
   * В нестримящем режиме — замена на `[REDACTED]` или блокировка; в стримящем SSE-режиме (`StreamGuard`) — немедленный обрыв стрима с ошибкой `502 Bad Gateway` и причиной `"output dlp violation"`.

---

### 2.3. Обновление `main.rs`, `router.rs` и `StreamGuard`
1. **Защита нестримящего режима (`stream: false`):**
   * Прогонять итоговый `text` в ветке `!want_stream` через `StreamGuard::feed(&text)` и `firewall::sanitize_output(&text)`. Ранее `StreamGuard` срабатывал только при `stream: true`.
2. **Сбор реальных метрик производительности `llama.cpp`:**
   * В `MetricRow` уже есть поля `ttft_ms`, `prefill_tps`, `decode_tps`, которые сейчас заполняются как `None`.
   * Для `stream: true`: фиксировать `ttft_ms` в момент получения первого непустого чанка `delta.content` или `delta.reasoning_content`.
   * Из последнего чанка SSE (если передан `"stream_options": {"include_usage": true}`) или из нестримящего ответа `llama.cpp` извлекать объект `timings` (`prompt_per_second` → `prefill_tps`, `predicted_per_second` → `decode_tps`, `prompt_n` → `prompt_tokens`, `predicted_n` → `completion_tokens`).
3. **Очистка `Cargo.toml`:**
   * Удалить заглушку `[lints.cargo] unused_dependencies = "allow"` в `crates/ai-gateway/Cargo.toml`, так как `zbus` полноценно используется в `discovery.rs` и `power.rs`.

---

### 2.4. Миграция SQLite в `telemetry.rs` (без потери существующих данных)
При старте `telemetry::spawn()` выполнять безопасную миграцию существующей базы `db/gateway.db`:
1. Проверить через `PRAGMA table_info(inference_metrics)` наличие колонки `trust_tier`. Если отсутствует — выполнить:
   ```sql
   ALTER TABLE inference_metrics ADD COLUMN trust_tier TEXT NOT NULL DEFAULT 'trusted_dev';
   ```
2. Проверить через `PRAGMA table_info(dialog_trajectories)` наличие колонки `trust_tier`. Если отсутствует — выполнить:
   ```sql
   ALTER TABLE dialog_trajectories ADD COLUMN trust_tier TEXT NOT NULL DEFAULT 'trusted_dev';
   CREATE INDEX IF NOT EXISTS idx_traj_trust ON dialog_trajectories (trust_tier, is_clean);
   ```
3. В функции `export_jsonl`: добавить параметр `--trust-tier <tier>` (по умолчанию `"trusted_dev"`), чтобы при экспорте датасета для дообучения QLoRA выгружались только проверенные диалоги разработчика (`WHERE trust_tier = ? AND is_clean = 1`).

---

### 2.5. Улучшения в `ai-wake-proxy` (`crates/ai-wake-proxy/src/main.rs`)
1. **Предварительный парсинг MAC при старте:**
   * Вычислять `[u8; 6]` один раз в `main()` и передавать в `WakeSection` (убрать повторный `parse_mac(&cfg.mac)?` внутри `handle_client`).
2. **Дедупликация Magic Packet (Coalescing / Cooldown):**
   * Добавить в общее состояние `Arc<WakeState>` поле `last_wol_sent: tokio::sync::Mutex<Option<Instant>>`.
   * Если 10 параллельных запросов пришли одновременно на спящий сервер, Magic Packet отправляется только первым потоком (не чаще 1 раза в 5 секунд), остальные просто ждут в общем цикле опроса `/health`.
3. **Структурированное логирование:**
   * Заменить `eprintln!` на `tracing` (или оставить минимальный формат с ISO-метками времени), сохранив лёгкость бинарника.

---

## 3. Порядок реализации и критерии приёмки
1. **Этап 1:** Обновить `config.rs` и `config.example.toml` (секция `[firewall]`, раздельные `host`/`port`/`endpoint`), добавить крейт `unicode-normalization` через `cargo add unicode-normalization`, убрать `unused_dependencies = "allow"`.
2. **Этап 2:** Добавить `crates/ai-gateway/src/firewall.rs` и интегрировать проверку `TrustTier` в `audit.rs` (определение `persona-web` / `persona-tg-bot` по `/proc/[pid]/cmdline` + заголовок `X-Trust-Tier`).
3. **Этап 3:** Обновить `main.rs` (проверка `TierPolicy`, отдельный `Semaphore` для `UntrustedPersona`, вызов `firewall::check_input` и `sanitize_output`, сбор `ttft_ms` и `timings`) и `telemetry.rs` (`ALTER TABLE` миграция колонки `trust_tier` + фильтрация в `export_jsonl`).
4. **Этап 4:** Обновить `crates/ai-wake-proxy/src/main.rs` (однократный парсинг MAC + cooldown 5 сек на отправку WoL).
Используйте код с осторожностью.
5. Критерий приёмки: cargo test --workspace проходит без единого предупреждения компилятора; все новые проверки (блокировка auto и tools для untrusted_persona, блокировка спецтокенов <|channel> и Base64, маскирование 127.0.0.1:11441 на выходе, миграция trust_tier в SQLite) покрыты unit-тестами.
