# TODO — ai-gateway / ai-wake-proxy

Спецификация: `AGENTS.md` (в этом каталоге). Инварианты: **Rust edition 2024**, лицензия **AGPL-3.0-or-later**, зависимости **только через `cargo add`** (не вписывать версии вручную; справки по инструментам — `/development/_catalog/docs/справки/`). Любая тяжёлая работа (DB/сеть/D-Bus/асинхронщина) — через tokio, фоновые записи в SQLite только через канал `tokio::sync::mpsc`, без блокировки отдачи токенов.

Контур разделения: `ai-gateway` — на LLM-сервере (порт **11440**); `ai-wake-proxy` — на внешнем узле 24/7 (только WoL + удержание соединения).

---

## Фаза 1 — Каркас Cargo workspace (✅ 2026-11-30: 16 тестов зелёные, 0 предупреждений; E2E на живых бэкендах 11441/11442 проверен — discovery, fuzzy-роутинг, стрим, телеметрия, экспорт JSONL, wake-прокси)

- [x] Корневой `Cargo.toml`: workspace с участниками `crates/ai-gateway` и `crates/ai-wake-proxy`, `edition = "2024"`, `license = "AGPL-3.0-or-later"`
- [x] `crates/ai-gateway`: `main.rs` (axum-сервер, точка входа OpenAI-compatible API на 11440) + `lib.rs` с модулями-заглушками: `config`, `discovery`, `matcher`, `router`, `audit`, `stream_guard`, `telemetry`, `power`
- [x] `crates/ai-wake-proxy`: минималистичный крейт, **без тяжёлых зависимостей** (без axum/zbus/sqlx; максимум tokio + лёгкий HTTP)
- [x] Зависимости `ai-gateway` через `cargo add`: `tokio` (features full), `axum`, `reqwest` (features `stream`, `json`), `serde` + `serde_json`, `toml`, `sqlx` (features `sqlite`, `runtime-tokio`, `macros`), `zbus`, `tracing`, `tracing-subscriber`
- [x] `LICENSE` — полный текст AGPL-3.0
- [x] `config.example.toml` — параметры разделены по полям, не слиты в URL:
  - `[gateway]` `host = "127.0.0.1"`, `port = 11440`
  - `[[backends]]` по одному на `llama-server`: `name`, `host`, `port` (напр. 11441 / 11442), `systemd_unit`, `models_hint`
  - `[router]` модель-классификатор для `auto` (Gemma 4), таймаут классификации
  - `[power]` `idle_timeout_sec`
  - `[wake]` `mac`, `wake_timeout_sec`, хост/порт гейтвея для health-проб
- [x] CLI-флаг `--export-jsonl <path>` (экспорт диалогов на обучение QLoRA) — заглушка на этапе каркаса
- [x] `cargo check --workspace` проходит **без ошибок и предупреждений**

## Фаза 2 — Foundation (конфиг, телеметрия, аудит) (✅ 2026-11-30: /proc-аудит PID/cmdline, docker.sock имя+образ контейнера, экспорт с фильтром user_feedback; 13 тестов audit/sse/telemetry зелёные, живой E2E с именами процессов)

- [x] `config.rs`: разбор/валидация TOML из `config.example.toml`; явные ошибки при отсутствии бэкендов/кривых путях; host/port/endpoint отдельными полями
- [x] `telemetry.rs`: SQLite в режиме **WAL**, две таблицы по схеме инвариантов AGENTS.md §2:
  - `inference_metrics`: `id`, `timestamp`, `client_ip`, `client_type` (`host_pid` | `docker_container` | `lan_vpn`), `client_name`, `requested_model`, `resolved_model`, `backend_port`, `prompt_tokens`, `completion_tokens`, `ttft_ms`, `prefill_tps`, `decode_tps`, `status` (`ok` | `stream_guard_aborted` | `backend_error`)
  - `dialog_trajectories`: `id`, `session_id`, `timestamp`, `model`, `messages_json` (полный массив OpenAI/ChatML), `tool_calls_json`, `response_text`, `is_clean` (false при срабатывании Stream Guard), `user_feedback` (nullable int — фильтр лучших траекторий для .jsonl)
  - фоновый воркер записи через `mpsc`-канал; экспорт `dialog_trajectories` (тогда, где `is_clean` и по `user_feedback`) в JSONL через CLI-флаг
- [x] `audit.rs`: на каждый запрос — `client_ip`, `User-Agent`, целевая модель, время выполнения;
  - локальный запрос (`127.0.0.1`/интерфейс хоста): по порту сокета через `/proc/net/tcp` + `/proc/[pid]/fd` → **PID и cmdline** процесса (напр. `omp`);
  - подсеть Docker (`docker0` / `br-*`): через HTTP API на `/var/run/docker.sock` → **имя и образ контейнера** (напр. `hindsight`);
  - остальное — `lan_vpn`; результат классификации → `client_type`/`client_name` в метриках

## Фаза 3 — Intelligence (discovery, matcher, router) (✅ 2026-11-30: systemd-состояние юнитов через D-Bus `GetUnit`/`ActiveState` с fallback `systemctl is-active`; /status показывает unit_active; агрегация /v1/models по живым бэкендам; живой E2E: активные юниты → true, inactive → false)

- [x] `discovery.rs`: опрос юнитов `systemd` (D-Bus `zbus`, `systemctl` как fallback) + пробы `GET /health` и `GET /v1/models` сконфигурированных бэкендов (`127.0.0.1:11441`, `127.0.0.1:11442`); агрегация **только реально работающих** моделей в единый `GET /v1/models` + виртуальная модель `auto`; эндпоинт `GET /status` для фонового «второго пилота» (AGENTS.md §4)
- [x] `matcher.rs`:
  - нормализация имён GGUF: снять `.gguf`, шарды `-00001-of-00002`, теги квантов/меток (`IQ3_S`, `Q4_K_M`, `GSQ-RCO`, `abliterated`, `heretic`, `qat`);
  - нечёткий поиск: Subset Match + Jaccard/Levenshtein;
  - тесты на эталонные запросы: `qwen 3.8 flash next`, `gemma 4 26b`, `qwen 3.8 35b a3b` → безошибочное попадание в запущенный сервис
- [x] `router.rs`:
  - конкретная модель → прямой прокси на её бэкенд (стриминг SSE насквозь);
  - `"model": "auto"` → эвристики: `image_url` → Gemma 4; большой контекст / трейсбеки ошибок → Qwen 3.8; иначе fallback-классификация лёгкой моделью (Gemma 4, `max_tokens: 1`, ожидаемый ответ `FAST`/`HEAVY`); пересылка исходного запроса прозрачно, без мутирования

## Фаза 4 — Safety & Power (stream guard, сон хоста) (✅ 2026-11-30: guard — 5 детекторов в окне 200 (полосы/NaN-кашка/n-gram/битый UTF-8), обрыв с 502 + `status=stream_guard_aborted`/`is_clean=false` (живой E2E на фейковом битом бэкенде); уведомления notify-send+webhook (webhook получен, notify-send exit 0); power — сессии logind по D-Bus `ListSessions` (в systemd 258+ seat — строка) с fallback loginctl, `Suspend(interactive=false)` — синхронный ответ/отказ при ингибиторах (логин1 берёт bool, не режимную строку) + fallback systemctl; живые сверки dbus==cli зелёные)

- [x] `stream_guard.rs`: потоковый разбор SSE-чанков, скользящее окно **200 символов**; детекторы: NaN-токены (`&22,#+."$'10"`), символьные полосы (`//////`), зацикливание n-грамм, взрыв битого UTF-8; при срабатывании — мгновенный обрыв стрима, структурированная ошибка **502 Bad Gateway** (мусор не попадает в память агента), дамп в лог, `notify-send`/webhook, запись `status=stream_guard_aborted` + `is_clean=false`
- [x] `power.rs`: атомарный счётчик активных запросов по всем бэкендам; при 0 дольше `idle_timeout_sec` **и** отсутствии интерактивных сессий (`loginctl` / `org.freedesktop.login1` через D-Bus) — `Suspend` через `org.freedesktop.login1.Manager`

## Фаза 5 — ai-wake-proxy + верификация

- [x] `ai-wake-proxy`: при входящем соединении — `GET /health` гейтвея с таймаутом **300 мс**; если сервер спит — Magic Packet (WoL) на `mac` из конфига, удержание соединения клиента, polling `/health` каждые **500 мс** до `wake_timeout_sec`, затем прозрачное проксирование исходного HTTP-запроса
- [x] systemd-юниты (user/service) для `ai-gateway` на сервере и `ai-wake-proxy` на внешнем узле (2026-11-30: `deploy/*.service`, `~/.config/systemd/user/ai-gateway.service` включён и активен, /v1/models + fuzzy + телеметрия через сервис проверены; wake-proxy — файл для внешнего узла, на сервере не включается)
- [x] E2E smoke-тест на живых бэкендах (2026-11-30, всё через systemd-сервис на 11440): агрегация `/v1/models` + `auto` ✓; fuzzy `gemma 4 26b` → WaifuGemma ✓; `auto`-FAST (короткий запрос → Gemma, id=3) и `auto`-HEAVY (python-`Traceback` → Qwen@11442, id=5) ✓; обрыв битого стрима → SSE-ошибка 502 + `status=stream_guard_aborted`/`is_clean=false` + webhook ✓; аудит клиента `curl (pid …)` ✓; `--export-jsonl` — 5 чистых траекторий ✓
- [ ] Проверка сценария сна: простой → Suspend; запрос с внешнего узла → WoL → удержание → ответ (логика гата проверена: активная wayland-сессия на tty2 блокирует Suspend по дизайну; полный цикл требует физического suspending сервера — вне сессии, при участии человека)

## Фаза 6 — Переработка (Gemini) + firewall API-ключей + прокси эмбеддингов (✅ 2026-12-01: 36+2 теста зелёные, `cargo clippy --workspace --all-targets -- -D warnings` чище; E2E на тестовом порту с фейк-бэкендом эмбеддингов + живой chat с ключом против реального Gemma; новый релизный бинарь установлен в системный юнит и работает на 11440)

- [x] Переработка ядра (`cbaee82`): `firewall.rs` — контуры доверия `TrustTier` (`trusted_dev` / `internal_service` / `untrusted_persona`), `TierPolicy` (лимиты, `allowed_models`, DLP-фильтры ввода), per-tier семафоры, заголовок `x-trust-tier`, `MetricStatus::FirewallBlocked`, системный юнит `systemd/ai-gateway.service`
- [x] `POST /v1/embeddings`: прозрачный прокси на `[embeddings]`-бэкенд (host/port/endpoint раздельно, `url()` по конвенции webhook); `PowerManager::begin()` первой — сервер не уснёт во время генерации; permit контурного семафора; `model_name` подставляется при пустом `model` в запросе; `Authorization` пробрасывается; 403 для `untrusted_persona`, 503 при `embeddings.enabled = false`, 502 при недоступности бэкенда; метрика (`trust_tier`, `client_name` = имя ключа, `backend_port`) + audit-лог на каждый проксируемый запрос
- [x] `EmbeddingsConfig` в `config.rs` (`enabled`/`host`/`port`/`endpoint`/`model_name`/`timeout_sec`, дефолты `127.0.0.1:8081/v1/embeddings`, `bge-large-en-v1.5-f16.gguf`); валидация: порт ≠ 0, endpoint с ведущим `/`
- [x] API-ключи в `[firewall]`: `require_api_key` + `[[firewall.api_keys]]` (`name`, `token_env` / `token`, `trust_tier`); `resolve_auth_tier()` — Bearer-токен матчится по `token_env` (env приоритетнее инлайна), совпавший ключ задаёт контур и `client_name` **поверх** IP-эвристики аудита (в `chat` и `embeddings`); 401 `missing_api_key` / `invalid_api_key`; `validate()` требует хотя бы один ключ с токеном при `require_api_key = true`
- [x] `TierPolicy::is_model_allowed`: нечувствительный к разделителям подстрочный матч (`gemma 4 26b` → `WaifuGemma4-26b-…gguf`, шарды `…-00001-of-00002-…`); раньше обычный `contains` не работал из-за пробелов/дефисов
- [x] Секреты вне Git: `token_env` + `EnvironmentFile=-/etc/ai-gateway/secrets.env` в `systemd/ai-gateway.service`; `config.example.toml` — `[embeddings]`, `require_api_key = true`, три эталонных ключа

## Фаза 7 — OpenAI-совместимые формы API, watchdog бэкендов, мультимодальный мост LFM3-Omni (✅ 2026-12-01–02, `9daf056`: `/v1/completions`, `/v1/responses` (стрим через инкрементальный разделитель строк SSE), `/v1/usage` + totals-24ч, файлы (CRUD-заглушки), rerank/images 501, WebSocket `/ws/v1/chat/completions` и `/v1/realtime` (омни-мост); `watchdog.rs` — слоты llama-server, эрпейс зависшего слота → RestartUnit с cooldown, `gateway_events` в БД; capabilities бэкендов через `/props`; 52 теста, clippy -D чист, REUSE 40/40)

- [x] `compat.rs` — адаптеры ChatML↔Completions/Responses (нестрим + стрим), один `data: [DONE]` после `response.completed`
- [x] `watchdog.rs` — ActivityLedger, `/slots` (erase зависшего слота), token-stall, cpu-spin L2-рестарт, события в `inference_metrics`-схеме (`gateway_events`)
- [x] Мост LFM3-Omni: image/audio→описание для текстовых моделей, TTS для audio-модальности, realtime-прокси при включённом omni / мост при выключенном
- [x] WS-эндпоинты (`/ws/v1/chat/completions`, `/v1/realtime`) — E2E с фейк-бэкендом

## Фаза 8 — fix_1: ложные рестарты watchdog, прогрев модели, тихий notify-send (✅ 2026-12-02, `25a953b`: 52 теста зелёные, clippy -D чист, E2E warmup 200/быстрый 404/503 model_loading на фейк-бэкенде)

- [x] `firewall.rs`: `template_token_injection` только при `enable_input_guard = true` (trusted_dev больше не ловит 400 на `<|turn>`)
- [x] `watchdog.rs`: перед cpu-spin-рестартом — grace `startup_grace_sec = 90` с момента старта юнита (`systemctl show -p ExecMainStartTimestamp`) и `/slots is_processing`; пропуски логируются с причиной (видно, когда трафик идёт мимо шлюза)
- [x] `main.rs`: вместо мгновенного 404 — прогрев привязанного бэкенда (poll `/health` ≤30 с шаг 1 с, повторное резервирование), по таймауту 503 `model_loading`; 404 чужих имён мгновенный, в лог пишется список живых моделей
- [x] `main.rs`: `notify-send` только при GUI-сессии (`DISPLAY`/`WAYLAND_DISPLAY` + `DBUS_SESSION_BUS_ADDRESS`)
- [x] `[watchdog] startup_grace_sec = 90` в `config.example.toml`/`config.toml`

## Фаза 9 — SafeAgents Tool-Call Guardian (спека §6) (✅ 2026-12-02)

- [x] `[firewall.guardian]` + `guardian.rs`: declared-tools, чёрный список секретов/env-дампов/обхода прокси, allowlist хостов по контексту диалога, анти-reward-hacking для `internal_service`
- [x] Soft-block tool_calls (нестрим: перезапись ответа; стрим: буфер до завершения args) + `ToolCallBlocked` в телеметрию/лог
- [x] E2E guardian + коммит
