# Промпт запуска Qwen 3.8 Flash Next: Модернизация `ai-gateway` и `ai-wake-proxy` (Изоляция контуров доверия, Input/Output Firewall и телеметрия)

Изучи `AGENTS.md`, `AI_GATEWAY_UPGRADE_SPEC.md` и текущую кодовую базу в `crates/ai-gateway` и `crates/ai-wake-proxy`.

Выполни модернизацию строго по фазам с обязательной проверкой компиляции и тестов (`cargo check --workspace` и `cargo test --workspace`) после каждого этапа.

## Жёсткие инварианты (не нарушать)
1. **Rust `edition = "2024"`**, лицензия **`AGPL-3.0-or-later`** (SPDX-заголовки в каждом новом файле).
2. **Управление зависимостями:** Категорически запрещено вписывать версии крейтов в `Cargo.toml` вручную. Любые новые библиотеки добавляй исключительно через CLI: `cargo add <crate> [--features ...]` и обновляй через `cargo update`.
3. **Раздельные сетевые поля:** В `config.toml` и `config.rs` запрещено хардкодить URL в виде цельных строк — используй только раздельные поля `host`, `port` и `endpoint`.
4. **Безопасность кода:** Никаких `.unwrap()` и `.expect()` в продакшен-коде (`crates/*/src/**`). Все ошибки обрабатывай через `Result` / `Option`.
5. **Ограничение на циклические попытки:** Если компиляция или тест падает с одной и той же ошибкой 2 раза подряд — остановись и проанализируй первопричину по тексту ошибки.

---

## Фаза 1 — Конфигурация `[firewall]`, очистка `Cargo.toml` и новые зависимости
1. В `crates/ai-gateway`:
   * Добавь крейт `unicode-normalization` строго командой:
     `cargo add -p ai-gateway unicode-normalization`
   * Удали блок `[lints.cargo] unused_dependencies = "allow"` из `crates/ai-gateway/Cargo.toml` (все зависимости теперь используются).
2. Обнови `config.example.toml` и `crates/ai-gateway/src/config.rs`:
   * Замени единый `webhook_url` на структуру `WebhookConfig` с раздельными полями `enabled`, `host`, `port`, `endpoint`.
   * Добавь в `BackendConfig` поля `health_endpoint`, `models_endpoint`, `chat_endpoint` со значениями по умолчанию (`/health`, `/v1/models`, `/v1/chat/completions`) и хелперы `health_url()`, `models_url()`, `chat_url()`.
   * Добавь перечисление `TrustTier` (`TrustedDev`, `InternalService`, `UntrustedPersona`), структуру `FirewallConfig` и политики `TierPolicy` (с сохранением `#[serde(deny_unknown_fields)]` и обратной совместимости через `#[serde(default)]`).
3. Проверь компиляцию и существующие тесты конфига: `cargo test -p ai-gateway config`.

## Фаза 2 — Определение контура доверия в `audit.rs` и модуль `firewall.rs`
1. Обнови `crates/ai-gateway/src/audit.rs`:
   * Расширь `ClientIdentity` полем `pub trust_tier: TrustTier`.
   * Реализуй функцию определения контура `resolve_trust_tier(header_val: Option<&str>, client_type: ClientType, proc_name: Option<&str>, default_tier: TrustTier) -> TrustTier`:
     * Если процесс на `127.0.0.1` называется `persona-web` или `persona-tg-bot` — принудительно назначать `TrustTier::UntrustedPersona` (независимо от заголовков).
     * Иначе, если передан валидный заголовок `X-Trust-Tier` — использовать его.
     * Иначе: `ClientType::HostPid` → `TrustTier::TrustedDev`, `ClientType::DockerContainer` → `TrustTier::InternalService`, `ClientType::LanVpn` → `default_tier`.
2. Создай модуль `crates/ai-gateway/src/firewall.rs` и подключи его в `crates/ai-gateway/src/lib.rs`:
   * `check_input(body: &Value, policy: &TierPolicy) -> Result<(), FirewallViolation>`:
     * Проверка суммарной длины промпта (`max_prompt_chars`).
     * Запрет `"tools"` при `policy.allow_tool_calls == false`.
     * Канонизация текста сообщений (Unicode NFC) и очистка невидимых/BiDi символов (`U+200B..U+200F`, `U+202A..U+202E`, `U+FEFF`, теги `U+E0000..U+E007F`).
     * Если `policy.enable_input_guard == true`: блокировка управляющих спецтокенов шаблонов (`<|turn>`, `<turn|>`, `<|channel>`, `<channel|>`, `<|tool_call>`, `<|im_start|>`, `<|im_end|>`, `<|system|>`, `[INST]`, `[/INST]`), детектор Base64-обфускации (`>= 48` непрерывных символов Base64 в `role == "user"`) и эвристики извлечения системного промпта.
   * `sanitize_output(text: &str, enable_dlp: bool) -> (String, bool)`:
     * Вырезание незакрытых или разорванных тегов `<|channel>...<channel|>`.
     * При `enable_dlp == true`: маскирование (`[REDACTED]`) внутренних IP-адресов (`127.0.0.1`, `0.0.0.0`, `192.168.*`, `172.16..31.*`, `10.*`), закрытых портов (`11440`, `11441`, `11442`, `8888`, `6333`, `8081`) и локальных путей (`/development/`, `/home/`, `/etc/`).
3. В `crates/ai-gateway/src/stream_guard.rs` добавь детектор утечек DLP в скользящем окне 200 символов (для контура `UntrustedPersona`), чтобы при попытке модели вывести внутренний IP/порт в SSE-потоке срабатывал `GuardAction::Abort { reason: "output dlp violation" }`.
4. Напиши unit-тесты для `audit.rs`, `firewall.rs` и `stream_guard.rs` (проверка подмены заголовка процессом `persona-web`, блокировка `<|channel>`, Base64, маскирование `127.0.0.1:11441`).

## Фаза 3 — Интеграция в `main.rs` и расширение телеметрии (`telemetry.rs`)
1. Обнови `crates/ai-gateway/src/telemetry.rs`:
   * Добавь поле `pub trust_tier: String` в `MetricRow` и `TrajectoryRow`.
   * При инициализации SQLite в `spawn()` выполни безопасную проверку через `PRAGMA table_info` и при отсутствии колонки выполни `ALTER TABLE inference_metrics ADD COLUMN trust_tier TEXT NOT NULL DEFAULT 'trusted_dev'` и `ALTER TABLE dialog_trajectories ADD COLUMN trust_tier TEXT NOT NULL DEFAULT 'trusted_dev'`.
   * Обнови `export_jsonl`: добавь параметр `trust_tier_filter: Option<&str>` (по умолчанию `Some("trusted_dev")`), чтобы в обучающий датасет QLoRA не попадали траектории из `untrusted_persona` и фоновых сервисов.
2. Обнови `crates/ai-gateway/src/main.rs`:
   * Добавь CLI-флаг `--trust-tier <TIER>` (по умолчанию `"trusted_dev"`) для `--export-jsonl`.
   * Выполняй `audit::identify` **до** маршрутизации запроса (используя быстрый кэш или асинхронный вызов), чтобы сразу знать `TrustTier` и применить `TierPolicy`:
     * Проверка `policy.allow_auto_routing` (при `false` и `"model": "auto"` — возвращать `403 Forbidden`).
     * Проверка `policy.is_model_allowed(&requested, Some(&route.model_id))` (при несовпадении — `403 Forbidden`).
     * Вызов `firewall::check_input(&body, policy)` (при нарушении — `400 Bad Request` + `AbortNotifier`).
     * Ограничение параллельности для `UntrustedPersona` через отдельный `Arc<tokio::sync::Semaphore>` на `policy.max_concurrent_requests` слотов.
   * В нестримящем режиме (`!want_stream`): прогоняй ответ через `StreamGuard` и `firewall::sanitize_output`, извлекай реальные метрики из JSON-объекта `timings` (`prompt_per_second`, `predicted_per_second`, `prompt_n`, `predicted_n`).
   * В стримящем режиме (`want_stream`): фиксируй `ttft_ms` при получении первого непустого токена в SSE-потоке и передавай `stream_options: {"include_usage": true}` в `llama-server` (если клиент не задал иное), чтобы фиксировать `prompt_tokens`, `completion_tokens`, `prefill_tps`, `decode_tps`.
   * Записывай траекторию в `dialog_trajectories` только если `policy.record_to_training_dataset == true` (или с соответствующим `trust_tier`).

## Фаза 4 — Оптимизация `ai-wake-proxy` и финальная верификация
1. Обнови `crates/ai-wake-proxy/src/main.rs`:
   * Вынеси разобранный `[u8; 6]` MAC-адрес в структуру `WakeState` (парсится один раз при старте `main()`).
   * Добавь дедупликацию отправки Magic Packet (`last_wol_sent: tokio::sync::Mutex<Option<std::time::Instant>>` с окном cooldown 5 секунд), чтобы при одновременном приходе нескольких запросов в момент сна сервера не отправлялся шторм дублирующих UDP-пакетов.
2. Запусти полный прогон проверки и тестов по всему workspace:
   * `cargo fmt --check`
   * `cargo clippy --workspace --all-targets -- -D warnings`
   * `cargo test --workspace`
3. Убедись, что все предупреждения и ошибки устранены, и выведи краткий отчёт по изменённым файлам.
