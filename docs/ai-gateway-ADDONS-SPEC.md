# Техническое дополнение для `ai-gateway`: Разграничение контуров (`Dev` vs `External Persona`), контроль целостности весов и двусторонний Firewall

Этот документ описывает точечные доработки для **уже реализованного и работающего** проекта `ai-gateway` (`127.0.0.1:11440`), чтобы безопасно подключить к нему публичную платформу `persona-chat-platform` (`Web <-> Telegram`), не нарушая работу вашего приватного контура (`OMP`, `Qwen 3.8 Flash Next`, `Hindsight`, `QLoRA` экспорт).

---

## 1. Проблема, которую решаем
Сейчас `ai-gateway` (порт `11440`) агрегирует оба бэкенда (`11441` — `WaifuGemma4`, `11442` — `Qwen 3.8 Flash Next`), поддерживает виртуальную модель `auto` и пишет все диалоги в `dialog_trajectories` для будущего обучения `QLoRA`.
При подключении `persona-chat-platform` (куда приходят внешние пользователи из интернета и Telegram) возникают 3 риска:
1. **Утечка доступа к тяжёлым моделям:** Если внешний сервис по ошибке или из-за инъекции запросит `"model": "auto"` или `"qwen 3.8 flash next"`, он займёт слоты `Qwen 3.8 Flash Next` (`11442`) и получит доступ к рабочей модели разработчика.
2. **Загрязнение обучающего датасета (`dialog_trajectories`):** Бытовая переписка внешних пользователей с сайта попадёт в `gateway.db` вместе с вашими техническими сессиями программирования.
3. **Вредоносные промпт-инъекции на уровне шлюза:** Даже если в `persona-security` есть свой фильтр, `ai-gateway` должен иметь независимый последний рубеж обороны («сэндвич безопасности»).

---

## 2. Необходимые изменения в `ai-gateway`

### 2.1. Конфигурация зон доступа (`config.rs` и `config.example.toml`)
Добавить в `config.toml` секцию `[[zones]]` (политика маршрутизации по зонам клиентов):

```toml
# Зоны доступа к шлюзу (разграничение контура разработчика и внешних сервисов)
[[zones]]
name = "dev"
# Если заголовок X-Gateway-Zone не передан с localhost/docker — по умолчанию считается "dev"
default_for_local = true
allowed_models = ["*"]
allow_auto = true
record_trajectories = true

[[zones]]
name = "external-persona"
# Токен читается из переменной окружения (защита от подделки заголовка локальными процессами)
token_env = "PERSONA_GATEWAY_TOKEN"
# Строгий белый список: разрешена только модель персонажа
allowed_models = ["gemma 4 26b", "WaifuGemma4-26b-a4b-v1.i1-Q4_K_M.gguf"]
allow_auto = false
# Не смешивать внешние чаты с обучающим датасетом разработчика
record_trajectories = false
max_tokens_cap = 250
```

### 2.2. Идентификация зоны в `audit.rs` и фильтрация в `router.rs`
* **В `audit.rs`:**
  * Расширить `ClientType`: добавить вариант `ExternalPersona` (определяется по заголовку `X-Gateway-Zone: external-persona` + проверке токена из `token_env` через constant-time сравнение `subtle::ConstantTimeEq`).
  * Если заголовок `X-Gateway-Zone: external-persona` передан без валидного токена — возвращать `401 Unauthorized`.
* **В `router.rs`:**
  * Перед вызовом `matcher.rs` проверять политику зоны:
    * Если `zone.allow_auto == false` и запрошено `"model": "auto"` → мгновенный отказ `403 Forbidden` с записью в лог аудита.
    * Если разрешённая модель не входит в `zone.allowed_models` → отказ `403 Forbidden`.
    * Если задан `zone.max_tokens_cap`, принудительно ограничивать `max_tokens = min(req.max_tokens, zone.max_tokens_cap)` (защита от DoS на слоты GPU).

### 2.3. Разделение телеметрии в `telemetry.rs`
* В `inference_metrics` записывать `client_type = "external_persona"` (чтобы вы видели нагрузку от сайта/Telegram на GPU, TTFT и tokens/sec).
* В `dialog_trajectories` записывать диалог **только если `zone.record_trajectories == true`** (то есть для `external-persona` запись в `gateway.db` пропускается — у `persona-chat-platform` свой экспорт JSONL).

### 2.4. Расширение `stream_guard.rs` -> `firewall.rs` (Входной периметр на шлюзе)
В дополнение к уже работающему потоковому `Stream Guard` на выходе добавить лёгкую детерминированную проверку входящего JSON в `POST /v1/chat/completions` для зоны `external-persona`:
* Блокировка (`400 Bad Request`) при обнаружении в пользовательских сообщениях неэкранированных управляющих токенов шаблона (`<|turn>`, `<turn|>`, `<|channel>`, `<channel|>`, `<|tool_call>`, `<|im_start|>`, `<|system|>`).
* Проверка SHA-256 контрольных сумм файлов `.gguf` при старте `ai-gateway` (опциональное поле `sha256` в `[[backends]]` для защиты от подмены весов модели).

### 2.5. Доработка `power.rs` (Учёт внешней активности)
* Убедиться, что запросы из зоны `external-persona` корректно инкрементируют атомарный счётчик активных запросов (`in_flight`), чтобы `Idle Power Manager` не усыплял сервер во время активного диалога пользователя в веб-чате или Telegram.
