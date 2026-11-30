# ai-gateway

**[English](README.md) | Русский**

OpenAI-совместимый шлюз для локального кластера `llama-server` (llama.cpp) плюс
фронт-прокси с Wake-on-LAN. Единая точка входа на порту **11440** агрегирует все
локально запущенные GGUF-модели, маршрутизирует запросы по (нечётко указанному)
имени модели, обрывает деградировавшие стримы, пишет телеметрию для обучения и
усыпляет хост в простое.

Два бинарника в одном Cargo workspace (Rust edition 2024, AGPL-3.0-or-later):

| Бинарник | Где запускается | Роль |
|---|---|---|
| `ai-gateway` | LLM-сервер (llama.cpp под systemd) | Единая точка входа API, discovery, роутинг, аудит, Stream Guard, управление питанием |
| `ai-wake-proxy` | Внешний узел 24/7 (роутер / второй ПК) | Проба здоровья гейтвея, WoL Magic Packet, удержание соединений клиента до пробуждения сервера |

## HTTP API (`ai-gateway`)

| Эндпоинт | Описание |
|---|---|
| `GET /v1/models` | Живой список моделей: объединение всех здоровых бэкендов (шарды/кванты GGUF нормализуются) + виртуальная `auto` |
| `POST /v1/chat/completions` | Чат в формате OpenAI, стрим (SSE) и без стрима |
| `GET /health` | Проба живости (использует её `ai-wake-proxy`) |
| `GET /status` | Диагностика по бэкендам: состояние systemd-юнита, `/health`, модели, время последней пробы |

## Возможности

- **Discovery сервисов** — состояние systemd-юнитов по D-Bus (`zbus`, откат на
  `systemctl is-active`) плюс живые пробы `/health` и `/v1/models` каждого
  настроенного бэкенда.
- **Нечёткий матчер моделей** — нормализация имён GGUF (срезаются `.gguf`,
  шарды `-00001-of-00002`, теги квантов и редакций вроде `Q4_K_M`, `IQ3_S`,
  `abliterated`) + subset/Jaccard/Levenshtein: `qwen 3.8 flash next`,
  `gemma 4 26b` попадают в нужный экземпляр.
- **Умный роутер** — явное имя модели проксируется напрямую; `"model": "auto"`
  решается эвристиками (картинки → лёгкая vision-модель; трейсбеки ошибок и
  контекст >24 КБ → тяжёлая модель, регистр не учитывается), с fallback-
  классификатором через саму лёгкую модель (`max_tokens: 1`, ответ
  `FAST`/`HEAVY`).
- **Аудит клиентов и процессов** — на каждый запрос: IP клиента, User-Agent,
  целевая модель, время выполнения; локальные вызовы распознаются до PID и
  командной строки через `/proc/net/tcp` + `/proc/[pid]/fd`, docker-контейнеры —
  до имени и образа через `/var/run/docker.sock`.
- **Stream Guard** — скользящее окно 200 символов по SSE-чанкам ловит
  деградацию инференса (символьные полосы вроде `//////`, NaN-кашка, зацикливание
  n-грамм, битый UTF-8). При срабатывании стрим обрывается структурированной
  ошибкой `502`, дамп пишется в лог, траектория помечается грязной, опционально
  летит уведомление на десктоп (`notify-send`) / в webhook.
- **Idle Power Manager** — атомарный счётчик активных запросов; после
  `idle_timeout_sec` без запросов **и** без локальных интерактивных сессий
  (logind по D-Bus, fallback — `loginctl`) хост засыпает (`login1 Suspend(false)`,
  fallback — `systemctl suspend`).
- **Телеметрия** — асинхронно (канал + фоновый воркер, потоковую отдачу токенов
  не блокирует) в SQLite (WAL): `inference_metrics` и `dialog_trajectories` —
  готовые к экспорту в датасеты QLoRA/DPO.

## Быстрый старт

```sh
cargo build --workspace --release
cp config.example.toml config.toml   # затем отредактировать: бэкенды, порты, MAC
./target/release/ai-gateway --config config.toml
```

Требования: Linux с systemd (доступ к D-Bus), экземпляры `llama-server`,
запущенные как systemd-сервисы. `ai-wake-proxy` читает тот же TOML (секция
`[wake]`) и предназначен для внешнего узла 24/7:

```sh
./target/release/ai-wake-proxy --config config.toml
```

### CLI

```text
ai-gateway -c, --config <ПУТЬ>         TOML-конфиг (по умолчанию config.toml)
ai-gateway     --export-jsonl <ПУТЬ>  экспорт чистых траекторий в JSONL (датасет QLoRA) и выход
```

## Конфигурация

Один общий TOML на оба бинарника (неизвестные поля — ошибка). Аннотированный
эталон — [`config.example.toml`](config.example.toml).

| Секция | Кто читает | Ключевые поля |
|---|---|---|
| `[gateway]` | `ai-gateway` | `host`, `port`, `db_path`, `docker_socket`, `notify_on_abort`, `webhook_url` |
| `[[backends]]` | `ai-gateway` | `name`, `host`, `port`, `systemd_unit`, `models_hint`, `probe_timeout_ms` |
| `[router]` | `ai-gateway` | `fast_model`, `heavy_model`, `classifier_model`, `classify_timeout_sec` |
| `[power]` | `ai-gateway` | `idle_timeout_sec`, `suspend_enabled` |
| `[wake]` | `ai-wake-proxy` | `mac`, `gateway_host`, `gateway_port`, `wake_timeout_sec`, интервалы проб/polling, `listen_host/port` |

## Телеметрия и экспорт датасета

Каждая чат-запись добавляет строку в `inference_metrics` (идентификация клиента,
запрошенная/разрешённая модель, порт бэкенда, статус: `ok` |
`stream_guard_aborted` | `backend_error`) и в `dialog_trajectories` (полный
массив сообщений, ответ, tool-вызовы, флаг `is_clean`, опциональный
`user_feedback`).

```sh
ai-gateway --export-jsonl dataset.jsonl   # только чистые диалоги
```

## Развёртывание через systemd

Шаблоны юнитов — в [`deploy/`](deploy/):

```sh
# LLM-сервер (user-сервис):
cp deploy/ai-gateway.service ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now ai-gateway

# Внешний узел (system- или user-юнит, бинарник и конфиг в /opt/ai-wake-proxy):
cp deploy/ai-wake-proxy.service /etc/systemd/system/   # поправить пути
```

## Тесты

```sh
cargo test --workspace                     # 30 юнит-тестов, герметичные
cargo test --workspace -- --ignored        # живые D-Bus-сверки с systemctl/loginctl
```

Ignored-тесты сверяют пути D-Bus с `systemctl is-active` и `loginctl` на текущем
хосте и требуют systemd-машину.

## Лицензия

AGPL-3.0-or-later — см. [LICENSE](LICENSE).
