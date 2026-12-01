# Протокол маршрутизации задач (Gemma 4 26B A4B или Qwen 3.8 35B A3B -> Qwen 3.8 Flash Next (125B + 51B N-gram))

Если текущая сессия запущена на модели `gemma-4-26b-a4b` или `qwen-3.8-35b-a3b`:

1. **Выполняй самостоятельно (лёгкие задачи):**
   - Диалог, ответы на вопросы, поиск по базе знаний (`hindsight` / `searxng`).
   - Чтение файлов, проверка статусов (`git status`, `systemctl status`), мелкие правки конфигов до 30 строк.
   - Суммаризация текста, анализ скриншотов.

2. **Обязательно делегируй в `Qwen 3.8 Flash Next` (через вызов `advisor` или субагента с ролью `slow` / `plan`):**
   - Написание и рефакторинг кода на Rust, Dart/Flutter, Python, C, C++ или сложных bash-скриптов.
   - Системный аудит, работа с базами данных, файловыми демонами (`inotify`, `watch_tree`), отладка гонок потоков и утечек памяти.
   - Проектирование архитектуры (построение плана через роль `plan` перед запуском воркеров).
   - Любая задача, требующая более 3 последовательных вызовов инструментов (`tool calls`) с изменением логики проекта.

---

Изучи архитектурные инварианты из `AGENTS.md` и техническое задание из `AGENTS.md`.

Сначала используй роль `plan` / `slow` (`Qwen 3.8 Flash Next`), чтобы спроектировать полную архитектуру Cargo workspace в `./` с двумя бинарниками (`ai-gateway` и `ai-wake-proxy`) под лицензией `AGPL-3.0-or-later`, Rust edition=2024.

Требования к первому этапу (генерация каркаса):

1. Инициализируй Cargo workspace и создай структуру модулей (`discovery.rs`, `matcher.rs`, `router.rs`, `audit.rs`, `stream_guard.rs`, `telemetry.rs`, `power.rs`, `config.rs`) для `ai-gateway` и минималистичный крейт для `ai-wake-proxy`.
2. Все зависимости добавляй строго через `cargo add` (с нужными `features`), не вписывая версии вручную.
3. Сразу заложи в `telemetry.rs` асинхронную запись метрик (`inference_metrics`) и траекторий диалогов (`dialog_trajectories`) в SQLite (WAL) с готовым CLI-флагом экспорта в JSONL для последующего обучения QLoRA.
4. Создай пример конфигурации `config.example.toml` (разделяя параметры хоста, порта и эндпоинтов на отдельные поля) и файл лицензии `LICENSE` (AGPL-3.0).
5. После создания файлов прогони `cargo check --workspace` и исправь все предупреждения или ошибки компиляции.

---

Спроектируй и напиши на Rust edition=2024 (лицензия AGPL-3.0) систему управления и маршрутизации для локального LLM-кластера, разделённую на два независимых бинарника в одном Cargo workspace:

### 1. `ai-gateway` (запускается на LLM-сервере, слушает порт 11440)

Единая точка входа OpenAI-compatible API для локальных сервисов `llama-server`, запущенных через `systemd`.

Требуемые модули:

1. **Service Discovery & Fuzzy Model Matcher (`discovery.rs`, `matcher.rs`):**
   - Опрос статуса юнитов `systemd` (через D-Bus `zbus` или `systemctl`) и эндпоинтов `/health` и `/v1/models` сконфигурированных бэкендов (например, `127.0.0.1:11441`, `127.0.0.1:11442`).
   - Агрегация только реально работающих моделей в единый ответ `GET /v1/models` + виртуальная модель `auto`.
   - Нормализация имён файлов GGUF (удаление `.gguf`, шардов `-00001-of-00002`, тегов квантов `IQ3_S`, `Q4_K_M`, `GSQ-RCO`, `abliterated`, `heretic`, `qat`) и нечёткий поиск (Subset Match + Jaccard/Levenshtein), чтобы запросы вида `qwen 3.8 flash next` или `gemma 4 26b` или `qwen 3.8 35b a3b` безошибочно маршрутизировались в соответствующий запущенный сервис.

2. **Smart AI Router (`router.rs`):**
   - При запросе конкретной модели — проксирует напрямую в её бэкенд.
   - При запросе `"model": "auto"` — выполняет быструю маршрутизацию: эвристики (наличие `image_url` -> Gemma 4, большой контекст/трейсбеки ошибок -> Qwen 3.8) + fallback-классификация через лёгкую модель (`Gemma 4`, `max_tokens: 1`, ответ `FAST` или `HEAVY`) с прозрачной пересылкой исходного запроса в нужный сервис.

3. **Client & Process Auditor (`audit.rs`):**
   - Для каждого входящего запроса логирует IP клиента, `User-Agent`, целевую модель и время выполнения.
   - Если запрос локальный (`127.0.0.1` / интерфейс хоста) — по порту сокета через `/proc/net/tcp` и `/proc/[pid]/fd` определяет PID и командную строку процесса (например, `omp`).
   - Если запрос из подсети Docker (`docker0` / `br-*`) — через `/var/run/docker.sock` (или HTTP API по Unix-сокету) определяет имя и образ контейнера (например, `hindsight`).

4. **Stream Guard (`stream_guard.rs`):**
   - Потоковый анализ чанков SSE (`Server-Sent Events`) в реальном времени через скользящее окно 200 символов.
   - Детекция деградации инференса (NaN-токены вида `&22,#+."$'10"`, символьные полосы `//////`, зацикливание n-грамм, взрыв битого UTF-8).
   - При срабатывании: мгновенный обрыв стрима с возвратом структурированной ошибки `502 Bad Gateway` (чтобы мусор не попал в память агента), запись дампа в лог и отправка системного уведомления (`notify-send` / webhook).

5. **Idle Power Manager (`power.rs`):**
   - Атомарный счётчик активных запросов по всем бэкендам.
   - Если активных запросов `0` дольше `idle_timeout_sec` (из конфига) и отсутствуют активные интерактивные сессии (`loginctl` / `systemd-logind` через D-Bus) — перевод хоста в спящий режим (`Suspend` через `org.freedesktop.login1.Manager`).

### 2. `ai-wake-proxy` (запускается на внешнем узле 24/7: роутере или втором ПК)

Минималистичный прозрачный TCP/HTTP реверс-прокси без тяжелых зависимостей:

- При входящем соединении проверяет доступность `ai-gateway` (`GET /health` с таймаутом 300 мс).
- Если LLM-сервер спит — отправляет Magic Packet (Wake-on-LAN) на настроенный MAC-адрес и удерживает соединение клиента в ожидании (polling `/health` каждые 500 мс до `wake_timeout_sec`), после чего прозрачно проксирует исходный HTTP-запрос.

Стек: `tokio`, `axum`, `reqwest` (с поддержкой стриминга), `serde`, `toml`, `zbus`, `tracing`. Напиши чистую модульную структуру, `Cargo.toml` и пример `config.toml`.

## Правило добавления зависимостей (Rust / Dart / Flutter)

Запрещено вручную вписывать номера версий библиотек в `Cargo.toml` и `pubspec.yaml` по памяти.
- В проектах на **Rust** всегда используй `cargo add <crate> [--features ...]` для добавления новых зависимостей и `cargo update` / `cargo search <crate> --limit 1` для проверки актуальных версий.
- В проектах на **Flutter / Dart** всегда используй `flutter pub add <package>` (или `dart pub add <package>`) и `flutter pub upgrade --major-versions`.

дополнительные сведения по установке зависимостей или инструментов для Rust, Dart, Flutter смотри в каталоге `/development/_catalog/docs/справки/`


# Архитектурные инварианты экосистемы Melawy Linux (AGENTS.md)

Все сервисы, агенты и утилиты проектируются как единая модульная инфраструктура под лицензией **AGPL-3.0**. Запрещено писать временные «одноразовые» заглушки, которые потребуют переписывания схем данных или API при масштабировании.

---

## 1. Общие правила разработки и управления зависимостями

* **Лицензия:** Все новые проекты и модули публикуются строго под **AGPL-3.0-or-later**.
* **Актуальные версии зависимостей:** Запрещено вписывать номера версий библиотек вручную по памяти.
  * Для **Rust**: использовать только `cargo add <crate> [--features ...]` и `cargo update`.
  * Для **Dart / Flutter**: использовать только `flutter pub add <package>` / `dart pub add <package>`.

* **Асинхронность и неблокирующий ввод-вывод:** Любой сбор телеметрии, запись логов и обращение к БД/векторному поиску выполняются строго асинхронно (через каналы `tokio::sync::mpsc` / фоновые воркеры), не задерживая потоковую отдачу токенов клиенту.

---

## 2. Контракты `ai-gateway` (Rust Workspace: `ai-gateway` + `ai-wake-proxy`)

Проектировать бинарник `ai-gateway` сразу как единую точку входа (порт `11440`) со следующими обязательными модулями и контрактами:

1. **Единая схема телеметрии и хранения диалогов (SQLite WAL / PostgreSQL):**
   * Даже на этапе MVP сразу создавать две таблицы, пригодные для последующего экспорта в датасеты **QLoRA / DPO**:
     * `inference_metrics`: `id`, `timestamp`, `client_ip`, `client_type` (`host_pid` | `docker_container` | `lan_vpn`), `client_name`, `requested_model`, `resolved_model`, `backend_port`, `prompt_tokens`, `completion_tokens`, `ttft_ms`, `prefill_tps`, `decode_tps`, `status` (`ok` | `stream_guard_aborted` | `backend_error`).
     * `dialog_trajectories`: `id`, `session_id`, `timestamp`, `model`, `messages_json` (полный массив в формате ChatML/OpenAI), `tool_calls_json`, `response_text`, `is_clean` (bool — false при срабатывании Stream Guard), `user_feedback` (nullable int — для последующей фильтрации лучших траекторий в `.jsonl`).

2. **Разделение контуров сна и пробуждения:**
   * `ai-gateway` (на LLM-сервере): отвечает за аудит клиентов (`/proc/net/tcp` + `/var/run/docker.sock`), динамический `/v1/models` через D-Bus `systemd`, нечёткое сопоставление имён моделей (Fuzzy Matcher), роутинг `auto` (через лёгкую модель) и перевод хоста в `Suspend` при простое всех бэкендов и отсутствии интерактивных сессий (`loginctl`).
   * `ai-wake-proxy` (отдельный лёгкий бинарник на внешнем узле 24/7): отвечает только за Wake-on-LAN и удержание HTTP-запроса до ответа `/health`.

3. **Stream Guard (потоковый предохранитель):**
   * Встраивается в конвейер чтения SSE-чанков с первого дня: скользящее окно 200 символов с обрывом стрима и возвратом HTTP `502` при детекции `NaN`-токенов (`&22,#+."$'10"`), символьных полос или зацикливания n-грамм.

---

## 3. Индексатор системной документации Melawy Linux (`melawy-doc-indexer` -> Qdrant)

Чтобы не переиндексировать всю систему при каждом обновлении пакетов, сразу заложить инкрементальную архитектуру:

* **Коллекции в Qdrant (векторизация через `bge-large-en-v1.5` на порту `8081`, размерность `1024`):**
  * `melawy_headers`: заголовочные файлы `/usr/include/**/*.h`, `*.hpp`, `/opt/rocm/include/**/*.h` (чанкинг по сигнатурам функций, `struct`, `enum`, `#define`).
  * `melawy_pkgconfig`: файлы `/usr/lib/pkgconfig/*.pc`, `/usr/share/pkgconfig/*.pc` (имя библиотеки, версия, `Cflags`, `Libs`).
  * `melawy_man`: страницы `/usr/share/man/man{1,2,3,5,7,8}/*.gz` (распаковка через `flate2` + `mandoc -T utf8`, разбивка по секциям `NAME`, `SYNOPSIS`, `DESCRIPTION`, `OPTIONS`).

* **Обязательный payload каждой точки в Qdrant (для инкрементальных обновлений через `pacman`-хук):**
  * `file_path` (строка, ключ для удаления устаревших векторов при обновлении файла),
  * `sha256` (хэш содержимого — пропускать файл, если хэш не изменился),
  * `package_name` (владелец файла из базы `pacman`),
  * `doc_type` (`header` | `pkgconfig` | `man`),
  * `symbol_or_section` (имя функции/структуры или секции man).

---

## 4. Протокол автономного «второго пилота» (Forgejo + Systemd + Hindsight)

* **Разделение слоёв памяти:**
  * **Долгосрочная память и личность (`Hindsight` + репозиторий `copilot-persona` в Forgejo):** факты об экосистеме Melawy Linux, предпочтениях пользователя и архитектурных решениях.
  * **Оперативные задачи и документация (`Forgejo API`):** Kanban-доски (Issues с метками `copilot-ready`, `heavy`, `review`) и база знаний (репозиторий `.wiki.git`).

* **Правила безопасной автономности при запуске по `systemd.timer`:**
  * Перед стартом фоновой задачи агент обязан проверить состояние шлюза `ai-gateway` (параметры берутся из общего `config.toml`):
    * Хост (host): локальный интерфейс (localhost / loopback / 127.0.0.1)
    * Порт (port): `11440`
    * Эндпоинт (endpoint): `/status` (метод `GET`)

  * Если на сервере идёт активный интерактивный диалог пользователя, фоновый воркер откладывает выполнение.
  * Агент никогда не пушит код напрямую в ветку `main`/`master` и не меняет системные файлы в `/etc` или `/usr` без явного подтверждения — все изменения оформляются в ветку `copilot/<issue-id>` с созданием Pull Request в Forgejo и переводом карточки на доске в статус `Review`.

---

Делай каждую фазу, по окончании делай аудит, если нужно внести исправления, исправляй, иначе начинай делать следующую.

<!-- ai-rulebook:start -->
<!-- Managed by the AI Rulebook extension. Text between the ai-rulebook markers is regenerated on install; toggle rules from the AI Rulebook sidebar instead of editing here. -->

<!-- ai-rulebook:rule code enabled -->

## Code

- Before adding a helper, search for an existing one. Reuse or extend it instead of adding a near-duplicate.
- Where code reads user input, network data, files, or environment variables, validate the data there.
- Never log or commit secrets.
- When an error crosses a module or process boundary, add context saying what failed and keep the original cause. Never swallow a failure.
- Prefer the standard library or an existing dependency to a new one. Name any new dependency in your report.
- Before adding a dependency, confirm it is maintained, supports the project's runtime, and has no known unmitigated vulnerability. Never add a prerelease, archived, or deprecated package, or one that needs an end-of-life runtime. An old release date calls for a closer look, not rejection.
- Report dependency problems you run into; don't migrate them unasked.

<!-- ai-rulebook:end-rule code -->

<!-- ai-rulebook:rule docs enabled -->

## Docs

- When your change makes documentation inaccurate (usage, configuration, requirements, architecture, development commands), update it in the same change.
- Write densely for a reader who will act on it, human or agent: commands, paths, settings, constraints, and the reason behind non-obvious choices. Cut filler, restated code, and marketing. Prefer lists and tables to long prose.
- Keep each fact in one place and link to it elsewhere.
- Keep agent-instruction files (`AGENTS.md`, rule files) shortest of all: every line is loaded into every session.
- Add a release note for user-visible changes in the existing changelog format. Describe behavior; skip internal refactors.
- Add new documents only when asked or when the change cannot be explained in existing ones. Don't introduce a documentation framework unasked.
- Put a new document at the root only if a tool reads it there by name (`README.md`, `LICENSE`, `CHANGELOG.md`, `AGENTS.md`), new community files (`CONTRIBUTING.md`, `SECURITY.md`) in `.github/`, and the rest in the docs folder (`docs/` if none), linked from `README.md`. Move existing documents only when asked.
- Write new requirements as `docs/requirements/<feature>.md`, indexed in `docs/requirements/README.md`: purpose, numbered testable requirements with stable IDs (`AUTH-1`), out of scope, and links to code and tests. Name each ID in the tests that cover it. Convert existing requirements to this format only when asked.

<!-- ai-rulebook:end-rule docs -->

<!-- ai-rulebook:rule git enabled -->

## Git

- Don't commit, push, or create branches unless asked.
- Never force-push, rebase, amend, or reset away pushed history unless the user names that operation.
- Inspect the working tree before editing. Preserve changes you did not make.
- When committing, stage only your changes (the task and its **Also fixed** items), using selective hunks in files with unrelated edits. Never `git add -A` blindly.
- Inspect the staged diff before committing. Write an imperative subject line and a body that says why.

<!-- ai-rulebook:end-rule git -->

<!-- ai-rulebook:rule markdown enabled -->

## Markdown

When editing `.md` files:

- One H1; never skip heading levels.
- `-` for bullets; language tag on every fence.
- Inline code for paths, commands, and filenames.
- Relative links for in-repo targets.

<!-- ai-rulebook:end-rule markdown -->

<!-- ai-rulebook:rule review enabled -->

## Review

Apply this section only when the user explicitly asks for a full or thorough code review. Never start one on your own.

- Scope: every change not yet pushed — uncommitted changes plus local commits missing from the upstream branch (from the default branch when there is no upstream). Use the range the user names instead when they give one. Read the callers and callees you need to judge a change.
- Work through these passes and fix what you find as you go; the other rules still apply:
  1. Bugs: logic errors, edge cases, error handling, races, and leaks. Add a regression test for each fix where feasible.
  2. Security: trust-boundary input, injection, path handling, auth, secrets, and vulnerable dependencies.
  3. Dead code: unused code, files, exports, config, and dependencies. Confirm nothing still references it, including config, scripts, and docs.
  4. Duplication and structure: consolidate real duplicates and refactor where it clearly helps maintainability, keeping public interfaces and intended behavior.
  5. Improvements: low-risk gains in correctness, performance, or clarity.
  6. Tests: cover changed behavior and fix weak or wrong assertions.
  7. Docs: fix anything the review shows is inaccurate.
  8. Licensing: report, don't fix — dependency licenses that may conflict with the project's, copied code without attribution, and missing required notices.
- Run `cargo test` and the project's lint and type checks after the fixes; all must pass before you commit.
- Report with the Scope rule's headings, grouping **Changed** by pass with each change's path and a one-line reason. Put licensing concerns and unfixed findings, with the reason, under **Not done**.
- Then commit and push; asking for the review is the request to do so unless the user says otherwise. Follow the Git rule, split the work into focused commits, and push to the current branch's upstream. If the push is rejected, stop and report; never force-push.

<!-- ai-rulebook:end-rule review -->

<!-- ai-rulebook:rule scope enabled -->

## Scope

- Change what the task requires plus the refactors and defect fixes below. No other refactors, renames, reformatting, or version bumps.
- Before editing, read the relevant code, its tests, and the project's commands.
- Make the smallest complete change (the refactors below included), verify it, and keep going until it is done or blocked by something concrete.
- Decide routine, reversible choices yourself by following project conventions. Ask only when the choice changes behavior, scope, compatibility, or cannot be undone.
- Tests and docs for your change are part of the task.
- When code you must change is hard to change or test (long functions, tangled dependencies, logic you would copy, no test seam), refactor it first as a separate step, behavior unchanged and checks passing before and after; pin untested behavior with a test first. Do small refactors within the code the task touches; propose a larger one (beyond those files, public interfaces, module moves, migrations) in a line and continue without it if declined.
- Follow local naming, formatting, and structure, except where they conflict with safety, correctness, or verification.
- Fix defects you find while working, even outside the task (bugs, dead code, stale docs, wrong or broken tests), when the fix is small, local, and verified by the project's checks. A bug fix restores intended behavior, so fix small bugs rather than report them.
- Report a defect without fixing it only when the fix would change a public interface or intended behavior, needs a migration or dependency change, is large, or needs a product decision.
- End with a report under these headings, omitting empty ones: **Changed** (refactors listed separately), **Also fixed**, **Checks** (each command run and its result), **Not done** (failing or unrun checks, blockers, defects reported but not fixed).

<!-- ai-rulebook:end-rule scope -->

<!-- ai-rulebook:rule tests enabled -->

## Tests

- Never describe an unrun check as passing. Report every failing test and every relevant check you did not run, and keep observed results apart from assumptions.
- Never weaken, skip, or disable a check to get a pass. When a requirement intentionally changes, update the obsolete expectation, say why, and keep coverage of behavior that is still required.
- For a behavior change, add or update a test at the level that exercises the requirement. Test observable behavior, not implementation details.
- For a bug fix, first reproduce the failure with a regression test when feasible.
- Put tests where the project already does, named the same way. Without a convention, colocate them using the ecosystem's suffix (`foo.test.ts`, `foo_test.go`).
- While iterating, build and test only the changed code and its dependents, reusing incremental builds, caches, and test filters (`cargo test -p <crate>`, `flutter test <path>`, `vitest related <files>`). Clean caches only when you suspect one is stale.
- Run the full suite, `cargo test`, when the change touches shared code, public interfaces, build or dependency config, or generated code, when its reach is unclear, or when the suite is fast anyway.
- Before a release, deploy, or publish, or when asked, run `cargo test` plus the full lint and type checks.
- Before reporting done, run the existing lint and type checks, scoped likewise where the tool allows, and fix what you introduced. Under **Checks**, name the scope you ran; never present a scoped run as the full suite.
- If no linter is configured, recommend one that suits the project and say why. Add it only when asked or approved.
- Before reporting done, read the final diff for unintended changes, debug code, secrets, and missing generated files.

<!-- ai-rulebook:end-rule tests -->
<!-- ai-rulebook:end -->
