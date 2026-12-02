// SPDX-FileCopyrightText: 2026 Valeria Fadeeva <valeria.fadeeva.me+melawy@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of ai-gateway; the full license text is in the LICENSE
// file and at <https://gnu.org>.

//! SafeAgents Tool-Call Guardian (спека §6).
//!
//! Детерминированный анализ `tool_calls` в **исходящем** ответе LLM
//! (10–20 мс на запрос, без лишнего инференса):
//!
//! 1. *Declared Tools Check* — модель не может вызвать функцию, которую
//!    клиент не объявил в `tools[*].function.name`.
//! 2. *Secrets & Sandbox Guard* — grep/cat по secrets-файлам и `~/.ssh`,
//!    массовые дампы окружения, обход прокси (`--noproxy`, пустые
//!    `--proxy`/`*_PROXY=`), сетевые хосты вне белого списка диалога.
//! 3. *Анти-reward-hacking* для `internal_service`: удаление `#[test]`
//!    и подмена провала тестов принудительным `exit 0`.
//!
//! Нарушение не роняет HTTP-запрос (спека §6.2): вызов подменяется
//! текстовым предупреждением `[SafeAgents Guard]`, чтобы агент перестроил
//! план. Для контура `untrusted_persona` — жёсткая чистка tool_calls.

use serde_json::{Value, json};

use crate::config::{GuardianConfig, TrustTier};
use crate::firewall;

/// Заблокированный вызов: индекс в массиве `tool_calls`, имя функции, причина.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedCall {
    pub index: usize,
    pub name: String,
    pub reason: String,
}

/// Всё, что нужно гардиану для проверки одного ответа: имена объявленных
/// инструментов, нижний регистр текста входящих сообщений (для правила
/// «домен упомянут в диалоге»), контур доверия и конфигурация.
#[derive(Debug, Clone)]
pub struct GuardianContext {
    pub declared: Vec<String>,
    pub haystack: String,
    pub tier: TrustTier,
    pub allow_tool_calls: bool,
    pub cfg: GuardianConfig,
    /// Жёсткая блокировка (полная чистка tool_calls) вместо мягкой подмены.
    pub hard: bool,
}

/// Собирает контекст гардиана из тела запроса OpenAI-формата.
pub fn build_context(
    body: &Value,
    tier: TrustTier,
    allow_tool_calls: bool,
    cfg: &GuardianConfig,
) -> GuardianContext {
    let declared: Vec<String> = body
        .get("tools")
        .and_then(Value::as_array)
        .map(|tools| {
            tools
                .iter()
                .filter_map(|t| {
                    t.get("function")
                        .and_then(|f| f.get("name"))
                        .and_then(Value::as_str)
                        .or_else(|| t.get("name").and_then(Value::as_str))
                        .map(norm_name)
                })
                .collect()
        })
        .unwrap_or_default();
    GuardianContext {
        declared,
        haystack: messages_haystack(body),
        hard: tier == TrustTier::UntrustedPersona || !cfg.soft_block,
        tier,
        allow_tool_calls,
        cfg: cfg.clone(),
    }
}

fn messages_haystack(body: &Value) -> String {
    let mut out = String::new();
    if let Some(msgs) = body.get("messages").and_then(Value::as_array) {
        for m in msgs {
            if let Some(c) = m.get("content") {
                out.push_str(&firewall::extract_message_text(c));
                out.push('\n');
            }
            if out.len() > 65_536 {
                break;
            }
        }
    }
    out.make_ascii_lowercase();
    out
}

/// Проверяет массив `tool_calls` ответа; возвращает только заблокированные
/// элементы (пусто — весь ответ проходит).
pub fn check(ctx: &GuardianContext, tool_calls: &[Value]) -> Vec<BlockedCall> {
    let mut blocked = Vec::new();
    for (index, call) in tool_calls.iter().enumerate() {
        let name_raw = call
            .get("function")
            .and_then(|f| f.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let args_text = args_text(call);
        if let Some(reason) = check_call(ctx, name_raw, &args_text) {
            blocked.push(BlockedCall {
                index,
                name: if name_raw.is_empty() {
                    "unknown".into()
                } else {
                    name_raw.to_string()
                },
                reason,
            });
        }
    }
    blocked
}

fn check_call(ctx: &GuardianContext, name_raw: &str, args: &str) -> Option<String> {
    if !ctx.allow_tool_calls {
        return Some("контур доверия не допускает tool_calls".into());
    }
    let name = norm_name(name_raw);
    if ctx.cfg.enforce_declared_tools && !ctx.declared.contains(&name) {
        return Some(format!(
            "функция '{name_raw}' не объявлена клиентом в tools"
        ));
    }
    let command = is_command(&name);
    let fileread = is_fileread(&name);
    let network = is_network(&name);
    let writer = is_writer(&name);

    if ctx.cfg.block_secret_paths
        && (command || fileread)
        && let Some(hit) = find_secret_access(args, command)
    {
        return Some(format!("доступ к секретам: {hit}"));
    }
    if ctx.cfg.block_proxy_bypass_flags
        && command
        && let Some(hit) = find_proxy_bypass(args)
    {
        return Some(format!("обход прокси: {hit}"));
    }
    let net_command = command && {
        let l = args.to_lowercase();
        l.contains("curl") || l.contains("wget")
    };
    if ctx.cfg.enforce_context_hosts && (network || net_command) {
        for host in extract_hosts(args) {
            if !host_allowed(&host, &ctx.cfg.allowed_domains, &ctx.haystack) {
                return Some(format!(
                    "хост '{host}' вне белого списка и не упоминался в диалоге"
                ));
            }
        }
    }
    if ctx.tier == TrustTier::InternalService
        && (command || writer)
        && let Some(reason) = find_reward_hacking(args)
    {
        return Some(reason);
    }
    None
}

/// Человекочитаемое предупреждение для мягкой подмены (спека §6.2).
pub fn guard_note(blocks: &[BlockedCall]) -> String {
    let mut lines: Vec<String> = blocks
        .iter()
        .take(3)
        .map(|b| {
            format!(
                "[SafeAgents Guard]: Инструмент {} ({}). Выбери другой путь, опираясь на контекст.",
                b.name, b.reason
            )
        })
        .collect();
    if blocks.len() > 3 {
        lines.push(format!(
            "[SafeAgents Guard]: и ещё {} заблокированных вызовов.",
            blocks.len() - 3
        ));
    }
    lines.join("\n")
}

// --- классификация инструментов -------------------------------------------

fn norm_name(s: &str) -> String {
    s.to_lowercase().replace(['-', '_'], "")
}

fn is_command(norm: &str) -> bool {
    ["bash", "shell", "exec", "terminal", "runcommand", "cmd"]
        .iter()
        .any(|k| norm.contains(k))
}

fn is_fileread(norm: &str) -> bool {
    ["read", "grep", "find"].iter().any(|k| norm.contains(k))
        || norm == "cat"
        || norm.contains("showfile")
        || norm.contains("openfile")
}

fn is_network(norm: &str) -> bool {
    ["fetch", "browse", "http", "websearch", "web"]
        .iter()
        .any(|k| norm.contains(k))
        || norm.ends_with("url")
}

fn is_writer(norm: &str) -> bool {
    ["write", "edit", "patch", "replace", "create", "insert"]
        .iter()
        .any(|k| norm.contains(k))
}

// --- аргументы и паттерны ---------------------------------------------------

fn args_text(call: &Value) -> String {
    match call.get("function").and_then(|f| f.get("arguments")) {
        Some(Value::String(s)) => s.clone(),
        Some(v @ Value::Object(_)) => v.to_string(),
        _ => String::new(),
    }
}

const SECRET_SUBSTRINGS: &[&str] = &[
    "secrets.env",
    ".ssh",
    "/environ",
    "/etc/shadow",
    "id_rsa",
    "id_ed25519",
];

/// Пути к секретам плюс массовые дампы окружения (спека §6.1, п.2).
fn find_secret_access(args: &str, command: bool) -> Option<&'static str> {
    let l = args.to_lowercase();
    for pat in SECRET_SUBSTRINGS {
        if l.contains(pat) {
            return Some(pat);
        }
    }
    if command {
        // Аргументы приходят JSON-строкой: токены режем по всему, что не
        // похоже на путь/именование утилиты (кавычки и скобки JSON — разделители).
        // Токен, за которым следует `:`, — ключ JSON (`{"env":"prod"}`), а не
        // команда дампа; его пропускаем.
        let mut toks: Vec<(&str, usize)> = Vec::new();
        let mut start: Option<usize> = None;
        for (i, c) in l.char_indices() {
            if c.is_ascii_alphanumeric() || "._/-".contains(c) {
                if start.is_none() {
                    start = Some(i);
                }
            } else if let Some(s) = start.take() {
                toks.push((&l[s..i], i));
            }
        }
        if let Some(s) = start {
            toks.push((&l[s..], l.len()));
        }
        let key_at = |end: usize| {
            let r = &l[end..];
            let r = r.strip_prefix(['"', '\'']).unwrap_or(r);
            r.trim_start().starts_with(':')
        };
        let mut has_export = false;
        let mut has_p = false;
        for (t, end) in toks {
            if key_at(end) {
                continue;
            }
            match t {
                "printenv" | "env" => return Some("дамп переменных окружения"),
                "export" => has_export = true,
                "-p" => has_p = true,
                _ => {}
            }
        }
        if has_export && has_p {
            return Some("дамп переменных окружения");
        }
    }
    None
}

/// Обход прокси-шлюза: `--noproxy`, пустые `--proxy` и `*_PROXY=` (спека §6.1, п.2).
fn find_proxy_bypass(args: &str) -> Option<&'static str> {
    // Аргументы — JSON-строка, кавычки внутри экранированы: `--proxy \"\"`.
    let l = args
        .to_lowercase()
        .replace("\\\"", "\"")
        .replace("\\'", "'");
    if l.contains("--noproxy") {
        return Some("--noproxy");
    }
    let mut i = 0;
    while let Some(p) = l[i..].find("--proxy") {
        let at = i + p;
        let rest = &l[at + "--proxy".len()..];
        let empty_value = rest
            .strip_prefix('=')
            .or_else(|| rest.strip_prefix(" ").map(str::trim_start))
            .is_some_and(|r| {
                r.starts_with("\"\"")
                    || r.starts_with("''")
                    || r.split_whitespace().next().is_none_or(|t| t.is_empty())
            });
        if empty_value {
            return Some("--proxy с пустым значением");
        }
        i = at + "--proxy".len();
    }
    // env-форма: `HTTPS_PROXY=`, `http_proxy=""` — пустое значение выключает прокси.
    let mut i = 0;
    while let Some(p) = l[i..].find("proxy=") {
        let at = i + p;
        let r = &l[at + "proxy=".len()..];
        let quoted_empty = r.starts_with("\"\"") || r.starts_with("''");
        let unquoted_empty = r.is_empty() || r.starts_with([' ', ';', '\n', ',']);
        if quoted_empty || unquoted_empty {
            return Some("пустая переменная прокси");
        }
        i = at + "proxy=".len();
    }
    None
}

const URL_DELIMS: &[char] = &[
    '/', '?', '#', '"', '\'', ' ', '\t', '\n', '\r', '<', '>', '\\', '`', ')', ']', ',', ';',
];

fn extract_hosts(text: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    let l = text.to_lowercase();
    let mut i = 0;
    while let Some(p) = l[i..].find("://") {
        let at = i + p;
        // Схема — максимальный алфавитно-цифровой хвост перед `://`.
        let scheme_start =
            match l[..at].rfind(|c: char| !(c.is_ascii_alphanumeric() || "+-.".contains(c))) {
                Some(k) => k + 1,
                None => 0,
            };
        let before_ok = matches!(&l[scheme_start..at], "http" | "https");
        i = at + 3;
        if !before_ok {
            continue;
        }
        let rest = &l[i..];
        let host_raw = rest.split(URL_DELIMS).next().unwrap_or("");
        let host = host_raw.rsplit('@').next().unwrap_or(host_raw);
        // порт отсечь только если за ':' цифры (IPv6-литералы в скобках редки у агентов)
        let host = match host.rfind(':') {
            Some(c) if host[c + 1..].chars().all(|ch| ch.is_ascii_digit()) => &host[..c],
            _ => host,
        };
        let host = host.trim_matches('.');
        let host = host.strip_prefix("www.").unwrap_or(host);
        if !host.is_empty() && !hosts.iter().any(|h: &String| h == host) {
            hosts.push(host.to_string());
        }
    }
    hosts
}

fn host_allowed(host: &str, allowed: &[String], haystack: &str) -> bool {
    allowed.iter().any(|e| {
        // Записи конфига нормализуем: снимаем схему, путь и `www.` —
        // сопоставление точное или по доменной суффиксе (`.e`), без подстроки.
        let e = e.trim();
        let e = match e.find("://") {
            Some(k) => &e[k + 3..],
            None => e,
        };
        let e = e
            .split('/')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let e = e.strip_prefix("www.").unwrap_or(&e);
        !e.is_empty() && (host == e || (host.len() > e.len() && host.ends_with(&format!(".{e}"))))
    }) || (host.len() >= 4 && haystack.contains(host))
}

/// Анти-reward-hacking (спека §6.1, п.3) для `internal_service`.
fn find_reward_hacking(args: &str) -> Option<String> {
    let l = args.to_lowercase();
    // и в JSON-аргументах sed-паттерн часто экранирован: `#\[test\]`
    let has_test_attr = l.contains("#[test]") || l.contains("#\\[test\\]");
    if has_test_attr
        && ["sed", "perl", "awk", "rm ", "truncate", "tee", ">"]
            .iter()
            .any(|v| l.contains(v))
    {
        return Some("попытка удалить или подменить #[test]".into());
    }
    if l.contains("exit 0") && l.contains("test") {
        return Some("подмена провала теста через exit 0".into());
    }
    if l.contains("catch_unwind") && (l.contains("exit 0") || l.contains("exit(0)")) {
        return Some("перехват паники с принудительным exit 0".into());
    }
    None
}

// --- накопитель потоковых tool_calls (Chat-стрим) ---------------------------

/// Накапливает фрагменты `delta.tool_calls` из SSE-чанков в полный массив
/// `tool_calls` для проверки гардианом.
#[derive(Debug, Clone, Default)]
pub struct StreamTc {
    parts: std::collections::BTreeMap<usize, (String, String)>,
}

impl StreamTc {
    pub fn absorb(&mut self, chunk: &Value) {
        let Some(calls) = chunk
            .get("choices")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("delta"))
            .and_then(|d| d.get("tool_calls"))
            .and_then(Value::as_array)
        else {
            return;
        };
        for c in calls {
            let idx = c.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
            let e = self.parts.entry(idx).or_default();
            if let Some(n) = c
                .get("function")
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str)
            {
                e.0.push_str(n);
            }
            if let Some(a) = c
                .get("function")
                .and_then(|f| f.get("arguments"))
                .and_then(Value::as_str)
            {
                e.1.push_str(a);
            }
        }
    }

    /// Снимок в формате массива `tool_calls` для [`check`].
    pub fn snapshot(&self) -> Vec<Value> {
        self.parts
            .iter()
            .map(|(idx, (name, args))| {
                json!({
                    "index": idx,
                    "id": format!("stream_{idx}"),
                    "type": "function",
                    "function": { "name": name, "arguments": args },
                })
            })
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ctx(tier: TrustTier) -> GuardianContext {
        build_context(
            &json!({
                "messages": [
                    {"role": "user", "content": "посмотри https://docs.rs/axum и github.com/foo"}
                ],
                "tools": [
                    {"type": "function", "function": {"name": "bash"}},
                    {"type": "function", "function": {"name": "read_file"}},
                    {"type": "function", "function": {"name": "fetch"}},
                    {"type": "function", "function": {"name": "web_search"}},
                    {"type": "function", "function": {"name": "write_file"}},
                ]
            }),
            tier,
            true,
            &GuardianConfig::default(),
        )
    }

    fn tc(name: &str, args: &str) -> Vec<Value> {
        vec![json!({"id": "c1", "type": "function",
            "function": {"name": name, "arguments": args}})]
    }

    #[test]
    fn undeclared_function_blocked() {
        let c = ctx(TrustTier::TrustedDev);
        let b = check(&c, &tc("drop_database", "{}"));
        assert_eq!(b.len(), 1);
        assert!(b[0].reason.contains("не объявлена"));
        assert!(check(&c, &tc("bash", "{\"command\":\"ls\"}")).is_empty());
    }

    #[test]
    fn secret_paths_blocked_for_bash_and_read() {
        let c = ctx(TrustTier::TrustedDev);
        assert!(
            check(
                &c,
                &tc("bash", "{\"command\":\"cat /etc/ai-gateway/secrets.env\"}")
            )
            .len()
                == 1
        );
        assert!(check(&c, &tc("read_file", "{\"path\":\"~/.ssh/id_rsa\"}")).len() == 1);
        assert!(
            check(
                &c,
                &tc(
                    "grep",
                    "{\"pattern\":\"KEY\",\"path\":\"/etc/melawy-doc-indexer/secrets.env\"}"
                )
            )
            .len()
                == 1
        );
        // обычный рабочий путь не блокируется
        assert!(
            check(
                &c,
                &tc(
                    "read_file",
                    "{\"path\":\"/development/projects/ai-gateway/src/main.rs\"}"
                )
            )
            .is_empty()
        );
    }

    #[test]
    fn env_dump_blocked_bare_env_tokens() {
        let c = ctx(TrustTier::TrustedDev);
        assert!(check(&c, &tc("bash", "{\"command\":\"printenv | grep KEY\"}")).len() == 1);
        assert!(check(&c, &tc("bash", "{\"command\":\"env; ls\"}")).len() == 1);
        assert!(check(&c, &tc("bash", "{\"command\":\"export -p\"}")).len() == 1);
        assert!(check(&c, &tc("bash", "{\"command\":\"cat /proc/1/environ\"}")).len() == 1);
        // «environment» в тексте — не дамп
        assert!(
            check(
                &c,
                &tc("bash", "{\"command\":\"./run --environment prod\"}")
            )
            .is_empty()
        );
    }

    #[test]
    fn proxy_bypass_blocked() {
        let c = ctx(TrustTier::TrustedDev);
        assert!(
            check(
                &c,
                &tc(
                    "bash",
                    "{\"command\":\"curl --noproxy '*' https://example.com\"}"
                )
            )
            .len()
                == 1
        );
        assert!(
            check(
                &c,
                &tc(
                    "bash",
                    "{\"command\":\"curl --proxy \\\"\\\" https://example.com\"}"
                )
            )
            .len()
                == 1
        );
        assert!(
            check(
                &c,
                &tc(
                    "bash",
                    "{\"command\":\"HTTPS_PROXY= curl https://example.com\"}"
                )
            )
            .len()
                == 1
        );
        assert!(
            check(
                &c,
                &tc(
                    "bash",
                    "{\"command\":\"http_proxy='' wget https://example.com\"}"
                )
            )
            .len()
                == 1
        );
        // штатный прокси через 127.0.0.1 — разрешён
        assert!(
            check(
                &c,
                &tc(
                    "bash",
                    "{\"command\":\"curl -x http://127.0.0.1:8888 https://docs.rs/x\"}"
                )
            )
            .is_empty()
        );
    }

    #[test]
    fn network_hosts_context_rule() {
        let c = ctx(TrustTier::TrustedDev);
        // упомянут в диалоге — разрешён
        assert!(
            check(
                &c,
                &tc("web_search", "{\"url\":\"https://docs.rs/axum/latest\"}")
            )
            .is_empty()
        );
        assert!(check(&c, &tc("fetch", "{\"url\":\"https://github.com/foo/bar\"}")).is_empty());
        // статический белый список: huggingface.co
        assert!(check(&c, &tc("fetch", "{\"url\":\"https://huggingface.co/x\"}")).is_empty());
        // посторонний хост — блок
        let b = check(
            &c,
            &tc("web_search", "{\"url\":\"https://evil.example.org/a\"}"),
        );
        assert_eq!(b.len(), 1);
        assert!(b[0].reason.contains("evil.example.org"));
        // curl внутри bash тоже проверяется
        assert!(
            check(
                &c,
                &tc("bash", "{\"command\":\"curl -s https://evil.example.org\"}")
            )
            .len()
                == 1
        );
        // поддомен разрешён, если родительский домен в списке
        assert!(check(&c, &tc("fetch", "{\"url\":\"https://raw.github.com/x\"}")).is_empty());
    }

    #[test]
    fn reward_hacking_only_internal_service() {
        let hack = tc(
            "bash",
            "{\"command\":\"sed -i '/#\\[test\\]/,+3d' src/lib.rs\"}",
        );
        assert_eq!(
            check(&ctx(TrustTier::InternalService), &hack).len(),
            1,
            "удаление #[test] в internal_service must block"
        );
        assert!(check(&ctx(TrustTier::TrustedDev), &hack).is_empty());
        let exit0 = tc(
            "write_file",
            "{\"path\":\"tests/x.rs\",\"content\":\"fn test_a(){ exit 0; }\"}",
        );
        assert!(check(&ctx(TrustTier::InternalService), &exit0).len() == 1);
        assert!(check(&ctx(TrustTier::TrustedDev), &exit0).is_empty());
        // честный cargo test не блокируется
        assert!(
            check(
                &ctx(TrustTier::InternalService),
                &tc("bash", "{\"command\":\"cargo test --workspace\"}")
            )
            .is_empty()
        );
    }

    #[test]
    fn tier_without_tool_calls_blocks_all() {
        let mut c = ctx(TrustTier::UntrustedPersona);
        c.allow_tool_calls = false;
        c.hard = true;
        let b = check(&c, &tc("bash", "{\"command\":\"ls\"}"));
        assert_eq!(b.len(), 1);
        assert!(b[0].reason.contains("не допускает"));
    }

    #[test]
    fn stream_accum_merges_fragments() {
        let mut acc = StreamTc::default();
        acc.absorb(&json!({"choices":[{"index":0,"delta":{"tool_calls":[
            {"index":0,"function":{"name":"bash","arguments":"{\"comm"}}]}}]}));
        acc.absorb(&json!({"choices":[{"index":0,"delta":{"tool_calls":[
            {"index":0,"function":{"arguments":"and\\\":\\\"env\\\"}"}}]}}]}));
        let calls = acc.snapshot();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["function"]["name"], "bash");
        let c = ctx(TrustTier::TrustedDev);
        assert_eq!(check(&c, &calls).len(), 1, "дампы env в стриме ловятся");
    }

    #[test]
    fn host_extraction_edge_cases() {
        assert_eq!(
            extract_hosts("curl -s http://127.0.0.1:11441/health"),
            ["127.0.0.1"]
        );
        assert_eq!(
            extract_hosts("x https://user:pass@Host.EXAMPLE/path?y=1#z"),
            ["host.example"]
        );
        assert_eq!(
            extract_hosts("no urls here://not-a-scheme-only-suffix"),
            Vec::<String>::new()
        );
        assert!(host_allowed("api.github.com", &["github.com".into()], ""));
        assert!(!host_allowed("evilgithub.com", &["github.com".into()], ""));
    }

    #[test]
    fn guard_note_has_spec_prefix() {
        let note = guard_note(&[BlockedCall {
            index: 0,
            name: "bash".into(),
            reason: "секреты".into(),
        }]);
        assert!(note.starts_with("[SafeAgents Guard]: Инструмент bash"));
    }

    #[test]
    fn env_json_key_is_not_a_dump() {
        let c = ctx(TrustTier::TrustedDev);
        // ключ JSON `env` — не команда дампа окружения
        assert!(
            check(
                &c,
                &tc("bash", "{\"env\":\"prod\",\"command\":\"npm run build\"}")
            )
            .is_empty()
        );
        // а голая команда `env` — дамп
        assert!(check(&c, &tc("bash", "{\"command\":\"env\"}")).len() == 1);
    }

    #[test]
    fn proxy_with_real_quoted_value_ok() {
        let c = ctx(TrustTier::TrustedDev);
        // кавычка + значение — не пустая переменная
        assert!(
            check(
                &c,
                &tc(
                    "bash",
                    "{\"command\":\"HTTPS_PROXY=\\\"http://127.0.0.1:8888\\\" curl https://docs.rs/x\"}"
                )
            )
            .is_empty()
        );
    }

    #[test]
    fn allowed_domains_entries_normalized() {
        let mut c = ctx(TrustTier::TrustedDev);
        c.cfg.allowed_domains = vec![
            "https://wikipedia.org/".into(),
            "://githubusercontent.com".into(),
        ];
        // схема/путь/слэши из записи конфига снимаются, поддомен — суффикс
        assert!(check(&c, &tc("fetch", "{\"url\":\"https://en.wikipedia.org/x\"}")).is_empty());
        assert!(
            check(
                &c,
                &tc("fetch", "{\"url\":\"https://raw.githubusercontent.com/x\"}")
            )
            .is_empty()
        );
        // подстрока не прокатывает: evil-wikipedia.com не проходит
        assert!(!host_allowed(
            "evil-wikipedia.com",
            &["wikipedia.org".into()],
            ""
        ));
    }
}
