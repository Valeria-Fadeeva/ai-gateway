// SPDX-FileCopyrightText: 2026 Valeria Fadeeva <valeria.fadeeva.me+melawy@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of ai-gateway; the full license text is in the LICENSE
// file and at <https://gnu.org/licenses/agpl-3.0.html>.

//! Адаптеры OpenAI-совместимости (`docs/OPENAI_COMPAT_AND_WATCHDOG.md` §1):
//! legacy `/v1/completions`, Responses API `/v1/responses`, инжект
//! `stream_options.include_usage`, реврап SSE-чанков и события Realtime WS.
//! Только чистые конвертации JSON — HTTP-обработчики живут в `main`.

use serde_json::{Value, json};

/// Инжект `stream_options: {"include_usage": true}` при стриминге (§1.2),
/// сохраняя иные ключи `stream_options`, заданные клиентом.
pub fn inject_stream_options(body: &mut Value) {
    if body.get("stream").and_then(Value::as_bool) != Some(true) {
        return;
    }
    let include = body
        .get("stream_options")
        .and_then(|o| o.get("include_usage"))
        .and_then(Value::as_bool)
        == Some(true);
    if include {
        return;
    }
    let mut opts = body
        .get("stream_options")
        .and_then(|o| o.as_object())
        .cloned()
        .unwrap_or_default();
    opts.insert("include_usage".into(), json!(true));
    body["stream_options"] = Value::Object(opts);
}

/// Извлечение `prompt` legacy-запроса: строка либо массив строк через `\n\n`.
fn legacy_prompt(body: &Value) -> Option<String> {
    match body.get("prompt")? {
        Value::String(s) => Some(s.clone()),
        Value::Array(parts) => {
            let joined: Vec<String> = parts
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
            if joined.is_empty() {
                None
            } else {
                Some(joined.join("\n\n"))
            }
        }
        _ => None,
    }
}

/// Нормализация `stop`: строка или массив строк → массив (иначе `None`).
fn normalize_stop(body: &Value) -> Option<Value> {
    match body.get("stop")? {
        Value::Null => None,
        Value::String(s) => Some(json!([s])),
        Value::Array(_) => body.get("stop").cloned(),
        _ => None,
    }
}

/// Legacy `/v1/completions` → запрос на `/v1/chat/completions` (§1.2).
pub fn completions_to_chat(body: &Value) -> Result<Value, String> {
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .ok_or("completions: отсутствует поле model")?;
    let prompt =
        legacy_prompt(body).ok_or("completions: prompt должен быть строкой или массивом строк")?;
    let mut chat = json!({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
    });
    for key in ["max_tokens", "temperature", "top_p", "stream"] {
        if let Some(v) = body.get(key).filter(|v| !v.is_null()) {
            chat[key] = v.clone();
        }
    }
    if let Some(stop) = normalize_stop(body) {
        chat["stop"] = stop;
    }
    Ok(chat)
}

/// Ответ `chat.completion` → legacy `text_completion` (§1.2).
pub fn chat_to_completion(chat: &Value) -> Value {
    let id = chat
        .get("id")
        .and_then(Value::as_str)
        .map(|id| id.replacen("chatcmpl", "cmpl", 1))
        .unwrap_or_else(|| "cmpl-unknown".into());
    let choices: Vec<Value> = chat
        .get("choices")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .enumerate()
                .map(|(i, ch)| {
                    json!({
                        "text": ch.get("message").and_then(|m| m.get("content")).cloned().unwrap_or(Value::Null),
                        "index": i,
                        "logprobs": Value::Null,
                        "finish_reason": ch.get("finish_reason").cloned().unwrap_or(Value::Null),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    json!({
        "id": id,
        "object": "text_completion",
        "created": chat.get("created").cloned().unwrap_or(json!(0)),
        "model": chat.get("model").cloned().unwrap_or(Value::Null),
        "choices": choices,
        "usage": chat.get("usage").cloned().unwrap_or(Value::Null),
    })
}

/// SSE-чанк `chat.completion.chunk` → legacy-чанк с `choices[].text`
/// (legacy-клиенты читают `text`, а не `delta.content`).
pub fn chat_chunk_to_completion_chunk(chunk: &Value) -> Value {
    let choices: Vec<Value> = chunk
        .get("choices")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .enumerate()
                .map(|(i, ch)| {
                    json!({
                        "text": ch.get("delta").and_then(|d| d.get("content")).cloned().unwrap_or(Value::Null),
                        "index": i,
                        "logprobs": Value::Null,
                        "finish_reason": ch.get("finish_reason").cloned().unwrap_or(Value::Null),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    json!({
        "id": chunk.get("id").and_then(Value::as_str).map(|id| id.replacen("chatcmpl", "cmpl", 1)).unwrap_or_else(|| "cmpl-unknown".into()),
        "object": "text_completion",
        "created": chunk.get("created").cloned().unwrap_or(json!(0)),
        "model": chunk.get("model").cloned().unwrap_or(Value::Null),
        "choices": choices,
        "usage": chunk.get("usage").cloned().unwrap_or(Value::Null),
    })
}

/// Элементы `input` Responses API → messages; строка → один `user`.
fn responses_input_to_messages(input: &Value) -> Vec<Value> {
    match input {
        Value::String(s) => vec![json!({"role": "user", "content": s})],
        Value::Array(items) => items
            .iter()
            .filter_map(|item| {
                let role = item.get("role").and_then(Value::as_str)?;
                let content = match item.get("content")? {
                    Value::String(s) => s.clone(),
                    Value::Array(parts) => parts
                        .iter()
                        .filter_map(|p| {
                            let kind = p.get("type").and_then(Value::as_str).unwrap_or("");
                            matches!(kind, "input_text" | "output_text" | "text")
                                .then(|| p.get("text").and_then(Value::as_str).unwrap_or(""))
                                .map(str::to_string)
                        })
                        .collect::<Vec<_>>()
                        .join(""),
                    _ => return None,
                };
                Some(json!({"role": role, "content": content}))
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Responses API → chat-запрос: `instructions` → system, `input` → messages (§1.2).
pub fn responses_to_chat(body: &Value) -> Result<Value, String> {
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .ok_or("responses: отсутствует поле model")?;
    let mut messages: Vec<Value> = Vec::new();
    if let Some(instructions) = body.get("instructions").and_then(Value::as_str)
        && !instructions.is_empty()
    {
        messages.push(json!({"role": "system", "content": instructions}));
    }
    let input = body
        .get("input")
        .filter(|v| !v.is_null())
        .ok_or("responses: отсутствует поле input")?;
    let converted = responses_input_to_messages(input);
    if converted.is_empty() {
        return Err("responses: input не содержит сообщений".into());
    }
    messages.extend(converted);
    let mut chat = json!({"model": model, "messages": messages});
    if let Some(max) = body.get("max_output_tokens").filter(|v| !v.is_null()) {
        chat["max_tokens"] = max.clone();
    }
    for key in ["temperature", "top_p", "stream"] {
        if let Some(v) = body.get(key).filter(|v| !v.is_null()) {
            chat[key] = v.clone();
        }
    }
    Ok(chat)
}

/// Ответ `chat.completion` → объект Responses API (`status: completed`).
pub fn chat_to_response(chat: &Value, id: &str) -> Value {
    let text = chat
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|ch| ch.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let usage = chat.get("usage");
    json!({
        "id": id,
        "object": "response",
        "created_at": chat.get("created").cloned().unwrap_or(json!(0)),
        "status": "completed",
        "model": chat.get("model").cloned().unwrap_or(Value::Null),
        "output": [{
            "type": "message",
            "role": "assistant",
            "content": [{"type": "output_text", "text": text, "annotations": []}]
        }],
        "output_text": text,
        "usage": {
            "input_tokens": usage.and_then(|u| u.get("prompt_tokens")).cloned().unwrap_or(json!(0)),
            "output_tokens": usage.and_then(|u| u.get("completion_tokens")).cloned().unwrap_or(json!(0)),
            "total_tokens": usage.and_then(|u| u.get("total_tokens")).cloned().unwrap_or(json!(0)),
        },
    })
}

/// SSE-событие Responses API (`event: <type>\ndata: <json>\n\n`).
pub fn sse_event(event_type: &str, data: &Value) -> String {
    format!(
        "event: {event_type}\ndata: {}\n\n",
        serde_json::to_string(data).unwrap_or_else(|_| "null".into())
    )
}

/// Инкрементальная нарезка SSE-потока на целые строки: байтовые чанки сети
/// режут события пополам, ретранслятору форматов нужны целые `data:`-строки.
#[derive(Debug, Default)]
pub struct SseLines {
    pending: String,
}

impl SseLines {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Скармливать декодированный текст чанка; возвращает завершённые строки.
    pub fn push(&mut self, text: &str) -> Vec<String> {
        self.pending.push_str(text);
        let mut lines = Vec::new();
        while let Some(pos) = self.pending.find('\n') {
            let line = self.pending[..pos].trim_end_matches('\r').to_string();
            self.pending.drain(..=pos);
            lines.push(line);
        }
        lines
    }

    /// Остаток буфера после закрытия upstream (обычно незавершённая строка).
    pub fn finish(&mut self) -> Vec<String> {
        let rest = std::mem::take(&mut self.pending);
        if rest.is_empty() {
            Vec::new()
        } else {
            vec![rest]
        }
    }
}

/// Действие, извлечённое из клиентского Realtime WS-события (§1.4).
#[derive(Debug, PartialEq)]
pub enum RealtimeAction {
    /// `session.update` — настройки сессии (voice/instructions/модель).
    SessionUpdate(Value),
    /// `conversation.item.create` — добавленное сообщение `{role, content}`.
    ItemAdd { role: String, content: String },
    /// `response.create` — запустить генерацию по накопленному контексту.
    CreateResponse,
    /// Unknown/незначимое событие — игнорируем без ошибки.
    Ignore,
}

pub fn parse_realtime_event(msg: &Value) -> RealtimeAction {
    match msg.get("type").and_then(Value::as_str).unwrap_or("") {
        "session.update" => {
            RealtimeAction::SessionUpdate(msg.get("session").cloned().unwrap_or(json!({})))
        }
        "conversation.item.create" => {
            let item = msg.get("item");
            let role = item
                .and_then(|i| i.get("role"))
                .and_then(Value::as_str)
                .filter(|r| matches!(*r, "user" | "assistant" | "system"))
                .unwrap_or("user")
                .to_string();
            let content = item
                .and_then(|i| i.get("content"))
                .map(|c| match c {
                    Value::String(s) => s.clone(),
                    Value::Array(parts) => parts
                        .iter()
                        .filter_map(|p| {
                            matches!(
                                p.get("type").and_then(Value::as_str).unwrap_or(""),
                                "input_text" | "output_text" | "text"
                            )
                            .then(|| p.get("text").and_then(Value::as_str).unwrap_or(""))
                            .map(str::to_string)
                        })
                        .collect::<Vec<_>>()
                        .join(""),
                    _ => String::new(),
                })
                .unwrap_or_default();
            RealtimeAction::ItemAdd { role, content }
        }
        "response.create" => RealtimeAction::CreateResponse,
        _ => RealtimeAction::Ignore,
    }
}

/// Событие стрима Realtime-моста: `response.text.delta`.
pub fn realtime_delta(seq: u64, delta: &str) -> Value {
    json!({"type": "response.text.delta", "delta": delta, "sequence_number": seq})
}

/// Финальное событие Realtime-моста: `response.done` (transcript + usage).
pub fn realtime_done(seq: u64, transcript: &str, usage: Option<&Value>) -> Value {
    json!({
        "type": "response.done",
        "sequence_number": seq,
        "response": {
            "object": "realtime.response",
            "status": "completed",
            "output": [{
                "type": "message",
                "role": "assistant",
                "content": [{"type": "audio", "transcript": transcript}]
            }],
            "usage": usage.cloned().unwrap_or(Value::Null),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_options_injection() {
        let mut b = json!({"stream": true});
        inject_stream_options(&mut b);
        assert_eq!(b["stream_options"]["include_usage"], true);
        // Пользовательские ключи stream_options сохраняются.
        let mut b = json!({"stream": true, "stream_options": {"include_usage": false, "x": 1}});
        inject_stream_options(&mut b);
        assert_eq!(b["stream_options"]["include_usage"], true);
        assert_eq!(b["stream_options"]["x"], 1);
        // Не-стрим не трогаем.
        let mut b = json!({"model": "m"});
        inject_stream_options(&mut b);
        assert!(b.get("stream_options").is_none());
    }

    #[test]
    fn legacy_completions_roundtrip() {
        let req = json!({
            "model": "qwen",
            "prompt": ["первый", "второй"],
            "max_tokens": 100,
            "temperature": 0.7,
            "stop": "\n",
            "stream": true
        });
        let chat = completions_to_chat(&req).unwrap();
        assert_eq!(chat["messages"][0]["content"], "первый\n\nвторой");
        assert_eq!(chat["max_tokens"], 100);
        assert_eq!(chat["stop"], json!(["\n"]));
        assert_eq!(chat["stream"], true);
        assert!(completions_to_chat(&json!({"model": "m", "prompt": 5})).is_err());
        assert!(completions_to_chat(&json!({"prompt": "x"})).is_err());

        let chat_resp = json!({
            "id": "chatcmpl-abc",
            "object": "chat.completion",
            "created": 1700000000u64,
            "model": "qwen",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "привет"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}
        });
        let legacy = chat_to_completion(&chat_resp);
        assert_eq!(legacy["object"], "text_completion");
        assert_eq!(legacy["id"], "cmpl-abc");
        assert_eq!(legacy["choices"][0]["text"], "привет");
        assert_eq!(legacy["choices"][0]["finish_reason"], "stop");
        assert_eq!(legacy["usage"]["total_tokens"], 5);

        let chunk = json!({
            "id": "chatcmpl-abc",
            "object": "chat.completion.chunk",
            "choices": [{"index": 0, "delta": {"content": "да"}, "finish_reason": null}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}
        });
        let legacy_chunk = chat_chunk_to_completion_chunk(&chunk);
        assert_eq!(legacy_chunk["object"], "text_completion");
        assert_eq!(legacy_chunk["choices"][0]["text"], "да");
        assert_eq!(legacy_chunk["usage"]["total_tokens"], 5);
    }

    #[test]
    fn responses_api_roundtrip() {
        let req = json!({
            "model": "gemma",
            "instructions": "Ты полезный ассистент.",
            "input": [
                {"type": "message", "role": "user", "content": [
                    {"type": "input_text", "text": "Привет!"}
                ]},
                {"type": "message", "role": "assistant", "content": "Прежний ответ"}
            ],
            "max_output_tokens": 50
        });
        let chat = responses_to_chat(&req).unwrap();
        assert_eq!(chat["messages"][0]["role"], "system");
        assert_eq!(chat["messages"][1]["content"], "Привет!");
        assert_eq!(chat["messages"][2]["role"], "assistant");
        assert_eq!(chat["max_tokens"], 50);

        // input-строка.
        let chat = responses_to_chat(&json!({"model": "m", "input": "один вопрос"})).unwrap();
        assert_eq!(chat["messages"].as_array().map(Vec::len), Some(1));
        assert_eq!(chat["messages"][0]["content"], "один вопрос");
        assert!(responses_to_chat(&json!({"model": "m"})).is_err());
        assert!(responses_to_chat(&json!({"model": "m", "input": []})).is_err());

        let chat_resp = json!({
            "id": "chatcmpl-x",
            "created": 1700000000u64,
            "model": "gemma",
            "choices": [{"message": {"content": "Ответ модели"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14}
        });
        let resp = chat_to_response(&chat_resp, "resp_0195");
        assert_eq!(resp["object"], "response");
        assert_eq!(resp["status"], "completed");
        assert_eq!(resp["output_text"], "Ответ модели");
        assert_eq!(resp["usage"]["total_tokens"], 14);

        let ev = sse_event("response.output_text.delta", &json!({"delta": "х"}));
        assert_eq!(
            ev,
            "event: response.output_text.delta\ndata: {\"delta\":\"х\"}\n\n"
        );
    }

    #[test]
    fn sse_lines_split_across_chunks() {
        let mut sl = SseLines::new();
        let l0 = sl.push("data: {\"a\":1}\n\nda");
        assert_eq!(l0, ["data: {\"a\":1}", ""]);
        let l1 = sl.push("ta: {\"b\":2}\r\n");
        assert_eq!(l1, ["data: {\"b\":2}"]);
        let tail = sl.finish();
        assert!(tail.is_empty());
        let mut sl2 = SseLines::new();
        sl2.push("data: partial");
        assert_eq!(sl2.finish(), ["data: partial"]);
    }

    #[test]
    fn realtime_events_parse_and_build() {
        assert_eq!(
            parse_realtime_event(&json!({"type": "session.update", "session": {"voice": "tts-1"}})),
            RealtimeAction::SessionUpdate(json!({"voice": "tts-1"}))
        );
        assert_eq!(
            parse_realtime_event(&json!({
                "type": "conversation.item.create",
                "item": {"role": "user", "content": [{"type": "input_text", "text": "как дела?"}]}
            })),
            RealtimeAction::ItemAdd {
                role: "user".into(),
                content: "как дела?".into()
            }
        );
        assert_eq!(
            parse_realtime_event(&json!({"type": "response.create"})),
            RealtimeAction::CreateResponse
        );
        assert_eq!(
            parse_realtime_event(&json!({"type": "response.cancel"})),
            RealtimeAction::Ignore
        );
        assert_eq!(parse_realtime_event(&json!({})), RealtimeAction::Ignore);

        let d = realtime_delta(3, "при");
        assert_eq!(d["type"], "response.text.delta");
        assert_eq!(d["delta"], "при");
        let done = realtime_done(9, "привет", Some(&json!({"total_tokens": 7})));
        assert_eq!(done["type"], "response.done");
        assert_eq!(done["response"]["usage"]["total_tokens"], 7);
    }
}
