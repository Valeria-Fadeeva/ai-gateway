// SPDX-FileCopyrightText: 2026 Valeria Fadeeva <valeria.fadeeva.me+melawy@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of ai-gateway; the full license text is in the LICENSE
// file and at <https://www.gnu.org/licenses/agpl-3.0.html>.

//! Потоковый разбор ответа бэкенда: инкрементное UTF-8-декодирование сетевых
//! кусков (`Utf8Stream`) и извлечение текста ассистента из SSE-кадров
//! (`choices[0].delta.content`) — `dialog_trajectories.response_text` по контракту
//! AGENTS.md §2 хранит ответ, а не сырые кадры.

use serde_json::Value;

/// Инкрементный декодер UTF-8. Сетевой чанк может резать многобайтный символ
/// посередине; `from_utf8_lossy` по такому чанку безвозвратно превратил бы его
/// в U+FFFD (порча датасета и ложные срабатывания FFFD-детектора guard'а).
/// Здесь незавершённая хвостовая последовательность дожидается следующего куска.
#[derive(Debug, Default)]
pub struct Utf8Stream {
    tail: Vec<u8>,
}

impl Utf8Stream {
    pub fn new() -> Self {
        Self::default()
    }

    /// Раскодировать очередной кусок тела; вернуть текст (может быть пустым,
    /// если весь кусок — продолжение незавершённой последовательности).
    pub fn feed(&mut self, bytes: &[u8]) -> String {
        let mut buf = std::mem::take(&mut self.tail);
        buf.extend_from_slice(bytes);
        let mut out = String::new();
        let mut pos = 0usize;
        while pos < buf.len() {
            match std::str::from_utf8(&buf[pos..]) {
                Ok(s) => {
                    out.push_str(s);
                    pos = buf.len();
                }
                Err(e) => {
                    let up = pos + e.valid_up_to();
                    out.push_str(std::str::from_utf8(&buf[pos..up]).unwrap_or(""));
                    match e.error_len() {
                        // Реально битая последовательность — стандартная замена.
                        Some(n) => {
                            out.push('\u{FFFD}');
                            pos = up + n;
                        }
                        // Обрубленный на границе куска префикс символа — держим.
                        None => {
                            self.tail = buf[up..].to_vec();
                            pos = buf.len();
                        }
                    }
                }
            }
        }
        out
    }

    /// Конец потока: недособранная хвостовая последовательность — битый UTF-8.
    pub fn finish(&mut self) -> String {
        if std::mem::take(&mut self.tail).is_empty() {
            String::new()
        } else {
            "\u{FFFD}".to_string()
        }
    }
}

#[derive(Debug, Default)]
pub struct SseText {
    /// Незавершённая строка (кадр мог разорваться на границе сетевого чанка).
    pending: String,
    text: String,
    done: bool,
}

impl SseText {
    pub fn new() -> Self {
        Self::default()
    }

    /// Скормить кусок тела стрима (уже декодированный в &str).
    pub fn feed(&mut self, chunk: &str) {
        self.pending.push_str(chunk);
        while let Some(nl) = self.pending.find('\n') {
            let line = self.pending[..nl].to_string();
            self.pending.replace_range(..=nl, "");
            self.line(&line);
        }
    }

    /// Завершить поток: добрать остаток `pending`, вернуть накопленный текст.
    pub fn finish(&mut self) -> String {
        let rest = std::mem::take(&mut self.pending);
        if !rest.is_empty() {
            self.line(&rest);
        }
        std::mem::take(&mut self.text)
    }

    fn line(&mut self, raw: &str) {
        if self.done {
            return;
        }
        let Some(data) = raw.trim_end_matches('\r').strip_prefix("data:") else {
            return;
        };
        let data = data.trim();
        if data == "[DONE]" {
            self.done = true;
            return;
        }
        let Ok(v) = serde_json::from_str::<Value>(data) else {
            return;
        };
        // Служебное error-событие (обрыв Stream Guard) — текст больше не набираем.
        if v.get("error").is_some() {
            self.done = true;
            return;
        }
        if let Some(c) = v
            .get("choices")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("delta"))
            .and_then(|d| d.get("content"))
            .and_then(Value::as_str)
        {
            self.text.push_str(c);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_delta_content_across_chunk_boundaries() {
        let mut s = SseText::new();
        // Кадр разорван посреди JSON на границе сетевых чанков.
        s.feed("data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":null}}]}\n\n");
        s.feed("data: {\"choi");
        s.feed("ces\":[{\"delta\":{\"content\":\"При\"}}]}\n\n");
        s.feed("data: {\"choices\":[{\"delta\":{\"content\":\"вет\"}}]}\n\ndata: [DONE]\n\n");
        assert_eq!(s.finish(), "Привет");
    }

    #[test]
    fn ignores_reasoning_and_tool_deltas_and_final_partial_frame() {
        let mut s = SseText::new();
        s.feed("data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"думаю\"}}]}\n\n");
        s.feed("data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0}]}}]}\n\n");
        // Последняя строка без завершающего перевода — забирается в finish().
        s.feed("data: {\"choices\":[{\"delta\":{\"content\":\"да\"}}]}");
        assert_eq!(s.finish(), "да");
    }

    #[test]
    fn stops_at_guard_error_event() {
        let mut s = SseText::new();
        s.feed("data: {\"choices\":[{\"delta\":{\"content\":\"до\"}}]}\n\n");
        s.feed("data: {\"error\":{\"message\":\"x\",\"type\":\"stream_guard_abort\"}}\n\n");
        s.feed("data: {\"choices\":[{\"delta\":{\"content\":\"не надо\"}}]}\n\n");
        assert_eq!(s.finish(), "до");
    }

    #[test]
    fn utf8_stream_survives_char_split_across_chunks() {
        let mut u = Utf8Stream::new();
        // 2-байтная кириллица: разрыв посреди "П" (D0 9F).
        assert_eq!(u.feed("П".as_bytes()[..1].as_ref()), "");
        assert_eq!(u.feed(&"Пр".as_bytes()[1..]), "Пр"); // остаток "П" + "р"
        // 4-байтный эмодзи: разрыв 2+2.
        let e = "🌍".as_bytes();
        assert_eq!(u.feed(&e[..2]), "");
        assert_eq!(u.feed(&e[2..]), "🌍");
        assert_eq!(u.finish(), "");
    }

    #[test]
    fn utf8_stream_replaces_only_real_corruption() {
        let mut u = Utf8Stream::new();
        // C3 28: старт 2-байтной последовательности, затем мусор -> замена + '(' + 'a'.
        assert_eq!(u.feed(&[0xC3, 0x28, b'a']), "\u{FFFD}(a");
        // Обрубленный хвост в finish — одна замена.
        assert_eq!(u.feed("тест".as_bytes()), "тест");
        u.feed(&"т".as_bytes()[..1]); // 0xD1 — незавершённая
        assert_eq!(u.finish(), "\u{FFFD}");
    }

    #[test]
    fn sse_text_intact_when_frame_split_inside_multibyte_char() {
        // Регресс на from_utf8_lossy по сетевым кускам: разрез кадра внутри
        // многобайтного символа не должен оставлять U+FFFD в датасете.
        let frame = "data: {\"choices\":[{\"delta\":{\"content\":\"Привет🌍\"}}]}\n\n";
        let bytes = frame.as_bytes();
        let cut = frame.find("🌍").unwrap() + 2; // ровно посередине эмодзи
        let (mut u, mut s) = (Utf8Stream::new(), SseText::new());
        s.feed(&u.feed(&bytes[..cut]));
        s.feed(&u.feed(&bytes[cut..]));
        assert_eq!(s.finish(), "Привет🌍");
    }
}
