// SPDX-FileCopyrightText: 2026 Valeria Fadeeva <valeria.fadeeva.me+melawy@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of ai-gateway; the full license text is in the LICENSE
// file and at <https://gnu.org>.

//! Stream Guard: потоковый анализ SSE в скользящем окне 200 символов.
//! Детекция деградации инференса (NaN-токены, символьные полосы, зацикливание
//! n-грамм, взрыв битого UTF-8) и утечек DLP — обрыв стрима до попадания мусора клиенту.

use crate::firewall::contains_dlp_leak;

/// Размер скользящего окна, символов.
pub const WINDOW: usize = 200;

/// Минимальная длина непрерывной полосы одного мусорного символа (`//////`).
const RUN_MIN: usize = 12;
/// Минимальная длина плотной пунктуационно-цифровой кашки (NaN-токены вида `&22,#+."$'10"`).
const JUNK_RUN_MIN: usize = 14;
/// Диапазон длин периода при детекции зацикливания (3 периода подряд).
const PERIOD_MIN: usize = 2;
const PERIOD_MAX: usize = 40;
/// Замена `\u{FFFD}` в окне — признак битого UTF-8.
const FFFD_MIN: usize = 8;

/// Действие после очередного куска потока.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardAction {
    Continue,
    Abort { reason: &'static str },
}

fn is_junk_char(c: char) -> bool {
    matches!(
        c,
        '/' | '\\'
            | '|'
            | '='
            | '~'
            | '_'
            | '-'
            | '+'
            | '*'
            | '#'
            | '@'
            | '$'
            | '%'
            | '&'
            | '?'
            | '!'
            | '"'
            | '\''
            | '<'
            | '>'
            | ';'
            | ':'
    )
}

fn is_junk_noise(c: char) -> bool {
    c.is_ascii_digit() || is_junk_char(c) || c == '.' || c == ','
}

/// Состояние guard'а на одно стримящееся соединение.
#[derive(Debug, Default)]
pub struct StreamGuard {
    window: String,
    /// Символ текущей полосы и её длина.
    run_char: Option<char>,
    run_len: usize,
    /// Счётчик подряд идущих `\u{FFFD}`.
    fffd_run: usize,
    /// Включена ли проверка на утечку внутренних адресов/портов/путей.
    enable_dlp: bool,
}

impl StreamGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_dlp(enable_dlp: bool) -> Self {
        Self {
            enable_dlp,
            ..Self::default()
        }
    }

    /// Скормить guard'у следующий кусок текста (декодировать нужно до вызова).
    pub fn feed(&mut self, chunk: &str) -> GuardAction {
        for ch in chunk.chars() {
            self.window.push(ch);
            if self.window.chars().count() > WINDOW {
                let cut = self.window.chars().count() - WINDOW;
                let drop_bytes: usize = self.window.chars().take(cut).map(char::len_utf8).sum();
                self.window.replace_range(..drop_bytes, "");
            }

            // 1. Полоса одного символа (//////).
            if Some(ch) == self.run_char && is_junk_char(ch) {
                self.run_len += 1;
            } else {
                self.run_char = Some(ch);
                self.run_len = 1;
            }
            if self.run_len >= RUN_MIN {
                return GuardAction::Abort {
                    reason: "symbol run",
                };
            }

            // 2. Битый UTF-8: цепочка замен.
            self.fffd_run = if ch == '\u{FFFD}' {
                self.fffd_run + 1
            } else {
                0
            };
            if self.fffd_run >= 4 {
                return GuardAction::Abort {
                    reason: "broken utf8",
                };
            }
        }

        // 3. Проверка DLP в окне (для внешнего контура untrusted_persona).
        if self.enable_dlp && contains_dlp_leak(&self.window) {
            return GuardAction::Abort {
                reason: "output dlp violation",
            };
        }

        let chars: Vec<char> = self.window.chars().collect();
        if chars.len() < 40 {
            return GuardAction::Continue;
        }

        // 4. Взрыв битого UTF-8: много замен во всём окне.
        if chars.iter().filter(|c| **c == '\u{FFFD}').count() >= FFFD_MIN {
            return GuardAction::Abort {
                reason: "broken utf8",
            };
        }

        // 5. NaN-токены: плотная смесь цифр/пунктуации без букв и пробелов.
        let tail = &chars[chars.len() - JUNK_RUN_MIN..];
        if tail.iter().all(|c| is_junk_noise(*c))
            && tail.iter().any(|c| c.is_ascii_digit())
            && tail.iter().any(|c| is_junk_char(*c))
        {
            return GuardAction::Abort {
                reason: "nan tokens",
            };
        }

        // 6. Зацикливание n-грамм: хвост окна строго периодичен (3 периода подряд).
        let len = chars.len();
        'periods: for p in PERIOD_MIN..=PERIOD_MAX {
            if len < 3 * p {
                break;
            }
            let start = len - 3 * p;
            if !chars[start..start + p].iter().any(|c| c.is_alphanumeric()) {
                continue;
            }
            for i in start + p..len {
                if chars[i] != chars[i - p] {
                    continue 'periods;
                }
            }
            return GuardAction::Abort {
                reason: "n-gram loop",
            };
        }

        GuardAction::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_text_passes() {
        let mut g = StreamGuard::new();
        for i in 0..50 {
            assert_eq!(
                g.feed(&format!("обычный текст ответа {i}, всё хорошо. ")),
                GuardAction::Continue
            );
        }
    }

    #[test]
    fn dlp_leak_aborts_when_enabled() {
        let mut g = StreamGuard::with_dlp(true);
        assert_eq!(g.feed("Мой сервер находится на "), GuardAction::Continue);
        assert_eq!(
            g.feed("127.0.0.1:11441"),
            GuardAction::Abort {
                reason: "output dlp violation"
            }
        );
    }

    #[test]
    fn slash_run_aborts() {
        let mut g = StreamGuard::new();
        assert_eq!(g.feed("////////"), GuardAction::Continue);
        assert_eq!(
            g.feed("////"),
            GuardAction::Abort {
                reason: "symbol run"
            }
        );
    }

    #[test]
    fn nan_tokens_abort() {
        let mut g = StreamGuard::new();
        let mut res = GuardAction::Continue;
        for _ in 0..10 {
            res = g.feed("&22,#+.");
            if res != GuardAction::Continue {
                break;
            }
        }
        assert_eq!(
            res,
            GuardAction::Abort {
                reason: "nan tokens"
            }
        );
    }

    #[test]
    fn ngram_loop_aborts() {
        let mut g = StreamGuard::new();
        let mut res = GuardAction::Continue;
        for _ in 0..10 {
            res = g.feed("токенизация хвост");
            if res != GuardAction::Continue {
                break;
            }
        }
        assert_eq!(
            res,
            GuardAction::Abort {
                reason: "n-gram loop"
            }
        );
    }
}
