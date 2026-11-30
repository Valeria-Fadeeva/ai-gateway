// SPDX-FileCopyrightText: 2026 Valeria Fadeeva <valeria.fadeeva.me+melawy@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of ai-gateway; the full license text is in the LICENSE
// file and at <https://www.gnu.org/licenses/agpl-3.0.html>.

//! Нормализация имён GGUF и нечёткое сопоставление моделей.
//! Снимает `.gguf`, шарды `-00001-of-00002`, теги квантов (`IQ3_S`, `Q4_K_M`, `GSQ-RCO`)
//! и маркетинговые метки (`abliterated`, `heretic`, `qat`); дальше Subset Match +
//! Jaccard/Levenshtein по оставшимся токенам.

use std::collections::HashSet;

/// Технические токены, не влияющие на личность модели.
const DROP_TOKENS: &[&str] = &[
    "gguf",
    "of",
    "abliterated",
    "heretic",
    "qat",
    "gsq",
    "rco",
    "iq",
    "instruct",
    "thinking",
    "text",
    "mixed",
    "fp16",
    "bf16",
    "safetensors",
    "bin",
    "model",
    "ggufv3",
];

/// Разбить имя на нормализованные токены: camelCase-границы, lowercase, границы
/// буква/цифра, мусор (шарды, кванты, версии `v1`, метки) удалён.
pub fn normalize(name: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    for chunk in name.split(|c: char| !c.is_alphanumeric()) {
        if chunk.is_empty() {
            continue;
        }
        // Границы нижняя/цифра -> заглавная: "WaifuGemma4" -> "Waifu","Gemma4"
        // (иначе "gemma" не становится токеном и роутинг держится только на подстроках).
        // Одиночная заглавная в хвосте чанка после цифры — суффикс размера ("26B", "A4B"),
        // её не отделяем, иначе "26B" потеряет "b".
        let bytes = chunk.as_bytes();
        let mut start = 0usize;
        let mut parts: Vec<&str> = Vec::new();
        for i in 1..bytes.len() {
            if bytes[i].is_ascii_uppercase()
                && (bytes[i - 1].is_ascii_lowercase() || bytes[i - 1].is_ascii_digit())
                && !(bytes[i - 1].is_ascii_digit() && i + 1 == bytes.len())
            {
                parts.push(&chunk[start..i]);
                start = i;
            }
        }
        parts.push(&chunk[start..]);
        for part in parts {
            let lower = part.to_lowercase();
            // Целые мусорные части (кванты `q4`/`iq3`, шарды, версии `v1`/`i1`, метки)
            // вырезаем до сплита, иначе "q4" превратится в "q"+"4" и "4" протечёт в токены.
            if DROP_TOKENS.contains(&lower.as_str())
                || is_quant_tag(&lower)
                || is_shard_number(&lower)
                || is_version_tag(&lower)
            {
                continue;
            }
            // Разделяем границы буква|цифра: "qwen3" -> "qwen","3"; "26b" остаётся одним.
            let mut cur = String::new();
            let mut prev_digit: Option<bool> = None;
            for ch in lower.chars() {
                let digit = ch.is_numeric();
                if prev_digit.is_some_and(|p| p != digit) && !cur.is_empty() {
                    // "35b": цифра затем буква остаётся слитно (размер модели), режем только буква->цифра.
                    if digit {
                        words.push(std::mem::take(&mut cur));
                    }
                }
                cur.push(ch);
                prev_digit = Some(digit);
            }
            if !cur.is_empty() {
                words.push(cur);
            }
        }
    }
    words.retain(|t| {
        !DROP_TOKENS.contains(&t.as_str())
            && !is_quant_tag(t)
            && !is_shard_number(t)
            && !is_version_tag(t)
            // Одиночные токены оставляем только если это число ("3", "8" из "3.8").
            && (t.chars().count() > 1 || t.chars().all(|c| c.is_ascii_digit()))
    });
    words
}

/// Версионные маркеры `v1`, `i1`, `s1` (буква + одна цифра) — не несут личности модели,
/// а после сплита буква|цифра протекли бы одиночными цифрами ("1","1" из "v1.i1").
fn is_version_tag(t: &str) -> bool {
    let mut it = t.chars();
    match (it.next(), it.next(), it.next()) {
        (Some(l), Some(d), None) => l.is_ascii_alphabetic() && d.is_ascii_digit(),
        _ => false,
    }
}

/// Теги квантов вида `q4`, `iq3`, `q8_0`-осколки ("q8","0"), однобуквенные хвосты `k`/`s`/`m`.
fn is_quant_tag(t: &str) -> bool {
    let b = t.as_bytes();
    if b.len() == 1 && matches!(b[0], b'k' | b's' | b'm') {
        return true;
    }
    // "q4","iq4","q2k","q6k" — буква(ы) + цифра + опц. режим.
    let letters = t.chars().take_while(|c| c.is_ascii_alphabetic()).count();
    let digits = t
        .chars()
        .skip_while(|c| c.is_ascii_alphabetic())
        .take_while(|c| c.is_ascii_digit())
        .count();
    let rest = t.chars().skip(letters + digits).count();
    matches!(&t[..letters], "q" | "iq")
        && digits == 1
        && rest == 0
        && t.ends_with(|c: char| c.is_ascii_digit() || c == 'k')
}

/// Номер шарда (`00001`, `00002`) — длинные ведущие нули.
fn is_shard_number(t: &str) -> bool {
    t.len() >= 4 && t.chars().all(|c| c.is_ascii_digit()) && t.starts_with("000")
}

/// Докупа: доля токенов запроса, присутствующих в модели (Subset Match).
/// Токен считается присутствующим при точном совпадении, вхождении подстрокой
/// (игла длиннее 2 символов: "gemma" в "waifugemma"; коротким "3" не поглощается "35b")
/// или levenshtein-сходстве >= 0.8.
fn containment(query: &[String], model: &[String]) -> f64 {
    if query.is_empty() {
        return 0.0;
    }
    let ms: HashSet<&str> = model.iter().map(String::as_str).collect();
    let hits = query
        .iter()
        .filter(|qt| {
            ms.contains(qt.as_str())
                || ms.iter().any(|mt| {
                    lev_similarity(qt, mt) >= 0.8
                        || (qt.chars().count() >= 3 && mt.contains(qt.as_str()))
                        || (mt.chars().count() >= 3 && qt.contains(mt))
                })
        })
        .count();
    hits as f64 / query.len() as f64
}

fn jaccard(a: &HashSet<String>, b: &HashSet<String>) -> f64 {
    let inter = a.iter().filter(|t| b.contains(*t)).count() as f64;
    let union = a.len() + b.len() - inter as usize;
    if union == 0 {
        0.0
    } else {
        inter / union as f64
    }
}

/// Классический Levenshtein по символам.
pub fn levenshtein(a: &str, b: &str) -> usize {
    if a == b {
        return 0;
    }
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=bc.len()).collect();
    let mut cur = vec![0usize; bc.len() + 1];
    for i in 1..=ac.len() {
        cur[0] = i;
        for j in 1..=bc.len() {
            let cost = usize::from(ac[i - 1] != bc[j - 1]);
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[bc.len()]
}

fn lev_similarity(a: &str, b: &str) -> f64 {
    let max_len = a.chars().count().max(b.chars().count());
    if max_len == 0 {
        return 1.0;
    }
    1.0 - levenshtein(a, b) as f64 / max_len as f64
}

/// Итоговый скор пары запрос→кандидат (0..1).
fn score(query_tokens: &[String], candidate_name: &str) -> f64 {
    let cand_tokens = normalize(candidate_name);
    let qs: HashSet<String> = query_tokens.iter().cloned().collect();
    let cs: HashSet<String> = cand_tokens.iter().cloned().collect();
    let q_join = query_tokens.join("-");
    let c_join = cand_tokens.join("-");
    // Докупа — главный сигнал (запросы короче имён моделей), Jaccard/Levenshtein — штраф за шум.
    containment(query_tokens, &cand_tokens) * 0.75
        + jaccard(&qs, &cs) * 0.15
        + lev_similarity(&q_join, &c_join) * 0.10
}

/// Порог, ниже которого совпадение не принимается.
pub const MATCH_THRESHOLD: f64 = 0.6;

/// Нечётко сопоставить запрос клиента `query` со списком живых моделей
/// `(индекс_бэкенда, id_модели)`; вернуть лучший `(индекс, id)`.
pub fn resolve_model(
    query: &str,
    candidates: &[(usize, impl AsRef<str>)],
) -> Option<(usize, String)> {
    let q = normalize(query);
    if q.is_empty() || candidates.is_empty() {
        return None;
    }
    // Точное совпадение нормализованных имён — безусловный выбор.
    for (idx, id) in candidates {
        if normalize(id.as_ref()) == q {
            return Some((*idx, id.as_ref().to_string()));
        }
    }
    let mut best: Option<(f64, usize, String)> = None;
    for (idx, id) in candidates {
        let s = score(&q, id.as_ref());
        if best.as_ref().is_none_or(|(bs, _, _)| s > *bs) {
            best = Some((s, *idx, id.as_ref().to_string()));
        }
    }
    best.filter(|(s, _, _)| *s >= MATCH_THRESHOLD)
        .map(|(_, i, m)| (i, m))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CANDIDATES: &[(usize, &str)] = &[
        (0, "Qwen3.8-Flash-Next-Q4_K_M-00001-of-00002.gguf"),
        (0, "Qwen3.8-Flash-Next-IQ3_S-GSQ-RCO-abliterated.gguf"),
        (1, "Gemma-4-26B-A4B-QAT-heretic.gguf"),
        (2, "Qwen3.8-35B-A3B-Q5_K_M.gguf"),
    ];

    #[test]
    fn normalizes_strips_quant_and_shards() {
        let t = normalize("Qwen3.8-Flash-Next-Q4_K_M-00001-of-00002.gguf");
        assert_eq!(t, ["qwen", "3", "8", "flash", "next"]);
        let t = normalize("Gemma-4-26B-A4B-QAT-heretic.gguf");
        assert_eq!(t, ["gemma", "4", "26b", "4b"]);
        // camelCase-сплит даёт "gemma" токеном; версии v1/i1 вырезаны целиком.
        let t = normalize("WaifuGemma4-26b-a4b-v1.i1-Q4_K_M.gguf");
        assert_eq!(t, ["waifu", "gemma", "4", "26b", "4b"]);
    }

    #[test]
    fn reference_queries_route_correctly() {
        let (i, _) = resolve_model("qwen 3.8 flash next", CANDIDATES).unwrap();
        assert_eq!(i, 0);
        let (i, m) = resolve_model("gemma 4 26b", CANDIDATES).unwrap();
        assert_eq!(i, 1);
        assert!(m.contains("Gemma"));
        let (i, _) = resolve_model("qwen 3.8 35b a3b", CANDIDATES).unwrap();
        assert_eq!(i, 2);
    }

    #[test]
    fn live_gguf_names_route_correctly() {
        // Реальные имена бэкендов (регресс на 404 для "gemma 4 26b" при camelCase-имени).
        const LIVE: &[(usize, &str)] = &[
            (0, "WaifuGemma4-26b-a4b-v1.i1-Q4_K_M.gguf"),
            (
                1,
                "Qwen3.8-Flash-Next-GSQ-RCO-abliterated-IQ3_S-00001-of-00002.gguf",
            ),
        ];
        let (i, _) = resolve_model("gemma 4 26b", LIVE).unwrap();
        assert_eq!(i, 0);
        let (i, _) = resolve_model("qwen 3.8 flash next", LIVE).unwrap();
        assert_eq!(i, 1);
        // Разнородные токены не должны набирать порог ни на одном кандидате.
        assert!(resolve_model("7b 4 3", LIVE).is_none());
    }

    #[test]
    fn nonsense_does_not_match() {
        assert!(resolve_model("mistral 7b tiny", CANDIDATES).is_none());
    }
}
