//! Native text/encoding/crypto analysis (no external tool, no network).
//!
//! Everything here is deterministic, bounded and explainable:
//! - search space is capped by [`limits`](super::limits) and an optional
//!   cancellation flag;
//! - every candidate carries the transform, its derived key/parameter and the
//!   named score factors that ranked it;
//! - a candidate is only ever labelled by *what was done*, never "the answer".
//!   Plain-looking output is ranked, not asserted as plaintext.

use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use super::limits::{MAX_CANDIDATES, MAX_STRING_LEN, MAX_STRINGS, MAX_XOR_KEY_LEN, MAX_XOR_SAMPLE};

/// A candidate produced by one transform, ranked by explainable factors.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Candidate {
    /// Transform that produced it (e.g. `base64`, `caesar`, `xor.single`).
    pub method: String,
    /// Key/shift/parameter, when the transform has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter: Option<String>,
    /// The candidate output, bounded in length.
    pub output: String,
    /// Named score factors: `(name, points)`, sorted by name.
    pub factors: Vec<(String, i32)>,
    /// Sum of factor points. Ranking only; not a probability.
    pub score: i32,
}

/// Limits a caller may tighten. Confidence comes from the analysis, not here.
#[derive(Debug, Clone)]
pub struct Budget {
    pub max_candidates: usize,
    pub max_key_len: usize,
    /// Checked inside every search loop; when set, the search stops early.
    pub cancelled: Option<std::sync::Arc<AtomicBool>>,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            max_candidates: MAX_CANDIDATES,
            max_key_len: MAX_XOR_KEY_LEN,
            cancelled: None,
        }
    }
}

impl Budget {
    fn is_cancelled(&self) -> bool {
        self.cancelled
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    }
}

/// Result of analysing a text-shaped artifact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TextFacts {
    /// Detected encoding hypotheses with quality notes.
    pub encodings: Vec<EncodingHit>,
    /// Classical-cipher candidates (Caesar/ROT/Atbash), ranked.
    pub classical: Vec<Candidate>,
    /// Index of coincidence of the raw letters (English ≈ 0.066).
    pub index_of_coincidence: f64,
    /// True when the data looks like uniform random bytes (crypto-like).
    pub looks_random: bool,
    /// XOR candidates, ranked.
    pub xor: Vec<Candidate>,
    /// Hash-format identification hints.
    pub hash_hints: Vec<HashHint>,
    /// Non-fatal notes (caps hit, cancellation, undecodable input).
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EncodingHit {
    /// Encoding name.
    pub encoding: String,
    /// Byte length of the decoded value when decoding succeeded. For the
    /// `binary` 0/1 encoding this is the number of bit groups (bytes), not a
    /// character count.
    pub decoded_len: Option<usize>,
    /// Bounded preview of the decoded value, when printable.
    pub preview: Option<String>,
    /// Why this encoding was proposed.
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HashHint {
    pub name: String,
    pub digest_len_hex: usize,
    pub reason: String,
}

/// English letter frequencies (percent), used for ranking only.
const ENGLISH_FREQ: [(char, f64); 26] = [
    ('a', 8.167),
    ('b', 1.492),
    ('c', 2.782),
    ('d', 4.253),
    ('e', 12.702),
    ('f', 2.228),
    ('g', 2.015),
    ('h', 6.094),
    ('i', 6.966),
    ('j', 0.153),
    ('k', 0.772),
    ('l', 4.025),
    ('m', 2.406),
    ('n', 6.749),
    ('o', 7.507),
    ('p', 1.929),
    ('q', 0.095),
    ('r', 5.987),
    ('s', 6.327),
    ('t', 9.056),
    ('u', 2.758),
    ('v', 0.978),
    ('w', 2.360),
    ('x', 0.150),
    ('y', 1.974),
    ('z', 0.074),
];

/// Common short words, used as a weak English signal.
const COMMON_WORDS: &[&str] = &[
    "the", "and", "flag", "ctf", "you", "that", "this", "with", "have", "for", "not", "are", "but",
    "key", "secret", "password",
];

/// Analyse a text artifact (`data` already bounded by the caller).
pub fn analyze_text(data: &[u8], budget: &Budget) -> TextFacts {
    let mut warnings = Vec::new();
    let text = String::from_utf8_lossy(data);
    let trimmed = text.trim();

    let encodings = detect_encodings(trimmed);
    let ioc = index_of_coincidence(trimmed);
    let looks_random = looks_random_bytes(data);

    let mut classical = Vec::new();
    if !budget.is_cancelled() {
        classical.extend(caesar_candidates(trimmed, budget));
        classical.extend(atbash_candidate(trimmed));
        classical.extend(rot13_candidate(trimmed));
    }
    classical = rank(classical, budget.max_candidates);

    let mut xor = Vec::new();
    if !budget.is_cancelled() {
        xor.extend(single_byte_xor(data, budget));
        xor.extend(repeating_xor(data, budget));
    }
    // Rank per method family first so a swarm of single-byte keys cannot crowd
    // a recovering repeating-key result out of the global cap.
    xor = rank_diverse(xor, budget.max_candidates, 4);

    if budget.is_cancelled() {
        warnings.push("search cancelled early".into());
    }

    TextFacts {
        encodings,
        classical,
        index_of_coincidence: ioc,
        looks_random,
        xor,
        hash_hints: hash_hints(trimmed),
        warnings,
    }
}

/// Bound a string for storage/preview without splitting a UTF-8 codepoint.
fn clip(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// Shannnon entropy of a byte slice, in bits per byte.
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for b in data {
        counts[*b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = *c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn looks_random_bytes(data: &[u8]) -> bool {
    if data.len() < 64 {
        return false;
    }
    let sample = &data[..data.len().min(MAX_XOR_SAMPLE)];
    entropy(sample) > 7.2
}

fn index_of_coincidence(text: &str) -> f64 {
    let letters: Vec<char> = text
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let n = letters.len();
    if n < 2 {
        return 0.0;
    }
    let mut counts = [0usize; 26];
    for c in &letters {
        counts[(*c as u8 - b'a') as usize] += 1;
    }
    let sum: usize = counts.iter().map(|c| c * c.saturating_sub(1)).sum();
    sum as f64 / (n * (n - 1)) as f64
}

/// Score text as English-like: printable ratio + letter frequency + words.
fn english_score(s: &str) -> Vec<(String, i32)> {
    let chars: Vec<char> = s.chars().collect();
    if chars.is_empty() {
        return vec![("empty".into(), -100)];
    }
    let printable = chars
        .iter()
        .filter(|c| c.is_ascii_graphic() || **c == ' ')
        .count();
    let printable_pct = (printable * 100 / chars.len()) as i32;

    let letters: Vec<char> = chars
        .iter()
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let mut freq_score = 0i32;
    if !letters.is_empty() {
        let mut counts = [0usize; 26];
        for c in &letters {
            counts[(*c as u8 - b'a') as usize] += 1;
        }
        // Chi-square-lite: reward common letters, penalise rare ones heavily.
        for (i, (_, expected)) in ENGLISH_FREQ.iter().enumerate() {
            let observed = counts[i] as f64 * 100.0 / letters.len() as f64;
            freq_score += (10.0 - (observed - expected).abs()) as i32;
        }
        freq_score /= 26;
    }

    let lower = s.to_ascii_lowercase();
    let words = COMMON_WORDS.iter().filter(|w| lower.contains(**w)).count() as i32;

    vec![
        ("printable_pct".into(), printable_pct),
        ("english_freq".into(), freq_score),
        ("common_words".into(), words * 5),
    ]
}

fn rank(mut candidates: Vec<Candidate>, max: usize) -> Vec<Candidate> {
    score_and_sort(&mut candidates);
    candidates.truncate(max);
    candidates
}

/// Rank with a per-method quota so one transform family cannot crowd out
/// another. `per_method` candidates from each method are kept first (in score
/// order), then the remaining slots are filled from the global score order.
fn rank_diverse(candidates: Vec<Candidate>, max: usize, per_method: usize) -> Vec<Candidate> {
    let mut sorted = candidates;
    score_and_sort(&mut sorted);
    let mut counts: std::collections::BTreeMap<String, usize> = Default::default();
    let mut out = Vec::new();
    let mut leftover = Vec::new();
    for c in sorted {
        let n = counts.entry(c.method.clone()).or_insert(0);
        if *n < per_method {
            *n += 1;
            out.push(c);
        } else {
            leftover.push(c);
        }
    }
    for c in leftover {
        if out.len() >= max {
            break;
        }
        out.push(c);
    }
    out.truncate(max);
    out
}

fn score_and_sort(candidates: &mut [Candidate]) {
    for c in candidates.iter_mut() {
        c.factors.sort_by(|a, b| a.0.cmp(&b.0));
        c.score = c.factors.iter().map(|(_, p)| *p).sum();
    }
    candidates.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.method.cmp(&b.method))
            .then_with(|| a.parameter.cmp(&b.parameter))
    });
}

fn decode_base64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => continue,
            _ => return None,
        };
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    if s.chars().filter(|c| *c == '=').count() > 2 {
        return None;
    }
    Some(out)
}

fn decode_base32(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            b'=' => continue,
            _ => return None,
        };
        buf = (buf << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Some(out)
}

fn printable_preview(data: &[u8]) -> Option<String> {
    if data.is_empty() {
        return None;
    }
    let printable = data
        .iter()
        .filter(|b| b.is_ascii_graphic() || **b == b' ' || **b == b'\n')
        .count();
    if printable * 100 / data.len() < 85 {
        return None;
    }
    Some(clip(&String::from_utf8_lossy(data), MAX_STRING_LEN))
}

fn detect_encodings(text: &str) -> Vec<EncodingHit> {
    let mut hits = Vec::new();
    let s = text.trim();
    if s.len() < 4 {
        return hits;
    }
    // All-digit (0/1 only) space-separated groups are a binary-bits encoding.
    // Require every non-space character to be exactly '0' or '1' and at least
    // two groups; `decoded_len` is the number of bit groups (bytes), not words.
    let groups: Vec<&str> = s.split_whitespace().collect();
    if groups.len() >= 2
        && groups
            .iter()
            .all(|g| !g.is_empty() && g.chars().all(|c| c == '0' || c == '1'))
    {
        hits.push(EncodingHit {
            encoding: "binary".into(),
            decoded_len: Some(groups.len()),
            preview: None,
            reason: "space-separated 0/1 groups".into(),
        });
    }
    if s.len().is_multiple_of(4)
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
        && let Some(decoded) = decode_base64(s)
    {
        let interesting = decoded.iter().any(|b| !b.is_ascii());
        hits.push(EncodingHit {
            encoding: "base64".into(),
            decoded_len: Some(decoded.len()),
            preview: printable_preview(&decoded),
            reason: if interesting {
                "valid base64 alphabet; decoded to non-ASCII bytes".into()
            } else {
                "valid base64 alphabet".into()
            },
        });
    }
    if s.len().is_multiple_of(8)
        && s.chars()
            .all(|c| c.is_ascii_uppercase() || ('2'..='7').contains(&c) || c == '=')
        && let Some(decoded) = decode_base32(s)
    {
        hits.push(EncodingHit {
            encoding: "base32".into(),
            decoded_len: Some(decoded.len()),
            preview: printable_preview(&decoded),
            reason: "valid base32 alphabet".into(),
        });
    }
    if s.len().is_multiple_of(2)
        && s.chars().all(|c| c.is_ascii_hexdigit())
        && s.len() >= 8
        && let Some(decoded) = decode_hex(s)
    {
        hits.push(EncodingHit {
            encoding: "hex".into(),
            decoded_len: Some(decoded.len()),
            preview: printable_preview(&decoded),
            reason: "valid hexadecimal string".into(),
        });
    }
    if s.contains('%') && s.len() >= 6 {
        hits.push(EncodingHit {
            encoding: "url".into(),
            decoded_len: None,
            preview: Some(percent_decode(s)),
            reason: "contains %XX escape sequences".into(),
        });
    }
    hits
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push((hi * 16 + lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    clip(&String::from_utf8_lossy(&out), MAX_STRING_LEN)
}

fn caesar_shift(text: &str, shift: u8) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_uppercase() {
                (((c as u8 - b'A' + shift) % 26) + b'A') as char
            } else if c.is_ascii_lowercase() {
                (((c as u8 - b'a' + shift) % 26) + b'a') as char
            } else {
                c
            }
        })
        .collect()
}

fn caesar_candidates(text: &str, budget: &Budget) -> Vec<Candidate> {
    let mut out = Vec::new();
    for shift in 1..26u8 {
        if budget.is_cancelled() {
            break;
        }
        let shifted = caesar_shift(text, shift);
        let factors = english_score(&shifted);
        out.push(Candidate {
            method: "caesar".into(),
            parameter: Some(format!("shift={shift}")),
            output: clip(&shifted, MAX_STRING_LEN * 4),
            factors,
            score: 0,
        });
    }
    out
}

fn atbash(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_uppercase() {
                (b'Z' - (c as u8 - b'A')) as char
            } else if c.is_ascii_lowercase() {
                (b'z' - (c as u8 - b'a')) as char
            } else {
                c
            }
        })
        .collect()
}

fn atbash_candidate(text: &str) -> Vec<Candidate> {
    let decoded = atbash(text);
    vec![Candidate {
        method: "atbash".into(),
        parameter: None,
        output: clip(&decoded, MAX_STRING_LEN * 4),
        factors: english_score(&decoded),
        score: 0,
    }]
}

fn rot13_candidate(text: &str) -> Vec<Candidate> {
    let decoded = caesar_shift(text, 13);
    vec![Candidate {
        method: "rot13".into(),
        parameter: None,
        output: clip(&decoded, MAX_STRING_LEN * 4),
        factors: english_score(&decoded),
        score: 0,
    }]
}

fn single_byte_xor(data: &[u8], budget: &Budget) -> Vec<Candidate> {
    let sample = &data[..data.len().min(MAX_XOR_SAMPLE)];
    let mut out = Vec::new();
    for key in 0..=255u8 {
        if budget.is_cancelled() {
            break;
        }
        if key == 0 {
            continue;
        }
        let decoded: Vec<u8> = sample.iter().map(|b| b ^ key).collect();
        let Some(text) = String::from_utf8(decoded).ok() else {
            continue;
        };
        let factors = english_score(&text);
        // Skip obviously non-text keys to keep the list meaningful.
        if factors.iter().any(|(n, p)| n == "printable_pct" && *p < 80) {
            continue;
        }
        out.push(Candidate {
            method: "xor.single".into(),
            parameter: Some(format!("key=0x{key:02x}")),
            output: clip(&text, MAX_STRING_LEN * 4),
            factors,
            score: 0,
        });
    }
    out
}

/// Normalized Hamming distance between two byte slices.
fn hamming(a: &[u8], b: &[u8]) -> u32 {
    a.iter().zip(b).map(|(x, y)| (x ^ y).count_ones()).sum()
}

fn repeating_xor(data: &[u8], budget: &Budget) -> Vec<Candidate> {
    let sample = &data[..data.len().min(MAX_XOR_SAMPLE)];
    if sample.len() < 16 {
        return Vec::new();
    }
    // Rank key lengths by normalized edit distance, then solve the best few.
    let mut key_candidates: Vec<(usize, f64)> = Vec::new();
    for len in 2..=budget.max_key_len {
        if budget.is_cancelled() {
            break;
        }
        if sample.len() < len * 4 {
            continue;
        }
        let blocks: Vec<&[u8]> = sample.chunks_exact(len).take(4).collect();
        if blocks.len() < 2 {
            continue;
        }
        let mut dist = 0u32;
        let mut pairs = 0u32;
        for w in blocks.windows(2) {
            dist += hamming(w[0], w[1]);
            pairs += 1;
        }
        let norm = dist as f64 / (pairs.max(1) as f64 * len as f64);
        key_candidates.push((len, norm));
    }
    key_candidates.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
    key_candidates.truncate(4);

    let mut out = Vec::new();
    for (len, norm) in key_candidates {
        if budget.is_cancelled() {
            break;
        }
        let mut key = Vec::with_capacity(len);
        for i in 0..len {
            let column: Vec<u8> = sample.iter().skip(i).step_by(len).copied().collect();
            key.push(best_xor_key_for_column(&column));
        }
        let decoded: Vec<u8> = sample
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ key[i % len])
            .collect();
        let Some(text) = String::from_utf8(decoded).ok() else {
            continue;
        };
        let mut factors = english_score(&text);
        // Lower normalized edit distance is a (weak) positive factor.
        factors.push(("keylen_distance".into(), (10.0 - norm * 10.0) as i32));
        out.push(Candidate {
            method: "xor.repeating".into(),
            parameter: Some(format!(
                "keylen={len} key={}",
                key.iter().map(|b| format!("{b:02x}")).collect::<String>()
            )),
            output: clip(&text, MAX_STRING_LEN * 4),
            factors,
            score: 0,
        });
    }
    out
}

fn best_xor_key_for_column(column: &[u8]) -> u8 {
    let mut best = 0u8;
    let mut best_score = i32::MIN;
    for key in 0..=255u8 {
        let score: i32 = column
            .iter()
            .map(|b| {
                let c = b ^ key;
                if c.is_ascii_alphabetic() {
                    3
                } else if c == b' ' {
                    2
                } else if c.is_ascii_graphic() || c.is_ascii_whitespace() {
                    1
                } else {
                    -3
                }
            })
            .sum();
        if score > best_score {
            best_score = score;
            best = key;
        }
    }
    best
}

fn hash_hints(text: &str) -> Vec<HashHint> {
    let s = text.trim();
    if !s.chars().all(|c| c.is_ascii_hexdigit()) || s.len() < 16 {
        return Vec::new();
    }
    let hints: &[(usize, &str)] = &[
        (32, "MD5 / MD4 / NTLM (32 hex)"),
        (40, "SHA-1 (40 hex)"),
        (56, "SHA-224 (56 hex)"),
        (64, "SHA-256 (64 hex)"),
        (96, "SHA-384 (96 hex)"),
        (128, "SHA-512 (128 hex)"),
    ];
    hints
        .iter()
        .filter(|(len, _)| *len == s.len())
        .map(|(len, name)| HashHint {
            name: (*name).to_string(),
            digest_len_hex: *len,
            reason: "hexadecimal digest of matching length".into(),
        })
        .collect()
}

/// Bounded printable-string extraction from raw bytes.
pub fn extract_strings(data: &[u8], min_len: usize) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut start = 0usize;
    let mut buf = String::new();
    for (i, b) in data.iter().enumerate() {
        if b.is_ascii_graphic() || *b == b' ' || *b == b'\t' {
            if buf.is_empty() {
                start = i;
            }
            buf.push(*b as char);
        } else {
            if buf.len() >= min_len {
                out.push((start, clip(&buf, MAX_STRING_LEN)));
                if out.len() >= MAX_STRINGS {
                    return out;
                }
            }
            buf.clear();
        }
    }
    if buf.len() >= min_len && out.len() < MAX_STRINGS {
        out.push((start, clip(&buf, MAX_STRING_LEN)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip_detected() {
        let enc = "ZmxhZ3t0ZXN0aW5nfQ==";
        let facts = analyze_text(enc.as_bytes(), &Budget::default());
        assert!(facts.encodings.iter().any(|e| e.encoding == "base64"));
        let hit = facts
            .encodings
            .iter()
            .find(|e| e.encoding == "base64")
            .unwrap();
        assert_eq!(hit.preview.as_deref(), Some("flag{testing}"));
    }

    #[test]
    fn hex_detected_and_decoded() {
        let facts = analyze_text(b"666c61677b6865787d", &Budget::default());
        let hit = facts
            .encodings
            .iter()
            .find(|e| e.encoding == "hex")
            .unwrap();
        assert_eq!(hit.preview.as_deref(), Some("flag{hex}"));
    }

    #[test]
    fn caesar_recovers_english_shift() {
        // "the quick brown fox" shifted by 3.
        let shifted = caesar_shift("the quick brown fox jumps over the lazy dog", 3);
        let facts = analyze_text(shifted.as_bytes(), &Budget::default());
        let best = facts
            .classical
            .iter()
            .find(|c| c.method == "caesar")
            .expect("caesar candidates");
        assert_eq!(best.parameter.as_deref(), Some("shift=23"));
        assert!(best.output.contains("the quick"));
    }

    #[test]
    fn atbash_recovers_reversed_alphabet() {
        let hidden = atbash("flag{atbash}");
        let facts = analyze_text(hidden.as_bytes(), &Budget::default());
        assert!(
            facts
                .classical
                .iter()
                .any(|c| c.method == "atbash" && c.output.contains("flag{atbash}"))
        );
    }

    #[test]
    fn single_byte_xor_finds_key() {
        let plain = b"the secret flag is here and this is a long enough English sentence";
        let cipher: Vec<u8> = plain.iter().map(|b| b ^ 0x42).collect();
        let facts = analyze_text(&cipher, &Budget::default());
        let best = facts
            .xor
            .iter()
            .find(|c| c.method == "xor.single")
            .expect("xor candidate");
        assert_eq!(best.parameter.as_deref(), Some("key=0x42"));
        assert!(best.output.contains("secret flag"));
    }

    #[test]
    fn repeating_xor_recovers_key() {
        let plain = b"the quick brown fox jumps over the lazy dog and keeps running far away";
        let key = b"key";
        let cipher: Vec<u8> = plain
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ key[i % key.len()])
            .collect();
        let facts = analyze_text(&cipher, &Budget::default());
        let best = facts
            .xor
            .iter()
            .find(|c| c.method == "xor.repeating")
            .expect("repeating xor candidate");
        assert!(best.output.contains("quick brown"), "{}", best.output);
    }

    #[test]
    fn hash_hint_identifies_sha256_length() {
        let facts = analyze_text(
            b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            &Budget::default(),
        );
        assert!(facts.hash_hints.iter().any(|h| h.name.contains("SHA-256")));
    }

    #[test]
    fn cancellation_stops_search() {
        let flag = std::sync::Arc::new(AtomicBool::new(true));
        let budget = Budget {
            cancelled: Some(flag),
            ..Budget::default()
        };
        let facts = analyze_text(b"some moderately long input text here", &budget);
        assert!(facts.classical.is_empty());
        assert!(facts.xor.is_empty());
        assert!(facts.warnings.iter().any(|w| w.contains("cancelled")));
    }

    #[test]
    fn empty_and_short_inputs_do_not_panic() {
        for s in ["", "a", "abc", "===="] {
            let f = analyze_text(s.as_bytes(), &Budget::default());
            assert!(f.encodings.len() <= 4);
        }
    }

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy(b""), 0.0);
        assert!(entropy(b"aaaa") < 0.01);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }
}
