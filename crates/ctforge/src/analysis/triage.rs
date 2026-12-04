//! Universal challenge triage.
//!
//! Scores an artifact against every in-scope category using the same native
//! facts the analyzers produce, and explains each score. A result is a *lead*:
//! multiple categories may be recommended together, and none is ever labelled a
//! confirmed challenge classification.

use serde::{Deserialize, Serialize};

use crate::analysis::artifact::ArtifactFacts;
use crate::analysis::text::TextFacts;

/// One category's recommendation with its named score contributions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CategoryScore {
    /// Category id (`crypto`, `forensics`, `stego`, `misc`, `pwn`, `reverse`).
    pub category: String,
    pub score: i32,
    /// `(reason, points)` contributions, sorted by reason.
    pub reasons: Vec<(String, i32)>,
    /// Profile ids that fit this artifact in this category.
    pub profiles: Vec<String>,
}

/// Suggested next step for the analyst.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Triage {
    /// Structural facts the score was derived from.
    pub format: String,
    pub entropy: f64,
    pub size_bytes: u64,
    /// Categories ordered by score (highest first, ties broken by id).
    pub scores: Vec<CategoryScore>,
    /// Highest-scoring category, when any score is positive.
    pub primary: Option<String>,
    /// Short human guidance.
    pub notes: Vec<String>,
}

fn push(score: &mut CategoryScore, reason: &str, points: i32) {
    score.reasons.push((reason.to_string(), points));
    score.score += points;
}

fn blank(category: &str, profiles: &[&str]) -> CategoryScore {
    CategoryScore {
        category: category.to_string(),
        score: 0,
        reasons: Vec::new(),
        profiles: profiles.iter().map(|s| (*s).to_string()).collect(),
    }
}

/// A confirmed container type, when a structural parser succeeded.
fn structural_format(af: &ArtifactFacts) -> Option<String> {
    if af.pcap.is_some() {
        return Some("PCAP capture".into());
    }
    if af.zip.is_some() {
        return Some("ZIP archive".into());
    }
    if let Some(wav) = &af.wav {
        return Some(format!("WAV audio {}", wav.sample_rate));
    }
    if af.png.is_some() {
        return Some("PNG image".into());
    }
    if af.gif.is_some() {
        return Some("GIF image".into());
    }
    if af.jpeg.is_some() {
        return Some("JPEG image".into());
    }
    if af.pdf.is_some() {
        return Some("PDF document".into());
    }
    None
}

/// Score an artifact against all in-scope categories.
pub fn triage(artifact: Option<&ArtifactFacts>, text: Option<&TextFacts>) -> Triage {
    let mut crypto = blank("crypto", &["crypto.text-triage"]);
    let mut forensics = blank("forensics", &["forensic.artifact-triage"]);
    let mut stego = blank("stego", &["stego.artifact-triage"]);
    let mut misc = blank("misc", &["misc.artifact-triage"]);
    let mut pwn = blank("pwn", &["pwn.elf-triage", "pwn.elf-deep"]);
    let mut reverse = blank("reverse", &["reverse.elf-triage", "reverse.elf-deep"]);

    let mut format = "unknown".to_string();
    let mut entropy = 0.0;
    let mut size_bytes = 0;
    let mut notes = Vec::new();

    if let Some(af) = artifact {
        size_bytes = af.size_bytes;
        entropy = af.entropy;
        // Prefer a confirmed structural parse over a magic-only label: if the
        // WAV/PNG/GIF/JPEG/PDF/ZIP/PCAP structure parsed, that is the format,
        // regardless of whether the leading magic signature is short.
        format = structural_format(af).unwrap_or_else(|| {
            match af.magic_hits.iter().find(|h| h.at_start) {
                // Inherent strength governs the label: a short signature such as
                // "RIFF"/"BZh" at offset 0 is a lead, marked uncertain.
                Some(first) => match first.quality {
                    crate::domain::DetectionQuality::ExactMagic => first.name.clone(),
                    _ => format!("{} (uncertain)", first.name),
                },
                None => format,
            }
        });

        // PWN / reverse: ELF is the entry point.
        if format == "ELF binary" {
            push(&mut pwn, "ELF magic at offset 0", 50);
            push(&mut reverse, "ELF magic at offset 0", 50);
        }

        // Forensics: containers and metadata carriers.
        if af.zip.is_some() {
            push(&mut forensics, "ZIP central directory parsed", 35);
            push(&mut misc, "archive container", 15);
        }
        if af.pdf.is_some() {
            push(&mut forensics, "PDF structure recognized", 30);
        }
        if af.pcap.is_some() {
            push(&mut forensics, "packet capture header", 45);
        }
        if af
            .jpeg
            .as_ref()
            .is_some_and(|j| j.has_exif || j.comment.is_some())
        {
            push(&mut forensics, "JPEG metadata segment", 20);
            push(&mut stego, "image metadata carrier", 15);
        }
        // Only signatures strong enough to mean something past offset 0 count;
        // a stray short ASCII signature inside data is not an embedded payload.
        let embedded = af
            .magic_hits
            .iter()
            .filter(|h| !h.at_start && h.quality == crate::domain::DetectionQuality::ExactMagic)
            .count();
        if embedded > 0 {
            push(&mut forensics, "embedded signature(s) past offset 0", 25);
            push(&mut stego, "appended/embedded data signature", 20);
        }

        // Stego: image/audio structure anomalies.
        if let Some(png) = &af.png {
            push(&mut stego, "PNG image", 25);
            push(&mut forensics, "PNG image structure", 15);
            if png.has_text_chunks {
                push(&mut stego, "PNG text chunk", 20);
                push(&mut forensics, "PNG text chunk", 10);
            }
            if png.appended_bytes.unwrap_or(0) > 0 {
                push(&mut stego, "bytes after IEND", 30);
                push(&mut forensics, "bytes after IEND", 15);
            }
        }
        if af.gif.as_ref().is_some_and(|g| g.has_comment) {
            push(&mut stego, "GIF comment block", 25);
        }
        if af.wav.is_some() {
            push(&mut stego, "WAV audio container", 20);
            push(&mut misc, "audio container", 10);
        }

        // Misc: generic containers and unknown shapes.
        if !af.magic_hits.iter().any(|h| h.at_start) {
            push(&mut misc, "no magic at offset 0", 10);
        }
        if af.entropy > 7.5 && format != "ELF binary" {
            push(&mut misc, "high entropy (packed/encrypted?)", 15);
            push(&mut crypto, "high entropy suggests ciphertext", 15);
            push(&mut forensics, "high entropy region", 10);
        }
    }

    // Crypto: text-shaped input with encoding/cipher signals.
    if let Some(tf) = text {
        if !tf.encodings.is_empty() {
            push(&mut crypto, "encoding-alphabet match", 30);
        }
        if !tf.hash_hints.is_empty() {
            push(&mut crypto, "hex digest length", 20);
        }
        if tf
            .classical
            .first()
            .is_some_and(|c| c.factors.iter().any(|(n, p)| n == "common_words" && *p > 0))
        {
            push(
                &mut crypto,
                "classical cipher candidate scored English-like",
                20,
            );
        }
        if tf
            .xor
            .first()
            .is_some_and(|c| c.factors.iter().any(|(n, p)| n == "common_words" && *p > 0))
        {
            push(&mut crypto, "XOR candidate scored English-like", 20);
        }
        if tf.looks_random {
            push(&mut crypto, "high-entropy text-like input", 10);
            push(&mut misc, "high-entropy input", 5);
        }
    } else {
        notes.push("input is not text-shaped; crypto text analysis skipped".into());
    }

    let mut scores = vec![crypto, forensics, stego, misc, pwn, reverse];
    for s in &mut scores {
        s.reasons.sort_by(|a, b| a.0.cmp(&b.0));
    }
    scores.retain(|s| s.score > 0);
    scores.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.category.cmp(&b.category))
    });

    let primary = scores.first().map(|s| s.category.clone());
    if scores.len() > 1 {
        notes.push("multiple categories fit; evidence supports more than one hypothesis".into());
    }
    notes.push("scores are a deterministic lead ranking, not a confirmed classification".into());

    Triage {
        format,
        entropy,
        size_bytes,
        scores,
        primary,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::artifact::{MagicHit, analyze_artifact};

    #[test]
    fn elf_recommends_pwn_and_reverse() {
        let mut data = vec![0u8; 64];
        data[0..4].copy_from_slice(b"\x7fELF");
        let af = analyze_artifact(&data, data.len() as u64);
        let t = triage(Some(&af), None);
        let cats: Vec<&str> = t.scores.iter().map(|s| s.category.as_str()).collect();
        assert!(cats.contains(&"pwn"));
        assert!(cats.contains(&"reverse"));
    }

    #[test]
    fn base64_text_recommends_crypto() {
        let text = crate::analysis::text::analyze_text(
            b"ZmxhZ3t0aGlzIGlzIGEgdGVzdCBmbGFnfQ==",
            &crate::analysis::text::Budget::default(),
        );
        let t = triage(None, Some(&text));
        assert_eq!(t.primary.as_deref(), Some("crypto"));
    }

    #[test]
    fn png_with_trailing_data_recommends_stego_and_forensics() {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&1u32.to_be_bytes());
        png.extend_from_slice(&1u32.to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0, 0, 0, 0, 0]);
        png.extend_from_slice(&0u32.to_be_bytes());
        png.extend_from_slice(b"IEND");
        png.extend_from_slice(&[0xae, 0x42, 0x60, 0x82]);
        png.extend_from_slice(b"trailing secret");
        let af = analyze_artifact(&png, png.len() as u64);
        let t = triage(Some(&af), None);
        let cats: Vec<&str> = t.scores.iter().map(|s| s.category.as_str()).collect();
        assert!(cats.contains(&"stego"), "{cats:?}");
        assert!(cats.contains(&"forensics"), "{cats:?}");
    }

    #[test]
    fn scoring_is_deterministic() {
        let af = ArtifactFacts {
            size_bytes: 10,
            magic_hits: vec![MagicHit {
                name: "PDF document".into(),
                offset: 0,
                at_start: true,
                quality: crate::domain::DetectionQuality::ExactMagic,
            }],
            entropy: 1.0,
            ..Default::default()
        };
        let a = triage(Some(&af), None);
        let b = triage(Some(&af), None);
        assert_eq!(a, b);
    }

    #[test]
    fn empty_input_has_no_primary() {
        let t = triage(None, None);
        assert_eq!(t.primary, None);
        assert!(t.scores.is_empty());
    }

    #[test]
    fn confirmed_wav_parse_labels_format_as_wav_not_riff() {
        let mut v = b"RIFF".to_vec();
        v.extend_from_slice(&40u32.to_le_bytes());
        v.extend_from_slice(b"WAVE");
        v.extend_from_slice(b"fmt ");
        v.extend_from_slice(&16u32.to_le_bytes());
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&8000u32.to_le_bytes());
        v.extend_from_slice(&16000u32.to_le_bytes());
        v.extend_from_slice(&2u16.to_le_bytes());
        v.extend_from_slice(&16u16.to_le_bytes());
        v.extend_from_slice(b"data");
        v.extend_from_slice(&8u32.to_le_bytes());
        v.extend_from_slice(&[0u8; 8]);
        let af = analyze_artifact(&v, v.len() as u64);
        let t = triage(Some(&af), None);
        assert!(t.format.starts_with("WAV"), "got {:?}", t.format);
    }
}
