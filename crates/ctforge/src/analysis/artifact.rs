//! Bounded structural facts for container/media/forensic artifacts.
//!
//! This module never extracts, decompresses unbounded trees, or writes files.
//! It reads a bounded prefix, parses just enough structure to answer "what is
//! this and what does it contain", and enforces caps from
//! [`limits`](super::limits).

use serde::{Deserialize, Serialize};

use super::limits::{
    MAX_ENTROPY_BLOCKS, MAX_MAGIC_HITS, MAX_PCAP_PACKETS, MAX_PCAP_SAMPLE_RETAINED, MAX_ZIP_ENTRIES,
};
use crate::domain::DetectionQuality;

/// A magic signature found at an offset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MagicHit {
    pub name: String,
    pub offset: u64,
    /// True when the hit is at offset 0 (a confident format claim).
    pub at_start: bool,
    /// How strong this signature is on its own. Long, distinctive magic is
    /// `ExactMagic`; short ASCII or 3–5 byte sequences that occur incidentially
    /// inside unrelated data are `Heuristic`. Consumers must not upgrade this.
    pub quality: DetectionQuality,
}

/// One entry from a ZIP central directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZipEntry {
    pub name: String,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub method: u16,
    /// True when the entry name looks like a nested archive.
    pub nested_archive: bool,
}

/// PNG chunk summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PngFacts {
    pub width: u32,
    pub height: u32,
    pub bit_depth: u8,
    pub color_type: u8,
    /// Chunk type names in order (bounded).
    pub chunks: Vec<String>,
    /// True when a tEXt/zTXt/iTXt chunk is present.
    pub has_text_chunks: bool,
    /// Bytes after the IEND chunk (appended data), when present.
    pub appended_bytes: Option<u64>,
}

/// GIF facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GifFacts {
    pub width: u16,
    pub height: u16,
    pub frames: usize,
    pub has_comment: bool,
    pub appended_bytes: Option<u64>,
}

/// JPEG facts (segment-level; no pixel decode).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JpegFacts {
    pub segments: Vec<String>,
    /// COM segment payload, clipped.
    pub comment: Option<String>,
    /// True when an EXIF APP1 segment is present.
    pub has_exif: bool,
    pub appended_bytes: Option<u64>,
}

/// WAV header facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WavFacts {
    pub channels: u16,
    pub sample_rate: u32,
    pub bits_per_sample: u16,
    pub data_bytes: u64,
    /// Non-`fmt `/`data` chunk ids in order (bounded).
    pub extra_chunks: Vec<String>,
}

/// PDF facts from the trailer and object scan (bounded, no rendering).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfFacts {
    pub version: String,
    /// `/Type /X object` stream count (approximate, bounded scan).
    pub xobjects: usize,
    /// True when a `/JavaScript` action name appears.
    pub has_javascript: bool,
    /// Title from an Info dictionary, if a simple `/Title (...)` is present.
    pub title: Option<String>,
    /// True when the file contains a second `%PDF-` header (incremental update).
    pub incremental_update: bool,
}

/// Summary of one capture packet (bounded; no payload retention).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketSummary {
    pub index: usize,
    pub ts_sec: u32,
    pub orig_len: u32,
    /// Ethernet/IP protocol guess from the first nibble/byte, when decoded.
    pub protocol: String,
    /// Source/destination when a simple IPv4 header is present.
    pub src: Option<String>,
    pub dst: Option<String>,
}

/// PCAP facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcapFacts {
    pub format: String,
    pub link_type: u32,
    pub packet_count: usize,
    pub truncated_scan: bool,
    /// Protocol histogram (`tcp`, `udp`, ...).
    pub protocols: Vec<(String, usize)>,
    /// First packets, bounded.
    pub packets: Vec<PacketSummary>,
}

/// Everything structural analysis learned.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ArtifactFacts {
    pub size_bytes: u64,
    pub magic_hits: Vec<MagicHit>,
    /// Shannon entropy over the sampled prefix.
    pub entropy: f64,
    /// Entropy per block (for spotting appended/encrypted regions).
    pub entropy_blocks: Vec<f64>,
    pub zip: Option<Vec<ZipEntry>>,
    pub png: Option<PngFacts>,
    pub gif: Option<GifFacts>,
    pub jpeg: Option<JpegFacts>,
    pub wav: Option<WavFacts>,
    pub pdf: Option<PdfFacts>,
    pub pcap: Option<PcapFacts>,
    /// Non-fatal notes (caps hit, malformed structure).
    pub warnings: Vec<String>,
}

/// A magic signature table: `(name, bytes, quality)`.
///
/// `quality` is the strength of the signature *on its own*. Short byte or ASCII
/// sequences (`BZh`, `ID3`, `RIFF`, `ustar`, 3-byte JPEG) occur inside ordinary
/// data, so they are `Heuristic` even at offset 0; only distinctive multi-byte
/// magic is `ExactMagic`. The embedded-signature rule respects this, so a stray
/// `ustar` in prose is never reported as a confirmed payload.
const MAGICS: &[(&str, &[u8], DetectionQuality)] = &[
    (
        "PNG image",
        b"\x89PNG\r\n\x1a\n",
        DetectionQuality::ExactMagic,
    ),
    ("JPEG image", b"\xff\xd8\xff", DetectionQuality::Heuristic),
    ("GIF87a", b"GIF87a", DetectionQuality::ExactMagic),
    ("GIF89a", b"GIF89a", DetectionQuality::ExactMagic),
    ("RIFF container", b"RIFF", DetectionQuality::Heuristic),
    ("PDF document", b"%PDF-", DetectionQuality::ExactMagic),
    ("ZIP archive", b"PK\x03\x04", DetectionQuality::ExactMagic),
    ("GZIP stream", b"\x1f\x8b\x08", DetectionQuality::ExactMagic),
    ("BZIP2 stream", b"BZh", DetectionQuality::Heuristic),
    ("XZ stream", b"\xfd7zXZ\x00", DetectionQuality::ExactMagic),
    (
        "7-Zip archive",
        b"7z\xbc\xaf\x27\x1c",
        DetectionQuality::ExactMagic,
    ),
    ("RAR archive", b"RAR!\x1a\x07", DetectionQuality::ExactMagic),
    ("TAR archive (ustar)", b"ustar", DetectionQuality::Heuristic),
    (
        "SQLite database",
        b"SQLite format 3\x00",
        DetectionQuality::ExactMagic,
    ),
    ("ELF binary", b"\x7fELF", DetectionQuality::ExactMagic),
    (
        "PCAP capture",
        b"\xd4\xc3\xb2\xa1",
        DetectionQuality::ExactMagic,
    ),
    (
        "PCAP capture (big-endian)",
        b"\xa1\xb2\xc3\xd4",
        DetectionQuality::ExactMagic,
    ),
    (
        "PCAPNG capture",
        b"\x0a\x0d\x0d\x0a",
        DetectionQuality::ExactMagic,
    ),
    (
        "OLE2/CFB document",
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        DetectionQuality::ExactMagic,
    ),
    (
        "Mach-O 64",
        b"\xcf\xfa\xed\xfe",
        DetectionQuality::ExactMagic,
    ),
    ("FLAC audio", b"fLaC", DetectionQuality::Heuristic),
    ("Ogg stream", b"OggS", DetectionQuality::Heuristic),
    ("MP3 (ID3)", b"ID3", DetectionQuality::Heuristic),
];

/// Scan a bounded prefix for known signatures.
pub fn scan_magic(data: &[u8]) -> Vec<MagicHit> {
    let mut hits = Vec::new();
    for (name, sig, quality) in MAGICS {
        // A signature is only a claim when the header it names is complete. A
        // four-byte "\x7fELF" prefix without the e_ident fields is truncated,
        // not an ELF claim (this mirrors `fingerprint::detect_format`).
        let min_len = if *name == "ELF binary" { 18 } else { sig.len() };
        if data.len() < min_len {
            continue;
        }
        for (i, window) in data.windows(sig.len()).enumerate() {
            if window == *sig {
                hits.push(MagicHit {
                    name: (*name).to_string(),
                    offset: i as u64,
                    at_start: i == 0,
                    quality: *quality,
                });
                if hits.len() >= MAX_MAGIC_HITS {
                    return hits;
                }
                // One hit per signature keeps the list readable.
                break;
            }
        }
    }
    hits.sort_by_key(|h| h.offset);
    hits
}

/// Shannon entropy in bits/byte.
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

fn entropy_profile(data: &[u8]) -> Vec<f64> {
    data.chunks(super::limits::ENTROPY_BLOCK_BYTES)
        .take(MAX_ENTROPY_BLOCKS)
        .map(entropy)
        .collect()
}

/// Parse ZIP central-directory entries from the boundary record.
///
/// Reads that offsets are within `data`; any malformed entry stops the scan
/// with a warning rather than fabricating entries.
pub fn parse_zip(data: &[u8], warnings: &mut Vec<String>) -> Option<Vec<ZipEntry>> {
    // Locate End-Of-Central-Directory (EOCD) near the end of the prefix.
    let eocd_sig = b"PK\x05\x06";
    let scan_start = data.len().saturating_sub(65_557);
    let eocd = data[scan_start..]
        .windows(4)
        .rposition(|w| w == eocd_sig)
        .map(|p| scan_start + p)?;
    if eocd + 22 > data.len() {
        warnings.push("ZIP EOCD truncated".into());
        return None;
    }
    let count = u16::from_le_bytes([data[eocd + 10], data[eocd + 11]]) as usize;
    let cd_offset = u32::from_le_bytes([
        data[eocd + 16],
        data[eocd + 17],
        data[eocd + 18],
        data[eocd + 19],
    ]) as usize;
    if cd_offset >= data.len() {
        warnings.push(format!(
            "ZIP central directory offset {cd_offset} outside read prefix; listing skipped"
        ));
        return None;
    }
    let mut entries = Vec::new();
    let mut pos = cd_offset;
    for _ in 0..count.min(MAX_ZIP_ENTRIES) {
        if pos + 46 > data.len() || &data[pos..pos + 4] != b"PK\x01\x02" {
            warnings.push("ZIP central directory entry malformed".into());
            break;
        }
        let method = u16::from_le_bytes([data[pos + 10], data[pos + 11]]);
        let comp = u32::from_le_bytes([
            data[pos + 20],
            data[pos + 21],
            data[pos + 22],
            data[pos + 23],
        ]) as u64;
        let uncomp = u32::from_le_bytes([
            data[pos + 24],
            data[pos + 25],
            data[pos + 26],
            data[pos + 27],
        ]) as u64;
        let name_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;
        let name_start = pos + 46;
        let name_end = name_start.saturating_add(name_len);
        if name_end > data.len() {
            warnings.push("ZIP entry name truncated".into());
            break;
        }
        let name = String::from_utf8_lossy(&data[name_start..name_end]).to_string();
        let nested = is_nested_archive_name(&name);
        entries.push(ZipEntry {
            name,
            compressed_size: comp,
            uncompressed_size: uncomp,
            method,
            nested_archive: nested,
        });
        pos = name_end + extra_len + comment_len;
    }
    if count > MAX_ZIP_ENTRIES {
        warnings.push(format!(
            "ZIP has {count} entries; listed first {MAX_ZIP_ENTRIES}"
        ));
    }
    Some(entries)
}

fn is_nested_archive_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [".zip", ".gz", ".tar", ".7z", ".rar", ".bz2", ".xz"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn be32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn le16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn le32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Parse PNG IHDR + chunk list and detect bytes after IEND.
pub fn parse_png(data: &[u8], size_bytes: u64, warnings: &mut Vec<String>) -> Option<PngFacts> {
    if !data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return None;
    }
    if data.len() < 33 {
        warnings.push("PNG header truncated".into());
        return None;
    }
    let width = be32(data, 16)?;
    let height = be32(data, 20)?;
    let bit_depth = data[24];
    let color_type = data[25];

    let mut chunks = Vec::new();
    let mut has_text = false;
    let mut pos = 8usize;
    let mut iend_end = None;
    while pos + 8 <= data.len() {
        let len = be32(data, pos)? as usize;
        let ty = &data[pos + 4..pos + 8];
        let name = String::from_utf8_lossy(ty).to_string();
        if matches!(name.as_str(), "tEXt" | "zTXt" | "iTXt") {
            has_text = true;
        }
        if name == "IEND" {
            iend_end = Some(pos + 12);
            chunks.push(name);
            break;
        }
        chunks.push(name);
        if chunks.len() > 64 {
            warnings.push("PNG chunk list capped".into());
            break;
        }
        let next = pos.saturating_add(12).saturating_add(len);
        if next <= pos || next > data.len() {
            warnings.push("PNG chunk length exceeds prefix".into());
            break;
        }
        pos = next;
    }
    let appended = iend_end.and_then(|end| {
        // Only meaningful when the whole file was read into the prefix.
        let end = end as u64;
        (size_bytes > end).then_some(size_bytes - end)
    });
    Some(PngFacts {
        width,
        height,
        bit_depth,
        color_type,
        chunks,
        has_text_chunks: has_text,
        appended_bytes: appended,
    })
}

/// Parse GIF header, count frames, detect comment/appended data.
pub fn parse_gif(data: &[u8], size_bytes: u64, _warnings: &mut Vec<String>) -> Option<GifFacts> {
    if !(data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a")) {
        return None;
    }
    let width = le16(data, 6)?;
    let height = le16(data, 8)?;
    // Logical Screen Descriptor ends at byte 13. A Global Color Table, when
    // present (packed flags byte at index 10, bit 0x80), sits between it and the
    // first block and must be skipped or every real GIF breaks the block walk.
    let packed = data.get(10).copied().unwrap_or(0);
    let mut i = 13usize;
    if packed & 0x80 != 0 {
        let gct = 3 * (1usize << ((packed & 0x07) + 1));
        i = i.saturating_add(gct);
    }
    let mut frames = 0;
    let mut has_comment = false;
    let mut trailer_at = None;
    // A tiny block walker: enough to count image descriptors and the trailer.
    while i < data.len() {
        match data[i] {
            0x21 => {
                let label = data.get(i + 1).copied().unwrap_or(0);
                if label == 0xFE {
                    has_comment = true;
                }
                i += 2;
                i = skip_sub_blocks(data, i);
            }
            0x2C => {
                frames += 1;
                if i + 10 > data.len() {
                    break;
                }
                let flags = data[i + 9];
                i += 10;
                if flags & 0x80 != 0 {
                    let table = 3 * (1usize << ((flags & 0x07) + 1));
                    i += table;
                }
                i = skip_lzw_and_subblocks(data, i);
            }
            0x3B => {
                // Record the offset just past the trailer byte.
                trailer_at = Some(i as u64 + 1);
                break;
            }
            _ => break,
        }
    }
    // Bytes after the trailer byte, only when the whole file was read.
    let appended = appended_after(trailer_at, size_bytes);
    Some(GifFacts {
        width,
        height,
        frames,
        has_comment,
        appended_bytes: appended,
    })
}

/// Bytes present after `end` within a file of `size` bytes, if any.
///
/// `end` is the offset just past the last structured byte (e.g. the trailer);
/// `size` is the full file length. The result is only meaningful when the whole
/// file was read into the prefix (`size == scanned`); callers pass the scanned
/// length as `size` for the prefix and the real size separately where needed.
fn appended_after(end: Option<u64>, size: u64) -> Option<u64> {
    let end = end?;
    (size > end).then_some(size - end)
}

fn skip_sub_blocks(data: &[u8], mut i: usize) -> usize {
    while i < data.len() {
        let len = data[i] as usize;
        i += 1;
        if len == 0 {
            break;
        }
        i += len;
    }
    i
}

fn skip_lzw_and_subblocks(data: &[u8], i: usize) -> usize {
    // Minimum LZW code size byte, then sub-blocks.
    let start = i.saturating_add(1);
    skip_sub_blocks(data, start)
}

/// Parse JPEG markers and detect EXIF/COM segments.
pub fn parse_jpeg(data: &[u8], _warnings: &mut Vec<String>) -> Option<JpegFacts> {
    if !data.starts_with(b"\xff\xd8\xff") {
        return None;
    }
    let mut segments = vec!["SOI".to_string()];
    let mut has_exif = false;
    let mut comment = None;
    let mut i = 2usize;
    while i + 4 <= data.len() {
        if data[i] != 0xFF {
            i += 1;
            continue;
        }
        let marker = data[i + 1];
        if marker == 0xD9 {
            segments.push("EOI".into());
            break;
        }
        if matches!(marker, 0xD0..=0xD7 | 0x01) {
            i += 2;
            continue;
        }
        let len = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
        let name = match marker {
            0xE0 => "APP0",
            0xE1 => {
                has_exif = true;
                "APP1"
            }
            0xE2 => "APP2",
            0xFE => {
                if len > 2 && i + 4 + (len - 2) <= data.len() {
                    comment = Some(
                        String::from_utf8_lossy(&data[i + 4..i + 4 + (len - 2)])
                            .chars()
                            .take(200)
                            .collect(),
                    );
                }
                "COM"
            }
            0xDA => "SOS",
            0xC0 | 0xC2 => "SOF",
            0xDB => "DQT",
            0xC4 => "DHT",
            0xDD => "DRI",
            _ => "OTHER",
        };
        if segments.len() < 64 {
            segments.push(name.to_string());
        }
        if marker == 0xDA {
            break;
        }
        i += 2 + len;
    }
    Some(JpegFacts {
        segments,
        comment,
        has_exif,
        appended_bytes: None,
    })
}

/// Parse a RIFF/WAVE header and list extra chunk ids.
pub fn parse_wav(data: &[u8], warnings: &mut Vec<String>) -> Option<WavFacts> {
    if !data.starts_with(b"RIFF") || data.get(8..12)? != b"WAVE" {
        return None;
    }
    let mut channels = 0;
    let mut sample_rate = 0;
    let mut bits = 0;
    let mut data_bytes = 0u64;
    let mut extra = Vec::new();
    let mut pos = 12usize;
    while pos + 8 <= data.len() {
        let id = &data[pos..pos + 4];
        let size = le32(data, pos + 4)? as usize;
        let id_str = String::from_utf8_lossy(id).to_string();
        if id == b"fmt " {
            channels = le16(data, pos + 10).unwrap_or(0);
            sample_rate = le32(data, pos + 12).unwrap_or(0);
            bits = le16(data, pos + 22).unwrap_or(0);
        } else if id == b"data" {
            data_bytes = size as u64;
        } else if extra.len() < 32 {
            extra.push(id_str);
        }
        let next = pos
            .saturating_add(8)
            .saturating_add(size)
            .saturating_add(size & 1);
        if next <= pos || next > data.len() {
            warnings.push("WAV chunk length exceeds prefix".into());
            break;
        }
        pos = next;
    }
    Some(WavFacts {
        channels,
        sample_rate,
        bits_per_sample: bits,
        data_bytes,
        extra_chunks: extra,
    })
}

/// Bounded PDF metadata scan.
pub fn parse_pdf(data: &[u8], _warnings: &mut Vec<String>) -> Option<PdfFacts> {
    if !data.starts_with(b"%PDF-") {
        return None;
    }
    let version = String::from_utf8_lossy(&data[5..data.len().min(8)])
        .trim()
        .to_string();
    let text = String::from_utf8_lossy(data);
    let xobjects = text.matches("/Type /XObject").count().min(999);
    // Match the JavaScript action name or the /JS key as a whole token, not a
    // bare substring, so "/JSON" or a comment containing "JS" does not count.
    let has_js = text.contains("/JavaScript")
        || text.contains("/JS ")
        || text.contains("/JS\n")
        || text.contains("/JS\r")
        || text.contains("/JS\t")
        || text.contains("/JS>>")
        || text.contains("/JS)");
    let incremental = text[4..].contains("%PDF-");
    let title = extract_pdf_title(&text);
    Some(PdfFacts {
        version,
        xobjects,
        has_javascript: has_js,
        title,
        incremental_update: incremental,
    })
}

fn extract_pdf_title(text: &str) -> Option<String> {
    let idx = text.find("/Title")?;
    let after = &text[idx + 6..];
    let open = after.find('(')?;
    let close = after[open..].find(')')?;
    let raw = &after[open + 1..open + close];
    if raw.is_empty() || raw.len() > 200 {
        return None;
    }
    Some(raw.to_string())
}

/// Parse classic PCAP headers and summarize a bounded number of packets.
pub fn parse_pcap(data: &[u8], warnings: &mut Vec<String>) -> Option<PcapFacts> {
    let (le, format) = if data.starts_with(b"\xd4\xc3\xb2\xa1") {
        (true, "pcap (little-endian)")
    } else if data.starts_with(b"\xa1\xb2\xc3\xd4") {
        (false, "pcap (big-endian)")
    } else if data.starts_with(b"\x0a\x0d\x0d\x0a") {
        warnings.push("pcapng detected; only classic PCAP packet summaries are parsed".into());
        return Some(PcapFacts {
            format: "pcapng".into(),
            link_type: 0,
            packet_count: 0,
            truncated_scan: true,
            protocols: Vec::new(),
            packets: Vec::new(),
        });
    } else {
        return None;
    };
    let read_u32 = |o: usize| -> Option<u32> {
        let s = data.get(o..o + 4)?;
        Some(if le {
            u32::from_le_bytes([s[0], s[1], s[2], s[3]])
        } else {
            u32::from_be_bytes([s[0], s[1], s[2], s[3]])
        })
    };
    let link_type = read_u32(20)?;
    let mut pos = 24usize;
    let mut packets = Vec::new();
    let mut protocols: std::collections::BTreeMap<String, usize> = Default::default();
    let mut count = 0usize;
    // Walk at most MAX_PCAP_PACKETS packet records; retain an evidence sample of
    // at most MAX_PCAP_PACKETS but no more than `MAX_PCAP_SAMPLE_RETAINED`.
    while pos + 16 <= data.len() && count < MAX_PCAP_PACKETS {
        let ts_sec = read_u32(pos)?;
        let incl_len = read_u32(pos + 8)? as usize;
        let orig_len = read_u32(pos + 12)?;
        pos += 16;
        if pos + incl_len > data.len() {
            warnings.push("PCAP packet extends beyond read prefix".into());
            break;
        }
        let pkt = &data[pos..pos + incl_len];
        pos += incl_len;
        count += 1;
        let (proto, src, dst) = summarize_packet(pkt, link_type);
        *protocols.entry(proto.clone()).or_insert(0) += 1;
        // Retain a bounded sample rather than every packet.
        if packets.len() < MAX_PCAP_SAMPLE_RETAINED {
            packets.push(PacketSummary {
                index: count,
                ts_sec,
                orig_len,
                protocol: proto,
                src,
                dst,
            });
        }
    }
    let mut proto_vec: Vec<(String, usize)> = protocols.into_iter().collect();
    proto_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    Some(PcapFacts {
        format: format.into(),
        link_type,
        packet_count: count,
        truncated_scan: pos + 16 > data.len(),
        protocols: proto_vec,
        packets,
    })
}

/// Summarize one packet given the capture's link type. Only the common link
/// types are decoded; anything else is reported `unknown` rather than guessed.
fn summarize_packet(pkt: &[u8], link_type: u32) -> (String, Option<String>, Option<String>) {
    match link_type {
        // Ethernet II.
        1 => summarize_ethernet(pkt),
        // Raw IPv4 (LINKTYPE_IPV4 / DLT_RAW on some platforms).
        101 | 228 => summarize_ipv4(pkt),
        // Linux cooked capture v1: 16-byte SLL header, protocol at bytes 14..16.
        113 => {
            if pkt.len() >= 16 {
                let proto = u16::from_be_bytes([pkt[14], pkt[15]]);
                if proto == 0x0800 {
                    return summarize_ipv4(&pkt[16..]);
                }
            }
            ("unknown".into(), None, None)
        }
        _ => ("unknown".into(), None, None),
    }
}

fn summarize_ethernet(pkt: &[u8]) -> (String, Option<String>, Option<String>) {
    if pkt.len() >= 14 {
        let ethertype = u16::from_be_bytes([pkt[12], pkt[13]]);
        if ethertype == 0x0800 {
            return summarize_ipv4(&pkt[14..]);
        }
        if ethertype == 0x86DD && pkt.len() >= 54 {
            let next = pkt[20];
            let proto = match next {
                6 => "tcp6",
                17 => "udp6",
                58 => "icmp6",
                _ => "ipv6",
            };
            return (proto.to_string(), None, None);
        }
        if ethertype == 0x0806 {
            return ("arp".into(), None, None);
        }
    }
    ("unknown".into(), None, None)
}

/// Decode a bare IPv4 header (no link-layer prefix).
fn summarize_ipv4(ip: &[u8]) -> (String, Option<String>, Option<String>) {
    if ip.len() >= 20 {
        let version = ip[0] >> 4;
        if version == 4 {
            let proto_num = ip[9];
            let src = format!("{}.{}.{}.{}", ip[12], ip[13], ip[14], ip[15]);
            let dst = format!("{}.{}.{}.{}", ip[16], ip[17], ip[18], ip[19]);
            let proto = match proto_num {
                1 => "icmp",
                6 => "tcp",
                17 => "udp",
                _ => "ip",
            };
            return (proto.to_string(), Some(src), Some(dst));
        }
        if version == 6 {
            let next = ip.get(6).copied().unwrap_or(0);
            let proto = match next {
                6 => "tcp6",
                17 => "udp6",
                58 => "icmp6",
                _ => "ipv6",
            };
            return (proto.to_string(), None, None);
        }
    }
    ("unknown".into(), None, None)
}

/// Analyze a bounded artifact prefix into structural facts.
pub fn analyze_artifact(data: &[u8], size_bytes: u64) -> ArtifactFacts {
    let mut warnings = Vec::new();
    let magic_hits = scan_magic(data);
    let entropy_value = entropy(data);
    let entropy_blocks = entropy_profile(data);

    let zip = parse_zip(data, &mut warnings);
    let png = parse_png(data, size_bytes, &mut warnings);
    let gif = parse_gif(data, size_bytes, &mut warnings);
    let jpeg = parse_jpeg(data, &mut warnings);
    let wav = parse_wav(data, &mut warnings);
    let pdf = parse_pdf(data, &mut warnings);
    let pcap = parse_pcap(data, &mut warnings);

    ArtifactFacts {
        size_bytes,
        magic_hits,
        entropy: entropy_value,
        entropy_blocks,
        zip,
        png,
        gif,
        jpeg,
        wav,
        pdf,
        pcap,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png_header(w: u32, h: u32) -> Vec<u8> {
        let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
        v.extend_from_slice(&13u32.to_be_bytes());
        v.extend_from_slice(b"IHDR");
        v.extend_from_slice(&w.to_be_bytes());
        v.extend_from_slice(&h.to_be_bytes());
        v.extend_from_slice(&[8, 6, 0, 0, 0]);
        v.extend_from_slice(&[0, 0, 0, 0]); // IHDR CRC (not validated here)
        // IEND
        v.extend_from_slice(&0u32.to_be_bytes());
        v.extend_from_slice(b"IEND");
        v.extend_from_slice(&[0xae, 0x42, 0x60, 0x82]);
        v
    }

    #[test]
    fn png_dimensions_parsed() {
        let mut warnings = Vec::new();
        let data = png_header(640, 480);
        let len = data.len() as u64;
        let facts = parse_png(&data, len, &mut warnings).unwrap();
        assert_eq!((facts.width, facts.height), (640, 480));
        assert_eq!(facts.bit_depth, 8);
        assert!(facts.chunks.contains(&"IHDR".to_string()));
        assert_eq!(facts.appended_bytes, None, "nothing after IEND");
    }

    #[test]
    fn png_appended_bytes_reported() {
        let mut warnings = Vec::new();
        let mut data = png_header(1, 1);
        data.extend_from_slice(b"hidden payload");
        let len = data.len() as u64;
        let facts = parse_png(&data, len, &mut warnings).unwrap();
        assert_eq!(facts.appended_bytes, Some(14));
    }

    #[test]
    fn zip_listing_rejects_malformed() {
        let mut warnings = Vec::new();
        // EOCD claiming an out-of-range central directory.
        let mut data = vec![0u8; 32];
        data[0..4].copy_from_slice(b"PK\x05\x06");
        data[10..12].copy_from_slice(&1u16.to_le_bytes());
        data[16..20].copy_from_slice(&9999u32.to_le_bytes());
        assert!(parse_zip(&data, &mut warnings).is_none());
        assert!(warnings.iter().any(|w| w.contains("outside read prefix")));
    }

    #[test]
    fn malformed_inputs_do_not_panic() {
        for d in [
            &b""[..],
            b"PK",
            b"\x89PNG",
            b"\xff\xd8\xff",
            b"RIFF",
            b"%PDF-",
            b"\xd4\xc3\xb2\xa1",
        ] {
            let _ = analyze_artifact(d, d.len() as u64);
        }
    }

    #[test]
    fn magic_scan_does_not_claim_truncated_elf() {
        // Four-byte ELF magic without the e_ident fields is not an ELF claim.
        assert!(
            scan_magic(b"\x7fELF")
                .iter()
                .all(|h| h.name != "ELF binary")
        );
        // A complete ident header (16 bytes) plus class/endian does claim ELF.
        let mut elf = b"\x7fELF".to_vec();
        elf.extend_from_slice(&[2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(scan_magic(&elf).iter().any(|h| h.name == "ELF binary"));
    }

    #[test]
    fn magic_scan_finds_appended_payload() {
        let mut data = png_header(1, 1);
        data.extend_from_slice(b"garbage");
        data.extend_from_slice(b"PK\x03\x04nested");
        let hits = scan_magic(&data);
        let zip = hits.iter().find(|h| h.name.contains("ZIP")).unwrap();
        assert!(!zip.at_start);
        assert!(zip.offset > 0);
    }

    #[test]
    fn wav_header_parsed() {
        let mut v = b"RIFF".to_vec();
        v.extend_from_slice(&40u32.to_le_bytes());
        v.extend_from_slice(b"WAVE");
        v.extend_from_slice(b"fmt ");
        v.extend_from_slice(&16u32.to_le_bytes());
        v.extend_from_slice(&1u16.to_le_bytes()); // PCM
        v.extend_from_slice(&2u16.to_le_bytes()); // channels
        v.extend_from_slice(&44100u32.to_le_bytes());
        v.extend_from_slice(&176400u32.to_le_bytes());
        v.extend_from_slice(&4u16.to_le_bytes());
        v.extend_from_slice(&16u16.to_le_bytes());
        v.extend_from_slice(b"data");
        v.extend_from_slice(&8u32.to_le_bytes());
        v.extend_from_slice(&[0u8; 8]);
        let mut warnings = Vec::new();
        let facts = parse_wav(&v, &mut warnings).unwrap();
        assert_eq!(facts.channels, 2);
        assert_eq!(facts.sample_rate, 44100);
        assert_eq!(facts.bits_per_sample, 16);
    }

    #[test]
    fn pdf_flags_javascript() {
        let data = b"%PDF-1.7\n1 0 obj << /Type /XObject /JavaScript (x) >> endobj";
        let mut warnings = Vec::new();
        let facts = parse_pdf(data, &mut warnings).unwrap();
        assert!(facts.has_javascript);
        assert_eq!(facts.xobjects, 1);
    }

    #[test]
    fn pdf_ignores_json_and_bare_js_substring() {
        // "/JSON" and "JS" inside prose must not be read as a /JS action.
        let data = b"%PDF-1.7\n/Type /XObject /JSON key mentions JS here";
        let mut warnings = Vec::new();
        let facts = parse_pdf(data, &mut warnings).unwrap();
        assert!(!facts.has_javascript, "false JavaScript claim");
        // A real tokenized /JS key is honored.
        let real = b"%PDF-1.7\n<< /JS (x) >>";
        let facts = parse_pdf(real, &mut warnings).unwrap();
        assert!(facts.has_javascript);
    }

    #[test]
    fn gif_with_global_color_table_finds_comment() {
        // GIF89a, 1x1, Global Color Table (2 entries), then a comment extension.
        let mut v = b"GIF89a".to_vec();
        v.extend_from_slice(&1u16.to_le_bytes()); // width
        v.extend_from_slice(&1u16.to_le_bytes()); // height
        v.push(0x80); // packed: GCT present, size code 0 -> 2 entries
        v.push(0); // background
        v.push(0); // aspect
        v.extend_from_slice(&[0, 0, 0, 255, 255, 255]); // 2-entry GCT (6 bytes)
        v.extend_from_slice(&[0x21, 0xFE, 0x05]); // comment extension, 5-byte block
        v.extend_from_slice(b"hello");
        v.push(0x00); // block terminator
        v.push(0x3B); // trailer
        let mut warnings = Vec::new();
        let facts = parse_gif(&v, v.len() as u64, &mut warnings).unwrap();
        assert!(
            facts.has_comment,
            "GCT must be skipped to reach the comment"
        );
    }

    #[test]
    fn gif_appended_bytes_after_trailer() {
        let mut v = b"GIF89a".to_vec();
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&[0, 0, 0]); // no GCT
        v.push(0x3B); // trailer
        v.extend_from_slice(b"hidden");
        let mut warnings = Vec::new();
        let facts = parse_gif(&v, v.len() as u64, &mut warnings).unwrap();
        assert_eq!(facts.appended_bytes, Some(6));
    }

    #[test]
    fn short_signatures_are_heuristic_not_exact() {
        // "RIFF" / "BZh" / "ID3" occur inside ordinary data: never ExactMagic.
        for sig in [&b"RIFFxxxx"[..], b"BZh9", b"ID3\x04"] {
            let hits = scan_magic(sig);
            // No hit for absent long signatures; if a short one matched, it is
            // Heuristic.
            for h in &hits {
                assert_ne!(
                    h.quality,
                    DetectionQuality::ExactMagic,
                    "{} must not be ExactMagic",
                    h.name
                );
            }
        }
        // Pixel data containing the JPEG marker must not be an ExactMagic hit.
        let mut data = vec![0u8; 200];
        data[100..103].copy_from_slice(b"\xff\xd8\xff");
        let hits = scan_magic(&data);
        assert!(
            hits.iter()
                .all(|h| h.quality != DetectionQuality::ExactMagic),
            "stray JPEG marker inside data is not a confident claim"
        );
    }

    #[test]
    fn pcap_summarizes_packets() {
        let mut v = b"\xd4\xc3\xb2\xa1".to_vec();
        v.extend_from_slice(&2u16.to_le_bytes());
        v.extend_from_slice(&4u16.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&65535u32.to_le_bytes());
        v.extend_from_slice(&1u32.to_le_bytes()); // Ethernet
        // One packet: 14-byte Ethernet + 20-byte IPv4 (tcp).
        let mut pkt = vec![0u8; 14];
        pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[9] = 6; // TCP
        ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
        ip[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt.extend_from_slice(&ip);
        v.extend_from_slice(&1u32.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
        v.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
        v.extend_from_slice(&pkt);
        let mut warnings = Vec::new();
        let facts = parse_pcap(&v, &mut warnings).unwrap();
        assert_eq!(facts.packet_count, 1);
        assert_eq!(facts.packets[0].protocol, "tcp");
        assert_eq!(facts.packets[0].src.as_deref(), Some("10.0.0.1"));
    }

    #[test]
    fn pcap_raw_ipv4_linktype_is_decoded() {
        // Link type 101 = raw IPv4 (no Ethernet header). The old code assumed
        // Ethernet and reported everything "unknown"; this must now decode.
        let mut v = b"\xd4\xc3\xb2\xa1".to_vec();
        v.extend_from_slice(&2u16.to_le_bytes());
        v.extend_from_slice(&4u16.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&65535u32.to_le_bytes());
        v.extend_from_slice(&101u32.to_le_bytes()); // LINKTYPE_IPV4
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[9] = 17; // UDP
        ip[12..16].copy_from_slice(&[10, 0, 0, 3]);
        ip[16..20].copy_from_slice(&[10, 0, 0, 4]);
        v.extend_from_slice(&1u32.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&(ip.len() as u32).to_le_bytes());
        v.extend_from_slice(&(ip.len() as u32).to_le_bytes());
        v.extend_from_slice(&ip);
        let mut warnings = Vec::new();
        let facts = parse_pcap(&v, &mut warnings).unwrap();
        assert_eq!(facts.link_type, 101);
        assert_eq!(facts.packets[0].protocol, "udp");
        assert_eq!(facts.packets[0].src.as_deref(), Some("10.0.0.3"));
    }

    #[test]
    fn entropy_profile_blocks() {
        let data = vec![0u8; 2048];
        let p = entropy_profile(&data);
        assert_eq!(p.len(), 2);
        assert!(p.iter().all(|e| *e == 0.0));
    }
}
