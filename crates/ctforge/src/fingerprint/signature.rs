//! Native signature detection for a small initial format set.
//!
//! Deliberately narrow and honest: an exact magic match yields
//! `ExactMagic`; anything else is `Unknown`. Truncated or ambiguous inputs are
//! `Unknown`, never a guess. See `02-architecture-design.md` §9.

use crate::domain::DetectionQuality;

/// A detected file format with the header fields used to decide it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectedFormat {
    /// ELF with its identifying header bytes.
    Elf {
        class: u8,
        endian: u8,
        e_type: u16,
        machine: u16,
    },
    /// Portable Executable (MZ + PE signature).
    Pe,
    /// PNG image.
    Png,
    /// ZIP archive (also JAR/DOCX/etc., which can't be told apart from magic).
    Zip,
    /// gzip stream.
    Gzip,
    /// PDF document.
    Pdf,
    /// Not recognized from the header.
    Unknown,
}

/// Inspect a header and return the detected format and quality.
pub fn detect_format(header: &[u8]) -> (DetectedFormat, DetectionQuality) {
    if let Some(rest) = header.strip_prefix(b"\x7fELF") {
        // ELF needs at least the e_ident and e_type fields.
        if rest.len() >= 14 {
            let class = rest[0];
            let endian = rest[1];
            // e_type / e_machine are endian-dependent fixed-width fields.
            let read_u16 = |hi_lo: [u8; 2]| -> u16 {
                if endian == 2 {
                    u16::from_be_bytes(hi_lo)
                } else {
                    u16::from_le_bytes(hi_lo)
                }
            };
            let e_type = read_u16([rest[12], rest[13]]);
            // e_machine is at offset 18 of the full header (rest index 14).
            let machine = if rest.len() >= 16 {
                read_u16([rest[14], rest[15]])
            } else {
                0
            };
            return (
                DetectedFormat::Elf {
                    class,
                    endian,
                    e_type,
                    machine,
                },
                DetectionQuality::ExactMagic,
            );
        }
        // Truncated ELF: magic present but header incomplete — be honest.
        return (DetectedFormat::Unknown, DetectionQuality::Heuristic);
    }

    if header.starts_with(b"MZ") && header.len() >= 0x40 {
        // PE signature lives at the offset stored at 0x3c; only claim PE when
        // that offset is in range and points at "PE\0\0".
        let pe_offset =
            u32::from_le_bytes([header[0x3c], header[0x3d], header[0x3e], header[0x3f]]) as usize;
        if header.len() >= pe_offset + 4 && &header[pe_offset..pe_offset + 4] == b"PE\0\0" {
            return (DetectedFormat::Pe, DetectionQuality::ExactMagic);
        }
        // MZ without a PE signature: ambiguous, do not claim.
        return (DetectedFormat::Unknown, DetectionQuality::Heuristic);
    }

    if header.starts_with(b"\x89PNG\r\n\x1a\n") {
        return (DetectedFormat::Png, DetectionQuality::ExactMagic);
    }
    if header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06") {
        return (DetectedFormat::Zip, DetectionQuality::ExactMagic);
    }
    if header.starts_with(b"\x1f\x8b") {
        return (DetectedFormat::Gzip, DetectionQuality::ExactMagic);
    }
    if header.starts_with(b"%PDF-") {
        return (DetectedFormat::Pdf, DetectionQuality::ExactMagic);
    }

    (DetectedFormat::Unknown, DetectionQuality::Unknown)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf64_little_endian_parsed() {
        let mut h = vec![0u8; 64];
        h[0..4].copy_from_slice(b"\x7fELF");
        h[4] = 2;
        h[5] = 1;
        h[16] = 3;
        h[18] = 0x3e;
        let (fmt, quality) = detect_format(&h);
        assert_eq!(
            fmt,
            DetectedFormat::Elf {
                class: 2,
                endian: 1,
                e_type: 3,
                machine: 0x3e
            }
        );
        assert_eq!(quality, DetectionQuality::ExactMagic);
    }

    #[test]
    fn truncated_elf_is_not_confidently_elf() {
        let (fmt, quality) = detect_format(b"\x7fELF\x02\x01");
        assert_eq!(fmt, DetectedFormat::Unknown);
        assert_eq!(quality, DetectionQuality::Heuristic);
    }

    #[test]
    fn pe_requires_signature_at_offset() {
        let mut h = vec![0u8; 0x80];
        h[0] = b'M';
        h[1] = b'Z';
        h[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        h[0x40..0x44].copy_from_slice(b"PE\0\0");
        assert_eq!(
            detect_format(&h),
            (DetectedFormat::Pe, DetectionQuality::ExactMagic)
        );

        // MZ only, no PE signature.
        let mut mz = vec![0u8; 0x80];
        mz[0] = b'M';
        mz[1] = b'Z';
        assert_eq!(detect_format(&mz).0, DetectedFormat::Unknown);
    }

    #[test]
    fn known_magics_recognized() {
        assert_eq!(detect_format(b"\x89PNG\r\n\x1a\n").0, DetectedFormat::Png);
        assert_eq!(detect_format(b"PK\x03\x04rest").0, DetectedFormat::Zip);
        assert_eq!(detect_format(b"\x1f\x8b\x08").0, DetectedFormat::Gzip);
        assert_eq!(detect_format(b"%PDF-1.7").0, DetectedFormat::Pdf);
    }

    #[test]
    fn big_endian_elf_fields_are_decoded_big_endian() {
        // ELF32 big-endian, e_type=2 (EXEC), machine=0x0008 (MIPS).
        let mut h = vec![0u8; 64];
        h[0..4].copy_from_slice(b"\x7fELF");
        h[4] = 1; // 32-bit
        h[5] = 2; // big-endian
        h[16..18].copy_from_slice(&2u16.to_be_bytes());
        h[18..20].copy_from_slice(&0x0008u16.to_be_bytes());
        assert_eq!(
            detect_format(&h),
            (
                DetectedFormat::Elf {
                    class: 1,
                    endian: 2,
                    e_type: 2,
                    machine: 0x0008
                },
                DetectionQuality::ExactMagic
            )
        );
    }

    #[test]
    fn unknown_bytes_are_unknown() {
        assert_eq!(detect_format(b"hello world").0, DetectedFormat::Unknown);
        assert_eq!(detect_format(b"").0, DetectedFormat::Unknown);
    }
}
