//! Minimal, bounded DEFLATE (RFC 1951) decompressor.
//!
//! Written in-house because the project forbids adding a dependency without
//! justification and only ZIP stored/deflate entries are needed for bounded CTF
//! archive triage. It is deliberately small and defensive:
//! - every output byte is counted against a hard `max_out` cap, so a
//!   decompression bomb stops early with `TooLarge` instead of exhausting RAM;
//! - malformed streams return a typed [`InflateError`], never panic;
//! - no allocation grows without a bound tied to the declared input.
//!
//! It supports stored blocks, fixed-Huffman blocks and dynamic-Huffman blocks.
//! It does not implement an encoder.

/// Why a DEFLATE stream could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InflateError {
    #[error("unexpected end of stream")]
    Truncated,
    #[error("invalid block type")]
    BadBlockType,
    #[error("invalid huffman code")]
    BadCode,
    #[error("invalid stored block length")]
    BadStoredLength,
    #[error("output exceeds limit of {0} bytes")]
    TooLarge(usize),
    #[error("distance references data before the start of output")]
    BadDistance,
    #[error("invalid dynamic huffman header")]
    BadDynamic,
}

/// Bit reader, least-significant-bit first, as DEFLATE requires.
struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u32,
    nbits: u32,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit: 0,
            nbits: 0,
        }
    }

    fn need(&mut self, n: u32) -> Result<(), InflateError> {
        while self.nbits < n {
            let byte = *self.data.get(self.pos).ok_or(InflateError::Truncated)?;
            self.pos += 1;
            self.bit |= (byte as u32) << self.nbits;
            self.nbits += 8;
        }
        Ok(())
    }

    fn take(&mut self, n: u32) -> Result<u32, InflateError> {
        if n == 0 {
            return Ok(0);
        }
        self.need(n)?;
        let v = self.bit & ((1u32 << n) - 1);
        self.bit >>= n;
        self.nbits -= n;
        Ok(v)
    }

    fn align_byte(&mut self) {
        let drop = self.nbits % 8;
        self.bit >>= drop;
        self.nbits -= drop;
    }

    /// Read `n` whole bytes (only valid after `align_byte`).
    ///
    /// Reads through the bit reader so buffered bytes are handled uniformly; a
    /// stored block is at most a few MiB and this path is not hot.
    fn take_bytes(&mut self, n: usize) -> Result<Vec<u8>, InflateError> {
        debug_assert_eq!(self.nbits % 8, 0);
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.take(8)? as u8);
        }
        Ok(out)
    }
}

/// Canonical Huffman table for decoding.
struct Huffman {
    /// code -> symbol maps built as (length, code) sorted lists per length.
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn build(lengths: &[u8]) -> Result<Self, InflateError> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        // Offsets into `symbols` per length.
        let mut offs = [0u16; 16];
        for i in 1..16 {
            offs[i] = offs[i - 1] + counts[i - 1];
        }
        let mut symbols = vec![0u16; lengths.len()];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offs[l as usize] as usize] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, bits: &mut Bits<'_>) -> Result<u16, InflateError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= bits.take(1)? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                let idx = (index + (code - first)) as usize;
                return self.symbols.get(idx).copied().ok_or(InflateError::BadCode);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(InflateError::BadCode)
    }
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Decode a raw DEFLATE stream into `expect` bytes at most.
///
/// Returns the decoded bytes. `max_out` is the hard ceiling: the stream is
/// rejected with `TooLarge` the moment output would exceed it, before the
/// offending bytes are appended.
pub fn inflate(data: &[u8], max_out: usize) -> Result<Vec<u8>, InflateError> {
    let mut bits = Bits::new(data);
    let mut out: Vec<u8> = Vec::new();
    loop {
        let last = bits.take(1)?;
        let btype = bits.take(2)?;
        match btype {
            0 => inflate_stored(&mut bits, &mut out, max_out)?,
            1 => {
                let (lit, dist) = fixed_tables();
                inflate_block(&mut bits, &mut out, max_out, &lit, &dist)?;
            }
            2 => {
                let (lit, dist) = dynamic_tables(&mut bits)?;
                inflate_block(&mut bits, &mut out, max_out, &lit, &dist)?;
            }
            _ => return Err(InflateError::BadBlockType),
        }
        if last == 1 {
            break;
        }
    }
    Ok(out)
}

fn inflate_stored(
    bits: &mut Bits<'_>,
    out: &mut Vec<u8>,
    max_out: usize,
) -> Result<(), InflateError> {
    bits.align_byte();
    let len = bits.take(16)? as usize;
    let nlen = bits.take(16)? as usize;
    if len != (!nlen & 0xFFFF) {
        return Err(InflateError::BadStoredLength);
    }
    if out.len() + len > max_out {
        return Err(InflateError::TooLarge(max_out));
    }
    let bytes = bits.take_bytes(len)?;
    out.extend_from_slice(&bytes);
    Ok(())
}

fn inflate_block(
    bits: &mut Bits<'_>,
    out: &mut Vec<u8>,
    max_out: usize,
    lit: &Huffman,
    dist: &Huffman,
) -> Result<(), InflateError> {
    loop {
        let sym = lit.decode(bits)?;
        if sym < 256 {
            if out.len() + 1 > max_out {
                return Err(InflateError::TooLarge(max_out));
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else {
            let idx = (sym - 257) as usize;
            if idx >= LEN_BASE.len() {
                return Err(InflateError::BadCode);
            }
            let len = LEN_BASE[idx] as usize + bits.take(LEN_EXTRA[idx] as u32)? as usize;
            let dsym = dist.decode(bits)? as usize;
            if dsym >= DIST_BASE.len() {
                return Err(InflateError::BadCode);
            }
            let d = DIST_BASE[dsym] as usize + bits.take(DIST_EXTRA[dsym] as u32)? as usize;
            if d > out.len() {
                return Err(InflateError::BadDistance);
            }
            if out.len() + len > max_out {
                return Err(InflateError::TooLarge(max_out));
            }
            let start = out.len() - d;
            for k in 0..len {
                let b = out[start + k];
                out.push(b);
            }
        }
    }
}

fn fixed_tables() -> (Huffman, Huffman) {
    let mut lit_lengths = vec![0u8; 288];
    for (i, item) in lit_lengths.iter_mut().enumerate().take(144) {
        *item = 8;
        let _ = i;
    }
    for item in lit_lengths.iter_mut().take(256).skip(144) {
        *item = 9;
    }
    for item in lit_lengths.iter_mut().take(280).skip(256) {
        *item = 7;
    }
    for item in lit_lengths.iter_mut().take(288).skip(280) {
        *item = 8;
    }
    let dist_lengths = vec![5u8; 30];
    (
        Huffman::build(&lit_lengths).expect("fixed table valid"),
        Huffman::build(&dist_lengths).expect("fixed dist valid"),
    )
}

const CLEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn dynamic_tables(bits: &mut Bits<'_>) -> Result<(Huffman, Huffman), InflateError> {
    let hlit = bits.take(5)? as usize + 257;
    let hdist = bits.take(5)? as usize + 1;
    let hclen = bits.take(4)? as usize + 4;
    if hlit > 288 || hdist > 30 || hclen > 19 {
        return Err(InflateError::BadDynamic);
    }
    let mut clen_lengths = [0u8; 19];
    for &idx in CLEN_ORDER.iter().take(hclen) {
        clen_lengths[idx] = bits.take(3)? as u8;
    }
    let clen = Huffman::build(&clen_lengths)?;

    let total = hlit + hdist;
    let mut lengths = vec![0u8; total];
    let mut i = 0;
    while i < total {
        let sym = clen.decode(bits)?;
        match sym {
            0..=15 => {
                lengths[i] = sym as u8;
                i += 1;
            }
            16 => {
                if i == 0 {
                    return Err(InflateError::BadDynamic);
                }
                let prev = lengths[i - 1];
                let rep = 3 + bits.take(2)? as usize;
                for _ in 0..rep {
                    if i >= total {
                        return Err(InflateError::BadDynamic);
                    }
                    lengths[i] = prev;
                    i += 1;
                }
            }
            17 => {
                let rep = 3 + bits.take(3)? as usize;
                i += rep;
            }
            18 => {
                let rep = 11 + bits.take(7)? as usize;
                i += rep;
            }
            _ => return Err(InflateError::BadDynamic),
        }
        if i > total {
            return Err(InflateError::BadDynamic);
        }
    }
    let lit = Huffman::build(&lengths[..hlit])?;
    let dist = Huffman::build(&lengths[hlit..])?;
    Ok((lit, dist))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_block_round_trip() {
        // Build a stored deflate block by hand: BFINAL=1, BTYPE=00, then LEN/NLEN.
        let payload = b"hello stored";
        let len = payload.len() as u16;
        let mut data = vec![0x01u8]; // final, stored
        data.extend_from_slice(&len.to_le_bytes());
        data.extend_from_slice(&(!len).to_le_bytes());
        data.extend_from_slice(payload);
        let out = inflate(&data, 1024).unwrap();
        assert_eq!(out, payload);
    }

    #[test]
    fn output_cap_is_enforced() {
        let payload = vec![0x41u8; 1000];
        let len = payload.len() as u16;
        let mut data = vec![0x01u8];
        data.extend_from_slice(&len.to_le_bytes());
        data.extend_from_slice(&(!len).to_le_bytes());
        data.extend_from_slice(&payload);
        let err = inflate(&data, 10).unwrap_err();
        assert!(matches!(err, InflateError::TooLarge(10)));
    }

    #[test]
    fn truncated_stream_errors() {
        assert_eq!(inflate(&[], 10), Err(InflateError::Truncated));
        assert_eq!(inflate(&[0x05], 10), Err(InflateError::Truncated));
    }

    #[test]
    fn bad_block_type_errors() {
        // BFINAL=1, BTYPE=11 (reserved).
        assert_eq!(inflate(&[0x07], 10), Err(InflateError::BadBlockType));
    }
}

#[cfg(test)]
mod real_data_tests {
    use super::*;
    #[test]
    fn decodes_real_deflate_corpus_if_present() {
        // Optional: validates against a real ZIP entry dequeued by the owner.
        let (Ok(comp), Ok(expected)) = (
            std::fs::read("/tmp/one.deflate"),
            std::fs::read("/tmp/one.expected"),
        ) else {
            eprintln!("skipping: /tmp/one.deflate not present");
            return;
        };
        let out = inflate(&comp, expected.len() + 16).expect("inflate real deflate");
        assert_eq!(out.len(), expected.len(), "length mismatch");
        assert!(out == expected, "content mismatch");
    }
}
