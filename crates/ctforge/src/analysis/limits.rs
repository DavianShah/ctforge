//! Shared resource bounds for native category analysis.
//!
//! Every analyzer reads a bounded prefix and caps what it emits. These are
//! deliberately conservative so a multi-gigabyte artifact cannot balloon memory
//! (see v0.3.0 resource-safety policy).

/// Maximum prefix of an artifact any category analyzer will load.
pub const MAX_CATEGORY_BYTES: usize = 8 * 1024 * 1024;

/// Maximum printable strings retained by the native strings extractor.
pub const MAX_STRINGS: usize = 2000;

/// Maximum length of one retained string.
pub const MAX_STRING_LEN: usize = 256;

/// Maximum candidates a solver may emit.
pub const MAX_CANDIDATES: usize = 20;

/// Maximum repeating-XOR key length tried.
pub const MAX_XOR_KEY_LEN: usize = 32;

/// Bytes examined by the repeating-XOR solver.
pub const MAX_XOR_SAMPLE: usize = 64 * 1024;

/// Maximum ZIP central-directory entries parsed.
pub const MAX_ZIP_ENTRIES: usize = 512;

/// Maximum protocol packets summarized from a capture.
pub const MAX_PCAP_PACKETS: usize = 5000;

/// Maximum packet summaries retained as evidence (histogram still counts all
/// walked packets up to `MAX_PCAP_PACKETS`).
pub const MAX_PCAP_SAMPLE_RETAINED: usize = 200;

/// Entropy block size for the per-block profile.
pub const ENTROPY_BLOCK_BYTES: usize = 1024;

/// Maximum entropy blocks profiled.
pub const MAX_ENTROPY_BLOCKS: usize = 4096;

/// Maximum signature hits reported from an embedded-signature scan.
pub const MAX_MAGIC_HITS: usize = 64;
