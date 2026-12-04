//! Safe archive extraction — end-to-end CLI tests.
//!
//! Builds small ZIPs in-memory (and corrupts them) so the tests need no external
//! tool and never touch the network. Verifies the security guards through the
//! real binary: path traversal, absolute paths, symlink refusal, encryption
//! refusal, per-file/count limits, and a stored entry round-trip.

use assert_cmd::Command;

fn ctforge() -> Command {
    Command::cargo_bin("ctforge").unwrap()
}

fn init_ws(base: &std::path::Path) -> std::path::PathBuf {
    let ws = base.join("ws");
    ctforge().arg("init").arg(&ws).assert().success();
    ws
}

/// Minimal single-entry stored ZIP. `unix_mode` is placed in the external
/// attributes high bits (0 for "unknown"); `flags` is the general-purpose bit
/// Minimal CRC-32 (IEEE) so test archives carry a correct CRC, matching what a
/// real zipper writes. The extractor now verifies it.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                0xEDB8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    crc ^ 0xFFFF_FFFF
}

/// field (bit 0 = encrypted).
fn zip_one(name: &str, data: &[u8], unix_mode: u32, flags: u16) -> Vec<u8> {
    let mut out = Vec::new();
    let name_len = name.len() as u16;
    let crc = crc32(data);
    // Local header.
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // stored
    out.extend_from_slice(&[0, 0, 0, 0]); // time/date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(data);
    let local_end = out.len() as u32;
    // Central directory.
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra
    out.extend_from_slice(&0u16.to_le_bytes()); // comment
    out.extend_from_slice(&0u16.to_le_bytes()); // disk
    out.extend_from_slice(&0u16.to_le_bytes()); // internal
    out.extend_from_slice(&(unix_mode << 16).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // local offset 0
    out.extend_from_slice(name.as_bytes());
    let cd_size = out.len() as u32 - local_end;
    // EOCD.
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&local_end.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn add_and_extract(
    base: &std::path::Path,
    zip_bytes: &[u8],
) -> (std::process::Output, std::path::PathBuf) {
    let ws = init_ws(base);
    let src = base.join("a.zip");
    std::fs::write(&src, zip_bytes).unwrap();
    ctforge()
        .args(["-w"])
        .arg(&ws)
        .args(["challenge", "add"])
        .arg(&src)
        .args(["-n", "c"])
        .assert()
        .success();
    let out = ctforge()
        .args(["-w"])
        .arg(&ws)
        .arg("--json")
        .args(["extract", "c"])
        .output()
        .unwrap();
    (out, ws)
}

#[test]
fn stored_entry_round_trips() {
    let base = tempfile::tempdir().unwrap();
    let zip = zip_one("hello.txt", b"hello world", 0, 0);
    let (out, ws) = add_and_extract(base.path(), &zip);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body = String::from_utf8_lossy(&out.stdout);
    assert!(body.contains("hello.txt"), "{body}");
    // File content is byte-exact.
    let mut found = None;
    for entry in std::fs::read_dir(ws.join("exports/extract")).unwrap() {
        let dir = entry.unwrap().path();
        let f = dir.join("hello.txt");
        if f.exists() {
            found = Some(std::fs::read(&f).unwrap());
        }
    }
    assert_eq!(found.as_deref(), Some(&b"hello world"[..]));
}

#[test]
fn traversal_entry_is_skipped_not_written() {
    let base = tempfile::tempdir().unwrap();
    let zip = zip_one("../escaped.txt", b"pwned", 0, 0);
    let (out, ws) = add_and_extract(base.path(), &zip);
    let body = String::from_utf8_lossy(&out.stdout);
    assert!(body.contains("unsafe path"), "{body}");
    // Nothing escaped to the parent of the workspace or exports.
    assert!(!ws.parent().unwrap().join("escaped.txt").exists());
    // No escaped.txt anywhere inside exports.
    let mut hit = false;
    if let Ok(rd) = std::fs::read_dir(ws.join("exports/extract")) {
        for e in rd.flatten() {
            if e.path().join("escaped.txt").exists() {
                hit = true;
            }
        }
    }
    assert!(!hit);
}

#[test]
fn absolute_path_is_skipped() {
    let base = tempfile::tempdir().unwrap();
    let zip = zip_one("/etc/ctforge_abs_test", b"x", 0, 0);
    let (out, _ws) = add_and_extract(base.path(), &zip);
    let body = String::from_utf8_lossy(&out.stdout);
    assert!(body.contains("unsafe path"), "{body}");
    assert!(!std::path::Path::new("/etc/ctforge_abs_test").exists());
}

#[test]
fn symlink_entry_is_refused() {
    let base = tempfile::tempdir().unwrap();
    // 0o120777 == S_IFLNK | 0777.
    let zip = zip_one("link", b"/tmp/target", 0o120777, 0);
    let (out, _ws) = add_and_extract(base.path(), &zip);
    assert!(!out.status.success(), "symlink must abort");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("symlink"), "{err}");
}

#[test]
fn encrypted_entry_is_refused() {
    let base = tempfile::tempdir().unwrap();
    let zip = zip_one("secret.txt", b"data", 0, 0x0001);
    let (out, _ws) = add_and_extract(base.path(), &zip);
    assert!(!out.status.success(), "encrypted must abort");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("encrypted"), "{err}");
}

#[test]
fn per_file_limit_is_enforced() {
    let base = tempfile::tempdir().unwrap();
    let ws = init_ws(base.path());
    let src = base.path().join("a.zip");
    std::fs::write(&src, zip_one("big.txt", &[0u8; 100], 0, 0)).unwrap();
    ctforge()
        .args(["-w"])
        .arg(&ws)
        .args(["challenge", "add"])
        .arg(&src)
        .args(["-n", "c"])
        .assert()
        .success();
    let out = ctforge()
        .args(["-w"])
        .arg(&ws)
        .args(["extract", "c", "--max-file", "10"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("per-file limit"));
}
