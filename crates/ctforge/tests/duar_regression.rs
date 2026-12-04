//! duar regression — the v0.3.1 discrepancy investigation made executable.
//!
//! See `ctforge-docs/docs/stabilization/duar-findings-investigation.md`.
//!
//! Historical records showed 4 findings for `duar`; those were pre-v0.2
//! placeholder per-tool observations (removed in the rule-layer rewrite). The
//! correct current behavior for this fully hardened, no-dangerous-import binary
//! is **zero** findings with a successful native analysis.
//!
//! The test reads `~/Downloads/duar` and skips (does not fail) when it is absent,
//! so CI without the binary stays green and honest.

use assert_cmd::Command;

fn duar_path() -> Option<std::path::PathBuf> {
    std::env::var_os("HOME")
        .map(|h| std::path::PathBuf::from(h).join("Downloads/duar"))
        .filter(|p| p.is_file())
}

fn ctforge() -> Command {
    Command::cargo_bin("ctforge").unwrap()
}

#[test]
fn duar_yields_zero_findings_and_successful_native_analysis() {
    let Some(duar) = duar_path() else {
        eprintln!("skipping: ~/Downloads/duar not present");
        return;
    };
    // Guard the known hash; if the local file changed, results are not comparable.
    let sha = ctforge_sha(&duar);
    if !sha.starts_with("33c5a107") {
        eprintln!("skipping: duar sha256 {sha} differs from the validated artifact");
        return;
    }

    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("ws");
    ctforge().arg("init").arg(&ws).assert().success();
    ctforge()
        .args(["-w"])
        .arg(&ws)
        .args(["challenge", "add"])
        .arg(&duar)
        .args(["-n", "duar"])
        .assert()
        .success();

    for profile in ["pwn.elf-triage", "reverse.elf-triage"] {
        let out = ctforge()
            .args(["-w"])
            .arg(&ws)
            .args(["run", "duar", "--profile", profile, "--json"])
            .assert()
            .success();
        let text = String::from_utf8(out.get_output().stdout.clone()).unwrap();
        assert!(
            text.contains("\"findings\": 0"),
            "{profile}: expected 0 findings, got {text}"
        );
        assert!(
            text.contains("\"native_analysis\": \"analyzed\""),
            "{profile}: native analysis must run: {text}"
        );
        assert!(
            text.contains("\"status\": \"completed\""),
            "{profile}: run must complete: {text}"
        );
    }

    // A real run record is persisted (provenance preserved).
    let runs = std::fs::read_dir(ws.join("runs")).unwrap().count();
    assert!(runs >= 2, "each profile run must persist a run directory");
}

/// SHA-256 of a file, obtained via the CLI's own hashing path (storage is not
/// public), so this test and a real run agree on "the same artifact".
fn ctforge_sha(path: &std::path::Path) -> String {
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("w");
    ctforge().arg("init").arg(&ws).assert().success();
    let out = ctforge()
        .args(["-w"])
        .arg(&ws)
        .arg("--json")
        .args(["challenge", "add"])
        .arg(path)
        .args(["-n", "h"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    // Extract "sha256":"...".
    text.split("\"sha256\":")
        .nth(1)
        .and_then(|s| s.split('"').nth(1))
        .unwrap_or("")
        .to_string()
}
