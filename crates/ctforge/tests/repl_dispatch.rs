//! Integration tests for the interactive REPL, driving the real dispatcher.
//!
//! These exercise `repl::handle_line` (the REPL state machine) end to end: it
//! tokenizes, parses into the same `Cli`, and calls `app::run` against a real
//! temporary workspace — so this is genuine dispatch, not a mock. TTY-specific
//! launch behavior (banner, rustyline) is covered separately by the pty test in
//! `repl_tty.rs`.

use ctforge::repl::{Handled, ReplState, Stream, handle_line};

fn out_text(h: Handled) -> String {
    match h {
        Handled::Print(Stream::Out, t) => t,
        Handled::Print(Stream::Err, e) => panic!("expected stdout, got stderr: {e}"),
        other => panic!("expected print, got {other:?}"),
    }
}

fn err_text(h: Handled) -> String {
    match h {
        Handled::Print(Stream::Err, e) => e,
        other => panic!("expected stderr, got {other:?}"),
    }
}

#[test]
fn repl_full_flow_against_real_workspace() {
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("ws");
    let src = base.path().join("synth elf.bin"); // note the space

    // A synthetic ELF header + marker (never executed).
    let mut elf = vec![0u8; 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16] = 3;
    elf[18] = 0x3e;
    elf.extend_from_slice(b"flag{synthetic}\n");
    std::fs::write(&src, &elf).unwrap();

    let mut s = ReplState::new(None);
    assert_eq!(s.prompt(), "CTFORGE> ");

    // help lists commands
    assert!(out_text(handle_line(&mut s, "help")).contains("modules"));

    // modules lists reverse as available, others planned
    let mods = out_text(handle_line(&mut s, "modules"));
    assert!(mods.contains("reverse") && mods.contains("available"));

    // workspace use sets context (and prompt reflects it)
    out_text(handle_line(
        &mut s,
        &format!("workspace use {}", ws.display()),
    ));
    assert!(s.prompt().contains("ws"));

    // init is a normal command dispatched through app::run
    out_text(handle_line(
        &mut s,
        &format!("init {} --name WS", ws.display()),
    ));

    // challenge add with a quoted path containing a space
    let add = format!("challenge add \"{}\" -n Synth", src.display());
    let added = out_text(handle_line(&mut s, &add));
    assert!(added.contains("Added challenge"), "{added}");

    // Find the challenge id for plan/run.
    let list = out_text(handle_line(&mut s, "challenge list --json"));
    let v: serde_json::Value = serde_json::from_str(&list).unwrap();
    let cid = v["challenges"][0]["challenge_id"]
        .as_str()
        .unwrap()
        .to_string();

    // use reverse module
    out_text(handle_line(&mut s, "use reverse"));
    assert_eq!(s.prompt(), format!("CTFORGE(reverse)[ws]> "));

    // plan and run the existing workflow through the REPL
    let plan = out_text(handle_line(&mut s, &format!("plan {cid}")));
    assert!(plan.contains("Plan:") || plan.contains("Dry run"), "{plan}");

    let run = out_text(handle_line(&mut s, &format!("run {cid}")));
    assert!(run.contains("Run ") || run.contains("identify"), "{run}");

    // back to top level
    out_text(handle_line(&mut s, "back"));
    assert_eq!(s.prompt(), "CTFORGE[ws]> ");

    // exit
    assert_eq!(handle_line(&mut s, "exit"), Handled::Exit);
}

#[test]
fn repl_workspace_context_is_applied_to_commands() {
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("ctx");
    let mut s = ReplState::new(None);

    // Without an active workspace, workspace-dependent commands fail.
    assert!(matches!(
        handle_line(&mut s, "challenge list"),
        Handled::Print(Stream::Err, _)
    ));

    // init + select; then challenge list succeeds via the injected -w.
    out_text(handle_line(&mut s, &format!("init {}", ws.display())));
    out_text(handle_line(
        &mut s,
        &format!("workspace use {}", ws.display()),
    ));
    let listed = out_text(handle_line(&mut s, "challenge list"));
    assert!(listed.contains("No challenges") || listed.contains("Challenges"));
}

#[test]
fn repl_invalid_and_unavailable_are_clear_errors() {
    let mut s = ReplState::new(None);
    assert!(
        err_text(handle_line(&mut s, "bogus command"))
            .to_lowercase()
            .contains("error")
            || err_text(handle_line(&mut s, "bogus command"))
                .to_lowercase()
                .contains("unrecognized")
    );

    // A still-deferred module is refused and state is unchanged.
    let e = err_text(handle_line(&mut s, "use web"));
    assert!(
        e.contains("planned") || e.contains("not yet available"),
        "{e}"
    );
    assert_eq!(s.module, None);

    // pwn is implemented, so it is enterable.
    out_text(handle_line(&mut s, "use pwn"));
    assert_eq!(s.module, Some("pwn"));

    // The v0.3.0 categories are implemented too.
    for id in ["crypto", "forensics", "stego", "misc"] {
        out_text(handle_line(&mut s, &format!("use {id}")));
        assert_eq!(s.module, Some(id));
    }
}

#[test]
fn repl_quoted_paths_with_spaces_round_trip() {
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("ws");
    let mut s = ReplState::new(None);
    out_text(handle_line(&mut s, &format!("init {}", ws.display())));
    out_text(handle_line(
        &mut s,
        &format!("workspace use {}", ws.display()),
    ));

    let spaced = base.path().join("my challenge file.bin");
    std::fs::write(
        &spaced,
        b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x03\x00\x3e\x00",
    )
    .unwrap();
    // Double-quoted so the REPL tokenizer keeps it as one token.
    let out = out_text(handle_line(
        &mut s,
        &format!("challenge add \"{}\" -n Spacy", spaced.display()),
    ));
    assert!(out.contains("Added challenge"), "{out}");
}
