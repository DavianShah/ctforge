//! REPL state machine — pure logic, no terminal I/O.
//!
//! `handle_line` takes a state and a raw line and returns what should be
//! printed or whether to exit. All real work is delegated to the shared
//! [`super::parse_invocation`] + [`super::execute`] path (i.e. `app::run`), so
//! interactive and one-shot behavior cannot diverge.

use std::path::PathBuf;

use super::{
    MODULES, Stream, TOP_LEVEL_COMMANDS, execute, parse_invocation, resolve_module, tokenize,
};

/// What the REPL should do after a line.
#[derive(Debug, PartialEq, Eq)]
pub enum Handled {
    Noop,
    Print(Stream, String),
    Exit,
}

/// Mutable session context.
#[derive(Debug, Clone)]
pub struct ReplState {
    /// Active module id (`None` = top level).
    pub module: Option<&'static str>,
    /// Active workspace root, if selected.
    pub workspace: Option<PathBuf>,
}

impl ReplState {
    pub fn new(workspace: Option<PathBuf>) -> Self {
        Self {
            module: None,
            workspace,
        }
    }

    /// The interactive prompt, reflecting module and workspace context.
    pub fn prompt(&self) -> String {
        let mut p = String::from("CTFORGE");
        if let Some(m) = self.module {
            p.push('(');
            p.push_str(m);
            p.push(')');
        }
        if let Some(ws) = &self.workspace {
            let name = ws
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| ws.display().to_string());
            p.push('[');
            p.push_str(&name);
            p.push(']');
        }
        p.push_str("> ");
        p
    }
}

/// Feed one raw line through the REPL. Blank input is a no-op.
pub fn handle_line(state: &mut ReplState, line: &str) -> Handled {
    let line = line.trim();
    if line.is_empty() {
        return Handled::Noop;
    }
    let tokens = match tokenize(line) {
        Ok(t) => t,
        Err(e) => return Handled::Print(Stream::Err, format!("parse error: {e}")),
    };
    if tokens.is_empty() {
        return Handled::Noop;
    }

    match tokens[0].as_str() {
        "exit" | "quit" => Handled::Exit,
        "clear" => Handled::Print(Stream::Out, "\u{1b}[2J\u{1b}[H".to_string()),
        "help" => Handled::Print(Stream::Out, help_text(state.module)),
        "modules" => Handled::Print(Stream::Out, modules_text()),
        "use" => handle_use(state, &tokens),
        "back" => handle_back(state),
        "workspace" => handle_workspace(state, &tokens),
        "profiles" => handle_profiles(state),
        _ => dispatch(state, &tokens),
    }
}

/// Dispatch a normal command through the identical CLI path.
fn dispatch(state: &ReplState, tokens: &[String]) -> Handled {
    match parse_invocation(tokens, state.workspace.as_deref()) {
        Ok(cli) => {
            let (stream, text) = execute(&cli);
            Handled::Print(stream, text)
        }
        Err(msg) => Handled::Print(Stream::Err, msg),
    }
}

fn handle_use(state: &mut ReplState, tokens: &[String]) -> Handled {
    let Some(id) = tokens.get(1) else {
        return Handled::Print(Stream::Err, "usage: use <module>".into());
    };
    match resolve_module(id) {
        Some(m) if m.available => {
            state.module = Some(m.id);
            Handled::Print(
                Stream::Out,
                format!(
                    "Entered '{}' module ({}) — type 'help' for module commands, 'back' to leave.",
                    m.id, m.title
                ),
            )
        }
        Some(m) => Handled::Print(
            Stream::Err,
            format!(
                "module '{}' is planned but not yet available; only these are usable: {}",
                m.id,
                available_modules().join(", ")
            ),
        ),
        None => Handled::Print(
            Stream::Err,
            format!("unknown module '{id}'. Type 'modules' to list available modules."),
        ),
    }
}

fn handle_back(state: &mut ReplState) -> Handled {
    if state.module.is_some() {
        state.module = None;
        Handled::Print(Stream::Out, "Left module context.".into())
    } else {
        Handled::Print(Stream::Out, "Already at top level.".into())
    }
}

fn handle_workspace(state: &mut ReplState, tokens: &[String]) -> Handled {
    match tokens.get(1).map(String::as_str) {
        None | Some("show") => {
            let shown = state
                .workspace
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<none>".to_string());
            Handled::Print(Stream::Out, format!("Active workspace: {shown}"))
        }
        Some("use") => {
            let Some(path) = tokens.get(2) else {
                return Handled::Print(Stream::Err, "usage: workspace use <path>".into());
            };
            let expanded = expand_path(path);
            state.workspace = Some(expanded.clone());
            Handled::Print(
                Stream::Out,
                format!("Active workspace set to {}", expanded.display()),
            )
        }
        Some(other) => Handled::Print(
            Stream::Err,
            format!(
                "unknown workspace subcommand '{other}' (use 'workspace show' or 'workspace use <path>')"
            ),
        ),
    }
}

fn handle_profiles(state: &mut ReplState) -> Handled {
    // Profiles are only meaningful inside an available module; we list the ones
    // the workflow layer actually registers.
    let mut text = String::from("Available profiles:\n");
    for id in crate::workflow::profiles::profile_ids() {
        text.push_str(&format!(
            "  {id} — {}{}\n",
            crate::workflow::profiles::describe(id).unwrap_or(""),
            state
                .module
                .map(|m| format!(" (module: {m})"))
                .unwrap_or_default()
        ));
    }
    Handled::Print(Stream::Out, text)
}

/// Expand a leading `~` to `$HOME`. Does not touch the filesystem.
fn expand_path(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    } else if p == "~"
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home);
    }
    PathBuf::from(p)
}

/// Available (implemented) module ids.
pub fn available_modules() -> Vec<&'static str> {
    MODULES
        .iter()
        .filter(|m| m.available)
        .map(|m| m.id)
        .collect()
}

fn modules_text() -> String {
    let mut text = String::from("Modules:\n");
    for m in MODULES {
        text.push_str(&format!(
            "  [{}] {:<10} {}\n",
            if m.available { "available" } else { "planned" },
            m.id,
            m.description
        ));
    }
    text.push_str("\nUse 'use <module>' to enter an available module.");
    text
}

fn help_text(module: Option<&'static str>) -> String {
    let mut text = String::from("CTFORGE interactive commands:\n");
    for cmd in TOP_LEVEL_COMMANDS {
        text.push_str(&format!("  {cmd}\n"));
    }
    text.push_str("\nMeta:\n  workspace show | workspace use <path>\n  profiles    (list workflow profiles)\n");
    if let Some(m) = module {
        text.push_str(&format!(
            "\nModule context: {m}\n  profiles, tools, inspect, plan, run, findings, report, back\n"
        ));
    }
    text.push_str("\nCommands accept the same arguments as the CLI, e.g. 'plan <challenge-id> --profile reverse.elf-triage'.");
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repl::{Stream, tokenize};

    fn state() -> ReplState {
        ReplState::new(None)
    }

    #[test]
    fn tokenize_splits_on_spaces_and_honors_quotes() {
        assert_eq!(tokenize("run abc").unwrap(), vec!["run", "abc"]);
        assert_eq!(
            tokenize("inspect \"/tmp/my file.bin\"").unwrap(),
            vec!["inspect", "/tmp/my file.bin"]
        );
        assert_eq!(
            tokenize("inspect '/tmp/my file.bin'").unwrap(),
            vec!["inspect", "/tmp/my file.bin"]
        );
        assert_eq!(tokenize("a\\ b c").unwrap(), vec!["a b", "c"]);
    }

    #[test]
    fn tokenize_rejects_unterminated_quote() {
        assert!(tokenize("inspect \"/tmp/oops").is_err());
        assert!(tokenize("inspect '/tmp/oops").is_err());
    }

    #[test]
    fn tokenize_does_not_expand_or_interpret() {
        // No globbing, no $VAR, no ; chaining — stays literal tokens.
        let t = tokenize("echo $HOME ; rm -rf / `id`").unwrap();
        assert_eq!(t, vec!["echo", "$HOME", ";", "rm", "-rf", "/", "`id`"]);
    }

    #[test]
    fn blank_line_is_noop() {
        let mut s = state();
        assert_eq!(handle_line(&mut s, "   "), Handled::Noop);
    }

    #[test]
    fn exit_and_quit_leave() {
        let mut s = state();
        assert_eq!(handle_line(&mut s, "exit"), Handled::Exit);
        assert_eq!(handle_line(&mut s, "quit"), Handled::Exit);
    }

    #[test]
    fn help_and_modules_render() {
        let mut s = state();
        match handle_line(&mut s, "help") {
            Handled::Print(Stream::Out, text) => {
                assert!(text.contains("modules"));
                assert!(text.contains("workspace"));
            }
            other => panic!("unexpected: {other:?}"),
        }
        match handle_line(&mut s, "modules") {
            Handled::Print(Stream::Out, text) => {
                assert!(text.contains("reverse"));
                assert!(text.contains("available"));
                assert!(text.contains("planned"));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn use_available_module_changes_prompt() {
        let mut s = state();
        let out = handle_line(&mut s, "use reverse");
        assert!(matches!(out, Handled::Print(Stream::Out, _)));
        assert_eq!(s.module, Some("reverse"));
        assert_eq!(s.prompt(), "CTFORGE(reverse)> ");
    }

    #[test]
    fn use_unavailable_module_is_refused_and_state_unchanged() {
        let mut s = state();
        let out = handle_line(&mut s, "use web");
        match out {
            Handled::Print(Stream::Err, text) => {
                assert!(text.contains("planned") || text.contains("not yet available"));
            }
            other => panic!("unexpected: {other:?}"),
        }
        assert_eq!(s.module, None, "unavailable module must not be entered");
    }

    #[test]
    fn new_categories_are_usable_modules() {
        for id in ["crypto", "forensics", "stego", "misc"] {
            let mut s = state();
            assert!(
                matches!(
                    handle_line(&mut s, &format!("use {id}")),
                    Handled::Print(Stream::Out, _)
                ),
                "module {id} should be enterable"
            );
            assert_eq!(s.module, Some(resolve_module(id).unwrap().id));
        }
    }

    #[test]
    fn use_unknown_module_errors() {
        let mut s = state();
        assert!(matches!(
            handle_line(&mut s, "use nope"),
            Handled::Print(Stream::Err, _)
        ));
    }

    #[test]
    fn back_leaves_module() {
        let mut s = state();
        handle_line(&mut s, "use reverse");
        assert!(s.module.is_some());
        assert!(matches!(
            handle_line(&mut s, "back"),
            Handled::Print(Stream::Out, _)
        ));
        assert_eq!(s.module, None);
        assert_eq!(s.prompt(), "CTFORGE> ");
    }

    #[test]
    fn workspace_use_sets_and_shows() {
        let mut s = state();
        handle_line(&mut s, "workspace use /tmp/ctfws");
        assert_eq!(
            s.workspace.as_deref(),
            Some(std::path::Path::new("/tmp/ctfws"))
        );
        assert!(s.prompt().contains("ctfws"));
        match handle_line(&mut s, "workspace show") {
            Handled::Print(Stream::Out, t) => assert!(t.contains("/tmp/ctfws")),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn profiles_lists_elf_triage() {
        let mut s = state();
        handle_line(&mut s, "use reverse");
        match handle_line(&mut s, "profiles") {
            Handled::Print(Stream::Out, t) => {
                assert!(t.contains("reverse.elf-triage"));
                assert!(t.contains("pwn.elf-triage"));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn invalid_command_reports_error_stream() {
        let mut s = state();
        let out = handle_line(&mut s, "definitely not a command");
        assert!(matches!(out, Handled::Print(Stream::Err, _)), "{out:?}");
    }
}
