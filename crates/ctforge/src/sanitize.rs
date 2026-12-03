//! Terminal-output sanitization (`08-security-model.md` §9).
//!
//! External tool output is untrusted bytes. Before it reaches the terminal we
//! strip ANSI/CSI/OSC escape sequences and other control characters, so a
//! hostile binary cannot inject colors, clear the screen, move the cursor, or
//! forge log lines. Raw logs on disk are left untouched.

/// Strip terminal control sequences and non-printable control characters.
///
/// Keeps `\n` and `\t` (normal text layout) but removes:
/// - CSI sequences `ESC [ ... final`;
/// - OSC sequences `ESC ] ... (BEL|ESC\\)`;
/// - two-char ESC sequences;
/// - other C0/C1 control characters;
/// - DEL.
pub fn sanitize_terminal(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{1b}' => skip_escape(&mut chars),
            '\n' | '\t' => out.push(c),
            c if is_control(c) => {} // drop
            c => out.push(c),
        }
    }
    out
}

/// Consume the remainder of an escape sequence beginning after `ESC`.
fn skip_escape<I: Iterator<Item = char>>(chars: &mut std::iter::Peekable<I>) {
    match chars.next() {
        // CSI: consume parameter/intermediate bytes until a final byte 0x40-0x7e.
        Some('[') => {
            for c in chars.by_ref() {
                if ('\u{40}'..='\u{7e}').contains(&c) {
                    break;
                }
            }
        }
        // OSC: consume until BEL or ST (ESC \).
        Some(']') => {
            while let Some(c) = chars.next() {
                if c == '\u{07}' {
                    break;
                }
                if c == '\u{1b}' {
                    let _ = chars.next(); // consume the '\\' of ST if present
                    break;
                }
            }
        }
        // Any other escape: consume a single following char.
        Some(_) | None => {}
    }
}

fn is_control(c: char) -> bool {
    // C0 and C1 controls, plus DEL. Newline/tab handled by the caller.
    matches!(c, '\u{00}'..='\u{1f}' | '\u{7f}'..='\u{9f}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_color() {
        let raw = "\u{1b}[31mRED\u{1b}[0m text";
        assert_eq!(sanitize_terminal(raw), "RED text");
    }

    #[test]
    fn strips_screen_clear_and_cursor_moves() {
        let raw = "before\u{1b}[2J\u{1b}[Hafter";
        assert_eq!(sanitize_terminal(raw), "beforeafter");
    }

    #[test]
    fn strips_osc_title_sequence() {
        let raw = "x\u{1b}]0;forged title\u{07}y";
        assert_eq!(sanitize_terminal(raw), "xy");
    }

    #[test]
    fn preserves_newlines_and_tabs() {
        let raw = "a\tb\nc";
        assert_eq!(sanitize_terminal(raw), "a\tb\nc");
    }

    #[test]
    fn drops_embedded_null_and_control() {
        let raw = "ok\u{00}\u{07}done";
        assert_eq!(sanitize_terminal(raw), "okdone");
    }

    #[test]
    fn log_injection_newlines_are_preserved_but_escapes_are_not() {
        // A forged "log line" via ESC is neutralized; genuine newlines remain.
        let raw = "tool output\u{1b}[31m\nERROR: fake";
        let clean = sanitize_terminal(raw);
        assert!(!clean.contains('\u{1b}'));
        assert!(clean.contains("\nERROR: fake"));
    }
}
