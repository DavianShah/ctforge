//! Interactive banner and welcome text.
//!
//! The wordmark is a large ANSI-Shadow-style block-letter rendering of CTFORGE,
//! embedded as a static string (no figlet/toilet/Python at runtime). Rendering
//! respects terminal width and falls back to a plain ASCII banner when Unicode
//! cannot be assumed, so a bare `ctforge` never wraps or garbles.

/// ANSI-Shadow-style CTFORGE wordmark, 6 rows, uniform width (69 columns).
///
/// Every letter is 9 columns wide and separated by one space; `CTFORGE` is the
/// exact spelling. Kept as a single string literal so no external tool runs.
const UNICODE_BANNER: &str = r#" ██████╗  ████████╗ ███████╗   ██████╗  ██████╗    ██████╗  ███████╗
██╔════╝  ╚══██╔══╝ ██╔════╝  ██╔═══██╗ ██╔══██╗  ██╔════╝  ██╔════╝
██║          ██║    █████╗    ██║   ██║ ██████╔╝  ██║  ███╗ █████╗
██║          ██║    ██╔══╝    ██║   ██║ ██╔══██╗  ██║   ██║ ██╔══╝
╚██████╗     ██║    ██║       ╚██████╔╝ ██║  ██║  ╚██████╔╝ ███████╗
 ╚═════╝     ╚═╝    ╚═╝        ╚═════╝  ╚═╝  ╚═╝   ╚═════╝  ╚══════╝"#;

/// Plain-ASCII fallback for terminals without reliable Unicode block/shade
/// support (or when the terminal is too narrow for the wordmark).
const ASCII_BANNER: &str = r#"  ______ _______ ______ _____   ____   _____ ______
 / ____//__  __// ____// ___/  / __ \ / ___// ____/
/ /      / /  / /_   / /     / / / // /__ / /_
/ /___  / /  / __/  / /___  / /_/ // ___// __/
\____/ /_/  /_/     \____/  \____//_/   /_/"#;

/// Minimum terminal width at which the Unicode wordmark fits (69 + small
/// margin). Narrower terminals get the ASCII fallback so nothing wraps.
const UNICODE_MIN_WIDTH: usize = UNICODE_BANNER_WIDTH + 8;

/// Columns used by the Unicode wordmark (all rows share this width).
const UNICODE_BANNER_WIDTH: usize = 69;

/// Product identity + subtitle, appended below the artwork.
const IDENTITY: &str = "CTFORGE — AI-free, local-first CTF reconnaissance orchestrator\n\
Rust control plane for external tools. No AI, no telemetry, no network by default.";

/// Which wordmark rendering to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerStyle {
    /// ANSI-Shadow Unicode block letters.
    Unicode,
    /// Plain ASCII fallback.
    Ascii,
}

/// Decide the style from terminal width and environment overrides.
///
/// Overrides (for tests and constrained terminals):
/// - `CTFORGE_ASCII_BANNER=1` forces ASCII.
/// - `CTFORGE_TERM_WIDTH=<n>` overrides detected width.
/// - `NO_COLOR` is irrelevant to layout but never forces ASCII by itself.
pub fn choose_style() -> BannerStyle {
    let force_ascii = std::env::var_os("CTFORGE_ASCII_BANNER").is_some_and(|v| v != "0");
    if force_ascii {
        return BannerStyle::Ascii;
    }
    let width = exposed::terminal_width().unwrap_or(80);
    if width >= UNICODE_MIN_WIDTH {
        BannerStyle::Unicode
    } else {
        BannerStyle::Ascii
    }
}

/// The wordmark art for a given style (without identity lines).
pub fn wordmark(style: BannerStyle) -> &'static str {
    match style {
        BannerStyle::Unicode => UNICODE_BANNER,
        BannerStyle::Ascii => ASCII_BANNER,
    }
}

/// Build the full banner text (wordmark + blank line + identity).
///
/// Pure function of the chosen style, so it is fully testable without a TTY.
pub fn render(style: BannerStyle) -> String {
    format!("{}\n\n{}", wordmark(style), IDENTITY)
}

/// Print the CTFORGE banner (respecting width) and the identity blurb.
pub fn print_banner() {
    println!("\n{}", render(choose_style()));
}

/// The one-line welcome shown after the banner.
pub fn welcome_text() -> &'static str {
    "Welcome. Type 'help' for commands, 'modules' to list modules, 'exit' to quit."
}

/// Terminal-width detection, isolated so tests can reason about it.
mod exposed {
    /// Detected terminal width in columns, if a TTY is attached.
    pub fn terminal_width() -> Option<usize> {
        // Explicit override wins (used by tests and constrained environments).
        if let Some(w) = std::env::var_os("CTFORGE_TERM_WIDTH")
            .and_then(|v| v.to_string_lossy().parse::<usize>().ok())
        {
            return Some(w);
        }
        detect()
    }

    #[cfg(unix)]
    fn detect() -> Option<usize> {
        // SAFETY: `ioctl(TIOCGWINSZ)` writes into a zeroed `winsize`; it neither
        // reads nor frees other memory. A failure (non-TTY) returns None.
        unsafe {
            let mut ws: libc::winsize = std::mem::zeroed();
            if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) == 0 && ws.ws_col > 0 {
                Some(ws.ws_col as usize)
            } else {
                None
            }
        }
    }

    #[cfg(not(unix))]
    fn detect() -> Option<usize> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unicode_wordmark_spells_ctforge() {
        // Structural correctness: 6 rows, none wider than the documented width.
        let rows: Vec<&str> = UNICODE_BANNER.lines().collect();
        assert_eq!(rows.len(), 6, "ANSI Shadow wordmark must be 6 rows");
        for r in &rows {
            let padded = format!("{:<width$}", r, width = UNICODE_BANNER_WIDTH);
            assert!(
                padded.chars().count() == UNICODE_BANNER_WIDTH,
                "row exceeds {UNICODE_BANNER_WIDTH} columns: {r:?}"
            );
        }
    }

    #[test]
    fn unicode_wordmark_is_exactly_ctforge() {
        // Reconstruct the letters by slicing the 9-column letter cells (with a
        // 1-column gap between letters) and compare against per-letter glyphs.
        // This is the guard against CTFCOFF-style misspellings. Rows are
        // right-padded first so trailing-space trimming cannot break the slice.
        let rows: Vec<String> = UNICODE_BANNER
            .lines()
            .map(|r| format!("{:<width$}", r, width = UNICODE_BANNER_WIDTH))
            .collect();
        // Letter i occupies columns [i*10, i*10+9); column i*10+9 is the gap.
        let expected: [&[&str; 6]; 7] = [
            // C
            &[
                " ██████╗ ",
                "██╔════╝ ",
                "██║      ",
                "██║      ",
                "╚██████╗ ",
                " ╚═════╝ ",
            ],
            // T
            &[
                "████████╗",
                "╚══██╔══╝",
                "   ██║   ",
                "   ██║   ",
                "   ██║   ",
                "   ╚═╝   ",
            ],
            // F
            &[
                "███████╗ ",
                "██╔════╝ ",
                "█████╗   ",
                "██╔══╝   ",
                "██║      ",
                "╚═╝      ",
            ],
            // O
            &[
                " ██████╗ ",
                "██╔═══██╗",
                "██║   ██║",
                "██║   ██║",
                "╚██████╔╝",
                " ╚═════╝ ",
            ],
            // R
            &[
                "██████╗  ",
                "██╔══██╗ ",
                "██████╔╝ ",
                "██╔══██╗ ",
                "██║  ██║ ",
                "╚═╝  ╚═╝ ",
            ],
            // G
            &[
                " ██████╗ ",
                "██╔════╝ ",
                "██║  ███╗",
                "██║   ██║",
                "╚██████╔╝",
                " ╚═════╝ ",
            ],
            // E
            &[
                "███████╗ ",
                "██╔════╝ ",
                "█████╗   ",
                "██╔══╝   ",
                "███████╗ ",
                "╚══════╝ ",
            ],
        ];
        for (i, letters) in expected.iter().enumerate() {
            for (row, cell) in letters.iter().enumerate() {
                let chars: Vec<char> = rows[row].chars().collect();
                let got: String = chars[i * 10..i * 10 + 9].iter().collect();
                assert_eq!(&got, cell, "letter {i} row {row} mismatch");
            }
        }
    }

    #[test]
    fn unicode_banner_fits_80_and_120() {
        // Measured from the actual art (not the constant) so this tracks reality.
        let widest = UNICODE_BANNER
            .lines()
            .map(|l| l.chars().count())
            .max()
            .unwrap();
        assert!(widest < 80, "must fit 80 columns, measured {widest}");
        assert!(widest < 120, "must fit 120 columns, measured {widest}");
        // And the threshold must select Unicode at 80 columns.
        assert!(widest + 8 <= 80, "Unicode must be chosen at 80 columns");
    }

    #[test]
    fn ascii_fallback_is_ascii_only() {
        for line in ASCII_BANNER.lines() {
            assert!(line.is_ascii(), "fallback must be pure ASCII: {line:?}");
        }
    }

    #[test]
    fn render_includes_wordmark_and_identity() {
        let text = render(BannerStyle::Unicode);
        assert!(text.contains("CTFORGE — AI-free, local-first CTF reconnaissance orchestrator"));
        assert!(text.contains('█'));
        let text = render(BannerStyle::Ascii);
        assert!(text.contains("CTFORGE — AI-free"));
        // The ASCII *wordmark* is pure ASCII (identity may contain an em-dash).
        assert!(wordmark(BannerStyle::Ascii).is_ascii());
    }

    #[test]
    fn style_choice_respects_width_and_override() {
        // Narrow terminal → ASCII.
        // SAFETY: test-only env mutation, single-threaded by Rust test isolation
        // is not guaranteed; these keys are unique to this test and restored.
        unsafe {
            std::env::set_var("CTFORGE_TERM_WIDTH", "60");
            std::env::remove_var("CTFORGE_ASCII_BANNER");
        }
        assert_eq!(choose_style(), BannerStyle::Ascii);

        unsafe { std::env::set_var("CTFORGE_TERM_WIDTH", "120") };
        assert_eq!(choose_style(), BannerStyle::Unicode);

        // Force override wins regardless of width.
        unsafe {
            std::env::set_var("CTFORGE_ASCII_BANNER", "1");
            std::env::set_var("CTFORGE_TERM_WIDTH", "200");
        }
        assert_eq!(choose_style(), BannerStyle::Ascii);

        unsafe {
            std::env::remove_var("CTFORGE_ASCII_BANNER");
            std::env::remove_var("CTFORGE_TERM_WIDTH");
        }
    }
}
