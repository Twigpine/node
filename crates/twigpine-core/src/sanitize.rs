//! Text sanitization predicates shared across the workspace.
//!
//! Untrusted peer/remote bytes that reach an operator's terminal (node error
//! bodies, node-advertised strings) must be stripped of BOTH `Cc` control bytes
//! (`char::is_control()`) AND `Cf` bidi/format controls before display: a
//! right-to-left override or directional isolate can visually reorder the line
//! and spoof the text (Trojan Source, CWE-451). This is INV-6.
//!
//! `is_bidi_format` is the single workspace definition of the second half of
//! that obligation. It was split out of `twigpine`'s local copy so the two terminal
//! sanitizers that shipped with only the `Cc` half (#183) — and any future
//! sanitizer — reuse one audited predicate instead of re-deriving the set.

/// True for the Unicode bidirectional/directional-isolate format characters
/// (the reordering subset of category `Cf`) that can visually reorder a terminal
/// line. These are NOT matched by [`char::is_control()`], which covers `Cc` only.
///
/// This is deliberately the reordering subset, not the whole `Cf` category:
/// legitimate `Cf` characters such as ZWJ (`U+200D`, emoji sequences) and the
/// soft hyphen (`U+00AD`) are NOT matched, so honest international text passes
/// through unchanged. Widening this set is a behavior change for every consumer.
///
/// Pair it with `!c.is_control()` in a terminal-bound sanitizer (INV-6); see the
/// wrappers in `twigpine`, `git-remote-twigpine`, and `icaptcha-client`.
pub fn is_bidi_format(c: char) -> bool {
    matches!(c,
        '\u{200E}' | '\u{200F}' | '\u{061C}'   // LRM, RLM, ALM
        | '\u{202A}'..='\u{202E}'              // LRE, RLE, PDF, LRO, RLO
        | '\u{2066}'..='\u{2069}'              // LRI, RLI, FSI, PDI
    )
}

/// Both halves of INV-6 in one call: drop every `Cc` control (which defangs
/// ANSI and OSC escapes) and every bidi/format control that
/// [`is_bidi_format`] names. What remains is safe to write to a terminal.
///
/// Length is not this function's business: a caller that shows the text
/// decides how much of it to show.
pub fn strip_terminal_controls(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !is_bidi_format(*c))
        .collect()
}

/// [`strip_terminal_controls`] for multi-line content such as an issue body
/// or a diff: keeps `\n`, `\t`, and a `\r` that ends a CRLF line, and drops
/// every other `Cc` control and every bidi/format control.
///
/// A bare `\r` is dropped because it moves the cursor back to the start of the
/// line, so text after it overwrites what was already printed. A `\r` directly
/// followed by `\n` cannot do that, and keeping it leaves CRLF content as it was
/// stored. Use [`strip_terminal_controls`] for one-line fields, where an
/// embedded newline would itself forge a line.
pub fn strip_terminal_controls_multiline(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        let keep = match c {
            '\n' | '\t' => true,
            '\r' => chars.peek() == Some(&'\n'),
            _ => !c.is_control() && !is_bidi_format(c),
        };
        if keep {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_removes_escapes_and_reordering_but_keeps_text() {
        let hostile = "ok\u{1b}[31m red\u{1b}]0;title\u{7}\u{202E}dlrow\u{202C} \u{0627}\u{200D}";
        let clean = strip_terminal_controls(hostile);
        assert_eq!(clean, "ok[31m red]0;titledlrow \u{0627}\u{200D}");
        assert!(!clean.chars().any(|c| c.is_control() || is_bidi_format(c)));
    }

    #[test]
    fn strips_every_reordering_code_point() {
        // Asserted individually so a partial predicate (e.g. one that covers the
        // marks but not the isolates) fails loudly rather than passing.
        for c in [
            '\u{200E}', '\u{200F}', '\u{061C}', // LRM, RLM, ALM
            '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
            '\u{202E}', // LRE, RLE, PDF, LRO, RLO
            '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', // LRI, RLI, FSI, PDI
        ] {
            assert!(
                is_bidi_format(c),
                "U+{:04X} must be a bidi-format char",
                c as u32
            );
        }
    }

    #[test]
    fn passes_legitimate_and_control_chars() {
        // Must NOT over-strip: plain text, a genuine RTL SCRIPT letter (Lo, not a
        // format char), ZWJ (legitimate Cf), and soft hyphen (legitimate Cf) are
        // not bidi-format. ESC is a Cc control char — owned by is_control(), not
        // this predicate, which is bidi-only.
        for c in ['a', '\u{0627}', '\u{200D}', '\u{00AD}', '\u{1b}'] {
            assert!(
                !is_bidi_format(c),
                "U+{:04X} must NOT be a bidi-format char",
                c as u32
            );
        }
    }

    #[test]
    fn multiline_keeps_newlines_tabs_and_crlf() {
        assert_eq!(strip_terminal_controls_multiline("a\nb\tc"), "a\nb\tc");
        assert_eq!(
            strip_terminal_controls_multiline("a\r\nb\r\n"),
            "a\r\nb\r\n",
            "a CRLF line ending must survive"
        );
        assert_eq!(strip_terminal_controls_multiline(""), "");
    }

    #[test]
    fn multiline_strips_a_bare_carriage_return() {
        assert_eq!(
            strip_terminal_controls_multiline("ok\rFAKE"),
            "okFAKE",
            "a bare CR lets later text overwrite the line"
        );
        assert_eq!(strip_terminal_controls_multiline("x\r"), "x");
        assert_eq!(strip_terminal_controls_multiline("\r\r\n"), "\r\n");
    }

    #[test]
    fn multiline_strips_escapes_c1_and_del() {
        let hostile = "x\u{1b}[2K\ry\u{7f}\u{9b}31mz\u{7}";
        assert_eq!(strip_terminal_controls_multiline(hostile), "x[2Ky31mz");
    }

    #[test]
    fn multiline_strips_every_reordering_code_point() {
        for c in [
            '\u{200E}', '\u{200F}', '\u{061C}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
            '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
        ] {
            let s = format!("a{c}b");
            assert_eq!(
                strip_terminal_controls_multiline(&s),
                "ab",
                "U+{:04X} must be stripped",
                c as u32
            );
        }
    }

    #[test]
    fn multiline_keeps_legitimate_text() {
        let text = "\u{0627}\u{0644}\u{0639} \u{1F468}\u{200D}\u{1F469} \u{6F22}\u{5B57} soft\u{00AD}hyphen";
        assert_eq!(strip_terminal_controls_multiline(text), text);
    }
}
