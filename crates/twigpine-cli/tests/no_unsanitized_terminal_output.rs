//! Completeness gate for #605 (terminal output sanitization), proven
//! load-bearing by reverting real fixes in memory and watching the scan go red.
//!
//! Every `println!`, `eprintln!`, `print!`, `eprint!`, `bail!`, `anyhow!`,
//! `ensure!`, and `writeln!` in the production code under `crates/twigpine-cli/src`, nested modules
//! included, is scanned. [`collect_production_sources`] walks the tree and skips
//! test-only files (`tests.rs`, `tests/`), and [`blank_cfg_test_items`] blanks
//! each `#[cfg(test)]` item in place, so a test helper in the middle of a file
//! does not hide the production code after it. A call to a local helper that
//! forwards one of its parameters into one of those macros unsanitized (a
//! `diag` that only does `eprintln!("{msg}")`) counts as a print of the
//! argument bound to that parameter, one hop deep.
//!
//! The scan looks for:
//!
//! 1. Direct wire-string expressions: raw `serde_json::to_string_pretty` /
//!    `serde_json::to_string` or raw JSON `.as_str()` passed to a print/bail
//!    macro without a sanitizer (`sanitize_node_msg`, `strip_terminal_controls`,
//!    `strip_terminal_controls_multiline`, `terminal_json`, `one_line`,
//!    `multi_line`, `shown`).
//! 2. Tainted local bindings: a `let`, `if let Some`, `while let Some`, or
//!    `match` catch-all arm that extracts a string from a JSON field or HTTP
//!    response body or a response header (`headers.get(..)`) without sanitizing
//!    it, plus transitive string bindings
//!    derived from a tainted variable (e.g. `truncate(&ts, 10)` or `format!`),
//!    reaching a print/bail macro unsanitized.
//!
//! Legitimate non-wire sites that look syntactically like a raw JSON print
//! require an explicit entry in `ALLOWLIST` with a reason, and the test fails
//! if any allowlist entry becomes stale.

use std::collections::HashSet;
use std::path::Path;

/// Sanitizer helpers whose call neutralizes terminal/bidi controls.
const SANITIZERS: &[&str] = &[
    "sanitize_node_msg",
    "strip_terminal_controls_multiline",
    "strip_terminal_controls",
    "terminal_json",
    "one_line",
    "multi_line",
    "shown",
    "announced_peer_summary",
    "local_add_report",
    "remote_announce_failure",
];

/// Free functions of one file that return a `String`-bearing type.
#[derive(Default)]
struct Fns {
    /// Every such function.
    local: HashSet<String>,
    /// The ones that put unsanitized wire data of their own in what they return.
    leak: HashSet<String>,
    /// The ones that return a parameter's value unsanitized. Such a call is wire
    /// only when an argument is; the ordinary taint rules decide that.
    passthrough: HashSet<String>,
    /// Every `fn` with a body, whatever it returns. Wrapper detection needs the
    /// ones that return nothing, like a `diag` that only prints.
    all_fns: Vec<FnDef>,
    /// Local helpers that print a parameter through an `OUTPUT_MACROS` macro
    /// without sanitizing it: name -> the forwarded parameter names. A call to
    /// one of these is a print of the arguments bound to those parameters.
    wrappers: std::collections::HashMap<String, Vec<String>>,
}

impl Fns {
    /// Local functions that sanitize whatever they are handed.
    fn is_clean(&self, name: &str) -> bool {
        self.local.contains(name) && !self.leak.contains(name) && !self.passthrough.contains(name)
    }
}

/// Terminal output macros scanned across `crates/twigpine-cli/src/*.rs`.
const OUTPUT_MACROS: &[&str] = &[
    "println", "eprintln", "print", "eprint", "bail", "anyhow", "ensure", "writeln",
];

/// String fields of a parsed keygraft record. `Envelope::parse` checks only that
/// they are strings, so a node can put any text in them.
const WIRE_RECORD_FIELDS: &[&str] = &["did", "prev", "next", "recovery", "keys"];

/// Error types whose `Display` can quote node JSON. A parameter of one of these
/// types is wire data in the function that takes it.
const WIRE_ERROR_TYPES: &[&str] = &["keygraft::error::Error"];

struct AllowEntry {
    file: &'static str,
    snippet: &'static str,
    /// Text in the finding's detail: an entry exempts one kind of finding at
    /// its site, not every finding that shares the snippet.
    detail: &'static str,
    _reason: &'static str,
}

/// Explicit allowlist for print/bail sites that are structurally safe despite
/// matching the syntactic rules. Every entry must match at least once (stale
/// entries fail the test).
const ALLOWLIST: &[AllowEntry] = &[
    AllowEntry {
        file: "ucan_cmd.rs",
        snippet: "\"capability\": { \"with\": cap, \"can\": can }",
        detail: "prints raw serde_json output",
        _reason: "`ucan issue --json` echoes the token this process just minted from its own keypair and the operator's CLI arguments; serde_json escapes control characters and no node supplied any of it",
    },
    AllowEntry {
        file: "identity.rs",
        snippet: "serde_json::to_string_pretty(&doc)",
        detail: "prints raw serde_json output",
        _reason: "local DidDocument constructed from the user's own keypair; no wire data",
    },
    AllowEntry {
        file: "whoami.rs",
        snippet: "serde_json::to_string_pretty(&out)",
        detail: "prints raw serde_json output",
        _reason: "local JSON summary; its only node-supplied string field (capabilities) is sanitized via sanitize_node_msg before insertion",
    },
    AllowEntry {
        file: "mcp.rs",
        snippet: "bail!(\"git_refs failed ({status})\")",
        detail: "interpolates unsanitized wire variable `status`",
        _reason: "`status` is the reqwest::StatusCode of the info/refs response; its Display is the numeric code plus a canonical reason from a static table, so no node-supplied text reaches the message. The taint comes only from the request path, which passes the MCP `name` argument through path_segment",
    },
    AllowEntry {
        file: "mcp.rs",
        snippet: "anyhow!(did_resolve_failure_message(",
        detail: "passes unsanitized wire variable",
        _reason: "`did_str` is the MCP caller's own `did` argument, not node data, and the error returns to that caller inside a JSON-RPC response, where serde_json escapes control characters",
    },
];

#[derive(Debug, Clone)]
struct Finding {
    file: String,
    line: usize,
    macro_name: String,
    detail: String,
    snippet: String,
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{} {}!: {} [{}]",
            self.file, self.line, self.macro_name, self.detail, self.snippet
        )
    }
}

/// Blank every `#[cfg(test)]` item (module, fn, impl, use, statement) with
/// spaces, keeping newlines so line numbers stay exact. Only the item the
/// attribute is attached to goes: the first `#[cfg(test)]` in a file is often a
/// test-only helper in the middle of production code (`clone.rs`, `ipfs_cmd.rs`,
/// `ucan_cmd.rs`), so cutting the file there would hide everything after it.
/// Runs on comment-stripped text, so a `#[cfg(test)]` in a comment or a string
/// never matches.
fn blank_cfg_test_items(src: &str) -> String {
    const ATTR: &str = "#[cfg(test)]";
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut out = src.as_bytes().to_vec();
    let mut i = 0usize;
    while i < n {
        if let Some(after) = skip_literal_at(src, i) {
            i = after;
            continue;
        }
        if !bytes[i..].starts_with(ATTR.as_bytes()) {
            i += 1;
            continue;
        }
        let start = i;
        let mut k = skip_ws(src, i + ATTR.len());
        // Further attributes on the same item (`#[allow(..)]`, `#[tokio::test]`).
        while k < n && bytes[k] == b'#' {
            let open = skip_ws(src, k + 1);
            if open < n && bytes[open] == b'[' {
                match find_matching_delim(src, open, b'[', b']') {
                    Some(close) => k = skip_ws(src, close + 1),
                    None => break,
                }
            } else {
                break;
            }
        }
        // The item ends at a top-level `;`, or at the `}` matching its first `{`.
        let mut depth = 0usize;
        let mut end = n;
        let mut m = k;
        while m < n {
            if let Some(after) = skip_literal_at(src, m) {
                m = after;
                continue;
            }
            match bytes[m] {
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth = depth.saturating_sub(1),
                b';' if depth == 0 => {
                    end = m + 1;
                    break;
                }
                b'{' if depth == 0 => {
                    end = find_matching_delim(src, m, b'{', b'}').map_or(n, |c| c + 1);
                    break;
                }
                _ => {}
            }
            m += 1;
        }
        for b in &mut out[start..end] {
            if *b != b'\n' {
                *b = b' ';
            }
        }
        i = end;
    }
    String::from_utf8(out).expect("blanking ASCII spans keeps the text valid UTF-8")
}

/// Replace `//` and `/* ... */` comments with spaces (preserving `\n` so line
/// numbers stay exact), while leaving string literals intact.
fn strip_comments_preserve_lines(src: &str) -> String {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0;

    while i < n {
        // Raw string literal: r"...", r#"..."#, etc.
        if bytes[i] == b'r' && (i == 0 || !is_ident_char(bytes[i - 1])) {
            let mut j = i + 1;
            while j < n && bytes[j] == b'#' {
                j += 1;
            }
            if j < n && bytes[j] == b'"' {
                let hashes = j - (i + 1);
                out.push_str(&src[i..=j]);
                i = j + 1;
                while i < n {
                    if bytes[i] == b'"' {
                        let mut k = i + 1;
                        let mut matched = 0;
                        while matched < hashes && k < n && bytes[k] == b'#' {
                            k += 1;
                            matched += 1;
                        }
                        if matched == hashes {
                            out.push_str(&src[i..k]);
                            i = k;
                            break;
                        }
                    }
                    let ch = src[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
                continue;
            }
        }

        // Normal string literal
        if bytes[i] == b'"' {
            out.push('"');
            i += 1;
            while i < n {
                let ch = src[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                if ch == '\\' && i < n {
                    let next = src[i..].chars().next().unwrap();
                    out.push(next);
                    i += next.len_utf8();
                } else if ch == '"' {
                    break;
                }
            }
            continue;
        }

        // Char literal (avoid confusing `'"'` with a string start)
        if bytes[i] == b'\'' {
            if let Some(end) = skip_char_literal(src, i) {
                out.push_str(&src[i..end]);
                i = end;
                continue;
            }
        }

        // Line comment
        if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }

        // Block comment (supports nesting)
        if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            out.push_str("  ");
            i += 2;
            while i < n && depth > 0 {
                if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
                    depth += 1;
                    out.push_str("  ");
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    depth -= 1;
                    out.push_str("  ");
                    i += 2;
                } else if bytes[i] == b'\n' {
                    out.push('\n');
                    i += 1;
                } else {
                    let ch = src[i..].chars().next().unwrap();
                    out.push(' ');
                    i += ch.len_utf8();
                }
            }
            continue;
        }

        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn skip_char_literal(src: &str, start: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    if start + 2 >= n || bytes[start] != b'\'' {
        return None;
    }
    if bytes[start + 1] == b'\\' {
        // Escaped char literal like `'\''`, `'\n'`, `'\x1b'`, `'\u{202e}'`
        let mut i = start + 2;
        if i >= n {
            return None;
        }
        i += 1;
        while i < n && i < start + 14 {
            if bytes[i] == b'\'' {
                return Some(i + 1);
            }
            if bytes[i] == b'\n' {
                return None;
            }
            i += 1;
        }
        None
    } else {
        let ch = src[start + 1..].chars().next()?;
        let end = start + 1 + ch.len_utf8();
        if end < n && bytes[end] == b'\'' {
            Some(end + 1)
        } else {
            None
        }
    }
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Skip a string or char literal starting at `i`, returning the byte index
/// immediately after it.
fn skip_literal_at(src: &str, i: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    if i >= n {
        return None;
    }
    if bytes[i] == b'r' && (i == 0 || !is_ident_char(bytes[i - 1])) {
        let mut j = i + 1;
        while j < n && bytes[j] == b'#' {
            j += 1;
        }
        if j < n && bytes[j] == b'"' {
            let hashes = j - (i + 1);
            let mut k = j + 1;
            while k < n {
                if bytes[k] == b'"' {
                    let mut m = k + 1;
                    let mut matched = 0;
                    while matched < hashes && m < n && bytes[m] == b'#' {
                        m += 1;
                        matched += 1;
                    }
                    if matched == hashes {
                        return Some(m);
                    }
                }
                k += 1;
            }
            return Some(n);
        }
    }
    if bytes[i] == b'"' {
        let mut k = i + 1;
        while k < n {
            if bytes[k] == b'\\' {
                k += 2;
                continue;
            }
            if bytes[k] == b'"' {
                return Some(k + 1);
            }
            k += 1;
        }
        return Some(n);
    }
    if bytes[i] == b'\'' {
        return skip_char_literal(src, i);
    }
    None
}

/// Find the closing delimiter matching the opening delimiter at `open_idx`.
fn find_matching_delim(src: &str, open_idx: usize, open: u8, close: u8) -> Option<usize> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < n {
        if let Some(after) = skip_literal_at(src, i) {
            i = after;
            continue;
        }
        if bytes[i] == open {
            depth += 1;
        } else if bytes[i] == close {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// True if `expr` contains a call to any sanitizer helper.
fn contains_sanitizer(expr: &str) -> bool {
    SANITIZERS
        .iter()
        .any(|s| contains_ident_outside_strings(expr, s))
}

/// True if a sanitizer in `expr` makes its value clean. A `format!` is clean
/// only when every value it formats is: one sanitized argument does not cover
/// an unsanitized one next to it. Anything else that calls a sanitizer
/// (`.map(|b| sanitize_node_msg(b))`) is taken to be clean.
fn sanitizer_clears(expr: &str, tainted: &HashSet<String>, fns: &Fns) -> bool {
    if !contains_sanitizer(expr) {
        return false;
    }
    let Some(inner) = format_call_args(expr) else {
        return true;
    };
    let parts = split_top_level_commas(inner);
    let Some((fmt, args)) = parts.split_first() else {
        return true;
    };
    extract_format_vars(fmt)
        .iter()
        .all(|v| !tainted.contains(v))
        && args.iter().all(|arg| {
            let rest = strip_sanitized_calls(arg);
            contains_sanitizer(&rest)
                || (!is_wire_string_source(&rest, fns)
                    && !tainted.iter().any(|tv| references_var(&rest, tv)))
        })
}

/// True if `expr` looks like a direct extraction of a string from JSON or an
/// HTTP response body.
fn is_wire_string_source(expr: &str, fns: &Fns) -> bool {
    if fns.leak.iter().any(|f| contains_call(expr, f)) {
        return true;
    }
    // A response header value is node-supplied too (`headers.get("x-git-hash")`).
    if expr.contains("headers.get(") || expr.contains("headers().get(") {
        return true;
    }
    if expr.contains("read_body_capped") || expr.contains(".text().await") {
        return true;
    }
    if reads_wire_record_field(expr) {
        return true;
    }
    if expr.contains("].as_str()") || expr.contains(".as_str()") {
        // Distinguish JSON field extraction (`v["k"].as_str()`,
        // `v.get("k").and_then(|x| x.as_str())`, `filter_map(|v| v.as_str())`)
        // from HashMap lookup (`blocks.get(term.block.as_str())`).
        if expr.contains("].as_str()")
            || expr.contains("].as_array()")
            || expr.contains("filter_map")
            || (expr.contains(".get(\"") && expr.contains(".as_str()"))
        {
            return true;
        }
    }
    false
}

/// True if `expr` reads one of [`WIRE_RECORD_FIELDS`] through `.body`, on one
/// line or split across a method chain.
fn reads_wire_record_field(expr: &str) -> bool {
    let compact: String = expr.split_whitespace().collect();
    compact.match_indices(".body.").any(|(at, m)| {
        parse_ident(&compact, at + m.len())
            .is_some_and(|(field, _)| WIRE_RECORD_FIELDS.contains(&field))
    })
}

/// True if `expr` is a numeric or boolean projection (not a string derived
/// from a tainted variable).
fn is_non_string_projection(expr: &str) -> bool {
    let trimmed = expr.trim();
    if trimmed.contains(".as_str()") {
        return false;
    }
    // An `if`/`match` returns what its branches return; a `.len()` in the
    // condition says nothing about that.
    if trimmed.starts_with("if ") || trimmed.starts_with("match ") {
        return false;
    }
    for tok in [
        ".len()",
        ".is_empty()",
        ".as_i64()",
        ".as_u64()",
        ".as_f64()",
        ".as_bool()",
        " == ",
        " != ",
    ] {
        if trimmed.contains(tok) {
            return true;
        }
    }
    false
}

/// True if `rhs` is a `match <scrutinee> { ... }` whose arm result expressions
/// do not reference any variable in `tainted` (e.g. mapping status strings to
/// fixed icon literals `"○"`, `"✗"`, `"?"`).
fn is_clean_match_expr(rhs: &str, tainted: &HashSet<String>, fns: &Fns) -> bool {
    let trimmed = rhs.trim_start();
    if trimmed.starts_with("if ") {
        return is_clean_if_expr(trimmed, tainted, fns);
    }
    if !trimmed.starts_with("match ") && !trimmed.starts_with("match(") {
        return false;
    }
    let Some(brace_open) = find_first_char_outside_strings(trimmed, b'{') else {
        return false;
    };
    let Some(brace_close) = find_matching_delim(trimmed, brace_open, b'{', b'}') else {
        return false;
    };
    let body = &trimmed[brace_open + 1..brace_close];
    // Split arms by `=>` and check that no arm RHS references a tainted var
    // or a wire source.
    let mut parts = body.split("=>");
    let _first_pat = parts.next();
    for arm_rhs in parts {
        if is_wire_string_source(arm_rhs, fns) && !contains_sanitizer(arm_rhs) {
            return false;
        }
        let cleaned = strip_sanitized_calls(arm_rhs);
        for tv in tainted {
            if references_var(&cleaned, tv) {
                return false;
            }
        }
    }
    true
}

/// An `if <cond> { a } else { b }` whose branches reference no tainted variable
/// and hold no wire source. The condition may read tainted data: it picks a
/// branch and is never printed.
fn is_clean_if_expr(rhs: &str, tainted: &HashSet<String>, fns: &Fns) -> bool {
    let Some(open) = find_first_char_outside_strings(rhs, b'{') else {
        return false;
    };
    let branches = &rhs[open..];
    let cleaned = strip_sanitized_calls(branches);
    !is_wire_string_source(&cleaned, fns) && !tainted.iter().any(|tv| references_var(&cleaned, tv))
}

fn find_first_char_outside_strings(s: &str, target: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(after) = skip_literal_at(s, i) {
            i = after;
            continue;
        }
        if bytes[i] == target {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Remove `sanitizer_fn(...)` spans from `expr` so variables passed *through*
/// a sanitizer inside a macro argument are not flagged.
fn strip_sanitized_calls(expr: &str) -> String {
    let mut cur = expr.to_string();
    loop {
        let mut found: Option<(usize, usize)> = None;
        for san in SANITIZERS {
            let bytes = cur.as_bytes();
            let mut i = 0;
            while i + san.len() < bytes.len() {
                if let Some(after) = skip_literal_at(&cur, i) {
                    i = after;
                    continue;
                }
                if bytes[i..].starts_with(san.as_bytes())
                    && (i == 0 || !is_ident_char(bytes[i - 1]))
                    && !is_ident_char(bytes[i + san.len()])
                {
                    let mut j = i + san.len();
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'(' {
                        if let Some(close) = find_matching_delim(&cur, j, b'(', b')') {
                            found = Some((i, close + 1));
                            break;
                        }
                    }
                }
                i += 1;
            }
            if found.is_some() {
                break;
            }
        }
        match found {
            Some((start, end)) => {
                cur.replace_range(start..end, " ");
            }
            None => return cur,
        }
    }
}

/// True if `ident` appears as a standalone identifier outside string literals.
fn contains_ident_outside_strings(expr: &str, ident: &str) -> bool {
    let bytes = expr.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    while i + ident.len() <= n {
        if let Some(after) = skip_literal_at(expr, i) {
            i = after;
            continue;
        }
        if bytes[i..].starts_with(ident.as_bytes()) {
            let left_ok = i == 0 || !is_ident_char(bytes[i - 1]);
            let right_ok = i + ident.len() == n || !is_ident_char(bytes[i + ident.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// True if `expr` begins with a call to a local function that was found to
/// sanitize what it returns, so the call is clean whatever its arguments are.
fn is_clean_local_call(expr: &str, fns: &Fns) -> bool {
    let t = expr.trim_start().trim_start_matches('&').trim_start();
    fns.local.iter().filter(|f| fns.is_clean(f)).any(|f| {
        t.strip_prefix(f.as_str())
            .is_some_and(|rest| rest.trim_start().starts_with('('))
    })
}

/// True if `expr` calls the free function `name` (`name(..)`, not `.name(..)`).
fn contains_call(expr: &str, name: &str) -> bool {
    let bytes = expr.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    while i + name.len() <= n {
        if let Some(after) = skip_literal_at(expr, i) {
            i = after;
            continue;
        }
        if bytes[i..].starts_with(name.as_bytes()) {
            let left_ok = i == 0 || (!is_ident_char(bytes[i - 1]) && bytes[i - 1] != b'.');
            let after_idx = skip_ws(expr, i + name.len());
            if left_ok
                && !(i + name.len() < n && is_ident_char(bytes[i + name.len()]))
                && after_idx < n
                && bytes[after_idx] == b'('
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// True if `expr` references variable `var` (outside string literals, not as a
/// struct field `.var` or method `.var()`, and not as `var.len()` / `var.is_empty()`).
fn references_var(expr: &str, var: &str) -> bool {
    let bytes = expr.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    while i + var.len() <= n {
        if let Some(after) = skip_literal_at(expr, i) {
            i = after;
            continue;
        }
        if bytes[i..].starts_with(var.as_bytes()) {
            let left_ok = i == 0 || (!is_ident_char(bytes[i - 1]) && bytes[i - 1] != b'.');
            let after_idx = i + var.len();
            let right_ok = after_idx == n || !is_ident_char(bytes[after_idx]);
            if left_ok && right_ok {
                let tail = expr[after_idx..].trim_start();
                if tail.starts_with(".len()") || tail.starts_with(".is_empty()") {
                    i = after_idx;
                    continue;
                }
                // Ignore `var:` struct field / named pattern keys when not a format arg.
                if tail.starts_with("::") {
                    i = after_idx;
                    continue;
                }
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Extract `{ident}` / `{ident:...}` placeholders from a format string token.
fn extract_format_vars(fmt_token: &str) -> Vec<String> {
    let mut vars = Vec::new();
    let bytes = fmt_token.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    while i < n {
        if bytes[i] == b'{' {
            if i + 1 < n && bytes[i + 1] == b'{' {
                i += 2;
                continue;
            }
            let start = i + 1;
            if start < n && is_ident_start(bytes[start]) {
                let mut end = start + 1;
                while end < n && is_ident_char(bytes[end]) {
                    end += 1;
                }
                if end < n && (bytes[end] == b'}' || bytes[end] == b':') {
                    vars.push(fmt_token[start..end].to_string());
                }
            }
        }
        i += 1;
    }
    vars
}

/// Split macro argument list at top-level commas.
fn split_top_level_commas(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = inner.as_bytes();
    let n = bytes.len();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < n {
        if let Some(after) = skip_literal_at(inner, i) {
            i = after;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                parts.push(inner[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn line_number_at(src: &str, byte_idx: usize) -> usize {
    src[..byte_idx].bytes().filter(|&b| b == b'\n').count() + 1
}

/// Parse an identifier starting at `src[start..]`, returning `(ident, next_idx)`.
fn parse_ident(src: &str, start: usize) -> Option<(&str, usize)> {
    let bytes = src.as_bytes();
    if start >= bytes.len() || !is_ident_start(bytes[start]) {
        return None;
    }
    let mut end = start + 1;
    while end < bytes.len() && is_ident_char(bytes[end]) {
        end += 1;
    }
    Some((&src[start..end], end))
}

fn skip_ws(src: &str, mut i: usize) -> usize {
    let bytes = src.as_bytes();
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// Find the terminating `;` of a `let` statement at top-level delimiter depth
/// (respecting nested blocks/parens/strings).
fn find_stmt_end(src: &str, start: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut depth = 0usize;
    let mut i = start;
    while i < n {
        if let Some(after) = skip_literal_at(src, i) {
            i = after;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
            }
            b';' if depth == 0 => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

/// End of the unbraced match arm expression starting at `start`: the `,` that
/// closes it, or the `}` of the match body when it is the last arm.
fn arm_end(src: &str, start: usize, to: usize) -> usize {
    let bytes = src.as_bytes();
    let mut depth = 0usize;
    let mut i = start;
    while i < to {
        if let Some(after) = skip_literal_at(src, i) {
            i = after;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' if depth == 0 => return i,
            b')' | b']' | b'}' => depth -= 1,
            b',' if depth == 0 => return i,
            _ => {}
        }
        i += 1;
    }
    to
}

#[derive(Debug, Clone)]
struct Scope {
    tainted: HashSet<String>,
    cleaned: HashSet<String>,
    /// True if this `{ ... }` is the body of a `match <wire_source> { ... }`.
    wire_match_body: bool,
}

impl Scope {
    fn new(wire_match_body: bool) -> Self {
        Self {
            tainted: HashSet::new(),
            cleaned: HashSet::new(),
            wire_match_body,
        }
    }
}

fn active_tainted(scopes: &[Scope]) -> HashSet<String> {
    let mut out = HashSet::new();
    for scope in scopes {
        for c in &scope.cleaned {
            out.remove(c);
        }
        for t in &scope.tainted {
            out.insert(t.clone());
        }
    }
    out
}

/// Scan one source file's production code. Free functions that return a
/// `String`-bearing type are classified first: one that puts unsanitized wire
/// data in its result (a `format!` argument or its tail expression) leaks, and a
/// call to it counts as a wire expression at the call site; one that does not is
/// trusted to sanitize, so its result is clean whatever it was handed.
fn scan_source(file_name: &str, raw_text: &str) -> Vec<Finding> {
    let src = blank_cfg_test_items(&strip_comments_preserve_lines(raw_text));
    let all_fns = fn_defs(&src);
    let candidates: Vec<FnDef> = all_fns
        .iter()
        .filter(|f| f.returns_string)
        .cloned()
        .collect();
    let mut fns = Fns {
        local: candidates.iter().map(|c| c.name.clone()).collect(),
        leak: HashSet::new(),
        passthrough: HashSet::new(),
        all_fns,
        wrappers: std::collections::HashMap::new(),
    };
    // A returning fn can build on another, so iterate to a fixed point. The
    // sets only grow, so this ends.
    loop {
        let before = (fns.leak.len(), fns.passthrough.len());
        for c in &candidates {
            if !fns.leak.contains(&c.name) {
                let mut leaks = !scan_range(
                    file_name,
                    &c.body,
                    0,
                    c.body.len(),
                    &["format"],
                    &fns,
                    vec![Scope::new(false)],
                )
                .is_empty();
                if let Some(tail) = tail_expression(&c.body) {
                    let tail = strip_sanitized_calls(tail);
                    let t = tail.trim_start();
                    if !t.starts_with("match ")
                        && !t.starts_with("if ")
                        && is_wire_string_source(&tail, &fns)
                    {
                        leaks = true;
                    }
                }
                if leaks {
                    fns.leak.insert(c.name.clone());
                    continue;
                }
            }
            if fns.leak.contains(&c.name) || fns.passthrough.contains(&c.name) {
                continue;
            }
            // Judged again with every parameter treated as wire data: a function
            // that hands its argument back unsanitized passes it through.
            let params: HashSet<String> =
                c.params.iter().filter(|p| !p.is_empty()).cloned().collect();
            let mut root = Scope::new(false);
            root.tainted.extend(params.iter().cloned());
            let passes = !scan_range(
                file_name,
                &c.body,
                0,
                c.body.len(),
                &["format"],
                &fns,
                vec![root],
            )
            .is_empty()
                || tail_expression(&c.body).is_some_and(|tail| {
                    // `s.to_owned()` hands the parameter straight back, and so
                    // does an `if` branch that returns it. `match` tails are
                    // left to the `format` scan above, as in the leak check:
                    // arm patterns rebind names (`Ok(current) =>` in cert.rs),
                    // which this text-level check cannot tell from the param.
                    let tail = strip_sanitized_calls(tail);
                    let t = tail.trim_start();
                    if t.starts_with("if ") {
                        return !is_clean_if_expr(t, &params, &fns);
                    }
                    !t.starts_with("match ")
                        && !is_non_string_projection(&tail)
                        && !is_clean_local_call(&tail, &fns)
                        && params.iter().any(|p| references_var(&tail, p))
                });
            if passes {
                fns.passthrough.insert(c.name.clone());
            }
        }
        if (fns.leak.len(), fns.passthrough.len()) == before {
            break;
        }
    }
    // One-hop wrapper detection: a local fn whose body prints one of its own
    // parameters through an output macro, unsanitized, is a print when called.
    // Each parameter is judged on its own so a helper that sanitizes one and
    // forwards another is only a wrapper for the forwarded one.
    let all_fns = fns.all_fns.clone();
    for f in &all_fns {
        if f.params.is_empty() || OUTPUT_MACROS.contains(&f.name.as_str()) {
            continue;
        }
        let mut forwarded = Vec::new();
        for param in f.params.iter().filter(|p| !p.is_empty()) {
            let mut root = Scope::new(false);
            root.tainted.insert(param.clone());
            let hits = scan_range(
                file_name,
                &f.body,
                0,
                f.body.len(),
                OUTPUT_MACROS,
                &fns,
                vec![root],
            );
            if detail_names(&hits, param) {
                forwarded.push(param.clone());
            }
        }
        if !forwarded.is_empty() {
            fns.wrappers.insert(f.name.clone(), forwarded);
        }
    }
    scan_impl(file_name, &src, OUTPUT_MACROS, &fns)
}

#[derive(Clone)]
struct FnDef {
    name: String,
    body: String,
    /// Parameter names: the caller can hand any of them a wire value.
    params: Vec<String>,
    /// The return type mentions `String`.
    returns_string: bool,
}

/// The text after the last top-level `;` of a `{ ... }` block body.
fn tail_expression(body: &str) -> Option<&str> {
    let inner = body.strip_prefix('{')?.strip_suffix('}')?;
    let bytes = inner.as_bytes();
    let mut depth = 0usize;
    let mut last = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(after) = skip_literal_at(inner, i) {
            i = after;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b';' if depth == 0 => last = i + 1,
            _ => {}
        }
        i += 1;
    }
    let tail = inner[last..].trim();
    (!tail.is_empty()).then_some(tail)
}

/// Names bound by the parameter list in a signature, one per position (`self`
/// excluded). A pattern the scanner cannot read (`(a, b): (&str, &str)`) keeps
/// its slot as an empty name so later positions still line up with call
/// arguments.
fn param_names(sig: &str) -> Vec<String> {
    let Some(open) = sig.find('(') else {
        return Vec::new();
    };
    let Some(close) = find_matching_delim(sig, open, b'(', b')') else {
        return Vec::new();
    };
    split_top_level_commas(&sig[open + 1..close])
        .into_iter()
        .filter(|part| {
            let name = part.split(':').next().unwrap_or("").trim();
            !matches!(name, "self" | "mut self" | "&self" | "&mut self" | "")
        })
        .map(|part| {
            let name = part.split(':').next().unwrap_or("").trim();
            let name = name.strip_prefix("mut ").unwrap_or(name).trim();
            if name.bytes().all(is_ident_char) {
                name.to_string()
            } else {
                String::new()
            }
        })
        .collect()
}

/// Each `fn` with a body.
fn fn_defs(src: &str) -> Vec<FnDef> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < n {
        if let Some(after) = skip_literal_at(src, i) {
            i = after;
            continue;
        }
        if is_ident_start(bytes[i]) && (i == 0 || !is_ident_char(bytes[i - 1])) {
            let (ident, after) = parse_ident(src, i).unwrap();
            if ident == "fn" {
                let p = skip_ws(src, after);
                if let Some((name, name_end)) = parse_ident(src, p) {
                    // Signature runs to the body `{` or a `;` (trait method, no body).
                    let mut depth = 0usize;
                    let mut m = name_end;
                    let mut body_open = None;
                    while m < n {
                        if let Some(a) = skip_literal_at(src, m) {
                            m = a;
                            continue;
                        }
                        match bytes[m] {
                            b'(' | b'[' => depth += 1,
                            b')' | b']' => depth = depth.saturating_sub(1),
                            b'{' if depth == 0 => {
                                body_open = Some(m);
                                break;
                            }
                            b';' if depth == 0 => break,
                            _ => {}
                        }
                        m += 1;
                    }
                    if let Some(open) = body_open {
                        let sig = &src[name_end..open];
                        if let Some(close) = find_matching_delim(src, open, b'{', b'}') {
                            let returns_string = sig
                                .find("->")
                                .is_some_and(|arrow| sig[arrow..].contains("String"));
                            out.push(FnDef {
                                returns_string,
                                name: name.to_string(),
                                body: src[open..=close].to_string(),
                                params: param_names(sig),
                            });
                        }
                    }
                    i = name_end;
                    continue;
                }
            }
            i = after;
            continue;
        }
        i += 1;
    }
    out
}

fn scan_impl(file_name: &str, src: &str, macros: &[&str], fns: &Fns) -> Vec<Finding> {
    scan_range(
        file_name,
        src,
        0,
        src.len(),
        macros,
        fns,
        vec![Scope::new(false)],
    )
}

/// Scan `src[from..to]` with the taint state `scopes` already in force.
fn scan_range(
    file_name: &str,
    src: &str,
    from: usize,
    to: usize,
    macros: &[&str],
    fns: &Fns,
    mut scopes: Vec<Scope>,
) -> Vec<Finding> {
    let src = src.to_string();
    let bytes = src.as_bytes();
    let n = bytes.len();

    let mut findings = Vec::new();
    let mut pending_taint: Vec<String> = Vec::new();
    let mut pending_wire_match = false;
    let mut i = from;

    while i < to {
        if let Some(after) = skip_literal_at(&src, i) {
            i = after;
            continue;
        }

        let b = bytes[i];
        if b == b'{' {
            let mut next = Scope::new(pending_wire_match);
            for v in pending_taint.drain(..) {
                next.tainted.insert(v);
            }
            pending_wire_match = false;
            scopes.push(next);
            i += 1;
            continue;
        }
        if b == b'}' {
            if scopes.len() > 1 {
                scopes.pop();
            }
            pending_taint.clear();
            pending_wire_match = false;
            i += 1;
            continue;
        }

        if is_ident_start(b) && (i == 0 || !is_ident_char(bytes[i - 1])) {
            let (ident, after_ident) = parse_ident(&src, i).unwrap();

            // 0. A parameter of a wire error type is tainted in the body.
            if ident == "fn" {
                // Skip the function name and any generic parameters first: a
                // bound like `Fn(u8)` holds a `(` that is not the parameter
                // list, and a `>` after `-` closes a return type, not a bound.
                let mut search = skip_ws(&src, after_ident);
                if let Some((_, name_end)) = parse_ident(&src, search) {
                    search = skip_ws(&src, name_end);
                    if bytes.get(search) == Some(&b'<') {
                        let mut depth = 0usize;
                        while search < n {
                            match bytes[search] {
                                b'<' => depth += 1,
                                b'>' if search == 0 || bytes[search - 1] != b'-' => {
                                    depth = depth.saturating_sub(1);
                                    if depth == 0 {
                                        search += 1;
                                        break;
                                    }
                                }
                                _ => {}
                            }
                            search += 1;
                        }
                    }
                }
                if let Some(open) = find_first_char_outside_strings(&src[search..], b'(') {
                    let open = search + open;
                    if let Some(close) = find_matching_delim(&src, open, b'(', b')') {
                        for part in split_top_level_commas(&src[open + 1..close]) {
                            if let Some((name, ty)) = part.split_once(':') {
                                if WIRE_ERROR_TYPES.iter().any(|t| ty.contains(t)) {
                                    // `mut err` and `&err` bind `err`.
                                    let binding = name
                                        .trim()
                                        .trim_start_matches('&')
                                        .split_whitespace()
                                        .rfind(|w| !matches!(*w, "mut" | "ref"))
                                        .unwrap_or("");
                                    pending_taint.push(binding.to_string());
                                }
                            }
                        }
                        // A parameter list without a body (fn pointer type,
                        // trait method) must not taint the next function.
                        let mut m = close + 1;
                        let mut has_body = false;
                        while m < n {
                            if let Some(after) = skip_literal_at(&src, m) {
                                m = after;
                                continue;
                            }
                            match bytes[m] {
                                b'{' => {
                                    has_body = true;
                                    break;
                                }
                                b';' => break,
                                _ => {}
                            }
                            m += 1;
                        }
                        if !has_body {
                            pending_taint.clear();
                        }
                        i = close + 1;
                        continue;
                    }
                }
            }

            // 1. Check for `let [mut] <var> [: <ty>] = <rhs>;`
            if ident == "let" {
                let mut pos = skip_ws(&src, after_ident);
                if let Some(("mut", next_pos)) = parse_ident(&src, pos) {
                    pos = skip_ws(&src, next_pos);
                }
                if let Some((var, var_end)) = parse_ident(&src, pos) {
                    let mut eq_pos = skip_ws(&src, var_end);
                    // Skip optional `: Type` annotation up to `=`
                    if eq_pos < n && bytes[eq_pos] == b':' {
                        let mut depth = 0usize;
                        while eq_pos < n {
                            if let Some(after) = skip_literal_at(&src, eq_pos) {
                                eq_pos = after;
                                continue;
                            }
                            match bytes[eq_pos] {
                                b'<' | b'(' | b'[' => depth += 1,
                                b'>' | b')' | b']' => depth = depth.saturating_sub(1),
                                b'=' if depth == 0 => break,
                                b';' | b'{' if depth == 0 => break,
                                _ => {}
                            }
                            eq_pos += 1;
                        }
                    }
                    if eq_pos < n
                        && bytes[eq_pos] == b'='
                        && (eq_pos + 1 >= n || bytes[eq_pos + 1] != b'=')
                    {
                        if let Some(stmt_end) = find_stmt_end(&src, eq_pos + 1) {
                            let rhs = src[eq_pos + 1..stmt_end].trim();
                            let currently_tainted = active_tainted(&scopes);
                            let rhs_clean = sanitizer_clears(rhs, &currently_tainted, fns)
                                || is_clean_local_call(rhs, fns)
                                || is_clean_match_expr(rhs, &currently_tainted, fns);
                            let rhs_tainted = !rhs_clean
                                && (is_wire_string_source(rhs, fns)
                                    || captures_tainted(rhs, &currently_tainted)
                                    || (!is_non_string_projection(rhs)
                                        && currently_tainted
                                            .iter()
                                            .any(|tv| references_var(rhs, tv))));

                            // The right-hand side can hold blocks of its own
                            // (`let x = match y { .. => bail!(..) }`), so scan it
                            // under the taint in force before `var` is bound.
                            findings.extend(scan_range(
                                file_name,
                                &src,
                                eq_pos + 1,
                                stmt_end,
                                macros,
                                fns,
                                scopes.clone(),
                            ));
                            let cur = scopes.last_mut().unwrap();
                            if var != "_" && !var.starts_with('_') {
                                if rhs_tainted {
                                    cur.cleaned.remove(var);
                                    cur.tainted.insert(var.to_string());
                                } else {
                                    cur.tainted.remove(var);
                                    cur.cleaned.insert(var.to_string());
                                }
                            }
                            i = stmt_end + 1;
                            continue;
                        }
                    }
                }
            }

            // 2. Check for `if let Some(<var>) = <expr> {` or `while let Some(<var>) = <expr> {`
            if ident == "if" || ident == "while" {
                let p1 = skip_ws(&src, after_ident);
                if let Some(("let", p2)) = parse_ident(&src, p1) {
                    let p3 = skip_ws(&src, p2);
                    if let Some(("Some", p4)) = parse_ident(&src, p3) {
                        let p5 = skip_ws(&src, p4);
                        if p5 < n && bytes[p5] == b'(' {
                            if let Some(close_p) = find_matching_delim(&src, p5, b'(', b')') {
                                let pat = src[p5 + 1..close_p].trim();
                                let var = pat
                                    .strip_prefix("ref mut ")
                                    .or_else(|| pat.strip_prefix("ref "))
                                    .or_else(|| pat.strip_prefix("mut "))
                                    .unwrap_or(pat)
                                    .trim();
                                let eq = skip_ws(&src, close_p + 1);
                                if !var.is_empty()
                                    && var.bytes().all(is_ident_char)
                                    && eq < n
                                    && bytes[eq] == b'='
                                {
                                    if let Some(brace) =
                                        find_first_char_outside_strings(&src[eq + 1..], b'{')
                                    {
                                        let rhs = src[eq + 1..eq + 1 + brace].trim();
                                        let currently_tainted = active_tainted(&scopes);
                                        if !sanitizer_clears(rhs, &currently_tainted, fns)
                                            && (is_wire_string_source(rhs, fns)
                                                || (!is_non_string_projection(rhs)
                                                    && currently_tainted
                                                        .iter()
                                                        .any(|tv| references_var(rhs, tv))))
                                        {
                                            pending_taint.push(var.to_string());
                                        }
                                        i = eq + 1 + brace;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 2b. `for <pattern> in <iter> {`: every binding in the pattern is
            //     tainted when the iterator is a wire source, a call to a
            //     wire-building function, or built from a tainted variable.
            if ident == "for" {
                let p1 = skip_ws(&src, after_ident);
                if let Some(in_rel) = src[p1..].find(" in ") {
                    let pat = &src[p1..p1 + in_rel];
                    if !pat.contains('{') && !pat.contains(';') {
                        if let Some(brace) =
                            find_first_char_outside_strings(&src[p1 + in_rel + 4..], b'{')
                        {
                            let iter = src[p1 + in_rel + 4..p1 + in_rel + 4 + brace].trim();
                            let currently_tainted = active_tainted(&scopes);
                            if !sanitizer_clears(iter, &currently_tainted, fns)
                                && !is_clean_local_call(iter, fns)
                                && (is_wire_string_source(iter, fns)
                                    || iter.contains(".as_array()")
                                    || iter.contains(".as_object()")
                                    || (!is_non_string_projection(iter)
                                        && currently_tainted
                                            .iter()
                                            .any(|tv| references_var(iter, tv))))
                            {
                                let mut k = 0usize;
                                let pb = pat.as_bytes();
                                while k < pb.len() {
                                    if is_ident_start(pb[k])
                                        && (k == 0 || !is_ident_char(pb[k - 1]))
                                    {
                                        let (id, end) = parse_ident(pat, k).unwrap();
                                        if !matches!(
                                            id,
                                            "mut" | "ref" | "_" | "Some" | "Ok" | "Err"
                                        ) && !id.starts_with('_')
                                        {
                                            pending_taint.push(id.to_string());
                                        }
                                        k = end;
                                    } else {
                                        k += 1;
                                    }
                                }
                            }
                            i = p1 + in_rel + 4 + brace;
                            continue;
                        }
                    }
                }
            }

            // 3. Check for `match <wire_source> {`
            if ident == "match" {
                if let Some(brace) = find_first_char_outside_strings(&src[after_ident..], b'{') {
                    let scrutinee = src[after_ident..after_ident + brace].trim();
                    let currently_tainted = active_tainted(&scopes);
                    if !sanitizer_clears(scrutinee, &currently_tainted, fns)
                        && (is_wire_string_source(scrutinee, fns)
                            || currently_tainted
                                .iter()
                                .any(|tv| references_var(scrutinee, tv)))
                    {
                        pending_wire_match = true;
                    }
                    i = after_ident + brace;
                    continue;
                }
            }

            // 4. Inside a `match <wire_source> { ... }`, a catch-all identifier
            //    arm `<var> =>` binds a tainted string.
            if scopes.last().is_some_and(|s| s.wire_match_body)
                && ident != "_"
                && !matches!(ident, "Some" | "None" | "Ok" | "Err" | "true" | "false")
            {
                let p1 = skip_ws(&src, after_ident);
                if p1 + 1 < n && bytes[p1] == b'=' && bytes[p1 + 1] == b'>' {
                    let body = skip_ws(&src, p1 + 2);
                    if body < n && bytes[body] == b'{' {
                        pending_taint.push(ident.to_string());
                        i = p1 + 2;
                        continue;
                    }
                    // An arm without braces (`other => println!("{other}"),`):
                    // the binding is tainted for that expression only.
                    let end = arm_end(&src, body, to);
                    let mut arm = scopes.clone();
                    let mut bound = Scope::new(false);
                    bound.tainted.insert(ident.to_string());
                    arm.push(bound);
                    findings.extend(scan_range(file_name, &src, body, end, macros, fns, arm));
                    i = end;
                    continue;
                }
            }

            // 5. Check for terminal output macro: `println!(...)`, `bail!(...)`, etc.
            if macros.contains(&ident) {
                let bang = skip_ws(&src, after_ident);
                if bang < n && bytes[bang] == b'!' {
                    let open = skip_ws(&src, bang + 1);
                    let close_delim = match bytes.get(open) {
                        Some(b'(') => Some(b')'),
                        Some(b'[') => Some(b']'),
                        Some(b'{') => Some(b'}'),
                        _ => None,
                    };
                    if let Some(close_delim) = close_delim {
                        if let Some(close) =
                            find_matching_delim(&src, open, bytes[open], close_delim)
                        {
                            let lineno = line_number_at(&src, i);
                            let inner = &src[open + 1..close];
                            let snippet = src[i..=close]
                                .split_whitespace()
                                .collect::<Vec<_>>()
                                .join(" ");
                            let tainted = active_tainted(&scopes);
                            let at = Finding {
                                file: file_name.to_string(),
                                line: lineno,
                                macro_name: ident.to_string(),
                                detail: String::new(),
                                snippet,
                            };
                            check_macro_call(&at, inner, &tainted, fns, &mut findings);
                            // `ensure!` and `anyhow!` are new to the macro list:
                            // keep scanning inside them so output nested in an
                            // executable argument (`ensure!({ eprintln!(..); .. }, ..)`)
                            // is still caught, as it was before.
                            if matches!(ident, "ensure" | "anyhow") {
                                findings.extend(scan_range(
                                    file_name,
                                    &src,
                                    open + 1,
                                    close,
                                    macros,
                                    fns,
                                    scopes.clone(),
                                ));
                            }
                            i = close + 1;
                            continue;
                        }
                    }
                }
            }

            // 6. A call to a local wrapper helper that forwards a parameter into
            //    an output macro is itself a print of that argument.
            if let Some(forwarded) = fns.wrappers.get(ident) {
                let open = skip_ws(&src, after_ident);
                let is_call = open < n
                    && bytes[open] == b'('
                    && !preceded_by_fn_keyword(&src, i)
                    && !(i > 0 && bytes[i - 1] == b'.');
                if is_call {
                    if let Some(close) = find_matching_delim(&src, open, b'(', b')') {
                        let args = split_top_level_commas(&src[open + 1..close]);
                        let lineno = line_number_at(&src, i);
                        let snippet = src[i..=close]
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ");
                        let tainted = active_tainted(&scopes);
                        let at = Finding {
                            file: file_name.to_string(),
                            line: lineno,
                            macro_name: ident.to_string(),
                            detail: String::new(),
                            snippet,
                        };
                        for name in forwarded {
                            let Some(pos) = wrapper_param_index(fns, ident, name) else {
                                continue;
                            };
                            if let Some(arg) = args.get(pos) {
                                check_printed_expr(&at, arg, &tainted, fns, &mut findings);
                            }
                        }
                        i = close + 1;
                        continue;
                    }
                }
            }

            i = after_ident;
            continue;
        }

        i += 1;
    }

    findings
}

/// Check one expression that reaches the terminal (a wrapper helper's argument)
/// with the same rules `check_macro_call` applies to a macro argument. A
/// `format!(..)` argument is checked as a macro call of its own, so both its
/// `{var}` placeholders and its positional arguments are covered.
fn check_printed_expr(
    at: &Finding,
    expr: &str,
    tainted: &HashSet<String>,
    fns: &Fns,
    findings: &mut Vec<Finding>,
) {
    if let Some(inner) = format_call_args(expr) {
        check_format_args(at, &split_top_level_commas(inner), tainted, fns, findings);
        return;
    }
    // Treat `expr` as the lone positional argument of a print.
    check_format_args(at, &["\"\"", expr], tainted, fns, findings);
}

/// True if `expr` is a `format!(..)` whose format string captures a tainted
/// variable (`format!("{wire}")`); [`references_var`] skips string literals.
fn captures_tainted(expr: &str, tainted: &HashSet<String>) -> bool {
    format_call_args(expr).is_some_and(|inner| {
        split_top_level_commas(inner)
            .first()
            .is_some_and(|fmt| extract_format_vars(fmt).iter().any(|v| tainted.contains(v)))
    })
}

/// The argument list of `expr` when it is a `format!(..)` call (`&` allowed).
fn format_call_args(expr: &str) -> Option<&str> {
    let t = expr.trim().trim_start_matches('&').trim_start();
    let rest = t.strip_prefix("format!")?.trim_start();
    if !rest.starts_with('(') {
        return None;
    }
    let close = find_matching_delim(rest, 0, b'(', b')')?;
    Some(&rest[1..close])
}

/// True if the identifier at `i` is the name in a `fn <name>` definition.
fn preceded_by_fn_keyword(src: &str, i: usize) -> bool {
    let before = src[..i].trim_end();
    before
        .strip_suffix("fn")
        .is_some_and(|rest| rest.is_empty() || !is_ident_char(rest.as_bytes()[rest.len() - 1]))
}

/// Position of parameter `name` in the wrapper `wrapper`.
fn wrapper_param_index(fns: &Fns, wrapper: &str, name: &str) -> Option<usize> {
    fns.all_fns
        .iter()
        .find(|f| f.name == wrapper)
        .and_then(|f| f.params.iter().position(|p| p == name))
}

fn check_macro_call(
    at: &Finding,
    inner: &str,
    tainted: &HashSet<String>,
    fns: &Fns,
    findings: &mut Vec<Finding>,
) {
    let mut parts = split_top_level_commas(inner);
    // `writeln!` starts with the writer and `ensure!` with its condition;
    // neither is printed.
    if matches!(at.macro_name.as_str(), "writeln" | "ensure") && !parts.is_empty() {
        parts.remove(0);
    }
    // `bail!(msg)`, `anyhow!(msg)` and `ensure!(cond, msg)` print an expression.
    if let [expr] = parts[..] {
        if matches!(at.macro_name.as_str(), "bail" | "anyhow" | "ensure")
            && !is_string_literal(expr)
        {
            check_printed_expr(at, expr, tainted, fns, findings);
            return;
        }
    }
    check_format_args(at, &parts, tainted, fns, findings);
}

/// True if `expr` is a string literal, raw strings included.
fn is_string_literal(expr: &str) -> bool {
    let t = expr.trim();
    t.starts_with('"')
        || t.strip_prefix('r')
            .is_some_and(|rest| rest.trim_start_matches('#').starts_with('"'))
}

/// Check a format string and its arguments (`parts[0]` is the format string).
fn check_format_args(
    at: &Finding,
    parts: &[&str],
    tainted: &HashSet<String>,
    fns: &Fns,
    findings: &mut Vec<Finding>,
) {
    if parts.is_empty() {
        return;
    }

    let fmt = parts[0];
    let args = &parts[1..];

    // Check 1: interpolated `{var}` inside the format string
    for var in extract_format_vars(fmt) {
        if tainted.contains(&var) {
            findings.push(Finding {
                detail: format!("interpolates unsanitized wire variable `{var}`"),
                ..at.clone()
            });
        }
    }

    // Check 2: positional arguments (outside sanitizer calls)
    for arg in args {
        // `println!("{}", format!("{wire}"))`: the inner format string's
        // captures reach the terminal too.
        if let Some(inner) = format_call_args(arg) {
            check_format_args(at, &split_top_level_commas(inner), tainted, fns, findings);
            continue;
        }
        let cleaned = strip_sanitized_calls(arg);
        if cleaned.contains("serde_json::to_string_pretty(")
            || cleaned.contains("serde_json::to_string(")
        {
            findings.push(Finding {
                detail: "prints raw serde_json output instead of crate::http::terminal_json"
                    .to_string(),
                ..at.clone()
            });
            continue;
        }
        if is_wire_string_source(&cleaned, fns) {
            findings.push(Finding {
                detail: format!("prints unsanitized wire expression `{}`", arg.trim()),
                ..at.clone()
            });
            continue;
        }
        if !is_non_string_projection(&cleaned) {
            let mut matched: Vec<&String> = tainted
                .iter()
                .filter(|tv| references_var(&cleaned, tv))
                .collect();
            matched.sort();
            for tv in matched {
                findings.push(Finding {
                    detail: format!("passes unsanitized wire variable `{tv}`"),
                    ..at.clone()
                });
            }
        }
    }
}

/// Every production `.rs` file under `crates/twigpine-cli/src`, nested modules
/// included. Files that only exist for `#[cfg(test)]` (`tests.rs`, `tests/`)
/// are left out; `#[cfg(test)]` items inside the other files are blanked by
/// [`blank_cfg_test_items`].
fn collect_production_sources(root: &Path, dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if name != "tests" {
                collect_production_sources(root, &path, out);
            }
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") && name != "tests.rs" {
            out.push(path);
        }
    }
    let _ = root;
}

/// Names of the out-of-line modules (`mod name;`) a file declares under
/// `#[cfg(test)]`. Their files are test-only, and the walk can skip them only
/// by name.
fn cfg_test_file_modules(raw_text: &str) -> Vec<String> {
    const ATTR: &str = "#[cfg(test)]";
    let src = strip_comments_preserve_lines(raw_text);
    let mut out = Vec::new();
    for (at, _) in src.match_indices(ATTR) {
        // Further attributes on the same item (`#[allow(dead_code)]`).
        let mut k = skip_ws(&src, at + ATTR.len());
        while src.as_bytes().get(k) == Some(&b'#') {
            let open = skip_ws(&src, k + 1);
            match (src.as_bytes().get(open) == Some(&b'['))
                .then(|| find_matching_delim(&src, open, b'[', b']'))
                .flatten()
            {
                Some(close) => k = skip_ws(&src, close + 1),
                None => break,
            }
        }
        let rest = &src[k..];
        let rest = rest
            .strip_prefix("pub(crate)")
            .or_else(|| rest.strip_prefix("pub"))
            .unwrap_or(rest)
            .trim_start();
        let Some(rest) = rest.strip_prefix("mod ") else {
            continue;
        };
        let rest = rest.trim_start();
        let name_len = rest.bytes().take_while(|&b| is_ident_char(b)).count();
        if name_len > 0 && rest[name_len..].trim_start().starts_with(';') {
            out.push(rest[..name_len].to_string());
        }
    }
    out
}

#[test]
fn cli_output_sites_sanitize_wire_strings() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut entries = Vec::new();
    collect_production_sources(&src, &src, &mut entries);
    entries.sort();

    assert!(
        !entries.is_empty(),
        "scanned zero source files in {}; gate would pass vacuously",
        src.display()
    );

    let mut allowlist_hits = vec![false; ALLOWLIST.len()];
    let mut violations = Vec::new();

    for path in entries {
        let file_name = path
            .strip_prefix(&src)
            .expect("under src")
            .to_str()
            .expect("utf-8 path")
            .replace('\\', "/");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        for module in cfg_test_file_modules(&text) {
            assert_eq!(
                module, "tests",
                "{file_name} declares `#[cfg(test)] mod {module};`, but the file walk only \
                 skips `tests.rs` and `tests/`; name it `tests` or skip it in \
                 collect_production_sources"
            );
        }
        for finding in scan_source(&file_name, &text) {
            let allowed_idx = ALLOWLIST.iter().position(|entry| {
                entry.file == finding.file
                    && finding.snippet.contains(entry.snippet)
                    && finding.detail.contains(entry.detail)
            });
            if let Some(idx) = allowed_idx {
                allowlist_hits[idx] = true;
            } else {
                violations.push(finding.to_string());
            }
        }
    }

    assert!(
        violations.is_empty(),
        "unsanitized wire string(s) reach terminal output — wrap with sanitize_node_msg, \
         strip_terminal_controls(_multiline), or terminal_json (or add a reasoned ALLOWLIST \
         entry if the value is strictly local):\n  {}",
        violations.join("\n  ")
    );

    let stale: Vec<&str> = ALLOWLIST
        .iter()
        .zip(allowlist_hits.iter())
        .filter(|(_, &hit)| !hit)
        .map(|(entry, _)| entry.snippet)
        .collect();
    assert!(
        stale.is_empty(),
        "stale ALLOWLIST entry(ies) no longer match any site; delete them: {stale:?}"
    );
}

/// Prove the gate is load-bearing across real fixes from #189 and #605:
/// reverting a sanitizer call in `status.rs`, `issue.rs`, `mirror.rs`,
/// `task.rs`, `changelog.rs`, or `repo.rs` must immediately fail the scan.
#[test]
fn reverting_sanitization_fixes_trips_the_gate() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");

    // 1. status.rs: node version (`sanitize_node_msg` on JSON `.as_str()` -> `println!`)
    {
        let text = std::fs::read_to_string(src.join("status.rs")).expect("read status.rs");
        let needle = r#"let version = sanitize_node_msg(info["version"].as_str().unwrap_or("?"));"#;
        assert!(text.contains(needle), "status.rs anchor drifted");
        let mutant = text.replacen(
            needle,
            r#"let version = info["version"].as_str().unwrap_or("?");"#,
            1,
        );
        let hits = scan_source("status.rs[mutant]", &mutant);
        assert!(
            hits.iter().any(|f| f.detail.contains("`version`")),
            "reverting status.rs version sanitizer was not caught: {hits:?}"
        );
    }

    // 2. issue.rs: third-party title (`one_line`) and body (`multi_line`)
    {
        let text = std::fs::read_to_string(src.join("issue.rs")).expect("read issue.rs");
        let title_needle =
            r#"let title = one_line(issue["title"].as_str().unwrap_or("(no title)"));"#;
        let body_needle = r#"let body = multi_line(issue["body"].as_str().unwrap_or(""));"#;
        assert!(
            text.contains(title_needle) && text.contains(body_needle),
            "issue.rs anchor drifted"
        );
        let mutant = text
            .replacen(
                title_needle,
                r#"let title = issue["title"].as_str().unwrap_or("(no title)");"#,
                1,
            )
            .replacen(
                body_needle,
                r#"let body = issue["body"].as_str().unwrap_or("");"#,
                1,
            );
        let hits = scan_source("issue.rs[mutant]", &mutant);
        assert!(
            hits.iter().any(|f| f.detail.contains("`title`"))
                && hits.iter().any(|f| f.detail.contains("`body`")),
            "reverting issue.rs title/body sanitizers was not caught: {hits:?}"
        );
    }

    // 3. mirror.rs: error message flowing into `bail!`
    {
        let text = std::fs::read_to_string(src.join("mirror.rs")).expect("read mirror.rs");
        let needle = r#"let msg = sanitize_node_msg(payload["message"].as_str().unwrap_or("unknown error"));"#;
        assert!(text.contains(needle), "mirror.rs anchor drifted");
        let mutant = text.replacen(
            needle,
            r#"let msg = payload["message"].as_str().unwrap_or("unknown error");"#,
            1,
        );
        let hits = scan_source("mirror.rs[mutant]", &mutant);
        assert!(
            hits.iter()
                .any(|f| f.macro_name == "bail" && f.detail.contains("`msg`")),
            "reverting mirror.rs bail! sanitizer was not caught: {hits:?}"
        );
    }

    // 4. task.rs: raw `serde_json::to_string_pretty` instead of `terminal_json`
    {
        let text = std::fs::read_to_string(src.join("task.rs")).expect("read task.rs");
        let needle = "crate::http::terminal_json(v)";
        assert!(text.contains(needle), "task.rs anchor drifted");
        let mutant = text.replacen(needle, "serde_json::to_string_pretty(v)", 1);
        let hits = scan_source("task.rs[mutant]", &mutant);
        assert!(
            hits.iter().any(|f| f.detail.contains("terminal_json")),
            "reverting task.rs terminal_json was not caught: {hits:?}"
        );
    }

    // 5. changelog.rs: transitive taint through `truncate` + `match` catch-all arm
    {
        let text = std::fs::read_to_string(src.join("changelog.rs")).expect("read changelog.rs");
        let ts_needle =
            r#"let ts = sanitize_node_msg(event["timestamp"].as_str().unwrap_or("?"));"#;
        let other_needle = r#"println!("  {date}  {}", sanitize_node_msg(other));"#;
        assert!(
            text.contains(ts_needle) && text.contains(other_needle),
            "changelog.rs anchor drifted"
        );
        let mutant = text
            .replacen(
                ts_needle,
                r#"let ts = event["timestamp"].as_str().unwrap_or("?");"#,
                1,
            )
            .replacen(other_needle, r#"println!("  {date}  {other}");"#, 1);
        let hits = scan_source("changelog.rs[mutant]", &mutant);
        assert!(
            hits.iter().any(|f| f.detail.contains("`date`"))
                && hits.iter().any(|f| f.detail.contains("`other`")),
            "reverting changelog.rs timestamp/other sanitizers was not caught: {hits:?}"
        );
    }

    // 6. repo.rs: `if let Some(desc)` binding + direct `.as_str()` inside `println!`
    {
        let text = std::fs::read_to_string(src.join("repo.rs")).expect("read repo.rs");
        let desc_needle = r#"println!("  Desc:  {}", sanitize_node_msg(desc));"#;
        let id_needle = r#"sanitize_node_msg(r["id"].as_str().unwrap_or("?"))"#;
        assert!(
            text.contains(desc_needle) && text.contains(id_needle),
            "repo.rs anchor drifted"
        );
        let mutant = text
            .replacen(desc_needle, r#"println!("  Desc:  {desc}");"#, 1)
            .replacen(id_needle, r#"r["id"].as_str().unwrap_or("?")"#, 1);
        let hits = scan_source("repo.rs[mutant]", &mutant);
        assert!(
            hits.iter().any(|f| f.detail.contains("`desc`"))
                && hits.iter().any(|f| f.detail.contains("wire expression")),
            "reverting repo.rs desc/id sanitizers was not caught: {hits:?}"
        );
    }

    // 7. agent.rs: removing the shadowing `let caps = sanitize_node_msg(&caps);`
    {
        let text = std::fs::read_to_string(src.join("agent.rs")).expect("read agent.rs");
        let needle = "let caps = sanitize_node_msg(&caps);";
        assert!(text.contains(needle), "agent.rs anchor drifted");
        let mutant = text.replacen(needle, "", 1);
        let hits = scan_source("agent.rs[mutant]", &mutant);
        assert!(
            hits.iter().any(|f| f.detail.contains("`caps`")),
            "reverting agent.rs caps sanitizer was not caught: {hits:?}"
        );
    }
}

/// Reverting a sanitizer in the modules the old first-`#[cfg(test)]` cut hid
/// (`clone.rs`, `ipfs_cmd.rs`, `ucan_cmd.rs`) must fail the scan too, and the
/// text after that cut must be inside what the scan reads.
#[test]
fn reverting_sanitization_in_formerly_truncated_modules_trips_the_gate() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let read =
        |rel: &str| std::fs::read_to_string(src.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));

    // clone.rs: its first `#[cfg(test)]` is the warning sink near the top, so this
    // `bail!` sits ~280 lines past the old cut.
    {
        let text = read("clone.rs");
        let needle = "sanitize_node_msg(&body.text)";
        assert!(text.contains(needle), "clone.rs anchor drifted");
        let cut = text
            .find("#[cfg(test)]")
            .expect("clone.rs has a cfg(test) item");
        assert!(
            text.find(needle).unwrap() > cut,
            "clone.rs anchor must sit past its first #[cfg(test)]"
        );
        assert!(
            scan_source("clone.rs", &text).is_empty(),
            "clone.rs must scan clean as shipped"
        );
        let hits = scan_source("clone.rs[mutant]", &text.replacen(needle, "&body.text", 1));
        assert!(
            hits.iter()
                .any(|f| f.macro_name == "bail" && f.detail.contains("`body`")),
            "reverting the clone.rs withheld-404 sanitizer was not caught: {hits:?}"
        );
    }

    // ipfs_cmd.rs: the `node_tail` sanitizer feeds the `bail!`s in the scan ladder,
    // and `cmd_list` prints `render_pin` rows through a `for` binding.
    {
        let text = read("ipfs_cmd.rs");
        let tail_needle = "let msg = sanitize_node_msg(node_msg);";
        let list_needle = "twigpine_core::sanitize::strip_terminal_controls(&line)";
        assert!(
            text.contains(tail_needle) && text.contains(list_needle),
            "ipfs_cmd.rs anchor drifted"
        );
        let cut = text
            .find("#[cfg(test)]")
            .expect("ipfs_cmd.rs has a cfg(test) item");
        assert!(text.find(tail_needle).unwrap() > cut);
        assert!(
            scan_source("ipfs_cmd.rs", &text).is_empty(),
            "ipfs_cmd.rs must scan clean as shipped"
        );
        let tail = scan_source(
            "ipfs_cmd.rs[mutant]",
            &text.replacen(tail_needle, "let msg = node_msg.to_string();", 1),
        );
        assert!(
            tail.iter()
                .any(|f| f.macro_name == "bail" && f.detail.contains("`msg`")),
            "reverting the node_tail sanitizer was not caught: {tail:?}"
        );
        let list = scan_source(
            "ipfs_cmd.rs[mutant]",
            &text.replacen(list_needle, "line", 1),
        );
        assert!(
            list.iter().any(|f| f.detail.contains("`line`")),
            "an unsanitized render_pin row in cmd_list was not caught: {list:?}"
        );
        // `diag` sanitizes every stderr line it writes. Take that away and the
        // success-path header diagnostics in `write_object_to` reach stderr raw
        // through the wrapper, which the scan must report.
        let diag_needle = "let msg = twigpine_core::sanitize::strip_terminal_controls(msg);";
        assert!(
            text.contains(diag_needle),
            "ipfs_cmd.rs diag anchor drifted"
        );
        let diag = scan_source("ipfs_cmd.rs[mutant]", &text.replacen(diag_needle, "", 1));
        assert!(
            detail_names(&diag, "git_hash") && detail_names(&diag, "content_cid"),
            "reverting the diag sanitizer was not caught at the header diagnostics: {diag:?}"
        );
    }

    // ucan_cmd.rs: no production site there reads a wire string, so prove the region
    // past its `mod fault` cut is read by adding one in memory.
    {
        let text = read("ucan_cmd.rs");
        let needle = "println!(\"Version:  {}\", shown(&ucan.payload.ucan));";
        assert!(text.contains(needle), "ucan_cmd.rs anchor drifted");
        let cut = text
            .find("#[cfg(test)]")
            .expect("ucan_cmd.rs has a cfg(test) item");
        assert!(text.find(needle).unwrap() > cut);
        assert!(
            scan_source("ucan_cmd.rs", &text).iter().all(|f| ALLOWLIST
                .iter()
                .any(|e| e.file == f.file && f.snippet.contains(e.snippet))),
            "ucan_cmd.rs must scan clean as shipped"
        );
        let mutant = text.replacen(
            needle,
            "let v = node_json[\"version\"].as_str().unwrap_or(\"?\");\n    println!(\"Version:  {v}\");",
            1,
        );
        let hits = scan_source("ucan_cmd.rs[mutant]", &mutant);
        assert!(
            hits.iter().any(|f| f.detail.contains("`v`")),
            "a wire string printed past ucan_cmd.rs's first #[cfg(test)] was not caught: {hits:?}"
        );
    }
}

fn detail_names(hits: &[Finding], var: &str) -> bool {
    hits.iter().any(|f| f.detail.contains(&format!("`{var}`")))
}

/// The scanner's own rules, one in-memory source per pattern.
#[test]
fn scanner_taint_rules_cover_loops_callees_and_test_items() {
    // `for` binding over a wire array.
    let src = r#"
fn run(resp: &Value) {
    for pin in resp["pins"].as_array().unwrap() {
        println!("{}", pin["id"].as_str().unwrap());
    }
    for name in resp["names"].as_array().unwrap() {
        let shown_name = name.as_str().unwrap_or("?");
        println!("{shown_name}");
    }
}
"#;
    let hits = scan_source("loop.rs", src);
    assert!(
        hits.iter().any(|f| f.detail.contains("wire expression")),
        "{hits:?}"
    );
    assert!(detail_names(&hits, "shown_name"), "{hits:?}");

    // A callee that returns wire-built lines taints the loop binding that prints them.
    let leaky = r#"
fn render(pin: &Value) -> Vec<String> {
    let cid = pin["cid"].as_str().unwrap_or("?");
    vec![format!("  {cid}")]
}
fn list(pins: &[Value]) {
    for pin in pins {
        for line in render(pin) {
            println!("{line}");
        }
    }
    let one = render(&pins[0]);
    println!("{}", one[0]);
}
"#;
    let hits = scan_source("callee.rs", leaky);
    assert!(detail_names(&hits, "line"), "{hits:?}");
    assert!(detail_names(&hits, "one"), "{hits:?}");

    // The same shape with the sanitizer inside the callee is clean, even though
    // the caller hands it a wire value.
    let clean = r#"
fn render(pin: &Value) -> Vec<String> {
    let cid = sanitize_node_msg(pin["cid"].as_str().unwrap_or("?"));
    vec![format!("  {cid}")]
}
fn list(resp: &Value) {
    let pin = resp["pin"].as_str().unwrap_or("?");
    for line in render(pin) {
        println!("{line}");
    }
}
"#;
    assert!(scan_source("callee_clean.rs", clean).is_empty());

    // A block on the right-hand side of a `let` is scanned, not skipped.
    let nested = r#"
fn run(resp: &Value) -> Result<()> {
    let n = match resp["n"].as_u64() {
        Some(n) => n,
        None => {
            let why = resp["why"].as_str().unwrap_or("?");
            bail!("bad reply: {why}");
        }
    };
    println!("{n}");
    Ok(())
}
"#;
    assert!(detail_names(&scan_source("nested.rs", nested), "why"));

    // A helper that hands its argument back unsanitized is wire only when the
    // argument is; one that sanitizes is clean for any argument.
    let pass = r#"
fn tail(msg: &str, failed: bool) -> String {
    let m = msg.to_string();
    format!("{m} {failed}")
}
fn run(resp: &Value, local: &str) {
    let wire = resp["m"].as_str().unwrap_or("?");
    println!("{}", tail(wire, false));
    println!("{}", tail(local, false));
}
"#;
    let hits = scan_source("pass.rs", pass);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].line, 8, "{hits:?}");

    // A callee whose tail expression is a bare wire string leaks too.
    let tail = r#"
fn label(v: &Value) -> String {
    v["name"].as_str().unwrap_or("?").to_string()
}
fn show(v: &Value) {
    let l = label(v);
    println!("{l}");
}
"#;
    assert!(detail_names(&scan_source("tail.rs", tail), "l"));

    // `if` branches that hold only literals are clean, whatever the condition read.
    let cond = r#"
fn show(v: &Value) {
    let why = if v["x"].as_str().is_some() { "set" } else { "unset" };
    println!("{why}");
}
"#;
    assert!(scan_source("cond.rs", cond).is_empty());

    // A `#[cfg(test)]` helper in the middle of a file hides nothing after it.
    let mid = r#"
#[cfg(test)]
fn helper() -> usize {
    1
}
fn show(v: &Value) {
    let name = v["name"].as_str().unwrap_or("?");
    println!("{name}");
}
#[cfg(test)]
mod tests {
    fn t(v: &Value) {
        let ignored = v["n"].as_str().unwrap();
        println!("{ignored}");
    }
}
"#;
    let hits = scan_source("mid.rs", mid);
    assert!(detail_names(&hits, "name"), "{hits:?}");
    assert!(
        !detail_names(&hits, "ignored"),
        "test modules stay out: {hits:?}"
    );

    // A wrapper helper that forwards its parameter into `eprintln!` is a print
    // at each call site: a wire `format!` argument fails, a sanitized one and a
    // literal pass, and a wrapper that sanitizes its parameter is clean.
    let wrap = r#"
fn wrap(s: &str) {
    eprintln!("{s}");
}
fn clean_wrap(s: &str) {
    eprintln!("{}", sanitize_node_msg(s));
}
fn run(resp: &Value) {
    wrap(&format!("name: {}", resp["name"].as_str().unwrap_or("?")));
    wrap(&format!("name: {}", sanitize_node_msg(resp["name"].as_str().unwrap_or("?"))));
    wrap("plain");
    clean_wrap(&format!("name: {}", resp["name"].as_str().unwrap_or("?")));
}
"#;
    let hits = scan_source("wrap.rs", wrap);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].snippet.starts_with("wrap(&format!"), "{hits:?}");
    assert!(hits[0].detail.contains("wire expression"), "{hits:?}");

    // Response header values bound by `if let Some` are wire data, including
    // when they reach the terminal through a wrapper.
    let header = r#"
fn wrap(s: &str) {
    eprintln!("{s}");
}
fn show(resp: &Response) {
    let headers = resp.headers().clone();
    if let Some(git_hash) = headers.get("x-git-hash") {
        wrap(&format!("x-git-hash: {}", git_hash.to_str().unwrap_or("?")));
    }
    if let Some(cid) = headers.get("x-content-cid") {
        eprintln!("x-content-cid: {}", sanitize_node_msg(cid.to_str().unwrap_or("?")));
    }
}
"#;
    let hits = scan_source("header.rs", header);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(detail_names(&hits, "git_hash"), "{hits:?}");
}

/// Edge cases from review: each fixture hides a wire print the scan must find.
#[test]
fn scanner_rules_cover_branches_helpers_and_macro_forms() {
    // A non-ASCII identifier does not panic the `#[cfg(test)]` blanking.
    let utf8 = "const CAFÉ: u8 = 1;\n#[cfg(test)]\nfn t() {}\nfn show(v: &Value) {\n    \
                let n = v[\"n\"].as_str().unwrap();\n    println!(\"{n}\");\n}\n";
    assert!(detail_names(&scan_source("utf8.rs", utf8), "n"));

    // An `if` on `.len()` still returns wire text from both branches.
    let branch = r#"
fn show(v: &Value) {
    let at = v["at"].as_str().unwrap_or("?");
    let ts = if at.len() >= 19 { truncate(at, 19) } else { at };
    println!("{ts}");
}
"#;
    assert!(detail_names(&scan_source("branch.rs", branch), "ts"));

    // Helpers declared caller-first still resolve to a leak, however deep.
    let chain = r#"
fn a(v: &Value) -> String {
    b(v)
}
fn b(v: &Value) -> String {
    c(v)
}
fn c(v: &Value) -> String {
    d(v)
}
fn d(v: &Value) -> String {
    v["x"].as_str().unwrap_or("?").to_string()
}
fn show(v: &Value) {
    let s = a(v);
    println!("{s}");
}
"#;
    assert!(detail_names(&scan_source("chain.rs", chain), "s"));

    // A helper that returns its parameter unchanged is not a sanitizer.
    let copy = r#"
fn copy_text(s: &str) -> String {
    s.to_owned()
}
fn show(v: &Value) {
    let wire = v["x"].as_str().unwrap_or("?");
    let text = copy_text(wire);
    println!("{text}");
}
"#;
    assert!(detail_names(&scan_source("copy.rs", copy), "text"));

    // A wrapper's printed parameter keeps its position behind a tuple pattern.
    let tuple = r#"
fn wrap((a, b): (&str, &str), s: &str) {
    eprintln!("{s}");
}
fn show(v: &Value) {
    wrap(("x", "y"), v["x"].as_str().unwrap_or("?"));
}
"#;
    let hits = scan_source("tuple.rs", tuple);
    assert!(
        hits.iter().any(|f| f.snippet.starts_with("wrap(")),
        "{hits:?}"
    );

    // One sanitized `format!` argument does not clean the one next to it.
    let mixed = r#"
fn show(v: &Value) {
    let wire = v["x"].as_str().unwrap_or("?");
    let both = format!("{} {}", sanitize_node_msg(wire), wire);
    println!("{both}");
}
"#;
    assert!(detail_names(&scan_source("mixed.rs", mixed), "both"));

    // An unbraced catch-all arm prints its binding.
    let arm = r#"
fn show(v: &Value) {
    match v["kind"].as_str().unwrap_or("?") {
        "a" => println!("a"),
        other => println!("{other}"),
    }
}
"#;
    assert!(detail_names(&scan_source("arm.rs", arm), "other"));

    // Bracket and brace macro delimiters are scanned like parentheses.
    let delims = r#"
fn show(v: &Value) {
    let wire = v["x"].as_str().unwrap_or("?");
    println!["{wire}"];
    eprintln! {"{wire}"};
}
"#;
    assert_eq!(scan_source("delims.rs", delims).len(), 2);

    // Captures inside a nested `format!` argument reach the terminal.
    let nested = r#"
fn show(v: &Value) {
    let wire = v["x"].as_str().unwrap_or("?");
    println!("{}", format!("{wire}"));
}
"#;
    assert!(detail_names(&scan_source("nested_fmt.rs", nested), "wire"));

    // An `if` tail that returns its parameter passes it through; one whose
    // branches sanitize it does not.
    let if_tail = r#"
fn copy_text(s: &str) -> String {
    if s.is_empty() { "empty".to_owned() } else { s.to_owned() }
}
fn clean_text(s: &str) -> String {
    if s.is_empty() { "empty".to_owned() } else { sanitize_node_msg(s) }
}
fn show(v: &Value) {
    let wire = v["x"].as_str().unwrap_or("?");
    let text = copy_text(wire);
    let shown_text = clean_text(wire);
    println!("{text} {shown_text}");
}
"#;
    let hits = scan_source("if_tail.rs", if_tail);
    assert!(detail_names(&hits, "text"), "{hits:?}");
    assert!(!detail_names(&hits, "shown_text"), "{hits:?}");

    // A `format!` capture taints the binding, whatever else it formats.
    let capture = r#"
fn show(v: &Value) {
    let wire = v["x"].as_str().unwrap_or("?");
    let both = format!("{wire} {}", sanitize_node_msg("safe"));
    let only = format!("{wire}");
    println!("{both} {only}");
}
"#;
    let hits = scan_source("capture.rs", capture);
    assert!(detail_names(&hits, "both"), "{hits:?}");
    assert!(detail_names(&hits, "only"), "{hits:?}");

    // Out-of-line test modules are found so the walk can refuse unknown ones,
    // including behind further attributes.
    assert_eq!(
        cfg_test_file_modules(
            "#[cfg(test)]\nmod tests;\n#[cfg(test)]\npub(crate) mod fixture;\n\
             #[cfg(test)]\n#[allow(dead_code)]\nmod other;\n"
        ),
        ["tests", "fixture", "other"]
    );
}

/// Error text reaches the terminal when `main` prints the returned error, so
/// reverting a sanitizer inside `anyhow!` or `ensure!` must fail the scan too.
/// Each site is found by its text, not its file name, so moving one between
/// modules does not break this test.
#[test]
fn reverting_sanitization_in_error_macros_trips_the_gate() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut paths = Vec::new();
    collect_production_sources(&src, &src, &mut paths);
    let sources: Vec<String> = paths
        .iter()
        .map(|p| {
            std::fs::read_to_string(p)
                .unwrap_or_else(|e| panic!("{}: {e}", p.display()))
                // Anchors below span lines and are written with `\n`; a Windows
                // checkout has CRLF, and line endings are irrelevant to the scan.
                .replace("\r\n", "\n")
        })
        .collect();

    for (what, needle, reverted, macro_name) in [
        (
            "publish acknowledgment DID",
            "crate::http::sanitize_node_msg(acked)",
            "acked",
            "ensure",
        ),
        (
            "fetch denial message",
            "\"node refused the {what} ({status}): {}\",\n        crate::http::sanitize_node_msg(&message)",
            "\"node refused the {what} ({status}): {}\",\n        message",
            "anyhow",
        ),
        (
            "served log DID",
            "crate::http::sanitize_node_msg(&first.body.did)",
            "first.body.did",
            "ensure",
        ),
        (
            "keygraft error text",
            "anyhow::anyhow!(crate::http::sanitize_node_msg(&err.to_string()))",
            "anyhow::anyhow!(err.to_string())",
            "anyhow",
        ),
    ] {
        let holders: Vec<&String> = sources.iter().filter(|s| s.contains(needle)).collect();
        assert_eq!(holders.len(), 1, "{what}: anchor drifted");
        let shipped = scan_source("shipped.rs", holders[0]).len();
        let hits = scan_source("mutant.rs", &holders[0].replacen(needle, reverted, 1));
        assert_eq!(
            hits.len(),
            shipped + 1,
            "reverting the {what} sanitizer was not caught: {hits:?}"
        );
        assert!(
            hits.iter().any(|f| f.macro_name == macro_name),
            "{what}: {hits:?}"
        );
    }
}

/// The rules for error macros, one in-memory source per pattern.
#[test]
fn scanner_rules_cover_error_macros() {
    // Only the message of an `ensure!` is printed, never its condition.
    let ensure = r#"
fn check(v: &Value, want: &str) -> Result<()> {
    let got = v["did"].as_str().unwrap_or("?");
    anyhow::ensure!(got == want);
    anyhow::ensure!(got == want, "wrong DID, expected {want}");
    anyhow::ensure!(got == want, "wrong DID: {}", sanitize_node_msg(got));
    anyhow::ensure!(got == want, "wrong DID: {got}");
    ensure!(got == want, "wrong DID: {}", got);
    Ok(())
}
"#;
    let lines: Vec<usize> = scan_source("ensure.rs", ensure)
        .iter()
        .map(|f| f.line)
        .collect();
    assert_eq!(lines, [7, 8]);

    // A message given as a bare expression, not a format string.
    let bare = r#"
fn check(v: &Value) -> Result<()> {
    let why = v["why"].as_str().unwrap_or("?").to_string();
    if v["a"].is_null() {
        bail!(sanitize_node_msg(&why));
    }
    if v["b"].is_null() {
        bail!(why);
    }
    ensure!(v["c"].is_null(), why);
    Err(anyhow!(why))
}
"#;
    let lines: Vec<usize> = scan_source("bare.rs", bare)
        .iter()
        .map(|f| f.line)
        .collect();
    assert_eq!(lines, [8, 10, 11]);

    // A raw string is still a format string.
    let raw = r##"
fn check(v: &Value) -> Error {
    let why = v["why"].as_str().unwrap_or("?");
    anyhow!(r#"node said "{why}""#)
}
"##;
    assert!(detail_names(&scan_source("raw.rs", raw), "why"));

    // Strings inside a parsed keygraft record are the node's; its numbers are not
    // text, and a longer field name is a different field.
    let record = r#"
fn check(raw: &str) -> Result<()> {
    let first = keygraft::record::Envelope::parse(raw.as_bytes())?;
    println!("{}", first.body.did);
    println!("{}", sanitize_node_msg(&first.body.did));
    println!("{} of {}", first.body.seq, first.body.keys_total);
    let did = keygraft::record::Envelope::parse(raw.as_bytes())?
        .body
        .did;
    println!("{did}");
    Ok(())
}
"#;
    let lines: Vec<usize> = scan_source("record.rs", record)
        .iter()
        .map(|f| f.line)
        .collect();
    assert_eq!(lines, [4, 10]);

    // A keygraft error can quote the JSON it rejected; other parameters of the
    // same function stay local.
    let error = r#"
fn wrap(err: keygraft::error::Error, what: &str) -> anyhow::Error {
    if what.is_empty() {
        return anyhow!("{what}: {}", sanitize_node_msg(&err.to_string()));
    }
    anyhow!("{what}: {err}")
}
"#;
    let hits = scan_source("error.rs", error);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(detail_names(&hits, "err"), "{hits:?}");

    // Output nested in an `ensure!` condition or `anyhow!` expression is still
    // scanned; adding the macro must not hide what the walk used to see.
    let nested = r#"
fn check(v: &Value) -> Result<()> {
    let wire = v["x"].as_str().unwrap();
    ensure!({ eprintln!("{wire}"); true }, "ok");
    let _ = anyhow!({ eprintln!("{wire}"); "failure" });
    Ok(())
}
"#;
    let hits = scan_source("nested.rs", nested);
    assert_eq!(hits.len(), 2, "{hits:?}");
    assert!(hits.iter().all(|f| f.macro_name == "eprintln"), "{hits:?}");

    // A generic parameter can hold a `(` (`Fn(u8)`); the parameter list starts
    // after the `<...>` group.
    let generic = r#"
fn wrap<F: Fn(u8)>(err: keygraft::error::Error, g: F) -> anyhow::Error {
    let _ = g;
    anyhow!("wrap failed: {err}")
}
"#;
    assert!(detail_names(&scan_source("generic.rs", generic), "err"));

    // A bodyless declaration's parameter taint does not leak into the next
    // function.
    let leak = r#"
type Handler = fn(err: keygraft::error::Error);

fn show(err: &str) {
    println!("{err}");
}
"#;
    assert!(scan_source("leak.rs", leak).is_empty());

    // `mut` and `&` are not part of the binding name.
    let binding = r#"
fn wrap(&mut err: &keygraft::error::Error) -> anyhow::Error {
    anyhow!("wrap failed: {err}")
}
"#;
    assert!(detail_names(&scan_source("binding.rs", binding), "err"));
}
