//! Completeness gate for #605 (terminal output sanitization), proven
//! load-bearing by reverting real fixes in memory and watching the scan go red.
//!
//! Every `println!`, `eprintln!`, `print!`, `eprint!`, `bail!`, and `writeln!`
//! in `crates/twigpine-cli/src/*.rs` (production code before `#[cfg(test)]`) is
//! scanned for:
//!
//! 1. Direct wire-string expressions: raw `serde_json::to_string_pretty` /
//!    `serde_json::to_string` or raw JSON `.as_str()` passed to a print/bail
//!    macro without a sanitizer (`sanitize_node_msg`, `strip_terminal_controls`,
//!    `strip_terminal_controls_multiline`, `terminal_json`, `one_line`,
//!    `multi_line`, `shown`).
//! 2. Tainted local bindings: a `let`, `if let Some`, `while let Some`, or
//!    `match` catch-all arm that extracts a string from a JSON field or HTTP
//!    response body without sanitizing it, plus transitive string bindings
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

/// Terminal output macros scanned across `crates/twigpine-cli/src/*.rs`.
const OUTPUT_MACROS: &[&str] = &["println", "eprintln", "print", "eprint", "bail", "writeln"];

struct AllowEntry {
    file: &'static str,
    snippet: &'static str,
    _reason: &'static str,
}

/// Explicit allowlist for print/bail sites that are structurally safe despite
/// matching the syntactic rules. Every entry must match at least once (stale
/// entries fail the test).
const ALLOWLIST: &[AllowEntry] = &[
    AllowEntry {
        file: "identity.rs",
        snippet: "serde_json::to_string_pretty(&doc)",
        _reason: "local DidDocument constructed from the user's own keypair; no wire data",
    },
    AllowEntry {
        file: "whoami.rs",
        snippet: "serde_json::to_string_pretty(&out)",
        _reason: "local JSON summary; its only node-supplied string field (capabilities) is sanitized via sanitize_node_msg before insertion",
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

/// Strip everything from `#[cfg(test)]` onward so test fixtures/assertions are
/// not scanned as production output.
fn production_slice(text: &str) -> &str {
    match text.find("#[cfg(test)]") {
        Some(idx) => &text[..idx],
        None => text,
    }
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

/// True if `expr` looks like a direct extraction of a string from JSON or an
/// HTTP response body.
fn is_wire_string_source(expr: &str) -> bool {
    if expr.contains("read_body_capped") || expr.contains(".text().await") {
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

/// True if `expr` is a numeric or boolean projection (not a string derived
/// from a tainted variable).
fn is_non_string_projection(expr: &str) -> bool {
    let trimmed = expr.trim();
    if trimmed.contains(".as_str()") {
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
fn is_clean_match_expr(rhs: &str, tainted: &HashSet<String>) -> bool {
    let trimmed = rhs.trim_start();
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
        if is_wire_string_source(arm_rhs) && !contains_sanitizer(arm_rhs) {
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
                if cur[i..].starts_with(san)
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
        if expr[i..].starts_with(ident) {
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
        if expr[i..].starts_with(var) {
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

fn scan_source(file_name: &str, raw_text: &str) -> Vec<Finding> {
    let prod = production_slice(raw_text);
    let src = strip_comments_preserve_lines(prod);
    let bytes = src.as_bytes();
    let n = bytes.len();

    let mut findings = Vec::new();
    let mut scopes = vec![Scope::new(false)];
    let mut pending_taint: Option<String> = None;
    let mut pending_wire_match = false;
    let mut i = 0usize;

    while i < n {
        if let Some(after) = skip_literal_at(&src, i) {
            i = after;
            continue;
        }

        let b = bytes[i];
        if b == b'{' {
            let mut next = Scope::new(pending_wire_match);
            if let Some(v) = pending_taint.take() {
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
            pending_taint = None;
            pending_wire_match = false;
            i += 1;
            continue;
        }

        if is_ident_start(b) && (i == 0 || !is_ident_char(bytes[i - 1])) {
            let (ident, after_ident) = parse_ident(&src, i).unwrap();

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
                            let rhs_clean = contains_sanitizer(rhs)
                                || is_clean_match_expr(rhs, &currently_tainted);
                            let rhs_tainted = !rhs_clean
                                && (is_wire_string_source(rhs)
                                    || (!is_non_string_projection(rhs)
                                        && currently_tainted
                                            .iter()
                                            .any(|tv| references_var(rhs, tv))));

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
                                        if !contains_sanitizer(rhs)
                                            && (is_wire_string_source(rhs)
                                                || (!is_non_string_projection(rhs)
                                                    && currently_tainted
                                                        .iter()
                                                        .any(|tv| references_var(rhs, tv))))
                                        {
                                            pending_taint = Some(var.to_string());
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

            // 3. Check for `match <wire_source> {`
            if ident == "match" {
                if let Some(brace) = find_first_char_outside_strings(&src[after_ident..], b'{') {
                    let scrutinee = src[after_ident..after_ident + brace].trim();
                    let currently_tainted = active_tainted(&scopes);
                    if !contains_sanitizer(scrutinee)
                        && (is_wire_string_source(scrutinee)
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
                    pending_taint = Some(ident.to_string());
                    i = p1 + 2;
                    continue;
                }
            }

            // 5. Check for terminal output macro: `println!(...)`, `bail!(...)`, etc.
            if OUTPUT_MACROS.contains(&ident) {
                let bang = skip_ws(&src, after_ident);
                if bang < n && bytes[bang] == b'!' {
                    let open = skip_ws(&src, bang + 1);
                    if open < n && bytes[open] == b'(' {
                        if let Some(close) = find_matching_delim(&src, open, b'(', b')') {
                            let lineno = line_number_at(&src, i);
                            let inner = &src[open + 1..close];
                            let snippet = src[i..=close]
                                .split_whitespace()
                                .collect::<Vec<_>>()
                                .join(" ");
                            let tainted = active_tainted(&scopes);
                            check_macro_call(
                                file_name,
                                lineno,
                                ident,
                                inner,
                                &snippet,
                                &tainted,
                                &mut findings,
                            );
                            i = close + 1;
                            continue;
                        }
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

fn check_macro_call(
    file_name: &str,
    line: usize,
    macro_name: &str,
    inner: &str,
    snippet: &str,
    tainted: &HashSet<String>,
    findings: &mut Vec<Finding>,
) {
    let mut parts = split_top_level_commas(inner);
    if macro_name == "writeln" && !parts.is_empty() {
        parts.remove(0);
    }
    if parts.is_empty() {
        return;
    }

    let fmt = parts[0];
    let args = &parts[1..];

    // Check 1: interpolated `{var}` inside the format string
    for var in extract_format_vars(fmt) {
        if tainted.contains(&var) {
            findings.push(Finding {
                file: file_name.to_string(),
                line,
                macro_name: macro_name.to_string(),
                detail: format!("interpolates unsanitized wire variable `{var}`"),
                snippet: snippet.to_string(),
            });
        }
    }

    // Check 2: positional arguments (outside sanitizer calls)
    for arg in args {
        let cleaned = strip_sanitized_calls(arg);
        if cleaned.contains("serde_json::to_string_pretty(")
            || cleaned.contains("serde_json::to_string(")
        {
            findings.push(Finding {
                file: file_name.to_string(),
                line,
                macro_name: macro_name.to_string(),
                detail: "prints raw serde_json output instead of crate::http::terminal_json"
                    .to_string(),
                snippet: snippet.to_string(),
            });
            continue;
        }
        if is_wire_string_source(&cleaned) {
            findings.push(Finding {
                file: file_name.to_string(),
                line,
                macro_name: macro_name.to_string(),
                detail: format!("prints unsanitized wire expression `{}`", arg.trim()),
                snippet: snippet.to_string(),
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
                    file: file_name.to_string(),
                    line,
                    macro_name: macro_name.to_string(),
                    detail: format!("passes unsanitized wire variable `{tv}`"),
                    snippet: snippet.to_string(),
                });
            }
        }
    }
}

#[test]
fn cli_output_sites_sanitize_wire_strings() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut entries: Vec<_> = std::fs::read_dir(&src)
        .expect("read src dir")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("rs"))
        .collect();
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
            .file_name()
            .and_then(|n| n.to_str())
            .expect("utf-8 filename")
            .to_string();
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        for finding in scan_source(&file_name, &text) {
            let allowed_idx = ALLOWLIST.iter().position(|entry| {
                entry.file == finding.file && finding.snippet.contains(entry.snippet)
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
