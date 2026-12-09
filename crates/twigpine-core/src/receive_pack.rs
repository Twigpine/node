use std::collections::HashSet;

/// Cap work and durable intent rows before allocating per-command Strings.
pub const MAX_REF_UPDATES: usize = 8192;

#[derive(Clone, Debug)]
pub struct RefUpdate {
    pub old_sha: String,
    pub new_sha: String,
    pub ref_name: String,
}

#[derive(Debug, thiserror::Error)]
pub enum RefUpdateParseError {
    #[error("ref-update line is not valid UTF-8")]
    NonUtf8,
    #[error("{0}")]
    Invalid(String),
}

/// Git's two object formats. A push negotiates one with the `object-format`
/// capability; when the capability is absent the protocol assumes sha1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectFormat {
    Sha1,
    Sha256,
}

impl ObjectFormat {
    /// The format named by an `object-format=<name>` capability value.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    /// The format whose full hex object id `s` is, or `None` when `s` is not
    /// ASCII hex of either width.
    pub fn of_hex_oid(s: &str) -> Option<Self> {
        if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        match s.len() {
            40 => Some(Self::Sha1),
            64 => Some(Self::Sha256),
            _ => None,
        }
    }
}

/// Parse git receive-pack pkt-line ref updates from the request body.
/// Format per line: `<old-oid> <new-oid> <refname>[NUL capabilities]\n`
///
/// Object ids are read at the push's negotiated object format: the
/// `object-format` capability, or sha1 when the client sends none, which is
/// what git assumes too. Git's receive-pack dies when that format differs from
/// the repository's, so the width checked here is the width git parses with.
/// A command whose ids are hex of the other width, or of two widths, refuses
/// the whole push (`BadRequest`): dropping it would leave a ref update git
/// might land with no intent row, no namespace gate, and no proof behind it
/// (#511). An unknown format, or capability lines that disagree, refuse too.
///
/// Returns `Err` if any command line in the ref-update section is not valid
/// UTF-8. Silently skipping non-UTF-8 lines would allow a pusher to plant
/// refs/gitlawb/* refs (bytes ≥ 0x80 are accepted by git but invisible to
/// the namespace gate and visibility_pack exemption), so the whole push must
/// be refused instead.
///
/// Two more refusals/adjustments happen here so a hostile body is bounded
/// before it is materialized, not after:
/// - Past [`MAX_REF_UPDATES`] command lines the push is refused
///   (`BadRequest`), counting every valid line — a body up to `max_pack_bytes`
///   holds ~24M lines, and building three Strings per entry for all of them
///   before checking would make the cap a post-parse bound only.
/// - Identical commands in one push are dropped: they would derive the same
///   deterministic intent child id, and `pending_ref_transitions` has no
///   `ON CONFLICT`, so the duplicate would fail the whole intent transaction
///   and answer a permanent shape as a retryable `Overloaded`. Git processes
///   the second occurrence of a command as the same no-op anyway.
///
/// Pinned by `receive_pack_refuses_a_ref_update_count_over_the_cap`,
/// `receive_pack_admits_a_ref_update_count_at_the_cap`, and
/// `receive_pack_dedupes_identical_ref_commands_before_intent`.
/// Strict mode admits only the ordinary command-list protocol (including its
/// shallow prefix) for detached proofs, and requires the command flush.
pub fn parse_ref_updates(body: &[u8], strict: bool) -> Result<Vec<RefUpdate>, RefUpdateParseError> {
    use RefUpdateParseError::{Invalid, NonUtf8};

    let mut updates = Vec::new();
    let mut commands = 0usize;
    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    let mut seen_refs = HashSet::new();
    let mut object_format: Option<ObjectFormat> = None;
    let mut pos = 0;
    let mut flushed = false;

    while pos + 4 <= body.len() {
        let len_str = match std::str::from_utf8(&body[pos..pos + 4]) {
            Ok(s) => s,
            Err(_) => break,
        };
        let len = match usize::from_str_radix(len_str, 16) {
            Ok(l) => l,
            Err(_) => break,
        };

        // Flush packet — end of ref-update section
        if len == 0 {
            flushed = true;
            break;
        }

        if len < 4 || pos + len > body.len() {
            break;
        }

        let data = &body[pos + 4..pos + len];
        pos += len;

        // Non-UTF-8 ref-update lines must be refused, not skipped. Git accepts
        // refnames with bytes ≥ 0x80 (e.g. \xff-prefixed), so a skipped line
        // bypasses the node's refs/gitlawb namespace gate and lands a blob ref
        // that is invisible to parse_ref_updates yet still served by
        // visibility_pack. Reject the entire push so no such ref reaches git.
        let line = std::str::from_utf8(data).map_err(|_| NonUtf8)?;

        // Split off capabilities (after NUL) and the trailing newline
        let (line, capabilities) = match line.split_once('\0') {
            Some((command, caps)) => (command, Some(caps.trim_end_matches('\n'))),
            None => (line.trim_end_matches('\n'), None),
        };
        if let Some(caps) = capabilities {
            let negotiated = negotiated_object_format(caps)?;
            if *object_format.get_or_insert(negotiated) != negotiated {
                return Err(Invalid(
                    "push declares conflicting object formats; push refused".into(),
                ));
            }
        }

        if strict && object_format.is_none() && capabilities.is_none() {
            if let Some(oid) = line.strip_prefix("shallow ") {
                if ObjectFormat::of_hex_oid(oid).is_some() {
                    continue;
                }
            }
        }

        let parts: Vec<&str> = line.splitn(3, ' ').collect();
        if parts.len() != 3 || (strict && parts[2].is_empty()) {
            if strict {
                return Err(Invalid(
                    "invalid receive-pack command; cannot verify pusher evidence".into(),
                ));
            }
            continue;
        }
        let (Some(old_format), Some(new_format)) = (
            ObjectFormat::of_hex_oid(parts[0]),
            ObjectFormat::of_hex_oid(parts[1]),
        ) else {
            if strict {
                return Err(Invalid(
                    "invalid receive-pack command; cannot verify pusher evidence".into(),
                ));
            }
            continue;
        };
        let negotiated = *object_format.get_or_insert(ObjectFormat::Sha1);
        if old_format != negotiated || new_format != negotiated {
            return Err(Invalid(format!(
                "ref update object ids do not match the push's {} object format; push refused",
                negotiated.name()
            )));
        }
        commands += 1;
        if commands > MAX_REF_UPDATES {
            return Err(Invalid(format!(
                "too many ref updates in one push: more than {MAX_REF_UPDATES}"
            )));
        }
        let candidate = RefUpdate {
            old_sha: parts[0].to_ascii_lowercase(),
            new_sha: parts[1].to_ascii_lowercase(),
            ref_name: parts[2].to_string(),
        };
        if seen.insert((
            candidate.ref_name.clone(),
            candidate.old_sha.clone(),
            candidate.new_sha.clone(),
        )) {
            // Git reports status by ref name, not by command occurrence.
            if strict && !seen_refs.insert(candidate.ref_name.clone()) {
                return Err(Invalid(
                    "conflicting commands for the same ref; cannot verify pusher evidence".into(),
                ));
            }
            updates.push(candidate);
        }
    }

    if strict && !flushed {
        return Err(Invalid(
            "missing receive-pack command flush; cannot verify pusher evidence".into(),
        ));
    }
    Ok(updates)
}

/// The object format a receive-pack capability list negotiates: its
/// `object-format` value, or sha1 when the list names none.
fn negotiated_object_format(capabilities: &str) -> Result<ObjectFormat, RefUpdateParseError> {
    let Some(name) = capabilities
        .split(' ')
        .find_map(|cap| cap.strip_prefix("object-format="))
    else {
        return Ok(ObjectFormat::Sha1);
    };
    ObjectFormat::from_name(name).ok_or_else(|| {
        RefUpdateParseError::Invalid(format!("unsupported object format '{name}'; push refused"))
    })
}

#[cfg(test)]
mod tests {
    use super::parse_ref_updates;

    fn pkt(text: &str) -> String {
        format!("{:04x}{text}", text.len() + 4)
    }

    #[test]
    fn evidence_requires_an_unambiguous_complete_command_list() {
        let first = pkt(&format!(
            "{} {} refs/heads/main",
            "0".repeat(40),
            "1".repeat(40)
        ));
        let other = pkt(&format!(
            "{} {} refs/heads/main",
            "0".repeat(40),
            "2".repeat(40)
        ));
        assert!(parse_ref_updates(first.as_bytes(), true).is_err());
        assert!(parse_ref_updates(format!("{first}{other}0000").as_bytes(), true).is_err());
        assert_eq!(
            parse_ref_updates(format!("{first}{first}0000").as_bytes(), true)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            parse_ref_updates(format!("{first}{other}0000").as_bytes(), false)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn evidence_rejects_a_command_with_no_ref_name() {
        let nameless = pkt(&format!("{} {} ", "0".repeat(40), "1".repeat(40)));
        assert!(parse_ref_updates(format!("{nameless}0000").as_bytes(), true).is_err());
    }
}
