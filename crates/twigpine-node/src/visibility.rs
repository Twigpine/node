//! Pure read-authorization logic for path-scoped visibility.
//!
//! `visibility_check` decides whether a caller may read a given path in a repo,
//! based on the repo's visibility rules with a fallback to the legacy
//! `is_public` flag. It performs no I/O so it is exhaustively unit tested.

use crate::db::{RepoRecord, VisibilityRule};
use std::borrow::Cow;
use std::collections::HashMap;
use unicode_normalization::UnicodeNormalization;

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
}

/// NFC-normalize a glob prefix or path so the matcher compares canonically
/// equivalent strings byte-for-byte. Without this, a deny rule authored NFC
/// (`é` = U+00E9) byte-compares unequal to a path committed NFD (`e` + U+0301)
/// and the blob slips past the rule on the replication path (#101). NFC, not
/// NFKC: compatibility folding (ligatures, full-width forms) would merge paths
/// the filesystem treats as distinct and over-withhold. Both sides of every
/// comparison must pass through this, or the skew just moves.
///
/// Borrows when the input is already NFC (the overwhelmingly common case:
/// every ASCII path), so the matcher allocates only for genuinely
/// non-NFC input. `visibility_check` runs once per path per rule during
/// pack filtering, so an unconditional `collect` here was three
/// allocations per rule per object.
fn nfc(s: &str) -> Cow<'_, str> {
    if unicode_normalization::is_nfc(s) {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(s.nfc().collect())
    }
}

/// True if `caller` is the repo owner. Uses [`crate::api::did_matches`] so the
/// owner check is representation-agnostic within `did:key` (full `did:key:z...`
/// matches bare `z...` stored by mirror rows) while still denying cross-method
/// collisions (`did:gitlawb:z...` vs bare `z...`).
fn is_owner(owner_did: &str, caller: &str) -> bool {
    crate::api::did_matches(owner_did, caller)
}

/// The match prefix for a glob: "/" stays "/", "/secret/**" becomes "/secret".
fn glob_prefix(glob: &str) -> &str {
    let p = glob.trim_end_matches("**").trim_end_matches('/');
    if p.is_empty() {
        "/"
    } else {
        p
    }
}

/// Does `glob` match `path`? "/" matches everything; "/secret" matches
/// "/secret" and any "/secret/..." descendant.
///
/// `path` must already be NFC-normalized: `visibility_check` normalizes it once
/// per call rather than once per rule, since the matcher runs per object path
/// during pack filtering.
fn glob_matches(glob: &str, path: &str) -> bool {
    let prefix = glob_prefix(glob);
    if prefix == "/" {
        return true;
    }
    // Compare in NFC so an NFC rule matches a canonically-equivalent NFD path
    // (and vice versa). Both sides normalized here — the single matcher seam.
    let prefix = nfc(prefix);
    path == prefix.as_ref()
        || path
            .strip_prefix(prefix.as_ref())
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Specificity = length of the (normalized) match prefix; longer is more
/// specific. Normalized so ranking stays consistent with `glob_matches`.
fn specificity(glob: &str) -> usize {
    nfc(glob_prefix(glob)).len()
}

/// Whether two globs cover exactly the same paths, e.g. "/secret" and
/// "/secret/**".
pub(crate) fn same_scope(a: &str, b: &str) -> bool {
    nfc(glob_prefix(a)) == nfc(glob_prefix(b))
}

/// Decide whether `caller` (None = anonymous) may read `path` in a repo.
/// `path` is "/" for a whole-repo clone/fetch.
///
/// Reader DIDs in a rule are matched exactly, so they must be stored in full
/// `did:key:...` form. The owner is the only identity matched in both full and
/// short form.
pub fn visibility_check(
    rules: &[VisibilityRule],
    is_public: bool,
    owner_did: &str,
    caller: Option<&str>,
    path: &str,
) -> Decision {
    // The owner can always read everything.
    if let Some(c) = caller {
        if is_owner(owner_did, c) {
            return Decision::Allow;
        }
    }

    // Most-specific matching rule wins. `set_visibility_rule` keeps one rule per
    // scope, but older databases can hold two spellings of one scope. Those tie,
    // and the caller must be listed by each of them.
    //
    // The path is normalized ONCE per call, not once per rule: the matcher runs
    // per object path during pack filtering, so normalizing inside the filter
    // would redo identical work for every rule.
    let path = nfc(path);
    let best = rules
        .iter()
        .filter(|r| glob_matches(&r.path_glob, &path))
        .max_by_key(|r| specificity(&r.path_glob));

    match best {
        Some(rule) => {
            // Phase 1 treats every matching rule as an allow-list keyed by
            // `reader_dids`. `rule.mode` (A vs B) is stored from day one but not
            // acted on here; it governs replication behavior in Phases 2-3.
            let allowed = caller.is_some_and(|c| {
                rules
                    .iter()
                    .filter(|r| same_scope(&r.path_glob, &rule.path_glob))
                    .all(|r| r.reader_dids.iter().any(|d| d == c))
            });
            if allowed {
                Decision::Allow
            } else {
                Decision::Deny
            }
        }
        None => {
            if is_public {
                Decision::Allow
            } else {
                Decision::Deny
            }
        }
    }
}

/// Whether `caller` (None = anonymous) may see a repo in a listing — the `"/"`
/// visibility decision, shared by every repo-listing surface (REST list,
/// federated list, GraphQL `repos`) so they enforce one rule, not three drifting
/// copies. Not a bare `is_public` test: a repo can be `is_public=false` with a
/// root rule granting readers, or `is_public=true` with a root deny (#97).
pub fn listable_at_root(
    rules: &[VisibilityRule],
    is_public: bool,
    owner_did: &str,
    caller: Option<&str>,
) -> bool {
    visibility_check(rules, is_public, owner_did, caller, "/") == Decision::Allow
}

/// Request-local index for the REST and GraphQL ref-update feed gate.
pub(crate) struct RefUpdateRepoIndex<'a> {
    by_name: HashMap<&'a str, Vec<RefUpdateCandidate<'a>>>,
}

enum RefUpdateCandidate<'a> {
    Quarantined(&'a RepoRecord),
    Active(&'a RepoRecord),
}

impl<'a> RefUpdateRepoIndex<'a> {
    pub(crate) fn new(deduped: &'a [RepoRecord], quarantined: &'a [RepoRecord]) -> Self {
        let mut by_name = HashMap::<_, Vec<_>>::new();
        for record in quarantined {
            by_name
                .entry(record.name.as_str())
                .or_default()
                .push(RefUpdateCandidate::Quarantined(record));
        }
        for record in deduped {
            by_name
                .entry(record.name.as_str())
                .or_default()
                .push(RefUpdateCandidate::Active(record));
        }
        Self { by_name }
    }

    /// The peer-supplied slug is not a canonical key. Keep rows that match no
    /// local repo, and drop on any match that is quarantined or unreadable at
    /// root. Quarantine is checked first and applies even to the repo's owner.
    pub(crate) fn row_visible(
        &self,
        rules_by_repo: &HashMap<String, Vec<VisibilityRule>>,
        caller: Option<&str>,
        row_repo: &str,
    ) -> bool {
        let Some(name) = ref_update_slug_name(row_repo) else {
            return true;
        };
        let Some(candidates) = self.by_name.get(name) else {
            return true;
        };
        for candidate in candidates {
            let (record, quarantined) = match candidate {
                RefUpdateCandidate::Quarantined(record) => (record, true),
                RefUpdateCandidate::Active(record) => (record, false),
            };
            if !ref_update_row_names_repo(record, row_repo) {
                continue;
            }
            if quarantined {
                return false;
            }
            let rules = rules_by_repo
                .get(&record.id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if !listable_at_root(rules, record.is_public, &record.owner_did, caller) {
                return false;
            }
        }
        true
    }
}

/// The repo-name half of a ref-update slug: everything after its last `/`, or
/// `None` when the slug has no `/`. The feed gate buckets local repos by this
/// name, and the feed collector loads gate inputs by it, so both must split a
/// slug the same way or a local repo's rows would be treated as remote.
pub(crate) fn ref_update_slug_name(slug: &str) -> Option<&str> {
    slug.rsplit_once('/').map(|(_, name)| name)
}

/// DID Core `method-name`: lowercase `a`–`z` and digits only.
fn ref_update_valid_did_method(method: &str) -> bool {
    !method.is_empty()
        && method
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9'))
}

/// A DNS hostname in the ASCII owner alphabet used by ref-update slugs.
/// Allow a final root dot. IP literals, including legacy IPv4 spellings,
/// are not did:web domains even when every label fits the DNS alphabet.
fn ref_update_valid_web_host(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && matches!(url::Host::parse(host), Ok(url::Host::Domain(_)))
}

/// A non-key DID in the ref-update slug alphabet. A `web` DID must start
/// with a DNS hostname. Every method-specific ID must be free of empty or
/// dot-only `:` segments. `did:alice`, `did::alice`, `did:web:host:alice:`,
/// `did:web:host::alice` and `did:web:host:.:alice` are not complete, so they
/// stay on the conservative prefix fallback. `did:key` is excluded because it
/// collapses to the bare key, which is exactly the fallback's key:
/// `did:key:alice` must fail closed like `alice`.
fn ref_update_complete_did(owner: &str) -> bool {
    let Some(rest) = owner.strip_prefix("did:") else {
        return false;
    };
    let Some((method, id)) = rest.split_once(':') else {
        return false;
    };
    if method == "key" || !ref_update_valid_did_method(method) {
        return false;
    }
    let mut segments = id.split(':');
    if method == "web" && !ref_update_valid_web_host(segments.next().unwrap_or_default()) {
        return false;
    }
    segments.all(|segment| {
        !segment.trim_end_matches('.').is_empty()
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    })
}

/// Whether two complete DIDs name the same owner: the same string, except that
/// a `did:web` host is a DNS name, so its ASCII case and a trailing `.` are
/// ignored (`EXAMPLE.COM`, `example.com.`). The path segments after the host
/// and every other method compare exactly, so `did:web:example.com:Alice`
/// stays a different owner from `did:web:example.com:alice`.
fn ref_update_same_did(a: &str, b: &str) -> bool {
    let (Some(a), Some(b)) = (a.strip_prefix("did:web:"), b.strip_prefix("did:web:")) else {
        return a == b;
    };
    let (a_host, a_path) = a.split_once(':').map_or((a, None), |(h, p)| (h, Some(p)));
    let (b_host, b_path) = b.split_once(':').map_or((b, None), |(h, p)| (h, Some(p)));
    a_path == b_path
        && a_host
            .trim_end_matches('.')
            .eq_ignore_ascii_case(b_host.trim_end_matches('.'))
}

/// Whether `row_repo`'s peer-supplied slug names the local `record`. The single
/// match predicate shared by the visibility check and quarantine veto in
/// [`RefUpdateRepoIndex::row_visible`], so they cannot diverge about which rows a
/// repo owns.
///
/// The slug's name half must equal the record name. The owner half then follows
/// one of two rules:
///
/// * When the slug owner and the record owner are both complete non-`did:key`
///   DIDs ([`ref_update_complete_did`]) of different methods, they never
///   match. That keeps `did:web:host:alice/widget` from hiding a remote
///   `did:gitlawb:alice/widget` row (#144). Two `did:web` owners, or two
///   identical owners, match only as the same whole DID
///   ([`ref_update_same_did`]). Other same-method spellings may be aliases
///   (`did:ethr:mainnet:0x…` and `did:ethr:0x…`), so each segment of the
///   slug's method-specific ID is compared with the record's trailing key.
/// * Otherwise the owner part is untrusted (a bare or `did:key:` key, a
///   method-stripped `alice`, a non-`did:` colon form such as `host:alice`, an
///   incomplete DID, or a URL-truncated prefix), or the record owner is a key
///   or a legacy bare mirror owner. Compare the record's trailing key with
///   each ambiguous owner segment in both prefix directions. A complete row
///   compared to a legacy record needs only its trailing key.
///
/// The node's emitter builds slugs via `normalize_owner_key` (bare key for
/// `did:key`, the full DID for every other method). Stored slugs are still
/// untrusted: a peer can broadcast either form.
fn ref_update_row_names_repo(record: &RepoRecord, row_repo: &str) -> bool {
    let Some((owner_part, name)) = row_repo.rsplit_once('/') else {
        return false;
    };
    if record.name != name {
        return false;
    }
    let record_key = record.owner_did.rsplit(':').next().unwrap_or_default();
    let matches_key = |part: &str| record_key.starts_with(part) || part.starts_with(record_key);
    let row_complete = ref_update_complete_did(owner_part);
    if row_complete && ref_update_complete_did(&record.owner_did) {
        let row_method = owner_part.split(':').nth(1);
        if row_method != record.owner_did.split(':').nth(1) {
            return false;
        }
        if row_method == Some("web") || owner_part == record.owner_did {
            return ref_update_same_did(&record.owner_did, owner_part);
        }
        // A non-web method may have several spellings of one owner.
        return owner_part.split(':').skip(2).any(matches_key);
    }
    if row_complete {
        return matches_key(owner_part.rsplit(':').next().unwrap_or_default());
    }
    // A did:key slug carries bare key material. For an ambiguous owner,
    // appending another segment must not erase an earlier key collision.
    let material = owner_part.strip_prefix("did:key:").unwrap_or(owner_part);
    material.split(':').any(matches_key)
}

/// The subtree path globs that `caller` (None = anonymous) may NOT read, given
/// the repo's rules. Whole-repo ("/") rules are excluded: a denied whole-repo
/// read is handled by the 404 gate before a clone ever starts. Each remaining
/// rule is reported when `visibility_check` denies the caller at the glob's
/// representative path. Used by the clean-clone client to sparse-exclude the
/// private paths from checkout.
pub fn withheld_globs(
    rules: &[VisibilityRule],
    is_public: bool,
    owner_did: &str,
    caller: Option<&str>,
) -> Vec<String> {
    rules
        .iter()
        .filter(|r| r.path_glob != "/")
        .filter(|r| {
            let probe = glob_prefix(&r.path_glob);
            visibility_check(rules, is_public, owner_did, caller, probe) == Decision::Deny
        })
        .map(|r| r.path_glob.clone())
        .collect()
}

/// The allowed globs that sit strictly underneath a denied glob. A clean-clone
/// client sparse-excludes everything in `withheld_globs`, which would also hide
/// these nested allowed paths; re-including them restores the caller's access.
/// Example: with `/secret/**` denied and `/secret/public/**` allowed for the
/// same caller, `/secret/public/**` is returned here so the client re-includes
/// it after excluding `/secret/`.
pub fn reincluded_globs(
    rules: &[VisibilityRule],
    is_public: bool,
    owner_did: &str,
    caller: Option<&str>,
) -> Vec<String> {
    let denied: Vec<&str> = rules
        .iter()
        .filter(|r| r.path_glob != "/")
        .filter(|r| {
            visibility_check(
                rules,
                is_public,
                owner_did,
                caller,
                glob_prefix(&r.path_glob),
            ) == Decision::Deny
        })
        .map(|r| glob_prefix(&r.path_glob))
        .collect();

    rules
        .iter()
        .filter(|r| r.path_glob != "/")
        .filter(|r| {
            visibility_check(
                rules,
                is_public,
                owner_did,
                caller,
                glob_prefix(&r.path_glob),
            ) == Decision::Allow
        })
        .filter(|r| {
            let p = glob_prefix(&r.path_glob);
            denied
                .iter()
                .any(|d| *d != p && p.starts_with(&format!("{d}/")))
        })
        .map(|r| r.path_glob.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::VisibilityMode;
    use chrono::Utc;

    fn rule(path_glob: &str, mode: VisibilityMode, readers: &[&str]) -> VisibilityRule {
        VisibilityRule {
            id: "x".into(),
            repo_id: "r1".into(),
            path_glob: path_glob.into(),
            mode,
            reader_dids: readers.iter().map(|s| s.to_string()).collect(),
            created_by: "did:key:z6MkOwner".into(),
            created_at: Utc::now(),
        }
    }

    const OWNER: &str = "did:key:z6MkOwner";

    #[test]
    fn withheld_globs_lists_only_denied_subtrees() {
        let rules = [
            rule("/secret/**", VisibilityMode::B, &["did:key:z6MkFriend"]),
            rule("/docs/**", VisibilityMode::B, &["did:key:z6MkStranger"]),
        ];
        // Stranger is denied /secret but allowed /docs.
        let mut got = withheld_globs(&rules, true, OWNER, Some("did:key:z6MkStranger"));
        got.sort();
        assert_eq!(got, vec!["/secret/**".to_string()]);
        // Owner is denied nothing.
        assert!(withheld_globs(&rules, true, OWNER, Some(OWNER)).is_empty());
        // Anonymous is denied both.
        let mut anon = withheld_globs(&rules, true, OWNER, None);
        anon.sort();
        assert_eq!(anon, vec!["/docs/**".to_string(), "/secret/**".to_string()]);
    }

    #[test]
    fn reincluded_globs_restores_allowed_nested_path() {
        let rules = [
            rule("/secret/**", VisibilityMode::B, &["did:key:z6MkFriend"]),
            rule(
                "/secret/public/**",
                VisibilityMode::B,
                &["did:key:z6MkFriend", "did:key:z6MkStranger"],
            ),
        ];
        // Stranger is denied /secret/** but allowed the nested /secret/public/**.
        let withheld = withheld_globs(&rules, true, OWNER, Some("did:key:z6MkStranger"));
        assert_eq!(withheld, vec!["/secret/**".to_string()]);
        let reinc = reincluded_globs(&rules, true, OWNER, Some("did:key:z6MkStranger"));
        assert_eq!(reinc, vec!["/secret/public/**".to_string()]);
        // Owner is denied nothing, so there is nothing to re-include.
        assert!(reincluded_globs(&rules, true, OWNER, Some(OWNER)).is_empty());
    }

    #[test]
    fn no_rules_public_allows_anonymous() {
        assert_eq!(
            visibility_check(&[], true, OWNER, None, "/"),
            Decision::Allow
        );
    }

    #[test]
    fn no_rules_private_denies_anonymous() {
        assert_eq!(
            visibility_check(&[], false, OWNER, None, "/"),
            Decision::Deny
        );
    }

    #[test]
    fn root_rule_denies_anonymous() {
        let rules = [rule("/", VisibilityMode::A, &[])];
        assert_eq!(
            visibility_check(&rules, true, OWNER, None, "/"),
            Decision::Deny
        );
    }

    #[test]
    fn root_rule_allows_owner() {
        let rules = [rule("/", VisibilityMode::A, &[])];
        assert_eq!(
            visibility_check(&rules, true, OWNER, Some(OWNER), "/"),
            Decision::Allow
        );
    }

    #[test]
    fn root_rule_allows_owner_short_form() {
        let rules = [rule("/", VisibilityMode::A, &[])];
        assert_eq!(
            visibility_check(&rules, true, OWNER, Some("z6MkOwner"), "/"),
            Decision::Allow
        );
    }

    #[test]
    fn non_key_owner_bare_short_does_not_match() {
        // A non-key DID owner (did:gitlawb:z6MkFoo) probed with the bare last
        // segment (z6MkFoo) must NOT match — the old is_owner would return true
        // via split(':').next_back(), which this PR tightens.
        let rules = [rule("/", VisibilityMode::A, &[])];
        assert_eq!(
            visibility_check(&rules, false, "did:gitlawb:z6MkFoo", Some("z6MkFoo"), "/"),
            Decision::Deny,
            "bare short must not match a non-key DID owner"
        );
        // The full non-key DID still matches itself.
        assert_eq!(
            visibility_check(
                &rules,
                false,
                "did:gitlawb:z6MkFoo",
                Some("did:gitlawb:z6MkFoo"),
                "/"
            ),
            Decision::Allow,
            "full non-key DID still matches itself"
        );
    }

    // #153 forward guard: is_owner must match across bare-key / full-did:key
    // representations should someone revert to single-side normalize_owner_key.
    #[test]
    fn bare_owner_full_caller_allows_owner() {
        let rules = [rule("/", VisibilityMode::A, &[])];
        assert_eq!(
            visibility_check(&rules, false, "z6MkOwner", Some("did:key:z6MkOwner"), "/"),
            Decision::Allow,
            "bare owner + full did:key caller must match (guard against single-side revert)"
        );
    }

    // #135 T1: a Mode-B rule on `/secret/**` must DENY the withheld directory's
    // OWN path `/secret` (the `path == prefix` arm), not just strict descendants —
    // otherwise get_by_cid's tree gate would serve the /secret tree object and leak
    // its children. Pins parity with get_tree, which denies the /secret path.
    #[test]
    fn subtree_rule_denies_the_withheld_directory_itself() {
        let reader = "did:key:z6MkReader";
        let rules = [rule("/secret/**", VisibilityMode::B, &[reader])];
        assert_eq!(
            visibility_check(&rules, true, OWNER, None, "/secret"),
            Decision::Deny,
            "anon denied at the withheld directory's OWN path /secret"
        );
        assert_eq!(
            visibility_check(&rules, true, OWNER, None, "/public"),
            Decision::Allow,
            "anon allowed at a sibling path outside the withheld subtree"
        );
        assert_eq!(
            visibility_check(&rules, true, OWNER, Some(reader), "/secret"),
            Decision::Allow,
            "listed reader allowed at the withheld directory (caller-aware)"
        );
    }

    // #153 regression: cross-method DID must still be denied even when the
    // trailing segment collides with a bare owner key.
    #[test]
    fn cross_method_did_denied_with_bare_owner() {
        let rules = [rule("/", VisibilityMode::A, &[])];
        assert_eq!(
            visibility_check(&rules, false, "z6MkFoo", Some("did:gitlawb:z6MkFoo"), "/"),
            Decision::Deny,
            "cross-method DID must not match a bare did:key owner"
        );
        assert_eq!(
            visibility_check(&rules, false, "z6MkFoo", Some("did:web:z6MkFoo"), "/"),
            Decision::Deny,
            "did:web must not match a bare did:key owner"
        );
    }

    #[test]
    fn root_rule_allows_listed_reader() {
        let rules = [rule("/", VisibilityMode::A, &["did:key:z6MkFriend"])];
        assert_eq!(
            visibility_check(&rules, true, OWNER, Some("did:key:z6MkFriend"), "/"),
            Decision::Allow
        );
    }

    #[test]
    fn root_rule_denies_unlisted_reader() {
        let rules = [rule("/", VisibilityMode::A, &["did:key:z6MkFriend"])];
        assert_eq!(
            visibility_check(&rules, true, OWNER, Some("did:key:z6MkStranger"), "/"),
            Decision::Deny
        );
    }

    #[test]
    fn subtree_rule_matches_descendant_path() {
        let rules = [rule(
            "/secret/**",
            VisibilityMode::B,
            &["did:key:z6MkFriend"],
        )];
        assert_eq!(
            visibility_check(
                &rules,
                true,
                OWNER,
                Some("did:key:z6MkStranger"),
                "/secret/a.rs"
            ),
            Decision::Deny
        );
        assert_eq!(
            visibility_check(
                &rules,
                true,
                OWNER,
                Some("did:key:z6MkFriend"),
                "/secret/a.rs"
            ),
            Decision::Allow
        );
    }

    #[test]
    fn subtree_rule_does_not_affect_root_clone() {
        // A subtree rule must not gate a whole-repo (path "/") read: the public
        // fallback applies because the subtree glob does not match "/".
        let rules = [rule("/secret/**", VisibilityMode::B, &[])];
        assert_eq!(
            visibility_check(&rules, true, OWNER, None, "/"),
            Decision::Allow
        );
    }

    #[test]
    fn duplicate_spellings_of_one_scope_grant_only_common_readers() {
        // Older databases can hold both spellings. Neither may overrule the other.
        const BOTH: &str = "did:key:z6MkBoth";
        const ONE: &str = "did:key:z6MkOne";
        for (wide, narrow) in [
            ("/secret/**", "/secret"),
            ("/secret", "/secret/**"),
            ("/caf\u{e9}", "/cafe\u{301}"),
        ] {
            let path = format!("{}/a", glob_prefix(wide));
            let wide = rule(wide, VisibilityMode::B, &[BOTH, ONE]);
            let narrow = rule(narrow, VisibilityMode::B, &[BOTH]);
            for mut rules in [
                vec![wide.clone(), narrow.clone()],
                vec![narrow.clone(), wide.clone()],
            ] {
                // A broader rule must still not take part in the decision.
                rules.insert(0, rule("/", VisibilityMode::B, &[]));
                let check = |c| visibility_check(&rules, true, "did:key:z6MkOwner", c, &path);
                assert_eq!(check(Some(BOTH)), Decision::Allow, "{path}");
                assert_eq!(check(Some(ONE)), Decision::Deny, "{path}");
                assert_eq!(check(None), Decision::Deny, "{path}");
            }
        }
    }

    #[test]
    fn most_specific_rule_wins() {
        // Public repo, but /secret is locked. A stranger reading /secret is denied
        // by the more specific rule even though "/" would allow.
        let rules = [
            rule("/", VisibilityMode::A, &["did:key:z6MkStranger"]),
            rule("/secret/**", VisibilityMode::B, &["did:key:z6MkFriend"]),
        ];
        // stranger is a root reader but not a /secret reader
        assert_eq!(
            visibility_check(
                &rules,
                true,
                OWNER,
                Some("did:key:z6MkStranger"),
                "/secret/a.rs"
            ),
            Decision::Deny
        );
        // stranger can still read root
        assert_eq!(
            visibility_check(&rules, true, OWNER, Some("did:key:z6MkStranger"), "/"),
            Decision::Allow
        );
    }

    // Mirrors the gossip-announce gate in git_receive_pack: announce iff an
    // anonymous caller can read "/".
    #[test]
    fn announce_gate_matches_public_readability() {
        let announce = |rules: &[VisibilityRule], is_public: bool| {
            visibility_check(rules, is_public, OWNER, None, "/") == Decision::Allow
        };
        // Public repo, no rules → announce.
        assert!(announce(&[], true));
        // Legacy private repo (is_public false, no rules) → silent.
        assert!(!announce(&[], false));
        // Mode A whole-repo rule with no public readers → silent.
        assert!(!announce(&[rule("/", VisibilityMode::A, &[])], true));
        // Mode B public repo with a private subtree → still announce.
        assert!(announce(
            &[rule("/secret/**", VisibilityMode::B, &[])],
            true
        ));
    }

    // ── Ref-update feed gate ──────────────────────────────────────────────

    fn rec(id: &str, owner_did: &str, name: &str, is_public: bool) -> RepoRecord {
        RepoRecord {
            id: id.into(),
            name: name.into(),
            owner_did: owner_did.into(),
            description: None,
            is_public,
            default_branch: "main".into(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            disk_path: format!("/srv/{id}"),
            forked_from: None,
            machine_id: None,
        }
    }

    fn rules_for(entries: &[(&str, &[VisibilityRule])]) -> HashMap<String, Vec<VisibilityRule>> {
        entries
            .iter()
            .map(|(id, rs)| (id.to_string(), rs.to_vec()))
            .collect()
    }

    fn ref_update_row_visible(
        deduped: &[RepoRecord],
        rules: &HashMap<String, Vec<VisibilityRule>>,
        caller: Option<&str>,
        slug: &str,
    ) -> bool {
        RefUpdateRepoIndex::new(deduped, &[]).row_visible(rules, caller, slug)
    }

    #[test]
    fn feed_public_local_repo_kept_for_anon() {
        let deduped = [rec("r1", "did:key:z6MkOwner", "widget", true)];
        let rules = HashMap::new();
        assert!(ref_update_row_visible(
            &deduped,
            &rules,
            None,
            "z6MkOwner/widget"
        ));
    }

    #[test]
    fn feed_private_local_repo_dropped_for_anon_kept_for_owner() {
        let deduped = [rec("r1", "did:key:z6MkOwner", "widget", false)];
        let rules = HashMap::new();
        // Anonymous → drop.
        assert!(!ref_update_row_visible(
            &deduped,
            &rules,
            None,
            "z6MkOwner/widget"
        ));
        // Owner (full DID) → keep.
        assert!(ref_update_row_visible(
            &deduped,
            &rules,
            Some("did:key:z6MkOwner"),
            "z6MkOwner/widget"
        ));
    }

    #[test]
    fn feed_root_rule_reader_reincluded() {
        // Private repo (is_public=false) with a root rule granting a named
        // reader. Delegates to listable_at_root: anon and non-reader denied,
        // named reader allowed.
        let deduped = [rec("r1", OWNER, "widget", false)];
        let root = [rule("/", VisibilityMode::A, &["did:key:z6MkFriend"])];
        let rules = rules_for(&[("r1", &root)]);
        assert!(!ref_update_row_visible(
            &deduped,
            &rules,
            None,
            "z6MkOwner/widget"
        ));
        assert!(!ref_update_row_visible(
            &deduped,
            &rules,
            Some("did:key:z6MkStranger"),
            "z6MkOwner/widget"
        ));
        assert!(ref_update_row_visible(
            &deduped,
            &rules,
            Some("did:key:z6MkFriend"),
            "z6MkOwner/widget"
        ));
    }

    #[test]
    fn feed_alias_full_did_slug_dropped_for_anon() {
        // Owner stored full-DID; slug also carries the full-DID form. Still
        // matches (row_key normalizes to the short key) → drop. Round 1's
        // string-match would have leaked this.
        let deduped = [rec("r1", "did:key:zABC", "widget", false)];
        let rules = HashMap::new();
        assert!(!ref_update_row_visible(
            &deduped,
            &rules,
            None,
            "did:key:zABC/widget"
        ));
    }

    #[test]
    fn feed_truncated_key_slug_dropped_for_anon() {
        // Slug carries an 8-char URL-truncated prefix of the owner key; still
        // matches via prefix tolerance → drop. Round 2's get_repo path leaked.
        let deduped = [rec("r1", "did:key:zABCDEFGH", "widget", false)];
        let rules = HashMap::new();
        assert!(!ref_update_row_visible(
            &deduped,
            &rules,
            None,
            "zABCDEF/widget"
        ));
    }

    #[test]
    fn feed_mirror_coexistence_private_canonical_dropped_for_anon() {
        // Pure-level mirror-coexistence: the deduped set contains only the
        // private canonical record for (owner,name). A matching slug drops for
        // anon. (DB-level dedup survivor property is pinned separately.)
        let deduped = [rec("uuid-canonical", "did:key:z6Mkwbud", "nipmod", false)];
        let rules = HashMap::new();
        assert!(!ref_update_row_visible(
            &deduped,
            &rules,
            None,
            "z6Mkwbud/nipmod"
        ));
    }

    #[test]
    fn feed_empty_owner_slug_matches_and_drops() {
        // Slug "/name": empty owner_part → row_key "" → starts_with("") matches
        // every same-named record. Fail-safe pin for a private repo.
        let deduped = [rec("r1", "did:key:z6MkOwner", "widget", false)];
        let rules = HashMap::new();
        assert!(!ref_update_row_visible(&deduped, &rules, None, "/widget"));
    }

    #[test]
    fn feed_one_char_owner_slug_matches_and_drops() {
        // 1-char owner prefix that the private repo's key starts with → match.
        let deduped = [rec("r1", "did:key:z6MkOwner", "widget", false)];
        let rules = HashMap::new();
        assert!(!ref_update_row_visible(&deduped, &rules, None, "z/widget"));
    }

    #[test]
    fn feed_remote_slug_no_match_kept() {
        // Different owner key, no prefix relation → no local match → keep.
        let deduped = [rec("r1", "did:key:z6MkOwner", "widget", false)];
        let rules = HashMap::new();
        assert!(ref_update_row_visible(
            &deduped,
            &rules,
            None,
            "zZZZOTHER/widget"
        ));
    }

    #[test]
    fn feed_private_didweb_short_slug_dropped_for_anon() {
        // A private did:web repo must drop its row for anon when the slug arrives
        // in the short `{last-segment}/{name}` form. Post-#141 the emitter no longer
        // produces this form for did:web (normalize_owner_key keeps the full DID),
        // so this is the untrusted/crafted variant a peer can broadcast; the full-DID
        // variant the emitter now sends is covered by the next test. A did:key-aware
        // (keep-whole) rule would fail to match `alice` against `did:web:host:alice`
        // and leak.
        let deduped = [rec("r1", "did:web:host:alice", "widget", false)];
        let rules = HashMap::new();
        assert!(!ref_update_row_visible(
            &deduped,
            &rules,
            None,
            "alice/widget"
        ));
    }

    #[test]
    fn feed_cross_method_full_did_does_not_hide_a_distinct_remote_row() {
        // #144: did:web:host:alice and did:gitlawb:alice share a trailing
        // segment and a repo name, but they are different owners. Reducing
        // both to "alice" hides the remote row from anonymous callers. A
        // full `did:` slug of another method must stay visible. The private
        // repo's own full DID, a short slug, and a non-did colon form stay
        // fail-closed, including when the local row is quarantined.
        let deduped = [rec("r1", "did:web:host:alice", "widget", false)];
        let rules = HashMap::new();
        assert!(
            ref_update_row_visible(&deduped, &rules, None, "did:gitlawb:alice/widget"),
            "distinct-method full DID must not be dropped as the local private repo"
        );
        assert!(
            !ref_update_row_visible(&deduped, &rules, None, "did:web:host:alice/widget"),
            "the private repo's own full DID stays hidden from anon"
        );
        assert!(
            ref_update_row_visible(
                &deduped,
                &rules,
                Some("did:web:host:alice"),
                "did:web:host:alice/widget"
            ),
            "the owner still sees their own full-DID row"
        );
        assert!(
            !ref_update_row_visible(&deduped, &rules, None, "host:alice/widget"),
            "a non-did colon slug still fail-closes on the trailing segment"
        );
        let quarantined = [rec("q", "did:web:host:alice", "widget", false)];
        let index = RefUpdateRepoIndex::new(&[], &quarantined);
        assert!(
            !index.row_visible(&rules, None, "did:web:host:alice/widget"),
            "quarantine still hides the repo's own full DID"
        );
        assert!(
            index.row_visible(&rules, None, "did:gitlawb:alice/widget"),
            "quarantine of one method must not hide a different method's row"
        );
    }

    #[test]
    fn feed_incomplete_did_slug_still_fail_closes() {
        // `did:alice` and `did:key:` pass validate_repo_slug but are not
        // `did:<method>:<id>`. Treating them as distinct owners would show a
        // private row that the trailing-segment gate used to drop, including
        // under quarantine. A complete other-method DID stays visible.
        let rules = HashMap::new();
        let web = [rec("r1", "did:web:host:alice", "widget", false)];
        assert!(
            !ref_update_row_visible(&web, &rules, None, "did:alice/widget"),
            "incomplete did:alice still names the private did:web repo"
        );
        let key = [rec("k", "did:key:zABCDEFGH", "widget", false)];
        assert!(
            !ref_update_row_visible(&key, &rules, None, "did:key:/widget"),
            "empty did:key still fail-closes against the private key"
        );
        assert!(ref_update_row_visible(
            &web,
            &rules,
            None,
            "did:gitlawb:alice/widget"
        ));
        let quarantined = [rec("q", "did:web:host:alice", "widget", false)];
        let index = RefUpdateRepoIndex::new(&[], &quarantined);
        assert!(!index.row_visible(&rules, None, "did:alice/widget"));
        assert!(!index.row_visible(&rules, None, "did:key:/widget"));
    }

    #[test]
    fn feed_ref_update_match_edges_stay_fail_closed() {
        // Pins three regressions called out on #757: prefix leakage for did:key
        // and did:web, and incomplete `did::alice` staying on the fallback.
        let rules = HashMap::new();
        let key = [rec("k", "did:key:zABCDEFGH", "widget", false)];
        assert!(
            ref_update_row_visible(&key, &rules, None, "did:key:zZZZOTHER/widget"),
            "another did:key must not be treated as the private repo"
        );
        let web = [rec("w", "did:web:host:alice", "widget", false)];
        assert!(
            ref_update_row_visible(&web, &rules, None, "did:web:host:alice2/widget"),
            "a distinct did:web id must not be treated as the private repo"
        );
        assert!(
            !ref_update_row_visible(&web, &rules, None, "did::alice/widget"),
            "empty did method still fail-closes"
        );
        assert!(
            !ref_update_row_visible(&web, &rules, None, "did:web:host:alice:/widget"),
            "trailing-colon malformed DID uses the conservative fallback"
        );
    }

    #[test]
    fn feed_invalid_did_method_slug_fail_closes() {
        // `did:WEB:alice` passes validate_repo_slug but is not a valid DID
        // method name. It must use the trailing-segment fallback, not skip as an
        // unrelated complete owner.
        let rules = HashMap::new();
        let web = [rec("w", "did:web:host:alice", "widget", false)];
        assert!(
            !ref_update_row_visible(&web, &rules, None, "did:WEB:host:alice/widget"),
            "uppercase method still fail-closes on the private did:web repo"
        );
        assert!(
            !ref_update_row_visible(&web, &rules, None, "did:web!:host:alice/widget"),
            "punctuation in the method still fail-closes"
        );
        assert!(ref_update_row_visible(
            &web,
            &rules,
            None,
            "did:gitlawb:alice/widget"
        ));
        let quarantined = [rec("q", "did:web:host:alice", "widget", false)];
        let index = RefUpdateRepoIndex::new(&[], &quarantined);
        assert!(!index.row_visible(&rules, None, "did:WEB:host:alice/widget"));
    }

    #[test]
    fn feed_malformed_did_key_extra_colon_fail_closes() {
        // `did:key:extra:zABCDEF` passes slug validation but is not a single key
        // segment. It must use the trailing-segment fallback, not return early as
        // a distinct complete owner (which would bypass quarantine/visibility).
        let rules = HashMap::new();
        let key = [rec("k", "did:key:zABCDEFGH", "widget", false)];
        assert!(
            !ref_update_row_visible(&key, &rules, None, "did:key:extra:zABCDEF/widget"),
            "malformed did:key with extra colon segments still fail-closes"
        );
        let quarantined = [rec("q", "did:key:zABCDEFGH", "widget", false)];
        let index = RefUpdateRepoIndex::new(&[], &quarantined);
        assert!(!index.row_visible(&rules, None, "did:key:extra:zABCDEF/widget"));
    }

    #[test]
    fn feed_truncated_did_key_slug_dropped_for_anon() {
        // An exact compare would miss a did:key slug truncated to 8 chars and
        // leak it. did:key slugs use the fallback, which prefix-matches the key.
        let rules = HashMap::new();
        let full = [rec("r1", "did:key:zABCDEFGH", "widget", false)];
        assert!(!ref_update_row_visible(
            &full,
            &rules,
            None,
            "did:key:zABCDEF/widget"
        ));
        let bare = [rec("m", "zABCDEFGH", "widget", false)];
        assert!(!ref_update_row_visible(
            &bare,
            &rules,
            None,
            "did:key:zABCDEF/widget"
        ));
    }

    #[test]
    fn feed_did_key_slug_uses_bare_key_fallback() {
        // `did:key:alice` collapses to the bare key `alice` (did_matches strips
        // `did:key:`), and a bare `alice/widget` slug fail-closes against a
        // private `did:web:host:alice` repo. The did:key spelling must too. A
        // real key that shares nothing with the private owner stays visible.
        let rules = HashMap::new();
        let web = [rec("w", "did:web:host:alice", "widget", false)];
        assert!(
            !ref_update_row_visible(&web, &rules, None, "did:key:alice/widget"),
            "did:key:alice is the bare alice slug and names the private repo"
        );
        assert!(ref_update_row_visible(
            &web,
            &rules,
            None,
            "did:key:z6MkDistinctKey/widget"
        ));
        let quarantined = [rec("q", "did:web:host:alice", "widget", false)];
        let index = RefUpdateRepoIndex::new(&[], &quarantined);
        assert!(!index.row_visible(&rules, None, "did:key:alice/widget"));
    }

    #[test]
    fn feed_complete_slug_against_non_did_record_fail_closes() {
        // Only two complete non-key DIDs skip the fallback. A legacy mirror
        // stored under a bare `user` owner, or a did:key owner, is not one, so
        // a complete slug that shares its trailing segment still hits it.
        let rules = HashMap::new();
        let mirror = [rec("m", "user", "widget", false)];
        let index = RefUpdateRepoIndex::new(&[], &mirror);
        assert!(!index.row_visible(&rules, None, "did:web:host:user/widget"));
        let key = [rec("k", "did:key:zABCDEFGH", "widget", false)];
        assert!(!ref_update_row_visible(
            &key,
            &rules,
            None,
            "did:gitlawb:zABCDEFGH/widget"
        ));
    }

    #[test]
    fn feed_invalid_owner_id_falls_back_for_active_and_quarantined_repos() {
        let local = [rec("w", "did:web:example.com:alice", "widget", false)];
        let rules = HashMap::new();
        let long_label = "a".repeat(64);
        for index in [
            RefUpdateRepoIndex::new(&local, &[]),
            RefUpdateRepoIndex::new(&[], &local),
        ] {
            for owner in [
                "did:web:127.0.0.1:alice",
                "did:web:127.1:alice",
                "did:web:0x7f.1:alice",
                "did:web:2130706433:alice",
                "did:web:example.com:alice:.",
                "did:web:example.com:alice::x",
                "did:web:example.com:ali:.:other",
                "did:web:example.com:alice2:.:other",
                "did:web:bad_host:alice",
                "did:web:sub.-invalid:alice",
                "did:web:invalid-.test:alice",
                "did:web:.example:alice",
                "did:web:example..com:alice",
                &format!("did:web:{long_label}.test:alice"),
                "did:gitlawb:invalid!:alice",
                "did:web:example.com:invalid!:alice",
            ] {
                assert!(
                    !index.row_visible(&rules, None, &format!("{owner}/widget")),
                    "{owner}"
                );
            }
        }
    }

    #[test]
    fn feed_exact_non_web_owner_hidden_for_active_and_quarantined_repos() {
        let local = [rec("r", "did:gitlawb:alice", "widget", false)];
        for index in [
            RefUpdateRepoIndex::new(&local, &[]),
            RefUpdateRepoIndex::new(&[], &local),
        ] {
            assert!(!index.row_visible(&HashMap::new(), None, "did:gitlawb:alice/widget"));
        }
    }

    #[test]
    fn feed_same_method_non_web_alias_fail_closes_for_active_and_quarantined_repos() {
        // Outside did:web, two spellings of one method can name the same
        // owner: did:ethr accepts a network-less id, `mainnet`, or `0x1`.
        // Bytes that differ within one non-web method are not proof of a
        // distinct owner, so each id segment is checked against the record
        // key, and an appended segment cannot hide the match. Another method
        // with the same trailing key stays visible (#144).
        let addr = "0xb9c5714089478a327f09197987f16f9e5d936e8a";
        let local = [rec("e", &format!("did:ethr:{addr}"), "widget", false)];
        for index in [
            RefUpdateRepoIndex::new(&local, &[]),
            RefUpdateRepoIndex::new(&[], &local),
        ] {
            for owner in [
                format!("did:ethr:mainnet:{addr}"),
                format!("did:ethr:0x1:{addr}"),
                format!("did:ethr:{addr}:x"),
            ] {
                assert!(
                    !index.row_visible(&HashMap::new(), None, &format!("{owner}/widget")),
                    "{owner}"
                );
            }
            assert!(index.row_visible(
                &HashMap::new(),
                None,
                &format!("did:gitlawb:{addr}/widget")
            ));
        }
    }

    #[test]
    fn feed_equivalent_did_web_spelling_fail_closes() {
        // DNS hostnames are case-insensitive and may carry a trailing root
        // dot, so these spell the private repo's own owner. An empty or
        // dot-only `:` segment is not a complete DID. All stay hidden, also
        // under quarantine; a distinct owner (`alice2`) stays visible.
        let rules = HashMap::new();
        let web = [rec("w", "did:web:example.com:alice", "widget", false)];
        let quarantined = [rec("q", "did:web:example.com:alice", "widget", false)];
        let index = RefUpdateRepoIndex::new(&[], &quarantined);
        for slug in [
            "did:web:EXAMPLE.COM:alice/widget",
            "did:web:example.com.:alice/widget",
            "did:web:example.com::alice/widget",
            "did:web:example.com:.:alice/widget",
        ] {
            assert!(!ref_update_row_visible(&web, &rules, None, slug), "{slug}");
            assert!(!index.row_visible(&rules, None, slug), "{slug} quarantined");
        }
        // Only the host is case-insensitive: a path that differs in case is a
        // different owner. A distinct DNS host with the same path stays visible too.
        for slug in [
            "did:web:example.com:alice2/widget",
            "did:web:example.com:Alice/widget",
            "did:web:other-host.test:alice/widget",
            "did:web:127.example:alice/widget",
            "did:web:example.com:bob:.:other/widget",
        ] {
            assert!(ref_update_row_visible(&web, &rules, None, slug), "{slug}");
            assert!(index.row_visible(&rules, None, slug), "{slug} quarantined");
        }
    }

    #[test]
    fn feed_multi_segment_did_slug_dropped_for_anon() {
        // A private repo owned by a multi-segment DID must also fail closed under
        // its own full-DID slug. Post-#141 this IS the form the emitter broadcasts
        // (normalize_owner_key keeps non-did:key methods whole), and a peer can craft
        // it too. `ref_update_same_did` treats that exact DID as this repo. A different
        // method that only shares the trailing segment does not (#144).
        let deduped = [rec("r1", "did:web:host:user", "widget", false)];
        let rules = HashMap::new();
        assert!(!ref_update_row_visible(
            &deduped,
            &rules,
            None,
            "did:web:host:user/widget"
        ));
    }

    #[test]
    fn feed_multi_segment_did_slug_kept_for_public() {
        // An exact full-DID match on a public repo stays visible to anonymous readers.
        let deduped = [rec("r1", "did:web:host:user", "widget", true)];
        let rules = HashMap::new();
        assert!(ref_update_row_visible(
            &deduped,
            &rules,
            None,
            "did:web:host:user/widget"
        ));
    }

    #[test]
    fn feed_malformed_slug_no_slash_kept_no_panic() {
        let deduped = [rec("r1", "did:key:z6MkOwner", "widget", false)];
        let rules = HashMap::new();
        assert!(ref_update_row_visible(&deduped, &rules, None, "noslug"));
    }

    #[test]
    fn feed_empty_deduped_set_keeps_any_slug() {
        let deduped: [RepoRecord; 0] = [];
        let rules = HashMap::new();
        assert!(ref_update_row_visible(
            &deduped,
            &rules,
            None,
            "z6MkOwner/widget"
        ));
        assert!(ref_update_row_visible(&deduped, &rules, None, "anything"));
    }

    // The shared slug matcher underpinning both the feed gate and the collector's
    // quarantine drop: it must recognize a repo's own row across every owner-DID
    // form (bare short key, full did:key, URL-truncated prefix) and must not
    // over-match a different name or an unrelated owner. The quarantine drop calls
    // this directly, so its match contract is load-bearing for withholding a
    // quarantined mirror from a caller who matches the mirror's owner_did.
    #[test]
    fn names_repo_matches_owner_forms_and_rejects_mismatches() {
        // Bare short owner key (the form upsert_mirror_repo stores).
        let bare = rec("m", "z6MkQuar", "secret", false);
        assert!(ref_update_row_names_repo(&bare, "z6MkQuar/secret"));
        // Full did:key owner; the short-segment slug still matches via last-segment.
        let full = rec("c", "did:key:z6MkQuar", "secret", false);
        assert!(ref_update_row_names_repo(&full, "z6MkQuar/secret"));
        assert!(ref_update_row_names_repo(&full, "did:key:z6MkQuar/secret"));
        // URL-truncated 8-char prefix slug → prefix-tolerant match.
        let long = rec("l", "did:key:z6MkQuarLONGKEY", "secret", false);
        assert!(ref_update_row_names_repo(&long, "z6MkQuar/secret"));
        // Different name, different owner, and no-slash → no match.
        assert!(!ref_update_row_names_repo(&bare, "z6MkQuar/other"));
        assert!(!ref_update_row_names_repo(&bare, "z6MkOther/secret"));
        assert!(!ref_update_row_names_repo(&bare, "noslash"));
    }

    /// The ref-update feed loads gate inputs by the name this helper returns, and the
    /// index matches on the same split. A different split on either side (owner half
    /// included, first `/` instead of last) would load nothing for a local repo and
    /// pass its rows through as remote.
    #[test]
    fn ref_update_slug_name_takes_the_last_segment() {
        assert_eq!(ref_update_slug_name("a/b/c"), Some("c"));
        assert_eq!(ref_update_slug_name("did:key:z6Mk/x"), Some("x"));
        assert_eq!(ref_update_slug_name("owner/"), Some(""));
        assert_eq!(ref_update_slug_name("noslash"), None);
    }

    #[test]
    fn feed_checks_every_same_name_candidate() {
        let deduped = [
            rec("public", "did:key:team-public", "widget", true),
            rec("private", "did:web:host:team-private", "widget", false),
            rec("case", "did:key:team", "Widget", false),
        ];
        let quarantined = [
            rec("unrelated", "did:key:other", "widget", true),
            rec("quarantined", "did:key:team-quarantined", "widget", true),
        ];
        let rules = HashMap::new();
        let active = RefUpdateRepoIndex::new(&deduped, &[]);
        assert!(!active.row_visible(&rules, None, "team/widget"));
        let caller = Some("did:web:host:team-private");
        assert!(active.row_visible(&rules, caller, "team/widget"));
        let all = RefUpdateRepoIndex::new(&deduped, &quarantined);
        assert!(!all.row_visible(&rules, caller, "team/widget"));
        assert!(!all.row_visible(
            &rules,
            Some("did:key:team-quarantined"),
            "team-quarantined/widget"
        ));
        assert!(all.row_visible(&rules, None, "team-public/widget"));
        assert!(all.row_visible(&rules, None, "team-public/WIDGET"));
    }

    // The unindexed collector's quarantine scan and root gate from main.
    fn full_scan_row_visible(
        deduped: &[RepoRecord],
        quarantined: &[RepoRecord],
        rules_by_repo: &HashMap<String, Vec<VisibilityRule>>,
        caller: Option<&str>,
        row_repo: &str,
    ) -> bool {
        if quarantined
            .iter()
            .any(|q| ref_update_row_names_repo(q, row_repo))
        {
            return false;
        }
        if row_repo.rsplit_once('/').is_none() {
            return true;
        }
        for record in deduped {
            if !ref_update_row_names_repo(record, row_repo) {
                continue;
            }
            let rules = rules_by_repo
                .get(&record.id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if !listable_at_root(rules, record.is_public, &record.owner_did, caller) {
                return false;
            }
        }
        true
    }

    fn filter_ref_update_window(
        rows: &[(usize, String)],
        mut visible: impl FnMut(&str) -> bool,
    ) -> Vec<&(usize, String)> {
        rows.iter().filter(|(_, slug)| visible(slug)).collect()
    }

    #[test]
    fn feed_index_matches_full_scan_rows_and_order() {
        use rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};

        let mut rng = StdRng::seed_from_u64(0x2137);
        let mut deduped = Vec::new();
        let mut quarantined = Vec::new();
        let mut rules = HashMap::new();
        for name in 0..4096 {
            for owner in ["team-alice", "team-bob", "unrelated"] {
                let id = format!("{name}-{owner}");
                let record = rec(
                    &id,
                    &format!("did:web:host:{owner}"),
                    &format!("repo-{name}"),
                    rng.gen_bool(0.4),
                );
                if rng.gen_bool(0.1) {
                    quarantined.push(record);
                } else {
                    if rng.gen_bool(0.25) {
                        let mode = if rng.gen_bool(0.5) {
                            VisibilityMode::A
                        } else {
                            VisibilityMode::B
                        };
                        rules.insert(id, vec![rule("/", mode, &["did:key:friend"])]);
                    }
                    deduped.push(record);
                }
            }
        }
        deduped.shuffle(&mut rng);
        quarantined.shuffle(&mut rng);
        let rows: Vec<_> = (0..2048)
            .rev()
            .map(|id| {
                let name = rng.gen_range(0..4608);
                let owner = [
                    "team",
                    "team-alice",
                    "team-bob-long",
                    "did:key:team-b",
                    "",
                    "remote",
                ]
                .choose(&mut rng)
                .unwrap();
                let slug = if rng.gen_bool(0.02) {
                    format!("repo-{name}")
                } else {
                    format!("{owner}/repo-{name}")
                };
                (id, slug)
            })
            .collect();
        let repos = RefUpdateRepoIndex::new(&deduped, &quarantined);
        for caller in [
            None,
            Some("did:web:host:team-alice"),
            Some("did:key:friend"),
        ] {
            let before = filter_ref_update_window(&rows, |slug| {
                full_scan_row_visible(&deduped, &quarantined, &rules, caller, slug)
            });
            let after =
                filter_ref_update_window(&rows, |slug| repos.row_visible(&rules, caller, slug));
            assert!(!before.is_empty() && before.len() < rows.len());
            assert_eq!(after, before, "caller: {caller:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "release-mode timing harness"]
    fn bench_ref_update_visibility() {
        use std::hint::black_box;
        use std::time::{Duration, Instant};

        fn thread_cpu() -> Duration {
            let mut time = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: time is a valid, writable timespec.
            assert_eq!(
                unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) },
                0
            );
            Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
        }

        fn sample(mut f: impl FnMut() -> usize) -> (Duration, Duration) {
            let cpu = thread_cpu();
            let wall = Instant::now();
            assert_eq!(black_box(f()), 128);
            let elapsed = wall.elapsed();
            (thread_cpu() - cpu, elapsed)
        }

        fn report(label: &str, calls: usize, mut samples: Vec<(Duration, Duration)>) {
            let cpu = samples
                .iter()
                .map(|(cpu, _)| cpu.as_secs_f64())
                .sum::<f64>();
            samples.sort_unstable_by_key(|(_, wall)| *wall);
            let p95 = samples[samples.len() * 95 / 100 - 1].1;
            println!(
                "{label}: {calls} matcher calls/window, {:.3} ms mean thread CPU/window, {:.3} ms p95 wall/window",
                1000.0 * cpu / samples.len() as f64,
                1000.0 * p95.as_secs_f64(),
            );
        }

        const ACTIVE: usize = 30_000;
        const QUARANTINED: usize = 2_000;
        let deduped: Vec<_> = (0..ACTIVE)
            .map(|i| {
                let id = format!("a{i}");
                match i % 16 {
                    0 => rec(
                        &id,
                        "did:key:team-other",
                        &format!("private-{}", i / 16),
                        true,
                    ),
                    1 => rec(
                        &id,
                        "did:key:team-private",
                        &format!("private-{}", i / 16),
                        false,
                    ),
                    _ => rec(&id, OWNER, &format!("active-{i}"), true),
                }
            })
            .collect();
        let quarantined: Vec<_> = (0..QUARANTINED)
            .map(|i| {
                let id = format!("q{i}");
                match i % 15 {
                    0 => rec(&id, "did:key:other", &format!("mirror-{}", i / 15), true),
                    1 => rec(
                        &id,
                        "did:web:host:team-mirror",
                        &format!("mirror-{}", i / 15),
                        true,
                    ),
                    _ => rec(&id, OWNER, &format!("quarantined-{i}"), true),
                }
            })
            .collect();
        let rows: Vec<_> = (0..2048)
            .rev()
            .map(|id| {
                let slug = match id % 16 {
                    0 => format!("remote/off-node-{id}"),
                    1 => format!("team/mirror-{}", id / 16),
                    offset => format!("team/private-{}", (id / 16) * 14 + offset - 2),
                };
                (id, slug)
            })
            .collect();
        let rules = HashMap::new();
        let before = || {
            filter_ref_update_window(black_box(&rows), |slug| {
                full_scan_row_visible(&deduped, &quarantined, &rules, None, slug)
            })
        };
        let after = || {
            let repos = RefUpdateRepoIndex::new(black_box(&deduped), black_box(&quarantined));
            filter_ref_update_window(black_box(&rows), |slug| {
                repos.row_visible(&rules, None, slug)
            })
        };
        assert_eq!(before(), after());
        let mut old_samples = Vec::new();
        let mut new_samples = Vec::new();
        for i in 0..40 {
            let mut old = || old_samples.push(sample(|| black_box(before()).len()));
            let mut new = || new_samples.push(sample(|| black_box(after()).len()));
            if i % 2 == 0 {
                old();
                new();
            } else {
                new();
                old();
            }
        }
        // Count calls from the fixture positions, without instrumenting the timed gates.
        let remote_calls = 128 * (ACTIVE + QUARANTINED);
        let mirror_calls: usize = (0..128).map(|i| i * 15 + 2).sum();
        let private_calls: usize = (0..1792).map(|i| QUARANTINED + i * 16 + 2).sum();
        report(
            "before",
            remote_calls + mirror_calls + private_calls,
            old_samples,
        );
        report("after", (128 + 1792) * 2, new_samples);
    }

    // #101: a deny rule must withhold a path that denotes the same characters in
    // a different Unicode normalization form. Without NFC normalization at the
    // matcher seam, an NFC-authored rule byte-compares unequal to an NFD-stored
    // path and the blob leaks on the replication path.
    #[test]
    fn matcher_withholds_across_nfc_nfd_normalization_skew() {
        // "é" composed (NFC, U+00E9) in the rule; decomposed (NFD, e + U+0301)
        // in the committed path.
        let nfc_rule = "/s\u{00e9}cret/**";
        let nfd_path = "/se\u{0301}cret/key.pem";
        let rules = [rule(nfc_rule, VisibilityMode::B, &["did:key:z6MkFriend"])];
        assert_eq!(
            visibility_check(&rules, true, OWNER, None, nfd_path),
            Decision::Deny,
            "NFC-authored deny rule must withhold the canonically-equivalent NFD path"
        );

        // Mirror: rule authored NFD, path committed NFC.
        let nfd_rule = "/se\u{0301}cret/**";
        let nfc_path = "/s\u{00e9}cret/key.pem";
        let rules2 = [rule(nfd_rule, VisibilityMode::B, &["did:key:z6MkFriend"])];
        assert_eq!(
            visibility_check(&rules2, true, OWNER, None, nfc_path),
            Decision::Deny,
            "NFD-authored deny rule must withhold the canonically-equivalent NFC path"
        );

        // A genuinely different path is still allowed (no over-withholding).
        assert_eq!(
            visibility_check(&rules, true, OWNER, None, "/public/x.txt"),
            Decision::Allow
        );
    }
}
