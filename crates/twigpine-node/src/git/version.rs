//! `git --version` parsing shared by the peer sync and upstream mirror
//! workers. Each caller runs the probe under its own subprocess policy and
//! decides what an unreadable version means.

/// Oldest git with `http.curloptResolve`, needed to pin a resolved hostname.
pub(crate) const MIN_CURL_OPT_RESOLVE_GIT: (u64, u64) = (2, 37);

/// Major and minor version from `git --version` output, read from the first
/// whitespace-separated token that starts with a digit.
pub(crate) fn parse_git_version(output: &str) -> Option<(u64, u64)> {
    let version = output.split_whitespace().find(|part| {
        part.as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_digit())
    })?;
    let mut parts = version.split('.');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_major_and_minor_past_vendor_suffixes() {
        for (output, want) in [
            ("git version 2.37.0", (2, 37)),
            ("git version 2.39.5 (Apple Git-154)", (2, 39)),
            ("git version 2.43.0.windows.1", (2, 43)),
            ("git version 2.45.1.rc0\n", (2, 45)),
            ("git version 3.0", (3, 0)),
        ] {
            assert_eq!(parse_git_version(output), Some(want), "{output:?}");
        }
    }

    #[test]
    fn malformed_output_has_no_version() {
        for output in [
            "",
            "not git",
            "git version",
            "git version 2",
            "git version 2.",
            "git version 2.x",
            "git version 99999999999999999999.1",
        ] {
            assert_eq!(parse_git_version(output), None, "{output:?}");
        }
    }

    #[test]
    fn hostname_pinning_floor_is_2_37() {
        assert!((2, 36) < MIN_CURL_OPT_RESOLVE_GIT);
        assert!((2, 37) >= MIN_CURL_OPT_RESOLVE_GIT);
        assert!((3, 0) > MIN_CURL_OPT_RESOLVE_GIT);
    }
}
