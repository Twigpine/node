use std::net::IpAddr;

/// The `http.curloptResolve` entries pinning `host:port` to `addrs`.
/// Callers must validate the entire answer set and refuse empty sets first.
///
/// There is deliberately no `+` prefix: that expiring-entry form arrived in
/// libcurl 7.75, and an older libcurl reads the `+` as part of the hostname,
/// so the entry never matches and git falls back to DNS at connect time.
/// The Git 2.37 floor does not imply a libcurl that understands `+`.
///
/// A comma-separated address list needs libcurl 7.59; older versions reject
/// the whole entry and would re-resolve at connect time. Duplicate host:port
/// entries also have opposite semantics: libcurl 7.59/7.60 keep the first one,
/// while 7.61+ keep the last. Emit the full list at both ends with a single
/// checked address in the middle, so each generation keeps a valid pin:
/// pre-7.59 rejects both lists and keeps the single address, 7.59/7.60 keep
/// the first list, and 7.61+ keep the last. None can fall back to DNS.
///
/// The single-address entry writes an IPv6 address without brackets: libcurl
/// before 7.57 rejects `[addr]`, which would leave an IPv6-only answer with no
/// pin, and every version accepts the bare form in a single-address entry. The
/// lists keep brackets because only 7.59+ reads them.
pub(crate) fn resolve_pins(host: &str, port: u16, mut addrs: Vec<IpAddr>) -> Vec<String> {
    addrs.sort_unstable();
    let single = format!("{host}:{port}:{}", addrs[0]);
    if addrs.len() == 1 {
        return vec![single];
    }
    let list = addrs
        .iter()
        .map(|ip| match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        })
        .collect::<Vec<_>>()
        .join(",");
    let full = format!("{host}:{port}:{list}");
    vec![full.clone(), single, full]
}
