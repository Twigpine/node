#![no_main]

use libfuzzer_sys::fuzz_target;
use twigpine_core::url_scheme::same_resource;

// HTTP URL/path parsing reachable from request paths and capability
// resources: authority derivation, resource paths, and scheme stripping.
fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let _ = twigpine_core::http_sig::authority_from_url(s);
    let _ = twigpine_core::ucan::push::parse_repo_resource(s);
    let _ = twigpine_core::url_scheme::strip_scheme(s);
    let _ = twigpine_core::url_scheme::strip_resource_prefix(s);
    // Both scheme spellings of the same resource must compare equal.
    let twigpine = format!("twigpine://repos/{s}");
    let gitlawb = format!("gitlawb://repos/{s}");
    assert!(same_resource(&twigpine, &gitlawb));
    assert!(same_resource(&gitlawb, &twigpine));
});
