#![no_main]

use libfuzzer_sys::fuzz_target;
use twigpine_core::receive_pack::parse_ref_updates;

// git receive-pack command list: pkt-line framing, object ids, ref names and
// the capability section after NUL. Both the permissive (serving) and strict
// (detached-proof) modes are attacker-reachable.
fuzz_target!(|data: &[u8]| {
    let _ = parse_ref_updates(data, false);
    let _ = parse_ref_updates(data, true);
});
