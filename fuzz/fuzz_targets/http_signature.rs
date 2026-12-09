#![no_main]

use libfuzzer_sys::fuzz_target;
use twigpine_core::http_sig::HttpSignature;

// Signature header parsing: a NUL separates the Signature-Input value from the
// Signature value, mirroring the two attacker-controlled headers.
fuzz_target!(|data: &[u8]| {
    let Some(nul) = data.iter().position(|b| *b == 0) else {
        return;
    };
    let (input, header) = data.split_at(nul);
    let header = &header[1..];
    if let (Ok(input), Ok(header)) = (std::str::from_utf8(input), std::str::from_utf8(header)) {
        let _ = HttpSignature::parse(input, header);
    }
});
