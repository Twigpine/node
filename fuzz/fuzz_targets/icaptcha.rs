#![no_main]

use icaptcha_client::Challenge;
use libfuzzer_sys::fuzz_target;

// iCaptcha service responses: the challenge JSON (including the optional PoW
// block) and the prompt text handed to the deterministic solvers. The PoW
// solver itself is not called: a hostile difficulty would spin to its cap.
fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<Challenge>(data);
    let _ = serde_json::from_slice::<icaptcha_client::pow::PowChallenge>(data);
    if let Ok(prompt) = std::str::from_utf8(data) {
        for kind in ["arithmetic", "algebra", "sequence"] {
            let _ = icaptcha_client::solvers::solve(kind, prompt);
        }
    }
});
