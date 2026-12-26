//! Proof-of-work solver for the iCaptcha answer step.
//!
//! iCaptcha requires a small proof-of-work with each answer so that minting a
//! proof costs CPU — a per-proof cost a distributed abuser cannot dodge by
//! rotating IPs. The work is bound to the per-challenge id: find a `nonce` such
//! that `sha256("{challenge}:{nonce}")` has at least `difficulty` leading zero
//! bits. This mirrors `icaptcha/src/pow.ts`.
//!
//! At the service default (~20 bits) this is well under a second for a single
//! solve. The service is not trusted to keep it there: a difficulty above
//! [`MAX_DIFFICULTY`] is refused, the search is capped, and the challenge string
//! is hashed once so its length does not multiply the work.

use sha2::{Digest, Sha256};

/// PoW parameters advertised by the service in a challenge (mirrors the
/// service's `PowChallenge`).
#[derive(Debug, Clone, serde::Deserialize)]
pub struct PowChallenge {
    /// Only `sha256-leading-zero-bits` is understood; other algorithms are
    /// rejected by [`solve`] rather than silently mis-solved.
    pub algorithm: String,
    /// The string to hash against (the per-challenge id).
    pub challenge: String,
    /// Required leading zero bits.
    pub difficulty: u32,
}

/// Highest difficulty this client will work on: 16 times the expected work of
/// the ~20-bit service default.
pub const MAX_DIFFICULTY: u32 = 24;

/// Hard cap on nonce search iterations. 2^26 ≈ 67M solves a target at
/// [`MAX_DIFFICULTY`] (~17M expected hashes) about 98% of the time while
/// bounding an unlucky search.
const MAX_ITERS: u64 = 1 << 26;

const ALGORITHM: &str = "sha256-leading-zero-bits";

/// Leading zero bits of a byte slice.
fn leading_zero_bits(bytes: &[u8]) -> u32 {
    let mut bits = 0;
    for &b in bytes {
        if b == 0 {
            bits += 8;
        } else {
            bits += b.leading_zeros();
            break;
        }
    }
    bits
}

/// sha256(`{challenge}:{nonce}`), the check the service runs on a solution.
#[cfg(test)]
fn pow_hash(challenge: &str, nonce: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(challenge.as_bytes());
    hasher.update(b":");
    hasher.update(nonce.as_bytes());
    hasher.finalize().into()
}

/// Solve the PoW, returning a nonce whose hash meets the difficulty. Returns
/// `None` for an unknown algorithm, a difficulty above [`MAX_DIFFICULTY`], or if
/// no nonce is found within the iteration cap.
pub fn solve(pow: &PowChallenge) -> Option<String> {
    if pow.algorithm != ALGORITHM {
        tracing::warn!(algorithm = %pow.algorithm, "unknown iCaptcha PoW algorithm; cannot solve");
        return None;
    }
    if pow.difficulty > MAX_DIFFICULTY {
        tracing::warn!(
            difficulty = pow.difficulty,
            max_difficulty = MAX_DIFFICULTY,
            "iCaptcha PoW difficulty is above the accepted maximum"
        );
        return None;
    }
    // No special case for difficulty 0: the loop's first nonce already clears
    // a zero-bit target, and returning a literal nonce here reads to CodeQL as
    // hard-coded cryptographic material.
    let mut prefix = Sha256::new();
    prefix.update(pow.challenge.as_bytes());
    prefix.update(b":");
    for i in 0..MAX_ITERS {
        let nonce = format!("{i:x}");
        let hash = prefix.clone().chain_update(nonce.as_bytes()).finalize();
        if leading_zero_bits(&hash) >= pow.difficulty {
            return Some(nonce);
        }
    }
    tracing::warn!(
        difficulty = pow.difficulty,
        max_iters = MAX_ITERS,
        "iCaptcha PoW not solved within iteration cap"
    );
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pow(challenge: &str, difficulty: u32) -> PowChallenge {
        PowChallenge {
            algorithm: ALGORITHM.to_string(),
            challenge: challenge.to_string(),
            difficulty,
        }
    }

    #[test]
    fn leading_zero_bits_counts_across_bytes() {
        assert_eq!(leading_zero_bits(&[0xff]), 0);
        assert_eq!(leading_zero_bits(&[0x7f]), 1);
        assert_eq!(leading_zero_bits(&[0x01]), 7);
        assert_eq!(leading_zero_bits(&[0x00, 0xff]), 8);
        assert_eq!(leading_zero_bits(&[0x00, 0x01]), 15);
    }

    #[test]
    fn solves_and_the_solution_verifies() {
        let p = pow("challenge-abc", 12);
        let nonce = solve(&p).expect("should solve a 12-bit target");
        assert!(leading_zero_bits(&pow_hash(&p.challenge, &nonce)) >= 12);
    }

    #[test]
    fn solution_is_bound_to_the_challenge() {
        // A nonce solving one challenge should (overwhelmingly) not solve another
        // at the same difficulty — the work is challenge-specific.
        let nonce = solve(&pow("challenge-A", 12)).unwrap();
        assert!(leading_zero_bits(&pow_hash("challenge-B", &nonce)) < 12);
    }

    #[test]
    fn rejects_unknown_algorithm() {
        let mut p = pow("c", 8);
        p.algorithm = "scrypt".to_string();
        assert!(solve(&p).is_none());
    }

    #[test]
    fn zero_difficulty_is_trivially_solved() {
        assert_eq!(solve(&pow("c", 0)).as_deref(), Some("0"));
    }

    /// sha256("c2580320:0") has exactly 25 leading zero bits, so the first nonce
    /// tried solves it. Only the ceiling can make `solve` refuse.
    const EASY_25_BIT_CHALLENGE: &str = "c2580320";

    #[test]
    fn refuses_a_difficulty_above_the_ceiling() {
        // `solve` tries nonces in order from zero, so asking it at the ceiling
        // yields the vector's first nonce. Derive it rather than hard-coding a
        // nonce: CodeQL flags a literal nonce as cryptographic key material,
        // and the derived value proves the same thing.
        let first = solve(&pow(EASY_25_BIT_CHALLENGE, 24)).expect("the ceiling is solvable");
        assert_eq!(first, "0", "vector must be solvable at the first nonce");
        assert_eq!(
            leading_zero_bits(&pow_hash(EASY_25_BIT_CHALLENGE, &first)),
            25,
            "vector must clear the next bit too, so only the ceiling refuses"
        );
        for difficulty in [25, u32::MAX] {
            assert_eq!(
                solve(&pow(EASY_25_BIT_CHALLENGE, difficulty)),
                None,
                "difficulty {difficulty} was accepted"
            );
        }
    }

    /// The service picks the challenge string, so its length must not multiply
    /// the cost of every nonce. Measured against full hashes of the same string
    /// so the check does not depend on the machine or the build profile.
    #[test]
    fn a_long_challenge_is_not_rehashed_for_every_nonce() {
        let long = format!("5-{}", "x".repeat(60_000));
        let started = std::time::Instant::now();
        for i in 0..128 {
            std::hint::black_box(pow_hash(&long, &format!("{i:x}")));
        }
        let budget = started.elapsed();

        let started = std::time::Instant::now();
        let nonce = solve(&pow(&long, 12));
        let took = started.elapsed();
        assert_eq!(nonce.as_deref(), Some("10b4"), "vector needs 4277 nonces");
        assert!(
            took < budget,
            "4277 nonces cost more than 128 full hashes: {took:?} vs {budget:?}"
        );
    }
}
