//! Detached receive-pack authorization. A signed Merkle root commits to the
//! complete, canonical command set; each receipt can disclose only its own
//! transition and an inclusion path, not the other (possibly rejected) refs.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::did::Did;
use crate::encrypted_manifest::canonical_owner_key;
use crate::identity::{verify, Keypair};
use crate::receive_pack::{RefUpdate, MAX_REF_UPDATES};

pub const HEADER: &str = "twigpine-push-evidence";
const DOMAIN: &str = "twigpine/git-receive-pack";
const VERSION: u32 = 1;
type Hash = [u8; 32];

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Claim {
    version: u32,
    owner: String,
    repo: String,
    nonce: String,
    count: usize,
    root: Hash,
}

impl Claim {
    fn signing_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&(DOMAIN, self)).expect("claim contains only JSON values")
    }

    fn verify(&self, signature: &str, pusher: &Did) -> bool {
        if self.version != VERSION || signature.len() != 86 {
            return false;
        }
        let Ok(key) = pusher.to_verifying_key() else {
            return false;
        };
        let Some(signature) = URL_SAFE_NO_PAD
            .decode(signature)
            .ok()
            .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
        else {
            return false;
        };
        verify(&key, &self.signing_bytes(), &signature).is_ok()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PushEvidence {
    claim: Claim,
    signature: String,
    leaves: Vec<Hash>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransitionEvidence {
    claim: Claim,
    signature: String,
    index: usize,
    siblings: Vec<Hash>,
}

impl TransitionEvidence {
    /// The pusher DID and destination must come from the verifier, not this
    /// artifact. This proves authorization, not that the ref landed.
    pub fn verify(&self, pusher: &Did, owner: &str, repo: &str, update: &RefUpdate) -> bool {
        let count = self.claim.count;
        if !(1..=MAX_REF_UPDATES).contains(&count)
            || self.index >= count
            || self.siblings.len() != count.next_power_of_two().trailing_zeros() as usize
            || self.claim.owner != canonical_owner_key(owner)
            || self.claim.repo != repo
        {
            return false;
        }
        let mut index = self.index;
        let mut hash = leaf(update);
        for sibling in &self.siblings {
            hash = if index & 1 == 0 {
                parent(&hash, sibling)
            } else {
                parent(sibling, &hash)
            };
            index >>= 1;
        }
        hash == self.claim.root && self.claim.verify(&self.signature, pusher)
    }
}

impl PushEvidence {
    fn from_commands(owner: &str, repo: &str, nonce: &str, updates: &[RefUpdate]) -> Option<Self> {
        if !(1..=MAX_REF_UPDATES).contains(&updates.len()) {
            return None;
        }
        let mut leaves: Vec<Hash> = updates.iter().map(leaf).collect();
        leaves.sort_unstable();
        leaves.dedup();
        let tree = Tree::new(&leaves);
        Some(Self {
            claim: Claim {
                version: VERSION,
                owner: canonical_owner_key(owner).to_string(),
                repo: repo.to_string(),
                nonce: nonce.to_string(),
                count: leaves.len(),
                root: tree.root(),
            },
            signature: String::new(),
            leaves,
        })
    }

    /// Only the signature travels in the header, independent of push size.
    pub fn sign(
        pusher: &Keypair,
        owner: &str,
        repo: &str,
        nonce: &str,
        updates: &[RefUpdate],
    ) -> Option<String> {
        let proof = Self::from_commands(owner, repo, nonce, updates)?;
        Some(format!(
            "v{VERSION}.{}",
            pusher.sign_b64(&proof.claim.signing_bytes())
        ))
    }

    /// Reconstruct the whole claim from the actual command list and the
    /// verified HTTP signature's nonce. A subset or a different destination
    /// reconstructs different signed bytes.
    pub fn verify_request(
        header: &str,
        pusher: &Did,
        owner: &str,
        repo: &str,
        nonce: &str,
        updates: &[RefUpdate],
    ) -> Option<Self> {
        let signature = header.strip_prefix("v1.")?;
        let mut proof = Self::from_commands(owner, repo, nonce, updates)?;
        if !proof.claim.verify(signature, pusher) {
            return None;
        }
        proof.signature = signature.to_string();
        Some(proof)
    }

    pub fn disclosures(&self) -> impl Fn(&RefUpdate) -> Option<TransitionEvidence> + '_ {
        let tree = Tree::new(&self.leaves);
        move |update| {
            let index = self.leaves.binary_search(&leaf(update)).ok()?;
            Some(TransitionEvidence {
                claim: self.claim.clone(),
                signature: self.signature.clone(),
                index,
                siblings: tree.siblings(index),
            })
        }
    }
}

/// OIDs are lowercased here, as the node does when it parses the command list,
/// so a signer handed uppercase hex still commits to the v1 encoding.
fn leaf(update: &RefUpdate) -> Hash {
    let old_sha = update.old_sha.to_ascii_lowercase();
    let new_sha = update.new_sha.to_ascii_lowercase();
    let tuple = (&update.ref_name, &old_sha, &new_sha);
    let mut h = Sha256::new();
    h.update([0]);
    h.update(serde_json::to_vec(&tuple).expect("ref update contains only strings"));
    h.finalize().into()
}

fn parent(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([1]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

struct Tree(Vec<Vec<Hash>>);

impl Tree {
    fn new(leaves: &[Hash]) -> Self {
        let mut level = leaves.to_vec();
        level.resize(level.len().next_power_of_two(), Sha256::digest([2]).into());
        let mut levels = vec![level];
        while levels.last().is_some_and(|level| level.len() > 1) {
            let next = levels
                .last()
                .unwrap()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| parent(&pair[0], &pair[1]))
                .collect();
            levels.push(next);
        }
        Self(levels)
    }

    fn root(&self) -> Hash {
        self.0.last().unwrap()[0]
    }

    fn siblings(&self, mut index: usize) -> Vec<Hash> {
        let mut path = Vec::new();
        for level in &self.0[..self.0.len() - 1] {
            path.push(level[index ^ 1]);
            index >>= 1;
        }
        path
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update(name: &str, digit: &str) -> RefUpdate {
        RefUpdate {
            ref_name: format!("refs/heads/{name}"),
            old_sha: "0".repeat(40),
            new_sha: digit.repeat(40),
        }
    }

    #[test]
    fn detached_proof_binds_pusher_destination_and_complete_command_set() {
        let pusher = Keypair::generate();
        let impostor = Keypair::generate();
        let owner = "did:key:zOwner";
        let updates = [
            update("first", "1"),
            update("second", "2"),
            update("third", "3"),
        ];
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let different_nonce = uuid::Uuid::new_v4().simple().to_string();
        let signed = PushEvidence::sign(&pusher, owner, "repo", &nonce, &updates).unwrap();
        let reversed = [updates[2].clone(), updates[1].clone(), updates[0].clone()];
        let proof = PushEvidence::verify_request(
            &signed,
            &pusher.did(),
            "zOwner",
            "repo",
            &nonce,
            &reversed,
        )
        .expect("the same set verifies in any command order");
        let disclose = proof.disclosures();
        for update in &updates {
            let evidence = disclose(update).unwrap();
            assert!(evidence.verify(&pusher.did(), owner, "repo", update));
            assert!(!evidence.verify(&impostor.did(), owner, "repo", update));
            assert!(!evidence.verify(&pusher.did(), owner, "other", update));
        }
        assert!(!disclose(&updates[0])
            .unwrap()
            .verify(&pusher.did(), owner, "repo", &updates[1]));
        let forged = PushEvidence::sign(&impostor, owner, "repo", &nonce, &updates).unwrap();
        assert!(PushEvidence::verify_request(
            &forged,
            &pusher.did(),
            owner,
            "repo",
            &nonce,
            &updates
        )
        .is_none());
        assert!(PushEvidence::verify_request(
            &signed,
            &pusher.did(),
            owner,
            "repo",
            &different_nonce,
            &updates
        )
        .is_none());
        assert!(PushEvidence::verify_request(
            &signed,
            &pusher.did(),
            owner,
            "repo",
            &nonce,
            &updates[..2]
        )
        .is_none());
    }

    #[test]
    fn uppercase_oids_sign_the_same_leaves_as_the_parsed_command_list() {
        let pusher = Keypair::generate();
        let parsed = [update("main", "a")];
        let mut uppercase = parsed.clone();
        uppercase[0].new_sha = uppercase[0].new_sha.to_ascii_uppercase();
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let signed = PushEvidence::sign(&pusher, "zOwner", "repo", &nonce, &uppercase).unwrap();
        let proof =
            PushEvidence::verify_request(&signed, &pusher.did(), "zOwner", "repo", &nonce, &parsed)
                .expect("the node parses OIDs to lowercase");
        let evidence = proof.disclosures()(&parsed[0]).unwrap();
        assert!(evidence.verify(&pusher.did(), "zOwner", "repo", &parsed[0]));
    }
}
