//! HTTP Signatures (RFC 9421) for gitlawb.
//!
//! Every write request to a Twigpine node must be signed by the actor's
//! Ed25519 private key. The signature covers:
//!   - `@method`         — HTTP method (uppercase)
//!   - `@path`           — request path and query
//!   - `content-digest`  — SHA-256 of the request body (structured-field byte sequence)
//!
//! [`sign_request_for`] also covers `@authority`. A node refuses a bound
//! signature if it does not accept the signed authority. Nodes sharing an
//! authority are not isolated by this check, even under different path prefixes.
//!
//! RFC 9421 headers produced by `sign_request`:
//!   Content-Digest:   sha-256=:base64hash:
//!   Signature-Input:  sig1=("@method" "@path" "content-digest");keyid="did:key:z6Mk...";alg="ed25519";created=<unix>;nonce="<32 hex chars>"
//!   Signature:        sig1=:base64signature:
//!
//! The `nonce` is a per-request 128-bit value. It sits in the parameter tail,
//! which is what `@signature-params` is built from, so it is covered by the
//! signature without appearing in the covered-component list.

use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::Utc;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;

use crate::did::Did;
use crate::identity::Keypair;
use crate::node_denial::NodeDenial;
use crate::{Error, Result};

/// The component identifiers covered by every Twigpine signature.
pub const COVERED_COMPONENTS: &[&str] = &["@method", "@path", "content-digest"];

/// The optional component that binds a signature to a target authority. Not in
/// [`COVERED_COMPONENTS`]: a signature may omit it, and a node decides from
/// its own configuration whether to require it. When covered, its value is
/// [`authority_from_url`] of the node's URL.
pub const AUTHORITY_COMPONENT: &str = "@authority";

/// The `@authority` value for an `http` or `https` URL (RFC 9421 §2.2.3):
/// the host lowercased, with the port only when it is not the scheme's
/// default. Path, query and fragment are ignored.
///
/// The signer and the node both derive the value through this function, so
/// `https://Node.Example:443/` and `https://node.example` cannot disagree.
/// Userinfo is refused rather than stripped, since a URL carrying credentials
/// is not one a node should advertise or a client should sign for.
pub fn authority_from_url(url: &str) -> Result<String> {
    let bad = |why: &str| Error::HttpSignature(format!("cannot derive @authority: {why}"));
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| bad("expected http:// or https://"))?;
    let default_port = match scheme.to_ascii_lowercase().as_str() {
        "https" => 443u16,
        "http" => 80,
        _ => return Err(bad("expected http:// or https://")),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err(bad("userinfo is not allowed"));
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (addr, after) = v6
            .split_once(']')
            .ok_or_else(|| bad("unterminated IPv6 literal"))?;
        addr.parse::<Ipv6Addr>()
            .map_err(|_| bad("invalid IPv6 literal"))?;
        let port = match after {
            "" => None,
            p => Some(
                p.strip_prefix(':')
                    .ok_or_else(|| bad("junk after IPv6 literal"))?,
            ),
        };
        (format!("[{addr}]"), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, _)) if h.contains(':') => {
                return Err(bad("an IPv6 literal must be in brackets"))
            }
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (authority.to_string(), None),
        }
    };
    if host.is_empty() {
        return Err(bad("empty host"));
    }
    if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad("invalid character in host"));
    }
    let host = host.to_ascii_lowercase();
    match port {
        None => Ok(host),
        Some(p) => {
            // Digits only: `u16::from_str` also takes a leading `+`, which no
            // URL parser accepts as a port.
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad("invalid port"));
            }
            let port: u16 = p.parse().map_err(|_| bad("invalid port"))?;
            if port == default_port {
                Ok(host)
            } else {
                Ok(format!("{host}:{port}"))
            }
        }
    }
}

/// How old a signature may be and still verify.
///
/// Do not shrink this without measuring large-pack pushes: the verifier
/// buffers the entire request body before checking `created`, so a multi-GB
/// pack spends its upload time inside this budget.
pub const MAX_SIGNATURE_AGE_SECS: i64 = 300;

/// How far into the future a signature's `created` may sit. Absorbs ordinary
/// clock skew without letting a signer pre-date its way to a wider window.
pub const MAX_FUTURE_SKEW_SECS: i64 = 30;

/// The three headers produced by RFC 9421 signing.
#[derive(Debug, Clone)]
pub struct SignedHeaders {
    /// `Content-Digest: sha-256=:base64:`
    pub content_digest: String,
    /// `Signature-Input: sig1=(...);keyid="...";alg="ed25519";created=<unix>;nonce="..."`
    pub signature_input: String,
    /// `Signature: sig1=:base64:`
    pub signature: String,
    /// The per-request nonce carried in `Signature-Input`.
    pub nonce: String,
}

/// A parsed RFC 9421 signature (from Signature-Input + Signature headers).
#[derive(Debug, Clone)]
pub struct HttpSignature {
    pub key_id: Did,
    pub alg: String,
    pub created: i64,
    pub components: Vec<String>,
    pub signature_bytes: Vec<u8>,
    /// The `nonce` param, absent on signatures from a pre-nonce signer.
    pub nonce: Option<String>,
}

impl HttpSignature {
    /// Parse `Signature-Input` + `Signature` header values into an `HttpSignature`.
    ///
    /// `sig_input`  — value of the `Signature-Input` header
    /// `sig_header` — value of the `Signature` header
    pub fn parse(sig_input: &str, sig_header: &str) -> Result<Self> {
        let sig_input = sig_input.trim();

        // Expect: sig1=("@method" "@path" "content-digest");keyid="...";alg="...";created=...
        let rest = sig_input.strip_prefix("sig1=").ok_or_else(|| {
            Error::HttpSignature("Signature-Input must start with 'sig1='".into())
        })?;

        let open = rest
            .find('(')
            .ok_or_else(|| Error::HttpSignature("missing '(' in Signature-Input".into()))?;
        let close = rest
            .find(')')
            .ok_or_else(|| Error::HttpSignature("missing ')' in Signature-Input".into()))?;

        // Both parentheses are located independently, so a header carrying them
        // out of order (`sig1=)(`) would build a reversed range and panic. This
        // runs on unauthenticated header text, so it has to be a rejection.
        if close < open {
            return Err(Error::HttpSignature(
                "'(' must precede ')' in Signature-Input".into(),
            ));
        }

        let components_str = &rest[open + 1..close];
        let params_str = &rest[close + 1..]; // starts with ';'

        // RFC 9421 §2.1: a component identifier appears at most once. Gitlawb
        // only supports bare names; parameters are rejected so reordered
        // equivalent forms cannot bypass duplicate detection as distinct strings.
        let mut components = Vec::new();
        let mut seen = HashSet::new();
        for token in components_str.split_whitespace() {
            let name = parse_covered_component(token)?;
            if !seen.insert(name.clone()) {
                return Err(Error::HttpSignature(format!(
                    "duplicate covered component '{name}' in Signature-Input"
                )));
            }
            components.push(name);
        }

        let params = parse_params(params_str)?;

        let key_id: Did = params
            .get("keyid")
            .ok_or_else(|| Error::HttpSignature("missing keyid param".into()))?
            .trim_matches('"')
            .parse()?;

        let alg = params
            .get("alg")
            .ok_or_else(|| Error::HttpSignature("missing alg param".into()))?
            .trim_matches('"')
            .to_string();

        let created: i64 = params
            .get("created")
            .ok_or_else(|| Error::HttpSignature("missing created param".into()))?
            .parse()
            .map_err(|_| Error::HttpSignature("invalid created timestamp".into()))?;

        // Optional: absent on signatures from a signer that predates the nonce.
        let nonce = params.get("nonce").map(|v| v.trim_matches('"').to_string());

        // Signature: sig1=:base64bytes:
        let sig_b64 = sig_header
            .trim()
            .strip_prefix("sig1=:")
            .and_then(|s| s.strip_suffix(':'))
            .ok_or_else(|| Error::HttpSignature("Signature must be 'sig1=:base64:'".into()))?;

        let signature_bytes = STANDARD
            .decode(sig_b64)
            .map_err(|e| Error::HttpSignature(format!("invalid base64 in Signature: {e}")))?;

        Ok(Self {
            key_id,
            alg,
            created,
            components,
            signature_bytes,
            nonce,
        })
    }

    /// Reject a `created` timestamp outside the acceptance window, which is
    /// ASYMMETRIC: up to [`MAX_SIGNATURE_AGE_SECS`] into the past, but only
    /// [`MAX_FUTURE_SKEW_SECS`] into the future.
    ///
    /// The two directions are two comparisons rather than one distance, because
    /// they are not the same event. A signature that arrives late is ordinary:
    /// clocks run slow, requests queue, and networks are not instant, so the
    /// past side keeps the full 300-second allowance. A signature stamped ahead
    /// of this node's clock is not ordinary, and folding both sides into an
    /// `abs()` let a signer extend its own validity: signed at T with
    /// `created = T + 300`, it stayed acceptable until roughly T + 600, so the
    /// effective window was double the one this function advertises. The
    /// forward tolerance exists only to absorb honest drift between two hosts,
    /// and is [`MAX_FUTURE_SKEW_SECS`]. The ledger's retention window is
    /// derived from both bounds, so what the verifier accepts and what the
    /// ledger remembers cannot disagree.
    pub fn check_created(&self) -> Result<()> {
        const MAX_AGE_SECS: i64 = MAX_SIGNATURE_AGE_SECS;
        const MAX_FUTURE_SECS: i64 = MAX_FUTURE_SKEW_SECS;

        let now = Utc::now().timestamp();

        // Saturating, not plain subtraction. `created` is parsed as an
        // unrestricted i64 straight from the Signature-Input header, so a
        // sender picks it: at i64::MIN the past-side subtraction overflows,
        // which panics a debug build and wraps a release one into an absurd
        // value that can read as acceptable. Saturating gives the answer the
        // check wants at both extremes, since a timestamp that far away is
        // refused by whichever side it saturates toward.
        let age = now.saturating_sub(self.created);
        if age > MAX_AGE_SECS {
            return Err(Error::HttpSignature(format!(
                "clock skew too large: created {age}s in the past (max {MAX_AGE_SECS}s)"
            )));
        }

        let ahead = self.created.saturating_sub(now);
        if ahead > MAX_FUTURE_SECS {
            return Err(Error::HttpSignature(format!(
                "clock skew too large: created {ahead}s in the future (max {MAX_FUTURE_SECS}s)"
            )));
        }

        Ok(())
    }

    /// Return the components that are required but absent from this signature.
    pub fn missing_components(&self) -> Vec<&str> {
        COVERED_COMPONENTS
            .iter()
            .filter(|c| !self.components.iter().any(|s| s.as_str() == **c))
            .copied()
            .collect()
    }
}

/// Build the RFC 9421 signing string (§2.5).
///
/// The signing string is a newline-separated list of:
///   `"component-name": value`  for each covered component, plus
///   `"@signature-params": <sig-params-value>`  as the final line.
pub fn build_signing_string(
    components: &[&str],
    sig_params_value: &str,
    request_values: &HashMap<String, String>,
) -> Result<String> {
    let mut lines = Vec::new();

    for comp in components {
        let value = request_values
            .get(*comp)
            .ok_or_else(|| Error::HttpSignature(format!("missing component '{comp}'")))?;
        lines.push(format!("\"{comp}\": {value}"));
    }

    lines.push(format!("\"@signature-params\": {sig_params_value}"));
    Ok(lines.join("\n"))
}

/// Render `COVERED_COMPONENTS` as the parenthesised component list that goes
/// inside `Signature-Input`, e.g. `"@method" "@path" "content-digest"`.
///
/// Both the wire header and [`build_signing_string`]'s input are built from
/// this one source. Writing the list out by hand in the header while passing
/// the const to the signing-string builder lets a client sign over one set
/// while advertising another, which no verifier can reconcile.
fn covered_components_list(components: &[&str]) -> String {
    components
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The request-derived value for every component in [`COVERED_COMPONENTS`];
/// `sign_with` adds `@authority` itself when the caller names a target. Kept alongside [`covered_components_list`] so the guard test can
/// check the two agree without signing anything.
fn request_values_for(
    method: &str,
    path_and_query: &str,
    content_digest: &str,
) -> HashMap<String, String> {
    let mut values = HashMap::new();
    values.insert("@method".to_string(), method.to_uppercase());
    values.insert("@path".to_string(), path_and_query.to_string());
    values.insert("content-digest".to_string(), content_digest.to_string());
    values
}

/// Sign an HTTP request per RFC 9421 and return the three headers to inject.
///
/// Covers `@method`, `@path` and `content-digest` only, so the signature is
/// not bound to a node: any node serving the same path accepts it once. Use
/// [`sign_request_for`] to bind it to the node being called.
pub fn sign_request(
    keypair: &Keypair,
    method: &str,
    path_and_query: &str,
    body: &[u8],
) -> SignedHeaders {
    sign_with(keypair, method, path_and_query, body, None)
}

/// Sign an HTTP request per RFC 9421, also covering `@authority`, so the
/// signature can only verify on a node that accepts the authority of `target_url`.
///
/// The authority is derived here with [`authority_from_url`], the same
/// function a node uses on its own configured URLs, so the signer cannot
/// produce a value the verifier normalizes differently. A node that predates
/// `@authority` rejects these signatures; see `PROTOCOL.md`.
pub fn sign_request_for(
    keypair: &Keypair,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    target_url: &str,
) -> Result<SignedHeaders> {
    let authority = authority_from_url(target_url)?;
    Ok(sign_with(
        keypair,
        method,
        path_and_query,
        body,
        Some(&authority),
    ))
}

/// Whether a node's refusal of a request signed with [`sign_request_for`]
/// means it did not take the `@authority` binding, so the same request signed
/// with [`sign_request`] is the one to send. `body` is the response body.
///
/// Three refusals qualify, each read from the body's `error` field:
/// - `500 signature_authority_unconfigured`: the node has no authority to check.
/// - `400 signing_string_error` naming `@authority`: a node that predates the
///   component cannot build a signing string for it.
/// - `401 invalid_signature`: the node accepts authorities but not this one, or
///   the key does not verify. The unbound resend tells the two apart.
///
/// The request did not run in any of these: each is answered before the
/// signature ledger or the handler.
pub fn refuses_authority_binding(status: u16, body: &[u8]) -> bool {
    if !may_refuse_authority_binding(status) {
        return false;
    }
    let Ok(body) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    let message = body["message"].as_str().unwrap_or_default();
    match (status, body["error"].as_str()) {
        (500, Some(code)) => code == NodeDenial::AuthorityUnconfigured.as_str(),
        (400, Some("signing_string_error")) => message.contains(AUTHORITY_COMPONENT),
        (401, Some("invalid_signature")) => true,
        _ => false,
    }
}

/// The statuses [`refuses_authority_binding`] can accept, so a client reads a
/// response body only when the answer could change.
pub fn may_refuse_authority_binding(status: u16) -> bool {
    matches!(status, 400 | 401 | 500)
}

fn sign_with(
    keypair: &Keypair,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    authority: Option<&str>,
) -> SignedHeaders {
    sign_algorithm(
        &keypair.did(),
        "ed25519",
        method,
        path_and_query,
        body,
        authority,
        |message| Ok(keypair.sign(message).to_bytes().to_vec()),
    )
    .expect("Ed25519 signing over a locally constructed signing string cannot fail")
}

#[cfg(feature = "keygraft")]
/// Sign an HTTP request with an ML-DSA-65 key from a keygraft identity key set.
///
/// `keyid` remains the identity's root `did:key`; the keygraft log is what
/// binds that identity to the ML-DSA key. This function only produces the
/// artifact signature. It does not prove the secret belongs in that set.
///
/// Covers `@method`, `@path` and `content-digest` only, so the signature is
/// not bound to a node. Use [`sign_request_ml_dsa_65_for`] to bind it to the
/// node being called.
pub fn sign_request_ml_dsa_65(
    did: &Did,
    secret_key: &[u8],
    method: &str,
    path_and_query: &str,
    body: &[u8],
) -> Result<SignedHeaders> {
    sign_request_ml_dsa_65_with_authority(did, secret_key, method, path_and_query, body, None)
}

#[cfg(feature = "keygraft")]
/// Sign an HTTP request with an ML-DSA-65 key, also covering `@authority`, so
/// the signature can only verify on a node that accepts the authority of
/// `target_url`.
///
/// The authority is derived here with [`authority_from_url`], the same
/// function a node uses on its own configured URLs, so the signer cannot
/// produce a value the verifier normalizes differently.
pub fn sign_request_ml_dsa_65_for(
    did: &Did,
    secret_key: &[u8],
    method: &str,
    path_and_query: &str,
    body: &[u8],
    target_url: &str,
) -> Result<SignedHeaders> {
    let authority = authority_from_url(target_url)?;
    sign_request_ml_dsa_65_with_authority(
        did,
        secret_key,
        method,
        path_and_query,
        body,
        Some(&authority),
    )
}

#[cfg(feature = "keygraft")]
fn sign_request_ml_dsa_65_with_authority(
    did: &Did,
    secret_key: &[u8],
    method: &str,
    path_and_query: &str,
    body: &[u8],
    authority: Option<&str>,
) -> Result<SignedHeaders> {
    // Two `keyid` shapes verify on a node: an Ed25519 `did:key:z...` root
    // whose keygraft log binds the ML-DSA key, or a native ML-DSA-65
    // `did:key:ukS...` that carries the key inline. Anything else is a keyid
    // the node can never verify this signature for, so refuse to produce it
    // rather than returning a signature that is guaranteed to be rejected.
    match crate::did::resolve_did_key_material(did)? {
        crate::did::ResolvedDidKey::Ed25519(_) => {}
        crate::did::ResolvedDidKey::MlDsa(pk) => {
            if pk.algorithm() != keygraft::registry::Algorithm::MlDsa65 {
                return Err(Error::HttpSignature(
                    "a native ML-DSA did:key can only sign with its own algorithm".to_string(),
                ));
            }
        }
    }
    let backend = keygraft::crypto::aws_lc::AwsLcBackend;
    sign_algorithm(
        did,
        "ml-dsa-65",
        method,
        path_and_query,
        body,
        authority,
        |message| {
            use keygraft::crypto::CryptoBackend;
            backend
                .sign(keygraft::registry::Algorithm::MlDsa65, secret_key, message)
                .map_err(|err| Error::HttpSignature(format!("ML-DSA-65 signing failed: {err}")))
        },
    )
}

fn sign_algorithm(
    did: &Did,
    alg: &str,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    authority: Option<&str>,
    signer: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<SignedHeaders> {
    let created = Utc::now().timestamp();
    let content_digest = compute_content_digest(body);

    let mut components: Vec<&str> = COVERED_COMPONENTS.to_vec();
    let mut request_values = request_values_for(method, path_and_query, &content_digest);
    if let Some(authority) = authority {
        components.push(AUTHORITY_COMPONENT);
        request_values.insert(AUTHORITY_COMPONENT.to_string(), authority.to_string());
    }

    // Full Signature-Input header value. The advertised component list is
    // derived from the same slice the signing string is built from, so the
    // wire header and the list we actually sign over cannot drift apart.
    let advertised = covered_components_list(&components);
    // 128 bits from the OS CSPRNG, appended to the parameter tail. The tail is
    // sliced into `sig_params_value` below and so lands in the
    // `@signature-params` line, which puts the nonce under the signature
    // (RFC 9421 §2.3) without touching COVERED_COMPONENTS. Verifiers that
    // predate the nonce rebuild `@signature-params` from the received header
    // text, so they keep verifying an unknown parameter unchanged.
    let nonce = generate_nonce();
    let signature_input = format!(
        r#"sig1=({advertised});keyid="{did}";alg="{alg}";created={created};nonce="{nonce}""#
    );
    // The @signature-params component value is the part after "sig1="
    let sig_params_value = &signature_input["sig1=".len()..];

    // Guarded by `sign_request_supplies_every_covered_component`: that test
    // fails cleanly if COVERED_COMPONENTS gains an entry `request_values_for`
    // cannot supply, which is the only way this could fail.
    let signing_string = build_signing_string(&components, sig_params_value, &request_values)
        .expect("request_values_for covers COVERED_COMPONENTS (see guard test)");
    let sig_bytes = signer(signing_string.as_bytes())?;
    let sig_b64 = STANDARD.encode(sig_bytes);

    Ok(SignedHeaders {
        content_digest,
        signature_input,
        signature: format!("sig1=:{sig_b64}:"),
        nonce,
    })
}

/// Draw a fresh 128-bit nonce from the OS CSPRNG, hex-encoded.
fn generate_nonce() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Compute RFC 9421 Content-Digest value: `sha-256=:base64(sha256(body)):`
pub fn compute_content_digest(body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(body);
    format!("sha-256=:{}:", STANDARD.encode(hasher.finalize()))
}

/// Parse one covered-component token from Signature-Input's parenthesized list.
///
/// Gitlawb only supports bare component names (`"@method"`, `"@path"`,
/// `"content-digest"`). RFC 9421 permits parameters on identifiers; they are
/// rejected rather than accepted in a form `missing_components()` and
/// `build_signing_string()` cannot handle consistently.
fn parse_covered_component(token: &str) -> Result<String> {
    let token = token.trim();
    let open = token
        .strip_prefix('"')
        .ok_or_else(|| Error::HttpSignature("component must be a quoted string".into()))?;
    let close = open
        .find('"')
        .ok_or_else(|| Error::HttpSignature("unterminated component string".into()))?;
    let name = &open[..close];
    if name.is_empty() {
        return Err(Error::HttpSignature("empty component name".into()));
    }
    let trailing = open[close + 1..].trim();
    if !trailing.is_empty() {
        return Err(Error::HttpSignature(format!(
            "component parameters are not supported on '{name}'"
        )));
    }
    Ok(name.to_string())
}

/// Parse `;key="value";key2=value` parameter string into a map.
fn parse_params(s: &str) -> Result<HashMap<String, String>> {
    let mut map = HashMap::new();
    for part in s.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Keypair;

    #[test]
    fn sign_and_parse_roundtrip() {
        let kp = Keypair::generate();
        let headers = sign_request(&kp, "POST", "/api/register", b"{\"did\":\"test\"}");

        assert!(headers.signature_input.starts_with("sig1=("));
        assert!(headers.signature.starts_with("sig1=:"));
        assert!(headers.content_digest.starts_with("sha-256=:"));

        let sig = HttpSignature::parse(&headers.signature_input, &headers.signature).unwrap();
        assert_eq!(sig.key_id, kp.did());
        assert_eq!(sig.alg, "ed25519");
        assert!(sig.missing_components().is_empty());
        assert!(sig.check_created().is_ok());
    }

    #[test]
    fn content_digest_format() {
        let d = compute_content_digest(b"hello");
        assert!(d.starts_with("sha-256=:"));
        assert!(d.ends_with(':'));
    }

    #[test]
    fn signing_string_structure() {
        let mut vals = HashMap::new();
        vals.insert("@method".to_string(), "POST".to_string());
        vals.insert("@path".to_string(), "/api/test".to_string());
        vals.insert("content-digest".to_string(), "sha-256=:abc:".to_string());

        let s = build_signing_string(
            COVERED_COMPONENTS,
            r#"("@method" "@path" "content-digest");keyid="did:key:z6Mk";alg="ed25519";created=1000"#,
            &vals,
        ).unwrap();

        assert!(s.contains("\"@method\": POST"));
        assert!(s.contains("\"@path\": /api/test"));
        assert!(s.contains("\"@signature-params\":"));
    }

    #[test]
    fn missing_components_detected() {
        let kp = Keypair::generate();
        let did = kp.did();
        let sig_input = format!(r#"sig1=("@method");keyid="{did}";alg="ed25519";created=1000"#);
        let sig = HttpSignature::parse(&sig_input, "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:").unwrap();
        let missing = sig.missing_components();
        assert!(missing.contains(&"@path"));
        assert!(missing.contains(&"content-digest"));
    }

    /// RFC 9421 §2.1: a component identifier must not appear twice in the
    /// covered list. Repeating one is not a way to say anything, but it does
    /// repeat a line in the signing string, so the size of what a verifier
    /// builds (and what a node persists alongside a claim) is set by how many
    /// times the caller chose to write the same name.
    #[test]
    fn parse_rejects_component_parameters() {
        let kp = Keypair::generate();
        let did = kp.did();
        let sig_input = format!(
            r#"sig1=("@method" "@path" "content-digest";sf);keyid="{did}";alg="ed25519";created=1000"#
        );
        let err = HttpSignature::parse(
            &sig_input,
            "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:",
        )
        .expect_err("parameterized components must be refused");
        assert!(
            err.to_string().contains("component parameters"),
            "got: {err}"
        );
    }

    #[test]
    fn parse_rejects_reordered_equivalent_component_parameters() {
        let kp = Keypair::generate();
        let did = kp.did();
        let sig_input = format!(
            r#"sig1=("content-digest";sf;tr "content-digest";tr;sf "@method" "@path");keyid="{did}";alg="ed25519";created=1000"#
        );
        let err = HttpSignature::parse(
            &sig_input,
            "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:",
        )
        .expect_err("reordered equivalent parameters must not bypass as distinct components");
        assert!(
            err.to_string().contains("component parameters"),
            "got: {err}"
        );
    }

    #[test]
    fn parse_many_distinct_components_completes_quickly() {
        use std::time::{Duration, Instant};

        let kp = Keypair::generate();
        let did = kp.did();
        let names: Vec<String> = (0..20_000).map(|i| format!("\"c{i}\"")).collect();
        let inner = names.join(" ");
        let sig_input = format!(r#"sig1=({inner});keyid="{did}";alg="ed25519";created=1000"#);
        let start = Instant::now();
        let result = HttpSignature::parse(
            &sig_input,
            "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:",
        );
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "duplicate tracking must stay linear, took {elapsed:?}"
        );
        assert!(result.is_ok(), "distinct names should parse: {:?}", result);
    }

    #[test]
    fn parse_rejects_duplicate_components() {
        let kp = Keypair::generate();
        let did = kp.did();
        let sig_input = format!(
            r#"sig1=("@method" "@path" "@path" "content-digest");keyid="{did}";alg="ed25519";created=1000"#
        );
        let err = HttpSignature::parse(&sig_input, "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:")
            .expect_err("a repeated component must be refused");
        assert!(
            err.to_string().contains("duplicate"),
            "the error must name the duplication, got: {err}"
        );

        // The control: the same list without the repeat still parses.
        let ok = format!(
            r#"sig1=("@method" "@path" "content-digest");keyid="{did}";alg="ed25519";created=1000"#
        );
        HttpSignature::parse(&ok, "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:")
            .expect("a distinct component list must still parse");
    }

    #[test]
    fn verify_signature_end_to_end() {
        use crate::identity::verify;
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        let kp = Keypair::generate();
        let body = b"{\"did\":\"did:key:z6Mk\"}";
        let headers = sign_request(&kp, "POST", "/api/register", body);

        let sig = HttpSignature::parse(&headers.signature_input, &headers.signature).unwrap();

        let sig_params_value = headers.signature_input.strip_prefix("sig1=").unwrap();
        let mut request_values = HashMap::new();
        request_values.insert("@method".to_string(), "POST".to_string());
        request_values.insert("@path".to_string(), "/api/register".to_string());
        request_values.insert("content-digest".to_string(), headers.content_digest.clone());

        let components_ref: Vec<&str> = sig.components.iter().map(String::as_str).collect();
        let signing_string =
            build_signing_string(&components_ref, sig_params_value, &request_values).unwrap();

        let vk = sig.key_id.to_verifying_key().unwrap();
        let sig_b64 = headers
            .signature
            .strip_prefix("sig1=:")
            .unwrap()
            .strip_suffix(':')
            .unwrap();
        let sig_bytes: [u8; 64] = STANDARD.decode(sig_b64).unwrap().try_into().unwrap();

        assert!(verify(&vk, signing_string.as_bytes(), &sig_bytes).is_ok());
    }

    #[test]
    fn tampered_body_fails_digest_check() {
        let kp = Keypair::generate();
        let headers = sign_request(&kp, "POST", "/api/register", b"original body");
        let actual = compute_content_digest(b"tampered body");
        assert_ne!(headers.content_digest, actual);
    }

    #[test]
    fn empty_body_digest_is_valid() {
        let d = compute_content_digest(b"");
        assert!(d.starts_with("sha-256=:"));
        assert!(d.ends_with(':'));
        // SHA-256 of empty string is well-known
        assert!(d.len() > 12);
    }

    /// U1 guard: the component list on the wire must be exactly what we sign
    /// over. Load-bearing by mutation, not by red-then-green: adding a fourth
    /// entry to COVERED_COMPONENTS turns this red.
    #[test]
    fn signature_input_advertises_exactly_covered_components() {
        let kp = Keypair::generate();
        let headers = sign_request(&kp, "POST", "/api/test", b"body");
        let parsed = HttpSignature::parse(&headers.signature_input, &headers.signature)
            .expect("emitted Signature-Input must parse");
        assert_eq!(
            parsed.components, COVERED_COMPONENTS,
            "the advertised component list drifted from COVERED_COMPONENTS"
        );
    }

    /// U1 guard: every covered component must have a request-derived value.
    /// This is the check that fails *cleanly* when COVERED_COMPONENTS grows,
    /// instead of letting sign_request panic inside build_signing_string.
    #[test]
    fn sign_request_supplies_every_covered_component() {
        let values = request_values_for("POST", "/api/test", "sha-256=:abc:");
        let missing: Vec<&str> = COVERED_COMPONENTS
            .iter()
            .copied()
            .filter(|c| !values.contains_key(*c))
            .collect();
        assert!(
            missing.is_empty(),
            "COVERED_COMPONENTS entries with no value in request_values_for: {missing:?}. \
             sign_request would panic on every call; add the value or drop the component."
        );
    }

    /// U3 boundary: the forward bound is real and tight.
    #[test]
    fn future_dated_created_outside_skew_is_rejected() {
        let kp = Keypair::generate();
        let mut headers = sign_request(&kp, "GET", "/api/v1/agents", b"");
        let future = Utc::now().timestamp() + MAX_FUTURE_SKEW_SECS + 1;
        headers.signature_input = headers
            .signature_input
            .split(";created=")
            .next()
            .map(|head| format!("{head};created={future}"))
            .expect("signature_input carries created");
        let sig = HttpSignature::parse(&headers.signature_input, &headers.signature).unwrap();
        assert!(
            sig.check_created().is_err(),
            "created beyond the forward skew allowance must be rejected"
        );
    }

    /// U3 boundary: just inside the forward allowance still verifies, so the
    /// bound absorbs real clock skew rather than being effectively zero.
    #[test]
    fn future_dated_created_within_skew_is_accepted() {
        let kp = Keypair::generate();
        let mut headers = sign_request(&kp, "GET", "/api/v1/agents", b"");
        let future = Utc::now().timestamp() + MAX_FUTURE_SKEW_SECS - 1;
        headers.signature_input = headers
            .signature_input
            .split(";created=")
            .next()
            .map(|head| format!("{head};created={future}"))
            .expect("signature_input carries created");
        let sig = HttpSignature::parse(&headers.signature_input, &headers.signature).unwrap();
        assert!(sig.check_created().is_ok(), "within skew must be accepted");
    }

    /// U3 regression: the backward budget must not be narrowed. A large pack
    /// spends this long uploading before check_created ever runs.
    #[test]
    fn backward_budget_still_accepts_a_nearly_stale_signature() {
        let kp = Keypair::generate();
        let mut headers = sign_request(&kp, "POST", "/api/test", b"body");
        let old = Utc::now().timestamp() - (MAX_SIGNATURE_AGE_SECS - 20);
        headers.signature_input = headers
            .signature_input
            .split(";created=")
            .next()
            .map(|head| format!("{head};created={old}"))
            .expect("signature_input carries created");
        let sig = HttpSignature::parse(&headers.signature_input, &headers.signature).unwrap();
        assert!(
            sig.check_created().is_ok(),
            "a signature well inside the age budget must still verify"
        );
    }

    #[test]
    fn clock_skew_rejection() {
        let kp = Keypair::generate();
        let did = kp.did();
        // created=1 is way in the past — should fail clock skew check
        let sig_input = format!(
            r#"sig1=("@method" "@path" "content-digest");keyid="{did}";alg="ed25519";created=1"#
        );
        let sig = HttpSignature::parse(&sig_input, "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:").unwrap();
        assert!(sig.check_created().is_err());
    }

    /// Build a parseable signature whose `created` is `offset` seconds from now
    /// (negative for the past), so a test can pin one side of the window.
    fn sig_created_at_offset(offset: i64) -> HttpSignature {
        let kp = Keypair::generate();
        let did = kp.did();
        let created = Utc::now().timestamp() + offset;
        let sig_input = format!(
            r#"sig1=("@method" "@path" "content-digest");keyid="{did}";alg="ed25519";created={created}"#
        );
        HttpSignature::parse(&sig_input, "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:").unwrap()
    }

    /// Build a signature at an ABSOLUTE `created`, so a test can drive the
    /// extremes an offset from now cannot reach.
    fn sig_created_absolute(created: i64) -> HttpSignature {
        let kp = Keypair::generate();
        let did = kp.did();
        let sig_input = format!(
            r#"sig1=("@method" "@path" "content-digest");keyid="{did}";alg="ed25519";created={created}"#
        );
        HttpSignature::parse(&sig_input, "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:").unwrap()
    }

    /// `created` is parsed as an unrestricted i64 from a header the sender
    /// writes, so the window check has to survive both ends of the type. Before
    /// the saturating form this panicked with "attempt to subtract with
    /// overflow" on the past side, which is a debug-build crash any client
    /// could trigger by sending one header value.
    #[test]
    fn extreme_created_values_are_refused_rather_than_overflowing() {
        for created in [i64::MIN, i64::MIN + 1, i64::MAX - 1, i64::MAX] {
            let err = sig_created_absolute(created)
                .check_created()
                .expect_err("an extreme created must be refused, not accepted");
            let msg = err.to_string();
            assert!(
                msg.contains("past") || msg.contains("future"),
                "created={created} must be refused by a named direction, got: {msg}"
            );
        }
    }

    #[test]
    fn created_301s_in_past_rejected() {
        let err = sig_created_at_offset(-301).check_created().unwrap_err();
        assert!(err.to_string().contains("past"), "{err}");
    }

    #[test]
    fn created_299s_in_past_accepted() {
        assert!(sig_created_at_offset(-299).check_created().is_ok());
    }

    #[test]
    fn created_61s_in_future_rejected() {
        let err = sig_created_at_offset(61).check_created().unwrap_err();
        assert!(err.to_string().contains("future"), "{err}");
    }

    #[test]
    fn created_30s_in_future_accepted() {
        assert!(sig_created_at_offset(30).check_created().is_ok());
    }

    #[test]
    fn created_exactly_now_accepted() {
        assert!(sig_created_at_offset(0).check_created().is_ok());
    }

    #[test]
    fn fresh_signature_passes_clock_skew() {
        let kp = Keypair::generate();
        let headers = sign_request(&kp, "GET", "/api/v1/agents", b"");
        let sig = HttpSignature::parse(&headers.signature_input, &headers.signature).unwrap();
        assert!(sig.check_created().is_ok());
    }

    #[test]
    fn extreme_created_timestamps_reject_without_wrapping() {
        let kp = Keypair::generate();
        let did = kp.did();
        let parse = |created: i64| {
            let sig_input =
                format!(r#"sig1=("@method");keyid="{did}";alg="ed25519";created={created}"#);
            HttpSignature::parse(&sig_input, "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:").unwrap()
        };
        // i64::MIN used to panic in debug (subtraction overflow) and wrap to a
        // passing skew in release; now - 2^63 wrapped to i64::MIN, whose abs()
        // wrapped back to itself and read as fresh. Both must reject.
        for created in [i64::MIN, i64::MAX, Utc::now().timestamp() - i64::MAX] {
            assert!(
                parse(created).check_created().is_err(),
                "created={created} must not pass the freshness gate"
            );
        }
    }

    #[test]
    fn parse_error_missing_sig1_prefix() {
        let err = HttpSignature::parse(
            "badprefix=(\"@method\");keyid=\"did:key:z\";alg=\"ed25519\";created=1000",
            "sig1=:abc:",
        );
        assert!(err.is_err());
    }

    #[test]
    fn parse_error_missing_keyid() {
        let sig_input = r#"sig1=("@method");alg="ed25519";created=1000"#;
        let err = HttpSignature::parse(sig_input, "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:");
        assert!(err.is_err());
        assert!(err.unwrap_err().to_string().contains("keyid"));
    }

    #[test]
    fn parse_error_bad_signature_format() {
        let kp = Keypair::generate();
        let did = kp.did();
        let sig_input = format!(r#"sig1=("@method");keyid="{did}";alg="ed25519";created=1000"#);
        // Missing trailing colon
        let err = HttpSignature::parse(&sig_input, "sig1=:abc");
        assert!(err.is_err());
    }

    #[test]
    fn digest_is_deterministic() {
        let d1 = compute_content_digest(b"same content");
        let d2 = compute_content_digest(b"same content");
        assert_eq!(d1, d2);
    }

    #[test]
    fn different_bodies_produce_different_digests() {
        let d1 = compute_content_digest(b"body one");
        let d2 = compute_content_digest(b"body two");
        assert_ne!(d1, d2);
    }

    /// U2: the nonce is per-call, so two signatures over an identical request
    /// differ and so do the `Signature-Input` values they were computed over.
    #[test]
    fn two_signatures_over_an_identical_request_differ() {
        let kp = Keypair::generate();
        let a = sign_request(&kp, "POST", "/api/register", b"same body");
        let b = sign_request(&kp, "POST", "/api/register", b"same body");

        assert_ne!(
            a.nonce, b.nonce,
            "each sign_request call must draw a fresh nonce"
        );
        assert_ne!(
            a.signature_input, b.signature_input,
            "the nonce must reach the wire header, not just the struct"
        );
        assert_ne!(
            a.signature, b.signature,
            "a covered nonce must change the signature bytes"
        );
    }

    /// U2: `parse` round-trips the nonce, and a nonce-less header still parses.
    #[test]
    fn parse_exposes_nonce_and_tolerates_its_absence() {
        let kp = Keypair::generate();
        let headers = sign_request(&kp, "POST", "/api/register", b"body");
        let parsed = HttpSignature::parse(&headers.signature_input, &headers.signature).unwrap();
        assert_eq!(
            parsed.nonce.as_deref(),
            Some(headers.nonce.as_str()),
            "the parsed nonce must be the one that was signed, unquoted"
        );

        let did = kp.did();
        let nonceless = format!(
            r#"sig1=("@method" "@path" "content-digest");keyid="{did}";alg="ed25519";created=1000"#
        );
        let parsed = HttpSignature::parse(&nonceless, &headers.signature).unwrap();
        assert_eq!(
            parsed.nonce, None,
            "a pre-U2 signer's header must parse with no nonce"
        );
    }

    /// U2: 128 bits of entropy, hex-encoded.
    #[test]
    fn nonce_is_128_bits() {
        let kp = Keypair::generate();
        let headers = sign_request(&kp, "GET", "/api/v1/agents", b"");
        let raw = hex::decode(&headers.nonce).expect("nonce must be hex");
        assert_eq!(raw.len(), 16, "nonce must carry exactly 128 bits");
    }

    /// U2 backward compatibility, the load-bearing one: a nonce-bearing
    /// signature still verifies through the same reconstruct-and-verify flow
    /// the node runs, with no verifier change.
    #[test]
    fn nonce_bearing_signature_verifies_through_the_unchanged_flow() {
        use crate::identity::verify;

        let kp = Keypair::generate();
        let body = b"{\"did\":\"did:key:z6Mk\"}";
        let headers = sign_request(&kp, "POST", "/api/register", body);
        assert!(
            headers.signature_input.contains(";nonce=\""),
            "this test is only meaningful once the header carries a nonce"
        );

        let sig = HttpSignature::parse(&headers.signature_input, &headers.signature).unwrap();
        assert_eq!(
            sig.components, COVERED_COMPONENTS,
            "the nonce must not disturb the covered-component list"
        );

        // Exactly what the node does: rebuild @signature-params from the
        // received header text and verify over it.
        let sig_params_value = headers.signature_input.strip_prefix("sig1=").unwrap();
        let mut request_values = HashMap::new();
        request_values.insert("@method".to_string(), "POST".to_string());
        request_values.insert("@path".to_string(), "/api/register".to_string());
        request_values.insert("content-digest".to_string(), headers.content_digest.clone());
        let components_ref: Vec<&str> = sig.components.iter().map(String::as_str).collect();
        let signing_string =
            build_signing_string(&components_ref, sig_params_value, &request_values).unwrap();

        let vk = sig.key_id.to_verifying_key().unwrap();
        let sig_bytes: [u8; 64] = sig.signature_bytes.clone().try_into().unwrap();
        assert!(
            verify(&vk, signing_string.as_bytes(), &sig_bytes).is_ok(),
            "a nonce-bearing signature must verify unchanged"
        );

        // And the nonce is genuinely covered: strip it and verification fails.
        let without_nonce = sig_params_value
            .split(";nonce=")
            .next()
            .unwrap()
            .to_string();
        let tampered =
            build_signing_string(&components_ref, &without_nonce, &request_values).unwrap();
        assert!(
            verify(&vk, tampered.as_bytes(), &sig_bytes).is_err(),
            "the nonce must be inside @signature-params, not decoration"
        );
    }

    /// A `)` before the `(` must be rejected, not sliced backwards. The two
    /// parentheses are found independently, so an out-of-order pair used to
    /// build a reversed range and panic inside `parse` — reachable with two
    /// headers and no credentials at all.
    #[test]
    fn reversed_parentheses_are_rejected_not_panicked() {
        let err = HttpSignature::parse("sig1=)(", "sig1=:AAAA:")
            .expect_err("reversed parentheses must return an error");
        let msg = err.to_string();
        assert!(
            msg.contains("'(' must precede ')'"),
            "expected the paren-ordering error, got: {msg}"
        );
    }

    /// `parse` runs on attacker-controlled header text before any
    /// authentication, so no input may reach a panic. Every entry here must
    /// come back as `Err`; the test failing by panic is the case it exists for.
    #[test]
    fn malformed_signature_input_always_errors_never_panics() {
        let did = Keypair::generate().did();
        let long = format!("sig1=({}", "(".repeat(4096));
        let cases: Vec<(&str, &str)> = vec![
            ("", "sig1=:AAAA:"),
            ("sig1=", "sig1=:AAAA:"),
            ("sig1=()", "sig1=:AAAA:"),
            ("sig1=)(", "sig1=:AAAA:"),
            ("sig1=(", "sig1=:AAAA:"),
            ("sig1=)", "sig1=:AAAA:"),
            ("sig1=))((", "sig1=:AAAA:"),
            ("sig1=;", "sig1=:AAAA:"),
            (";", "sig1=:AAAA:"),
            ("sig1=)(", ""),
            ("sig1=)(", "sig1=:not base64!:"),
            ("sig1=(\"@method\");created=notanumber", "sig1=:AAAA:"),
            ("sig1=(\"@method\");created=", "sig1=:AAAA:"),
            ("sig1=(é)é;created=1000", "sig1=:AAAA:"),
            ("sig1=)é(", "sig1=:AAAA:"),
            ("sig1=é)(é", "sig1=:AAAA:"),
            (&long, "sig1=:AAAA:"),
        ];

        for (input, header) in cases {
            let out = HttpSignature::parse(input, header);
            assert!(
                out.is_err(),
                "malformed Signature-Input {input:?} parsed successfully"
            );
        }

        // An unbalanced quote inside an otherwise well-formed header is still
        // malformed: the component parser refuses an unterminated string.
        let unbalanced = format!(r#"sig1=("@method);keyid="{did}";alg="ed25519";created=1000"#);
        assert!(
            HttpSignature::parse(&unbalanced, "sig1=:AAAA:").is_err(),
            "an unterminated component string must be a parse error"
        );
    }

    #[test]
    fn authority_from_url_normalizes_case_and_default_port() {
        for (url, want) in [
            ("https://Node.Example", "node.example"),
            ("https://node.example:443/x?y", "node.example"),
            ("HTTPS://NODE.EXAMPLE/", "node.example"),
            ("http://h:80", "h"),
            ("http://h:443", "h:443"),
            ("https://h:80", "h:80"),
            ("https://h:8443", "h:8443"),
            ("http://[::1]:7545", "[::1]:7545"),
            ("https://[::1]", "[::1]"),
            ("https://[2001:0DB8::1]:0443", "[2001:0db8::1]"),
            ("https://node.example#frag", "node.example"),
            ("https://h:0443", "h"),
            ("http://h:080", "h"),
            ("https://h:08443", "h:8443"),
        ] {
            assert_eq!(authority_from_url(url).unwrap(), want, "{url}");
        }
    }

    #[test]
    fn authority_from_url_rejects_what_is_not_an_http_authority() {
        for url in [
            "https://u:p@h",
            "https://u@h",
            "ftp://h",
            "https://",
            "https:///path",
            "h",
            "node.example:443",
            "",
            "https://h:",
            "https://h:notaport",
            "https://h:99999",
            "https://[::1",
            "https://[not-an-ip]",
            "https://[192.0.2.1]:443",
            "https://[]",
            "https://bad host",
            "https://h:+443",
            "https://::1",
            "https://a:b:1",
        ] {
            assert!(authority_from_url(url).is_err(), "{url:?} must be rejected");
        }
    }

    #[test]
    fn rejected_authority_urls_do_not_echo_input() {
        for (url, reason) in [
            (
                "https://example-user:example-pass@node.example",
                "userinfo is not allowed",
            ),
            (
                "ftp://example-user:example-pass@node.example",
                "expected http:// or https://",
            ),
            (
                "example-user:example-pass@node.example",
                "expected http:// or https://",
            ),
        ] {
            let error = authority_from_url(url).unwrap_err().to_string();
            assert!(error.contains(reason), "{error}");
            assert!(!error.contains("example-user"), "{error}");
            assert!(!error.contains("example-pass"), "{error}");
        }
    }

    /// Rebuild the signing string the way a verifier would, with `authority`
    /// as the node's own value for `@authority`.
    fn verify_with_authority(headers: &SignedHeaders, path: &str, authority: &str) -> bool {
        use crate::identity::verify;
        let sig = HttpSignature::parse(&headers.signature_input, &headers.signature).unwrap();
        let sig_params_value = headers.signature_input.strip_prefix("sig1=").unwrap();
        let mut vals = HashMap::new();
        vals.insert("@method".to_string(), "POST".to_string());
        vals.insert("@path".to_string(), path.to_string());
        vals.insert("content-digest".to_string(), headers.content_digest.clone());
        vals.insert(AUTHORITY_COMPONENT.to_string(), authority.to_string());
        let components_ref: Vec<&str> = sig.components.iter().map(String::as_str).collect();
        let s = build_signing_string(&components_ref, sig_params_value, &vals).unwrap();
        let vk = sig.key_id.to_verifying_key().unwrap();
        let sig_bytes: [u8; 64] = sig.signature_bytes.clone().try_into().unwrap();
        verify(&vk, s.as_bytes(), &sig_bytes).is_ok()
    }

    #[test]
    fn sign_request_for_covers_the_normalized_authority() {
        let kp = Keypair::generate();
        let headers =
            sign_request_for(&kp, "POST", "/api/x", b"{}", "https://Node.Example:443").unwrap();
        let sig = HttpSignature::parse(&headers.signature_input, &headers.signature).unwrap();
        assert_eq!(
            sig.components,
            ["@method", "@path", "content-digest", "@authority"],
            "the advertised list must be the list that was signed"
        );
        assert!(sig.missing_components().is_empty());
        assert!(verify_with_authority(&headers, "/api/x", "node.example"));
        assert!(
            !verify_with_authority(&headers, "/api/x", "other.example"),
            "a signature for one authority must not verify for another"
        );
        assert!(
            !verify_with_authority(&headers, "/api/x", "Node.Example:443"),
            "the signed value is the normalized one"
        );
    }

    #[test]
    fn sign_request_for_rejects_a_target_that_is_not_a_url() {
        let kp = Keypair::generate();
        assert!(sign_request_for(&kp, "POST", "/api/x", b"", "node.example").is_err());
        assert!(sign_request_for(&kp, "POST", "/api/x", b"", "https://u@node.example").is_err());
    }

    #[cfg(feature = "keygraft")]
    fn pq_signing_key() -> (Did, Vec<u8>) {
        use keygraft::crypto::aws_lc::AwsLcBackend;
        use keygraft::crypto::CryptoBackend;
        let did = Keypair::generate().did();
        let generated = AwsLcBackend
            .generate_keypair(keygraft::registry::Algorithm::MlDsa65)
            .unwrap();
        (did, generated.secret_key)
    }

    #[cfg(feature = "keygraft")]
    #[test]
    fn sign_request_ml_dsa_65_for_covers_the_normalized_authority() {
        let (did, secret) = pq_signing_key();
        let headers = sign_request_ml_dsa_65_for(
            &did,
            &secret,
            "POST",
            "/api/x",
            b"{}",
            "https://Node.Example:443",
        )
        .unwrap();
        let sig = HttpSignature::parse(&headers.signature_input, &headers.signature).unwrap();
        assert_eq!(
            sig.components,
            ["@method", "@path", "content-digest", "@authority"],
            "the advertised list must be the list that was signed"
        );
        assert!(sig.missing_components().is_empty());
    }

    #[cfg(feature = "keygraft")]
    #[test]
    fn sign_request_ml_dsa_65_accepts_a_native_mldsa65_did_key() {
        use keygraft::crypto::aws_lc::AwsLcBackend;
        use keygraft::crypto::CryptoBackend;
        let generated = AwsLcBackend
            .generate_keypair(keygraft::registry::Algorithm::MlDsa65)
            .unwrap();
        let public = keygraft::keys::PublicKey::from_bytes(
            keygraft::registry::Algorithm::MlDsa65,
            generated.public_key,
        )
        .unwrap();
        let did = Did::from_ml_dsa_public_key(&public).unwrap();
        assert!(did.as_str().starts_with("did:key:ukS"));
        let headers =
            sign_request_ml_dsa_65(&did, &generated.secret_key, "POST", "/api/x", b"").unwrap();
        let sig = HttpSignature::parse(&headers.signature_input, &headers.signature).unwrap();
        assert_eq!(sig.key_id, did);
    }

    #[cfg(feature = "keygraft")]
    #[test]
    fn sign_request_ml_dsa_65_rejects_a_native_did_of_the_wrong_level() {
        use keygraft::crypto::aws_lc::AwsLcBackend;
        use keygraft::crypto::CryptoBackend;
        for algorithm in [
            keygraft::registry::Algorithm::MlDsa44,
            keygraft::registry::Algorithm::MlDsa87,
        ] {
            let generated = AwsLcBackend.generate_keypair(algorithm).unwrap();
            let public =
                keygraft::keys::PublicKey::from_bytes(algorithm, generated.public_key).unwrap();
            let did = Did::from_ml_dsa_public_key(&public).unwrap();
            let signing = AwsLcBackend
                .generate_keypair(keygraft::registry::Algorithm::MlDsa65)
                .unwrap();
            assert!(
                sign_request_ml_dsa_65(&did, &signing.secret_key, "POST", "/api/x", b"").is_err(),
                "a {algorithm:?} did:key must not sign with alg ml-dsa-65"
            );
        }
    }

    #[cfg(feature = "keygraft")]
    #[test]
    fn sign_request_ml_dsa_65_rejects_a_root_identity_that_is_not_a_did_key() {
        let (_, secret) = pq_signing_key();
        let web = Did::web("example.com");
        let err = sign_request_ml_dsa_65(&web, &secret, "POST", "/api/x", b"").unwrap_err();
        assert!(
            matches!(err, Error::InvalidDid(_)),
            "a did:web root identity can never resolve on the node, got: {err}"
        );
    }

    #[cfg(feature = "keygraft")]
    #[test]
    fn sign_request_ml_dsa_65_for_rejects_a_target_that_is_not_a_url() {
        let (did, secret) = pq_signing_key();
        assert!(
            sign_request_ml_dsa_65_for(&did, &secret, "POST", "/api/x", b"", "node.example")
                .is_err()
        );
        assert!(sign_request_ml_dsa_65_for(
            &did,
            &secret,
            "POST",
            "/api/x",
            b"",
            "https://u@node.example"
        )
        .is_err());
    }

    /// The legacy signer keeps its wire shape: three components, in order,
    /// and a signing string laid out as before (no `@authority` line).
    #[test]
    fn sign_request_keeps_its_three_component_layout() {
        let kp = Keypair::generate();
        let headers = sign_request(&kp, "POST", "/api/x", b"{}");
        assert!(headers
            .signature_input
            .starts_with(r#"sig1=("@method" "@path" "content-digest");keyid=""#));
        let sig = HttpSignature::parse(&headers.signature_input, &headers.signature).unwrap();
        assert_eq!(sig.components, COVERED_COMPONENTS);
        // Verifies over exactly the three-line-plus-params string.
        use crate::identity::verify;
        let params = headers.signature_input.strip_prefix("sig1=").unwrap();
        let expected = format!(
            "\"@method\": POST\n\"@path\": /api/x\n\"content-digest\": {}\n\"@signature-params\": {params}",
            headers.content_digest
        );
        let vk = sig.key_id.to_verifying_key().unwrap();
        let sig_bytes: [u8; 64] = sig.signature_bytes.clone().try_into().unwrap();
        assert!(verify(&vk, expected.as_bytes(), &sig_bytes).is_ok());
    }

    #[test]
    fn method_uppercased_in_signing_string() {
        let kp = Keypair::generate();
        let headers = sign_request(&kp, "post", "/api/test", b"");
        let sig = HttpSignature::parse(&headers.signature_input, &headers.signature).unwrap();
        let sig_params_value = headers.signature_input.strip_prefix("sig1=").unwrap();
        let mut vals = HashMap::new();
        vals.insert("@method".to_string(), "POST".to_string());
        vals.insert("@path".to_string(), "/api/test".to_string());
        vals.insert("content-digest".to_string(), headers.content_digest.clone());
        let components_ref: Vec<&str> = sig.components.iter().map(String::as_str).collect();
        let s = build_signing_string(&components_ref, sig_params_value, &vals).unwrap();
        assert!(s.contains("\"@method\": POST"));
    }

    #[test]
    fn refuses_authority_binding_reads_only_the_binding_refusals() {
        let old_node_message = build_signing_string(&[AUTHORITY_COMPONENT], "", &HashMap::new())
            .unwrap_err()
            .to_string();
        let old_node = serde_json::json!({
            "error": "signing_string_error",
            "message": old_node_message,
        })
        .to_string();
        let unconfigured = serde_json::json!({
            "error": NodeDenial::AuthorityUnconfigured.as_str(),
            "message": "no authority",
        })
        .to_string();
        let refused = [
            (400, old_node.as_str()),
            (401, r#"{"error":"invalid_signature","message":"bad"}"#),
            (500, unconfigured.as_str()),
        ];
        for (status, body) in refused {
            assert!(
                refuses_authority_binding(status, body.as_bytes()),
                "{status} {body}"
            );
        }

        let answered = [
            (
                400,
                r#"{"error":"signing_string_error","message":"missing component '@path'"}"#,
            ),
            (
                400,
                r#"{"error":"signature_authority_required","message":"bind it"}"#,
            ),
            (
                401,
                r#"{"error":"not_an_agent","message":"register first"}"#,
            ),
            (409, r#"{"error":"signature_replayed","message":"used"}"#),
            (404, r#"{"error":"invalid_signature","message":"bad"}"#),
            (500, r#"{"error":"internal","message":"db down"}"#),
            (500, "signature_authority_unconfigured"),
            (401, ""),
        ];
        for (status, body) in answered {
            assert!(
                !refuses_authority_binding(status, body.as_bytes()),
                "{status} {body}"
            );
        }
    }
}
