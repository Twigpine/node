//! `twigpine identity verify` and `witness-key`, and the chain verification the
//! lifecycle commands share.

use anyhow::{Context, Result};

use super::node_api::{fetch_keygraft_log, fetch_keygraft_receipts, fetch_keygraft_witness_key};
use crate::keygraft_store;

/// Render a keygraft error for the terminal. Its Display carries the stable
/// error code (KG_FORK, KG_NOT_ANCHORED, ...) but can also quote field names from
/// the node's JSON, so it is untrusted text.
fn keygraft_error(err: keygraft::error::Error) -> anyhow::Error {
    anyhow::anyhow!(crate::http::sanitize_node_msg(&err.to_string()))
}

fn verify_chain_with_receipts(
    envelopes: &[String],
    receipts: &[String],
    config: &keygraft::verify::VerifierConfig,
) -> Result<keygraft::verify::VerifyOutput> {
    use keygraft::crypto::aws_lc::AwsLcBackend;
    use keygraft::verify::verify_log;
    let env_refs: Vec<&[u8]> = envelopes
        .iter()
        .map(|envelope| envelope.as_bytes())
        .collect();
    let receipt_refs: Vec<&[u8]> = receipts.iter().map(|receipt| receipt.as_bytes()).collect();
    let output = verify_log(
        &env_refs,
        &receipt_refs,
        None,
        keygraft_store::now_unix()?,
        config,
        &AwsLcBackend,
    )
    .map_err(|err| {
        let not_anchored = err.code() == keygraft::error::ErrorCode::NotAnchored;
        let error = keygraft_error(err);
        if not_anchored {
            error.context(format!(
                "both the binding (seq 0) and latest records need {} valid receipt(s) \
                 from distinct trusted witnesses",
                config.anchor_threshold
            ))
        } else {
            error
        }
    })?;
    Ok(output)
}

pub(super) fn verify_chain(envelopes: &[String]) -> Result<()> {
    let output =
        verify_chain_with_receipts(envelopes, &[], &keygraft::verify::VerifierConfig::default())?;
    anyhow::ensure!(!output.revoked(), "keygraft identity is revoked");
    Ok(())
}

pub(super) async fn cmd_witness_key(node: String) -> Result<()> {
    let key = fetch_keygraft_witness_key(&node).await?;
    println!("{key}");
    eprintln!(
        "note: verify this witness key out-of-band before pinning it in TWIGPINE_TRUSTED_WITNESSES"
    );
    Ok(())
}

/// Parse, canonicalize, and deduplicate the pinned witness keys before any
/// network I/O: a repeated flag or a comma-split env entry naming the same key
/// twice is one witness, not two, and counting it twice would let a threshold
/// pass on a single signature.
fn canonicalize_trusted_witnesses(entries: &[String]) -> Result<Vec<String>> {
    let mut witnesses = Vec::new();
    for entry in entries {
        let trimmed = entry.trim();
        anyhow::ensure!(
            !trimmed.is_empty(),
            "a blank trusted witness entry names no witness key; remove the empty \
             --trusted-witness or the extra comma in TWIGPINE_TRUSTED_WITNESSES"
        );
        let key = keygraft::keys::PublicKey::parse(trimmed)
            .with_context(|| format!("trusted witness key does not parse: {trimmed}"))?;
        let canonical = key.multibase().to_owned();
        if !witnesses.contains(&canonical) {
            witnesses.push(canonical);
        }
    }
    Ok(witnesses)
}

/// Receipts the verifier itself could count, for display only. keygraft's
/// evaluator skips a receipt whose did is not the log's root, whose seq and id
/// are not those of the binding or latest record, or whose sig key does not
/// match the claimed witness. Reaching this point means every receipt passing
/// those gates carried a valid signature (an invalid one hard-fails
/// verification). Without the same gates here a hostile node could
/// print endorsement lines naming pinned witnesses that never signed anything.
fn counted_receipts(
    receipts: &[String],
    did: &str,
    witnesses: &[String],
    binding: (u64, &str),
    latest: (u64, &str),
) -> Vec<(u64, String, String, u64)> {
    let mut matched = Vec::new();
    for receipt in receipts {
        let Ok(parsed) = keygraft::record::WitnessReceipt::parse(receipt.as_bytes()) else {
            continue;
        };
        if parsed.did == did
            && parsed.sig.key == parsed.witness
            && witnesses.contains(&parsed.witness)
            && [binding, latest].contains(&(parsed.seq, parsed.id.as_str()))
        {
            let entry = (parsed.seq, parsed.id, parsed.witness, parsed.time);
            // The node controls the list and can repeat a receipt.
            if !matched.contains(&entry) {
                matched.push(entry);
            }
        }
    }
    matched
}

/// Everything the machine-readable verify report carries. Grouped so the
/// report builder stays a pure, testable function of one input.
struct VerifyReport<'a> {
    did: &'a str,
    records: usize,
    latest_seq: u64,
    current_keys: &'a [String],
    revoked: bool,
    anchored: bool,
    anchor_threshold: usize,
    matched_receipts: &'a [(u64, String, String, u64)],
}

/// Build the machine-readable verify report. Kept pure so tests can pin the
/// exact output shape without capturing stdout.
fn verify_report_json(report: &VerifyReport<'_>) -> serde_json::Value {
    let matched: Vec<serde_json::Value> = report
        .matched_receipts
        .iter()
        .map(|(seq, id, witness, time)| {
            serde_json::json!({
                "seq": seq,
                "id": id,
                "witness": witness,
                "time": time,
            })
        })
        .collect();
    serde_json::json!({
        "did": report.did,
        "records": report.records,
        "latest_seq": report.latest_seq,
        "current_keys": report.current_keys,
        "revoked": report.revoked,
        "anchored": report.anchored,
        "anchor_threshold": report.anchor_threshold,
        "matched_receipts": matched,
    })
}

pub(super) async fn cmd_verify(
    did: String,
    node: String,
    trusted_witnesses: Vec<String>,
    anchor_threshold: Option<usize>,
    json: bool,
) -> Result<()> {
    keygraft::keys::RootDid::parse(&did).context("the DID to verify does not parse")?;
    let witnesses = canonicalize_trusted_witnesses(&trusted_witnesses)?;
    // Blank input is an unset variable or a failed command substitution, not a
    // request to skip anchoring, which is what a zero threshold would do.
    anyhow::ensure!(
        trusted_witnesses.is_empty() || !witnesses.is_empty(),
        "--trusted-witness or TWIGPINE_TRUSTED_WITNESSES was given but contains no witness key"
    );
    let threshold = match anchor_threshold {
        Some(n) => n,
        None if !witnesses.is_empty() => 1,
        None => 0,
    };
    anyhow::ensure!(
        threshold <= witnesses.len(),
        "anchor threshold {threshold} exceeds the {} distinct trusted witness key(s) given",
        witnesses.len()
    );

    let envelopes = fetch_keygraft_log(&node, &did).await?;
    // `verify_log` proves the log is internally consistent but says nothing
    // about which identity it belongs to: a well-formed log for a different
    // DID would pass. The requested DID is the outside-the-artifact anchor,
    // so the binding record must name it exactly.
    let first = keygraft::record::Envelope::parse(
        envelopes
            .first()
            .ok_or_else(|| anyhow::anyhow!("node returned an empty keygraft log"))?
            .as_bytes(),
    )
    .map_err(keygraft_error)?;
    anyhow::ensure!(
        first.body.did == did,
        "the node served a keygraft log for {}, not the requested {did}",
        // The served DID is attacker-controlled text until verification
        // passes; never echo it to the terminal raw.
        crate::http::sanitize_node_msg(&first.body.did)
    );
    // The last record is the other one the verifier anchors, so its sequence
    // is known before receipts are fetched and the request can be narrowed to
    // exactly the two records that can be checked.
    let last = keygraft::record::Envelope::parse(
        envelopes
            .last()
            .ok_or_else(|| anyhow::anyhow!("node returned an empty keygraft log"))?
            .as_bytes(),
    )
    .map_err(keygraft_error)?;
    let mut receipt_seqs = vec![first.body.seq, last.body.seq];
    receipt_seqs.sort_unstable();
    receipt_seqs.dedup();
    // Receipts are fetched only when they can be checked: with no threshold
    // the verifier ignores them, and the witness discovery endpoint is never
    // contacted, because trusting a key served by the receipt host itself
    // would anchor nothing independently.
    let receipts = if threshold > 0 {
        fetch_keygraft_receipts(&node, &did, &receipt_seqs).await?
    } else {
        Vec::new()
    };
    let config = keygraft::verify::VerifierConfig {
        classical_cutoff: None,
        trusted_witnesses: witnesses.clone(),
        anchor_threshold: threshold,
        max_record_version: 1,
    };
    let output = verify_chain_with_receipts(&envelopes, &receipts, &config)
        .context("keygraft log failed verification")?;

    let binding_id = first.record_id().as_str().to_owned();
    let latest_id = last.record_id().as_str().to_owned();
    let matched_receipts = if threshold > 0 {
        counted_receipts(
            &receipts,
            &did,
            &witnesses,
            (first.body.seq, &binding_id),
            (last.body.seq, &latest_id),
        )
    } else {
        Vec::new()
    };

    let current_keys: Vec<String> = output
        .current_keys()
        .iter()
        .map(|key| key.multibase().to_owned())
        .collect();
    if json {
        let report = verify_report_json(&VerifyReport {
            did: &did,
            records: envelopes.len(),
            latest_seq: last.body.seq,
            current_keys: &current_keys,
            revoked: output.revoked(),
            anchored: output.anchored(),
            anchor_threshold: threshold,
            matched_receipts: &matched_receipts,
        });
        println!("{}", crate::http::terminal_json(&report)?);
    } else {
        println!("✓ keygraft log verified");
        println!("  DID:          {did}");
        println!("  Records:      {}", envelopes.len());
        println!("  Latest seq:   {}", last.body.seq);
        println!("  Current keys: {}", current_keys.join(", "));
        println!("  Revoked:      {}", output.revoked());
        if output.anchored() {
            println!("  Anchored:     yes (threshold {threshold})");
        } else if witnesses.is_empty() {
            println!("  Anchored:     no (no trusted witnesses configured)");
        } else {
            println!("  Anchored:     no");
        }
        for (seq, id, witness, time) in &matched_receipts {
            println!("  Receipt:      seq {seq} id {id} witness {witness} time {time}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
