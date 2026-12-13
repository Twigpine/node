//! Shared verification and first-seen persistence for keygraft identity logs.
//!
//! The HTTP endpoint and peer ingest path must make the same acceptance
//! decision. Keeping the transaction in one place prevents a transport-specific
//! verifier from becoming a second source of fork policy.

use keygraft::crypto::aws_lc::AwsLcBackend;
use keygraft::record::Envelope;
use keygraft::verify::{verify_log, VerifierConfig, VerifyOutput};
use keygraft::ErrorCode;

use crate::db::{Db, KeygraftLogRow};

pub(crate) struct AcceptedKeygraftLog {
    pub(crate) did: String,
    #[cfg(feature = "p2p")]
    pub(crate) new_records: usize,
    pub(crate) output: VerifyOutput,
}

#[derive(Debug)]
pub(crate) enum KeygraftAcceptError {
    BadLog(keygraft::Error),
    ShortLog,
    Fork(String),
    Internal(&'static str, anyhow::Error),
}

impl KeygraftAcceptError {
    pub(crate) fn internal(action: &'static str, err: anyhow::Error) -> Self {
        Self::Internal(action, err)
    }
}

/// Verify a complete submitted log against this node's committed first-seen
/// state and persist any new records in one transaction.
///
/// A valid resubmission is accepted with `new_records == 0`; the local publish
/// path uses that to avoid echoing a duplicate it already originated. Gossip
/// validation makes a separate forwarding decision because duplicate cache
/// expiry and line topologies can still make a known record worth forwarding.
pub(crate) async fn accept_log(
    db: &Db,
    envelopes: &[String],
) -> Result<AcceptedKeygraftLog, KeygraftAcceptError> {
    if envelopes.is_empty() || envelopes.len() > keygraft::verify::MAX_LOG_RECORDS {
        return Err(KeygraftAcceptError::BadLog(keygraft::Error::new(
            ErrorCode::BadEncoding,
            "log is empty or exceeds 1024 records",
        )));
    }
    let envelope_bytes: Vec<Vec<u8>> = envelopes.iter().map(|s| s.as_bytes().to_vec()).collect();
    let first = Envelope::parse(&envelope_bytes[0]).map_err(KeygraftAcceptError::BadLog)?;
    let did = first.body.did.clone();

    let mut write = db
        .begin_keygraft_write(&did)
        .await
        .map_err(|err| KeygraftAcceptError::internal("opening keygraft write transaction", err))?;
    let stored = write
        .rows(&did)
        .await
        .map_err(|err| KeygraftAcceptError::internal("loading keygraft log rows", err))?;
    let mut verifier_state = write
        .verifier_state(&did)
        .await
        .map_err(|err| KeygraftAcceptError::internal("loading keygraft verifier state", err))?;

    let refs: Vec<&[u8]> = envelope_bytes.iter().map(Vec::as_slice).collect();
    let backend = AwsLcBackend;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| {
            KeygraftAcceptError::internal(
                "reading system clock",
                anyhow::anyhow!("system clock is before the Unix epoch"),
            )
        })?
        .as_secs();
    let output = match verify_log(
        &refs,
        &[],
        Some(&mut verifier_state),
        now,
        &VerifierConfig::default(),
        &backend,
    ) {
        Ok(output) => output,
        Err(err) if err.code() == ErrorCode::Fork => {
            write.mark_forked(&did).await.map_err(|db_err| {
                KeygraftAcceptError::internal("persisting keygraft fork state", db_err)
            })?;
            write.commit().await.map_err(|db_err| {
                KeygraftAcceptError::internal("committing keygraft fork state", db_err)
            })?;
            return Err(KeygraftAcceptError::Fork(err.message().to_owned()));
        }
        Err(err) => return Err(KeygraftAcceptError::BadLog(err)),
    };

    let mut parsed = Vec::with_capacity(envelope_bytes.len());
    for bytes in &envelope_bytes {
        parsed.push(Envelope::parse(bytes).map_err(KeygraftAcceptError::BadLog)?);
    }

    let mut new_rows = Vec::new();
    for (index, envelope) in parsed.iter().enumerate() {
        let row = KeygraftLogRow {
            seq: envelope.body.seq,
            record_id: envelope.record_id().as_str().to_owned(),
            envelope_json: envelopes[index].clone(),
        };
        match stored.iter().find(|stored| stored.seq == row.seq) {
            Some(existing) if existing.record_id == row.record_id => {}
            Some(_) => {
                write.mark_forked(&did).await.map_err(|db_err| {
                    KeygraftAcceptError::internal("persisting keygraft fork state", db_err)
                })?;
                write.commit().await.map_err(|db_err| {
                    KeygraftAcceptError::internal("committing keygraft fork state", db_err)
                })?;
                return Err(KeygraftAcceptError::Fork(
                    "stored record conflicts with submitted record".to_owned(),
                ));
            }
            None => new_rows.push(row),
        }
    }

    // Only now is a short submission refused. Verifying it first lets a valid
    // shorter rival expose the fork at the overlapping sequence instead of
    // laundering that evidence into a length error, while an unbroken prefix
    // still rolls back without touching the stored log.
    if envelopes.len() < stored.len() {
        return Err(KeygraftAcceptError::ShortLog);
    }

    #[cfg(feature = "p2p")]
    let new_records = new_rows.len();
    write
        .insert_rows(&did, &new_rows)
        .await
        .map_err(|err| KeygraftAcceptError::internal("storing keygraft log rows", err))?;
    write
        .commit()
        .await
        .map_err(|err| KeygraftAcceptError::internal("committing keygraft log rows", err))?;

    Ok(AcceptedKeygraftLog {
        did,
        #[cfg(feature = "p2p")]
        new_records,
        output,
    })
}
