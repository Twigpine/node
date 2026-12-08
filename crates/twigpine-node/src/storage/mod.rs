//! Storage-agnostic blob layer for durable repository archives.
//!
//! Bare git repos are persisted to a pluggable object store behind the
//! [`BlobStore`] trait. Backends:
//!   - [`s3::S3BlobStore`] — S3-compatible object storage that enforces
//!     conditional `PutObject` (`If-Match`, `If-None-Match: *`) and conditional
//!     `DeleteObject` (`If-Match`) (e.g., AWS S3, or Tigris / S3-compatible
//!     endpoints verified with the live conditional-operations probe). Selected
//!     automatically when a bucket is set.
//!   - [`fs::FsBlobStore`] — a pre-existing local or mounted directory with
//!     single-file atomic publication, generation-specific ETags, cross-process
//!     OS file locking, and directory-chain fsyncs up to the storage root; for
//!     self-hosters and tests.
//!
//! Higher layers ([`archive::RepoArchive`]) compose a bare repo into a single
//! `repos/v1/{slug}/{repo}.tar.zst` object on top of whichever backend is
//! active, preserving the backend-agnostic publication boundary in
//! [`crate::git::publish`] and streaming downloads to disk with stall and size
//! bounds.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use futures::stream::BoxStream;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::info;

use crate::config::Config;
use crate::git::publish::{
    PublishAttemptId, PublishStageCell, UploadError, UploadPrecondition, UploadReceipt,
};

pub mod archive;
pub mod fs;
pub mod s3;

/// Magic header for single-file framed blobs used by the filesystem backend.
/// Keeping metadata and payload in one framed unit eliminates sidecar-before-
/// blob crash races.
pub(crate) const BLOB_FRAME_MAGIC: &[u8; 8] = b"TPBLOB01";

/// Upper bound on serialized JSON header size in a framed blob.
pub(crate) const MAX_BLOB_HEADER_LEN: usize = 16 * 1024;

/// Metadata embedded at the head of a framed blob.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BlobFrameHeader {
    pub etag: String,
    pub attempt: Option<String>,
    pub size: u64,
}

/// Metadata about a stored object.
///
/// `etag` is a generation-specific opaque change-detection token (S3 ETag or
/// a per-publication token for framed filesystem objects). `attempt` carries
/// the [`PublishAttemptId`] stamped by the writer when available.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    pub size: u64,
    pub etag: Option<String>,
    pub attempt: Option<String>,
}

/// A streaming object download returned by [`BlobStore::get_stream`].
pub struct BlobStream {
    /// ETag of this GET for the cold-cache publication fence.
    pub etag: Option<String>,
    /// Declared payload length when known by the backend (used for early
    /// rejection before spooling; callers still enforce running byte caps).
    pub content_length: Option<u64>,
    /// Chunk stream of raw payload bytes.
    pub body: BoxStream<'static, io::Result<Bytes>>,
}

/// Outcome of a conditional delete on a [`BlobStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteOutcome {
    /// The object was removed (and persisted on disk for filesystem storage).
    Deleted,
    /// No object existed under the key.
    Absent,
    /// The stored object's generation no longer matched `expected_etag`; left untouched.
    PreconditionLost,
}

/// A backend-agnostic key→bytes object store with conditional publication,
/// attempt-identity metadata, and streaming reads.
///
/// Keys are forward-slash-delimited paths (e.g. `repos/v1/slug/repo.tar.zst`).
/// Implementations must validate keys with [`validate_key`] before touching
/// paths or remote APIs.
#[async_trait]
pub trait BlobStore: Send + Sync {
    /// Short backend name, for logs and diagnostics.
    fn backend_name(&self) -> &'static str;

    /// Open a streaming read for an object. Returns `Ok(None)` if the key does
    /// not exist. `stall_timeout` bounds the initial response wait for network
    /// backends.
    async fn get_stream(&self, key: &str, stall_timeout: Duration) -> Result<Option<BlobStream>>;

    /// Store an object fenced by `precondition` and stamped with `attempt`.
    ///
    /// When `stage` is provided, the backend must transition it to
    /// [`crate::git::publish::PublishStage::PutDispatched`] only once the write
    /// can actually land (immediately before sending the HTTP request for S3;
    /// immediately before `rename` for the filesystem backend) so cancellation
    /// or timeout before the commit boundary stays a definite non-publication.
    ///
    /// Backends must classify failures conservatively via [`UploadError`]:
    /// destructive callers rely on [`UploadError::proves_not_published`] only
    /// returning `true` when the store definitely did not commit the write.
    async fn put_conditional(
        &self,
        key: &str,
        body: Bytes,
        precondition: UploadPrecondition,
        attempt: &PublishAttemptId,
        stage: Option<&PublishStageCell>,
    ) -> std::result::Result<UploadReceipt, UploadError>;

    /// Fetch object metadata without downloading the full payload. Returns
    /// `Ok(None)` if absent.
    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>>;

    /// Delete an object, optionally fenced on `expected_etag`.
    async fn delete_if_match(
        &self,
        key: &str,
        expected_etag: Option<&str>,
    ) -> Result<DeleteOutcome>;
}

/// Build the configured blob store.
///
/// Returns `Ok(None)` only when no backend is configured at all (local-only
/// passthrough mode). A misconfigured backend (missing required setting,
/// unsupported/unknown backend name, or a client that fails to construct)
/// returns `Err`: we fail closed rather than silently degrading to local-only,
/// which would accept writes without the intended durable backend.
///
/// Selection order:
///   1. Explicit `TWIGPINE_STORAGE_BACKEND` (`s3` | `fs`).
///   2. Auto: `s3` if `TWIGPINE_S3_BUCKET` or legacy `TWIGPINE_TIGRIS_BUCKET`
///      is set, else `fs` if `TWIGPINE_STORAGE_FS_DIR` is set, else local-only.
///
/// `TWIGPINE_IPFS_API` configures the filtered/encrypted per-object pinning
/// tier only and is never used for bare-repo archives.
pub async fn build(config: &Config) -> Result<Option<Arc<dyn BlobStore>>> {
    let bucket = if !config.s3_bucket.is_empty() {
        config.s3_bucket.clone()
    } else {
        config.tigris_bucket.clone()
    };

    let backend = if !config.storage_backend.is_empty() {
        config.storage_backend.trim().to_ascii_lowercase()
    } else if !bucket.is_empty() {
        "s3".to_string()
    } else if !config.storage_fs_dir.is_empty() {
        "fs".to_string()
    } else {
        info!("object storage disabled (no backend configured) — local-only mode");
        return Ok(None);
    };

    match backend.as_str() {
        "s3" => {
            if bucket.is_empty() {
                anyhow::bail!(
                    "storage backend=s3 but no bucket configured (set TWIGPINE_S3_BUCKET or TWIGPINE_TIGRIS_BUCKET)"
                );
            }
            let endpoint = (!config.s3_endpoint.is_empty()).then(|| config.s3_endpoint.clone());
            // Keep S3's operation timeout at least as generous as the node's
            // configured lock-held transfer bound so raising the transfer bound
            // for large repos is not silently clipped by the SDK client.
            let op_timeout = Duration::from_secs(config.lock_held_transfer_timeout_secs.max(300));
            let s = s3::S3BlobStore::new(&bucket, endpoint, config.s3_force_path_style, op_timeout)
                .await
                .context("initializing S3 storage")?;
            info!(bucket = %bucket, backend = "s3", "object storage enabled");
            Ok(Some(Arc::new(s) as Arc<dyn BlobStore>))
        }
        "fs" => {
            if config.storage_fs_dir.is_empty() {
                anyhow::bail!("storage backend=fs but TWIGPINE_STORAGE_FS_DIR is empty");
            }
            let s = fs::FsBlobStore::new(&config.storage_fs_dir)
                .context("initializing filesystem storage")?
                .with_lock_timeout(Duration::from_secs(config.git_acquire_timeout_secs));
            info!(dir = %config.storage_fs_dir, backend = "fs", "object storage enabled");
            Ok(Some(Arc::new(s) as Arc<dyn BlobStore>))
        }
        "ipfs" => {
            anyhow::bail!(
                "TWIGPINE_STORAGE_BACKEND=ipfs is not supported for repository archives: Kubo MFS \
                 lacks atomic generation fencing (If-Match/If-None-Match) and unencrypted whole-repo \
                 archives would expose private/withheld content on public IPFS. Use `s3` or `fs` for \
                 repo archives; `TWIGPINE_IPFS_API` remains available for filtered/encrypted pinning."
            );
        }
        other => {
            anyhow::bail!("unknown TWIGPINE_STORAGE_BACKEND: {other} (expected one of: s3, fs)");
        }
    }
}

/// Reject keys that could escape the namespace (`..`, `.`), contain empty
/// segments, are absolute, or carry backslashes or NUL bytes.
pub(crate) fn validate_key(key: &str) -> Result<()> {
    if key.is_empty() {
        anyhow::bail!("blob key is empty");
    }
    if key.starts_with('/') || key.ends_with('/') || key.contains('\\') || key.contains('\0') {
        anyhow::bail!(
            "blob key is absolute, trailing-slash, contains '\\', or contains null byte: {key}"
        );
    }
    for seg in key.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            anyhow::bail!("blob key contains invalid path segment: {key}");
        }
    }
    Ok(())
}

/// Mint a generation-specific ETag for a framed publication so two distinct
/// publications with identical archive bytes never share an ETag.
pub(crate) fn generation_etag(body: &[u8]) -> String {
    let digest = hex::encode(Sha256::digest(body));
    format!("\"{}-{}\"", &digest[..16], uuid::Uuid::new_v4().simple())
}

/// Encode only the frame header (`TPBLOB01` + length + JSON) for a payload of
/// `size` bytes, so callers can write header and payload sequentially without
/// copying large archives into a second buffer.
pub(crate) fn encode_framed_header(
    size: u64,
    etag: String,
    attempt: Option<String>,
) -> Result<Vec<u8>> {
    let header = BlobFrameHeader {
        etag,
        attempt,
        size,
    };
    let header_json = serde_json::to_vec(&header).context("serializing blob frame header")?;
    if header_json.len() > MAX_BLOB_HEADER_LEN {
        anyhow::bail!(
            "blob frame header exceeds limit ({} > {MAX_BLOB_HEADER_LEN})",
            header_json.len()
        );
    }
    let header_len =
        u32::try_from(header_json.len()).context("blob frame header length overflow")?;
    let mut out = Vec::with_capacity(BLOB_FRAME_MAGIC.len() + 4 + header_json.len());
    out.extend_from_slice(BLOB_FRAME_MAGIC);
    out.extend_from_slice(&header_len.to_be_bytes());
    out.extend_from_slice(&header_json);
    Ok(out)
}

/// Encode metadata and payload into a single framed blob buffer (used in tests).
#[cfg(test)]
pub(crate) fn encode_framed_blob(
    body: &[u8],
    etag: String,
    attempt: Option<String>,
) -> Result<Vec<u8>> {
    let mut out = encode_framed_header(body.len() as u64, etag, attempt)?;
    out.extend_from_slice(body);
    Ok(out)
}

/// Parse a framed blob header from a buffer prefix.
///
/// Returns `Ok(None)` when the bytes do not start with [`BLOB_FRAME_MAGIC`].
/// Returns `Ok(Some((header, payload_offset)))` when a valid frame header is
/// present.
pub(crate) fn parse_framed_prefix(bytes: &[u8]) -> Result<Option<(BlobFrameHeader, usize)>> {
    if !bytes.starts_with(BLOB_FRAME_MAGIC) {
        return Ok(None);
    }
    let prefix_len = BLOB_FRAME_MAGIC.len() + 4;
    if bytes.len() < prefix_len {
        anyhow::bail!("truncated framed blob header prefix");
    }
    let header_len = u32::from_be_bytes(
        bytes[BLOB_FRAME_MAGIC.len()..prefix_len]
            .try_into()
            .expect("4-byte slice"),
    ) as usize;
    if header_len > MAX_BLOB_HEADER_LEN {
        anyhow::bail!("framed blob header length {header_len} exceeds limit {MAX_BLOB_HEADER_LEN}");
    }
    let payload_offset = prefix_len + header_len;
    if bytes.len() < payload_offset {
        anyhow::bail!(
            "truncated framed blob header: expected {payload_offset} bytes, got {}",
            bytes.len()
        );
    }
    let header: BlobFrameHeader = serde_json::from_slice(&bytes[prefix_len..payload_offset])
        .context("parsing framed blob header JSON")?;
    Ok(Some((header, payload_offset)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    /// Build a `Config` with every storage field explicitly cleared so backend
    /// selection tests never depend on environment variables inherited from the
    /// test runner.
    fn clean_storage_config() -> Config {
        let mut cfg = Config::parse_from(["twigpine-node"]);
        cfg.storage_backend.clear();
        cfg.s3_bucket.clear();
        cfg.tigris_bucket.clear();
        cfg.s3_endpoint.clear();
        cfg.s3_force_path_style = false;
        cfg.storage_fs_dir.clear();
        cfg.ipfs_api.clear();
        cfg
    }

    #[test]
    fn validate_key_rejects_traversal_and_malformed_shapes() {
        assert!(validate_key("repos/v1/alice/demo.tar.zst").is_ok());
        for bad in [
            "",
            "/repos/v1/a/b",
            "repos/v1/a/b/",
            "repos//v1/a/b",
            "../escape",
            "repos/v1/../escape",
            "repos/./a",
            "repos\\v1\\a",
            "repos/v1/a\0b",
        ] {
            assert!(validate_key(bad).is_err(), "expected error for key {bad:?}");
        }
    }

    #[test]
    fn framed_blob_round_trips_and_detects_unframed_legacy() {
        let body = b"raw-tar-zst-bytes";
        let etag = generation_etag(body);
        let etag2 = generation_etag(body);
        assert_ne!(
            etag, etag2,
            "identical payloads must mint distinct generation ETags"
        );
        let framed = encode_framed_blob(body, etag.clone(), Some("attempt-42".into())).unwrap();
        let (header, offset) = parse_framed_prefix(&framed).unwrap().unwrap();
        assert_eq!(header.etag, etag);
        assert_eq!(header.attempt.as_deref(), Some("attempt-42"));
        assert_eq!(header.size, body.len() as u64);
        assert_eq!(&framed[offset..], body);

        // Unframed bytes return Ok(None) so legacy objects remain readable.
        assert!(parse_framed_prefix(b"plain-legacy-archive")
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn build_selection_rules_and_fail_closed() {
        // Default: no storage configured -> local-only Ok(None).
        let cfg = clean_storage_config();
        assert!(build(&cfg).await.unwrap().is_none());

        // Setting TWIGPINE_IPFS_API alone must stay local-only.
        let mut cfg = clean_storage_config();
        cfg.ipfs_api = "http://127.0.0.1:5001".to_string();
        assert!(build(&cfg).await.unwrap().is_none());

        // Auto-select fs when storage_fs_dir is set.
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = clean_storage_config();
        cfg.storage_fs_dir = dir.path().to_str().unwrap().to_string();
        let store = build(&cfg).await.unwrap().expect("fs selected");
        assert_eq!(store.backend_name(), "fs");

        // Explicit ipfs fails closed (no atomic CAS / unencrypted public IPFS).
        let mut cfg = clean_storage_config();
        cfg.storage_backend = "ipfs".to_string();
        cfg.ipfs_api = "http://127.0.0.1:5001".to_string();
        assert!(build(&cfg).await.is_err());

        // Explicit s3 without bucket fails closed.
        let mut cfg = clean_storage_config();
        cfg.storage_backend = "s3".to_string();
        assert!(build(&cfg).await.is_err());

        // Explicit fs without dir fails closed.
        let mut cfg = clean_storage_config();
        cfg.storage_backend = "fs".to_string();
        assert!(build(&cfg).await.is_err());

        // Legacy TWIGPINE_TIGRIS_BUCKET fallback must select s3 (never degrade
        // to local-only Ok(None)) both in auto-detect and explicit backend=s3.
        let mut cfg = clean_storage_config();
        cfg.tigris_bucket = "legacy-tigris-bucket".to_string();
        match build(&cfg).await {
            Ok(Some(store)) => assert_eq!(store.backend_name(), "s3"),
            Ok(None) => panic!("legacy tigris_bucket must select s3, not local-only Ok(None)"),
            Err(err) => {
                let msg = format!("{err:#}");
                assert!(
                    msg.contains("legacy-tigris-bucket"),
                    "legacy tigris_bucket must reach S3 init for that bucket, got: {msg}"
                );
            }
        }

        let mut cfg = clean_storage_config();
        cfg.storage_backend = "s3".to_string();
        cfg.tigris_bucket = "legacy-explicit-bucket".to_string();
        match build(&cfg).await {
            Ok(Some(store)) => assert_eq!(store.backend_name(), "s3"),
            Ok(None) => panic!("explicit s3 with tigris_bucket must not return Ok(None)"),
            Err(err) => {
                let msg = format!("{err:#}");
                assert!(
                    msg.contains("legacy-explicit-bucket"),
                    "explicit s3 must honor tigris_bucket fallback, got: {msg}"
                );
            }
        }

        // Missing fs storage root must fail closed instead of creating it.
        let missing_dir = dir.path().join("does-not-exist");
        let mut cfg = clean_storage_config();
        cfg.storage_fs_dir = missing_dir.to_str().unwrap().to_string();
        assert!(build(&cfg).await.is_err());
        assert!(!missing_dir.exists());

        // Unknown backend fails closed.
        let mut cfg = clean_storage_config();
        cfg.storage_backend = "gcs".to_string();
        assert!(build(&cfg).await.is_err());
    }

    #[test]
    fn cli_storage_flags_parse_for_server_and_admin_subcommands() {
        let cfg = Config::parse_from([
            "twigpine-node",
            "purge-spam",
            "--storage-backend",
            "s3",
            "--s3-bucket",
            "my-bucket",
            "--s3-endpoint",
            "https://s3.example.test",
            "--s3-force-path-style",
            "--storage-fs-dir",
            "/tmp/archives",
        ]);
        assert_eq!(cfg.storage_backend, "s3");
        assert_eq!(cfg.s3_bucket, "my-bucket");
        assert_eq!(cfg.s3_endpoint, "https://s3.example.test");
        assert!(cfg.s3_force_path_style);
        assert_eq!(cfg.storage_fs_dir, "/tmp/archives");
    }
}
