use std::path::Path;
use std::time::Duration;

use async_trait::async_trait;

use crate::config::Config;
use crate::db::Db;
use crate::ipfs_pin::{KuboBackend, PolicyFence};
use crate::pinata::PinataBackend;

/// The push phases have different admission rules. Only the announcement
/// phase supplies branch CIDs; local recovery must not hold up announcements.
pub(crate) struct PushBackends {
    pub recovery: Box<dyn PinningBackend>,
    pub announcement: Box<dyn PinningBackend>,
}

impl PushBackends {
    pub(crate) fn from_config(config: &Config) -> Self {
        Self {
            recovery: Box::new(KuboBackend::new(config.ipfs_api.clone())),
            announcement: Self::announcement(config),
        }
    }

    pub(crate) fn announcement(config: &Config) -> Box<dyn PinningBackend> {
        Box::new(PinataBackend::new(
            crate::operator_http_client(),
            config.pinata_upload_url.clone(),
            config.pinata_jwt.clone(),
        ))
    }
}

/// A provider for replication-safe Git objects. Callers own visibility filtering
/// and admission; the provider owns its upload and durable record.
#[async_trait]
pub(crate) trait PinningBackend: Send + Sync {
    fn is_enabled(&self) -> bool;

    async fn pin_batch(&self, batch: PinBatch<'_>) -> PinBatchOutcome;
}

pub(crate) struct PinBatch<'a> {
    pub repo_path: &'a Path,
    pub git_bin: &'a str,
    pub git_timeout: Duration,
    pub object_list: Vec<String>,
    pub db: &'a Db,
    pub repo_id: &'a str,
    pub batch_budget: Duration,
    pub fence: Option<&'a PolicyFence>,
}

#[derive(Debug, Default)]
pub(crate) struct PinBatchOutcome {
    /// Newly uploaded `(oid, provider_cid)` pairs with confirmed durable records.
    pub confirmed: Vec<(String, String)>,
    /// Last OID the backend began processing, regardless of outcome. Continuation
    /// cursors must not advance over a planned suffix the backend never visited.
    pub last_attempted: Option<String>,
}

#[cfg(all(test, feature = "ipfs"))]
mod tests {
    use super::*;
    use clap::Parser;
    use std::process::Command;

    #[test]
    fn push_backends_enable_independently() {
        let mut cfg = Config::parse_from(["twigpine-node"]);
        cfg.ipfs_api.clear();
        cfg.pinata_jwt.clear();
        cfg.pinata_upload_url = "https://example.test/upload".into();

        for (ipfs_api, jwt, expected) in [
            ("", "", (false, false)),
            ("http://localhost:5001", "", (true, false)),
            ("", "test-jwt", (false, true)),
            ("http://localhost:5001", "test-jwt", (true, true)),
        ] {
            cfg.ipfs_api = ipfs_api.into();
            cfg.pinata_jwt = jwt.into();
            let backends = PushBackends::from_config(&cfg);
            assert_eq!(
                (
                    backends.recovery.is_enabled(),
                    backends.announcement.is_enabled()
                ),
                expected
            );
        }
    }

    #[sqlx::test]
    async fn push_backends_dispatch_to_distinct_sinks(pool: sqlx::PgPool) {
        let db = Db::for_testing(pool);
        db.run_migrations().await.unwrap();
        let repo = tempfile::tempdir().unwrap();
        assert!(Command::new("git")
            .args(["init", "--bare", "--object-format=sha256", "--quiet"])
            .current_dir(repo.path())
            .status()
            .unwrap()
            .success());
        let data = b"pinning backend dispatch";
        std::fs::write(repo.path().join("blob"), data).unwrap();
        let output = Command::new("git")
            .args(["hash-object", "-w", "blob"])
            .current_dir(repo.path())
            .output()
            .unwrap();
        assert!(output.status.success());
        let oid = String::from_utf8(output.stdout).unwrap().trim().to_owned();
        let raw_cid = twigpine_core::cid::Cid::from_git_object_bytes(data).to_string();

        let mut server = mockito::Server::new_async().await;
        let kubo = server
            .mock("POST", "/api/v0/add?cid-version=1&raw-leaves=true&pin=true")
            .with_body(serde_json::json!({"Hash": raw_cid}).to_string())
            .expect(1)
            .create_async()
            .await;
        let pinata = server
            .mock("POST", "/v3/files")
            .match_header("authorization", "Bearer test-jwt")
            .with_body(r#"{"data":{"cid":"pinata-provider-cid"}}"#)
            .expect(1)
            .create_async()
            .await;
        let mut cfg = Config::parse_from(["twigpine-node"]);
        cfg.ipfs_api = server.url();
        cfg.pinata_jwt = "test-jwt".into();
        cfg.pinata_upload_url = format!("{}/v3/files", server.url());
        let backends = PushBackends::from_config(&cfg);
        for (backend, cid) in [
            (backends.recovery.as_ref(), raw_cid.as_str()),
            (backends.announcement.as_ref(), "pinata-provider-cid"),
        ] {
            let outcome = backend
                .pin_batch(PinBatch {
                    repo_path: repo.path(),
                    git_bin: "git",
                    git_timeout: Duration::from_secs(30),
                    object_list: vec![oid.clone()],
                    db: &db,
                    repo_id: "pinning-backend-dispatch",
                    batch_budget: Duration::from_secs(30),
                    fence: None,
                })
                .await;
            assert_eq!(outcome.last_attempted.as_deref(), Some(oid.as_str()));
            assert_eq!(outcome.confirmed, [(oid.clone(), cid.to_owned())]);
        }
        kubo.assert_async().await;
        pinata.assert_async().await;
    }
}
