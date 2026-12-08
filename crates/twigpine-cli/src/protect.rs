//! `twigpine protect` — manage branch protection rules.

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use std::path::PathBuf;

use crate::http::{path_segment, repo_api_path, sanitize_node_msg, NodeClient};
use crate::identity::load_keypair_from_dir;
use crate::repo::resolve_owner_repo_pair;

#[derive(Args)]
pub struct ProtectArgs {
    #[command(subcommand)]
    pub cmd: ProtectCmd,
}

#[derive(Subcommand)]
pub enum ProtectCmd {
    /// Protect a branch — only the repo owner can push to it
    Set {
        /// Branch name to protect (e.g. main)
        branch: String,
        /// Repository name or owner/repo
        #[arg(long)]
        repo: String,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Remove branch protection
    Remove {
        /// Branch name to unprotect
        branch: String,
        #[arg(long)]
        repo: String,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// List protected branches for a repository
    List {
        #[arg(long)]
        repo: String,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

pub async fn run(args: ProtectArgs) -> Result<()> {
    match args.cmd {
        ProtectCmd::Set {
            branch,
            repo,
            node,
            dir,
        } => cmd_set(branch, repo, node, dir).await,
        ProtectCmd::Remove {
            branch,
            repo,
            node,
            dir,
        } => cmd_remove(branch, repo, node, dir).await,
        ProtectCmd::List { repo, node, dir } => cmd_list(repo, node, dir).await,
    }
}

async fn cmd_set(branch: String, repo: String, node: String, dir: Option<PathBuf>) -> Result<()> {
    let (owner, name) = resolve_owner_repo_pair(&repo, dir.as_deref())?;
    let kp = load_keypair_from_dir(dir.as_deref())
        .context("identity not found — run `twigpine identity new` first")?;
    let client = NodeClient::new(&node, Some(kp));

    let resp = client
        .post(
            &format!(
                "{}/branches/{}/protect",
                repo_api_path(&owner, &name)?,
                path_segment(&branch)?
            ),
            b"",
        )
        .await
        .context("failed to connect to node")?;

    let _ = crate::http::read_json(resp, "protect").await?;

    println!("✓ Branch '{branch}' is now protected in {owner}/{name}");
    println!("  Only the repo owner can push to this branch.");
    Ok(())
}

async fn cmd_remove(
    branch: String,
    repo: String,
    node: String,
    dir: Option<PathBuf>,
) -> Result<()> {
    let (owner, name) = resolve_owner_repo_pair(&repo, dir.as_deref())?;
    let kp = load_keypair_from_dir(dir.as_deref())
        .context("identity not found — run `twigpine identity new` first")?;
    let client = NodeClient::new(&node, Some(kp));

    let resp = client
        .delete(
            &format!(
                "{}/branches/{}/protect",
                repo_api_path(&owner, &name)?,
                path_segment(&branch)?
            ),
            b"",
        )
        .await
        .context("failed to connect to node")?;

    let _ = crate::http::read_json(resp, "unprotect").await?;

    println!("✓ Branch '{branch}' is no longer protected in {owner}/{name}");
    Ok(())
}

async fn cmd_list(repo: String, node: String, dir: Option<PathBuf>) -> Result<()> {
    let (owner, name) = resolve_owner_repo_pair(&repo, dir.as_deref())?;
    // Read-visibility-gated on the node: public repos list anonymously, private
    // repos need the owner's signature. Sign when an identity is available.
    let client = NodeClient::new(&node, load_keypair_from_dir(dir.as_deref()).ok());

    let resp = client
        .get_maybe_signed(&format!(
            "{}/branches/protected",
            repo_api_path(&owner, &name)?
        ))
        .await
        .context("failed to connect to node")?;

    let body = crate::http::read_json(resp, "list protected branches").await?;

    let branches = body["protected_branches"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let owner = sanitize_node_msg(&owner);

    if branches.is_empty() {
        println!("No protected branches in {owner}/{name}");
    } else {
        println!(
            "Protected branches in {owner}/{name} ({} total)\n",
            branches.len()
        );
        for b in &branches {
            println!("  🔒 {}", sanitize_node_msg(b.as_str().unwrap_or("?")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn remaining_url_encoding_protect_branch() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(dir.path().join("identity.pem"), kp.to_pem().unwrap()).unwrap();
        for method in ["POST", "DELETE"] {
            let m = server
                .mock(
                    method,
                    "/api/v1/repos/alice/demo/branches/feature%2Fdemo%25/protect",
                )
                .match_request(crate::http::signature_binds_wire_target)
                .with_status(200)
                .with_body("{}")
                .create_async()
                .await;
            let branch = "feature/demo%".to_owned();
            let repo = "alice/demo".to_owned();
            let dir = Some(dir.path().to_path_buf());
            if method == "POST" {
                cmd_set(branch, repo, server.url(), dir).await.unwrap();
            } else {
                cmd_remove(branch, repo, server.url(), dir).await.unwrap();
            }
            m.assert_async().await;
        }
    }

    #[tokio::test]
    async fn test_cmd_set_success() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();

        let _m = server
            .mock(
                "POST",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo/branches/main/protect".to_string(),
                ),
            )
            .with_status(201)
            .with_header("content-type", "application/json")
            .with_body(r#"{"status":"protected","repo":"z/myrepo","branch":"main"}"#)
            .create_async()
            .await;

        cmd_set(
            "main".to_string(),
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_set_forbidden() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();

        let _m = server
            .mock(
                "POST",
                mockito::Matcher::Regex(r"branches/main/protect".to_string()),
            )
            .with_status(400)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"only the repo owner can protect branches"}"#)
            .expect(1)
            .create_async()
            .await;

        let err = cmd_set(
            "main".to_string(),
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("protect failed"));
        // Prove the mocked route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy the error assertion vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_remove_success() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();

        let _m = server
            .mock(
                "DELETE",
                mockito::Matcher::Regex(r"branches/main/protect".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"status":"unprotected","branch":"main"}"#)
            .create_async()
            .await;

        cmd_remove(
            "main".to_string(),
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_list_empty() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();

        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"branches/protected".to_string()),
            )
            // An identity is supplied, so get_maybe_signed must sign the request.
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"protected_branches":[],"count":0}"#)
            .create_async()
            .await;

        cmd_list(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_list_with_branches() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();

        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"branches/protected".to_string()),
            )
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"protected_branches":["main","release"],"count":2}"#)
            .create_async()
            .await;

        cmd_list(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[test]
    fn test_resolve_owner_repo_with_slash() {
        // owner/repo format should split correctly
        let (owner, name) = resolve_owner_repo_pair("alice/myrepo", None).unwrap();
        assert_eq!(owner, "alice");
        assert_eq!(name, "myrepo");
    }

    #[tokio::test]
    async fn bare_repo_without_identity_requires_owner() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let node_info = server
            .mock("GET", "/")
            .with_header("content-type", "application/json")
            .with_body(r#"{"did":"did:key:zNode"}"#)
            .expect(0)
            .create_async()
            .await;
        let result = cmd_list(
            "noslash".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await;
        node_info.assert_async().await;
        let err = result.unwrap_err();
        assert!(err.to_string().contains("pass `owner/name`"), "got: {err}");
    }
}
