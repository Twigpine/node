//! `twigpine name` — register and resolve names on the Base L2 GitlawbNameRegistry.
//!
//! Commands:
//!   twigpine name register <name>      — claim name → your DID on Base L2
//!   twigpine name resolve <name>       — resolve name → (owner, DID)
//!   twigpine name lookup <did>         — reverse lookup DID → name
//!   twigpine name available <name>     — check if name is unclaimed
//!   twigpine name register-did         — anchor your DID in the DID registry
//!   twigpine name resolve-did <did>    — resolve DID from on-chain registry

use alloy::{
    network::EthereumWallet,
    primitives::Address,
    providers::{Provider, ProviderBuilder},
    signers::local::PrivateKeySigner,
    sol,
};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use clap::Subcommand;
use std::path::PathBuf;
use twigpine_core::{did::Did, identity::Keypair};

use crate::http::sanitize_node_msg;
use crate::secret_file::SigningKeyArgs;

// ── Contract addresses (Base Sepolia testnet) ─────────────────────────────────

const DEFAULT_RPC_URL: &str = "https://sepolia.base.org";
const DEFAULT_NAME_REGISTRY: &str = "0x73094B9DAb2421878A20Abed1497001fbD51302c";
const DEFAULT_DID_REGISTRY: &str = "0x8046284116C5ac6724adbBf860feBeA85692d574";

/// Field of an on-chain DID document that carries the DID subject's consent to
/// the registering wallet.
const OWNER_PROOF_FIELD: &str = "twigpineOwnerProof";

/// Version tag of the signed owner-proof payload. A new field or order is a new
/// tag, and older tags keep verifying.
const OWNER_PROOF_V1: &str = "twigpine-onchain-owner-v1";

// ── ABI definitions ───────────────────────────────────────────────────────────

sol! {
    #[sol(rpc)]
    interface GitlawbNameRegistry {
        function register(string name, string did) external;
        function update(string name, string newDid) external;
        function transfer(string name, address newOwner) external;
        function resolve(string name) external view returns (
            address owner,
            string did,
            uint256 registeredAt,
            uint256 updatedAt
        );
        function reverseLookup(string did) external view returns (string name);
        function isAvailable(string name) external view returns (bool);
    }

    #[sol(rpc)]
    interface GitlawbDIDRegistry {
        function register(string did, string document) external;
        function update(string did, string document) external;
        function resolve(string did) external view returns (address owner, string document);
        function isRegistered(string did) external view returns (bool);
    }
}

// ── CLI args ──────────────────────────────────────────────────────────────────

#[derive(clap::Args)]
pub struct NameArgs {
    #[command(subcommand)]
    pub cmd: NameCmd,
}

#[derive(Subcommand)]
pub enum NameCmd {
    /// Register a name → your DID on Base L2
    #[command(after_help = "Set ETH_PRIVATE_KEY or pass --private-key-file <PATH>.")]
    Register {
        /// Name to register (lowercase a-z, 0-9, hyphens, 1-64 chars)
        name: String,
        #[command(flatten)]
        signing_key: SigningKeyArgs,
        /// RPC URL (default: Base Sepolia)
        #[arg(long, env = "TWIGPINE_CHAIN_RPC_URL", default_value = DEFAULT_RPC_URL)]
        rpc_url: String,
        /// Name registry contract address
        #[arg(long, env = "TWIGPINE_CONTRACT_NAME_REGISTRY", default_value = DEFAULT_NAME_REGISTRY)]
        contract: String,
        /// Twigpine identity directory (reads your DID)
        #[arg(long)]
        dir: Option<PathBuf>,
    },

    /// Resolve name → owner address + DID
    Resolve {
        name: String,
        #[arg(long, env = "TWIGPINE_CHAIN_RPC_URL", default_value = DEFAULT_RPC_URL)]
        rpc_url: String,
        #[arg(long, env = "TWIGPINE_CONTRACT_NAME_REGISTRY", default_value = DEFAULT_NAME_REGISTRY)]
        contract: String,
        /// DID registry contract address (read to check the DID's owner proof)
        #[arg(long, env = "TWIGPINE_CONTRACT_DID_REGISTRY", default_value = DEFAULT_DID_REGISTRY)]
        did_contract: String,
    },

    /// Reverse lookup: DID → registered name
    Lookup {
        did: String,
        #[arg(long, env = "TWIGPINE_CHAIN_RPC_URL", default_value = DEFAULT_RPC_URL)]
        rpc_url: String,
        #[arg(long, env = "TWIGPINE_CONTRACT_NAME_REGISTRY", default_value = DEFAULT_NAME_REGISTRY)]
        contract: String,
        /// DID registry contract address (read to check the DID's owner proof)
        #[arg(long, env = "TWIGPINE_CONTRACT_DID_REGISTRY", default_value = DEFAULT_DID_REGISTRY)]
        did_contract: String,
    },

    /// Check whether a name is available to register
    Available {
        name: String,
        #[arg(long, env = "TWIGPINE_CHAIN_RPC_URL", default_value = DEFAULT_RPC_URL)]
        rpc_url: String,
        #[arg(long, env = "TWIGPINE_CONTRACT_NAME_REGISTRY", default_value = DEFAULT_NAME_REGISTRY)]
        contract: String,
    },

    /// Anchor your DID document in the on-chain DID registry
    #[command(after_help = "Set ETH_PRIVATE_KEY or pass --private-key-file <PATH>.")]
    RegisterDid {
        #[command(flatten)]
        signing_key: SigningKeyArgs,
        #[arg(long, env = "TWIGPINE_CHAIN_RPC_URL", default_value = DEFAULT_RPC_URL)]
        rpc_url: String,
        #[arg(long, env = "TWIGPINE_CONTRACT_DID_REGISTRY", default_value = DEFAULT_DID_REGISTRY)]
        contract: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },

    /// Resolve a DID from the on-chain DID registry
    ResolveDid {
        did: String,
        #[arg(long, env = "TWIGPINE_CHAIN_RPC_URL", default_value = DEFAULT_RPC_URL)]
        rpc_url: String,
        #[arg(long, env = "TWIGPINE_CONTRACT_DID_REGISTRY", default_value = DEFAULT_DID_REGISTRY)]
        contract: String,
    },
}

// ── Dispatch ──────────────────────────────────────────────────────────────────

pub async fn run(args: NameArgs) -> Result<()> {
    match args.cmd {
        NameCmd::Register {
            name,
            signing_key,
            rpc_url,
            contract,
            dir,
        } => {
            cmd_register(
                name,
                signing_key.load("ETH_PRIVATE_KEY")?,
                rpc_url,
                contract,
                dir,
            )
            .await
        }
        NameCmd::Resolve {
            name,
            rpc_url,
            contract,
            did_contract,
        } => {
            println!(
                "{}",
                resolve_report(name, rpc_url, contract, did_contract).await?
            );
            Ok(())
        }
        NameCmd::Lookup {
            did,
            rpc_url,
            contract,
            did_contract,
        } => {
            println!(
                "{}",
                lookup_report(did, rpc_url, contract, did_contract).await?
            );
            Ok(())
        }
        NameCmd::Available {
            name,
            rpc_url,
            contract,
        } => cmd_available(name, rpc_url, contract).await,
        NameCmd::RegisterDid {
            signing_key,
            rpc_url,
            contract,
            dir,
        } => cmd_register_did(signing_key.load("ETH_PRIVATE_KEY")?, rpc_url, contract, dir).await,
        NameCmd::ResolveDid {
            did,
            rpc_url,
            contract,
        } => {
            println!("{}", resolve_did_report(did, rpc_url, contract).await?);
            Ok(())
        }
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn load_did(dir: Option<PathBuf>) -> Result<String> {
    let path = crate::identity::key_path_for(dir.as_deref())?;
    let pem = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "No identity at {} — run `twigpine identity new` first",
            path.display()
        )
    })?;
    let keypair =
        twigpine_core::identity::Keypair::from_pem(&pem).context("Failed to parse identity PEM")?;
    Ok(keypair.did().to_string())
}

fn load_keypair(dir: Option<PathBuf>) -> Result<Keypair> {
    let path = crate::identity::key_path_for(dir.as_deref())?;
    let pem = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "No identity at {} — run `twigpine identity new` first",
            path.display()
        )
    })?;
    Keypair::from_pem(&pem).context("Failed to parse identity PEM")
}

// ── Owner proof ───────────────────────────────────────────────────────────────
//
// The registry contracts record whichever wallet registers a string first and
// never check the DID inside it. The proof is the DID key's signature over the
// wallet that registered, bound to one chain and one DID registry, so it cannot
// be copied into another wallet's record.

fn owner_proof_payload(chain_id: u64, registry: Address, did: &str, owner: Address) -> Vec<u8> {
    format!("{OWNER_PROOF_V1}\n{chain_id}\n{registry:#x}\n{did}\n{owner:#x}").into_bytes()
}

/// The DID document for `keypair`, carrying its proof for `owner`.
fn document_with_proof(
    keypair: &Keypair,
    chain_id: u64,
    registry: Address,
    owner: Address,
) -> Result<String> {
    let did = keypair.did();
    let doc = twigpine_core::did::DidDocument::new(did.clone(), &keypair.verifying_key());
    let mut doc = serde_json::to_value(&doc)?;
    let payload = owner_proof_payload(chain_id, registry, did.as_str(), owner);
    doc[OWNER_PROOF_FIELD] = serde_json::json!({
        "type": OWNER_PROOF_V1,
        "signature": keypair.sign_b64(&payload),
    });
    Ok(doc.to_string())
}

/// Check that the key named by `did` signed for `owner`. The key comes from the
/// DID being asked about, never from the on-chain document.
fn check_owner_proof(
    document: &str,
    chain_id: u64,
    registry: Address,
    did: &str,
    owner: Address,
) -> std::result::Result<(), &'static str> {
    let key = did
        .parse::<Did>()
        .ok()
        .and_then(|d| d.decode_did_key().ok())
        .ok_or("only did:key identities can be checked")?;
    let doc: serde_json::Value =
        serde_json::from_str(document).map_err(|_| "the DID document is not JSON")?;
    let proof = &doc[OWNER_PROOF_FIELD];
    if proof["type"].as_str() != Some(OWNER_PROOF_V1) {
        return Err("the DID document carries no owner proof");
    }
    let signature: [u8; 64] = proof["signature"]
        .as_str()
        .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
        .and_then(|b| b.try_into().ok())
        .ok_or("the owner proof signature is malformed")?;
    let payload = owner_proof_payload(chain_id, registry, did, owner);
    twigpine_core::identity::verify(&key, &payload, &signature)
        .map_err(|_| "the owner proof does not match the registering wallet")
}

fn network_label(chain_id: u64) -> String {
    match chain_id {
        8453 => "Base".to_string(),
        84532 => "Base Sepolia (testnet)".to_string(),
        other => format!("chain {other}"),
    }
}

fn verified_line(verdict: std::result::Result<(), &str>) -> String {
    match verdict {
        Ok(()) => "Verified:     yes, the DID key signed for this owner".to_string(),
        Err(why) => format!("Verified:     NO, {why}. Do not trust this mapping."),
    }
}

/// Is the name record held by a wallet that the DID itself authorized?
async fn name_binding_verdict<P: Provider>(
    provider: P,
    chain_id: u64,
    did_registry: Address,
    did: &str,
    name_owner: Address,
) -> std::result::Result<(), &'static str> {
    let record = GitlawbDIDRegistry::new(did_registry, provider)
        .resolve(did.to_string())
        .call()
        .await
        .map_err(|_| "the DID registry could not be read")?;
    if record.owner == Address::ZERO {
        return Err("the DID is not anchored in the DID registry");
    }
    check_owner_proof(&record.document, chain_id, did_registry, did, record.owner)?;
    if record.owner != name_owner {
        return Err("the name is held by a different wallet than the DID authorized");
    }
    Ok(())
}

pub(crate) fn explorer_tx_url(chain_id: u64, tx_hash: &str) -> Option<String> {
    match chain_id {
        8453 => Some(format!("https://basescan.org/tx/{tx_hash}")),
        84532 => Some(format!("https://sepolia.basescan.org/tx/{tx_hash}")),
        _ => None,
    }
}

fn build_write_provider(
    private_key: &str,
    rpc_url: &str,
) -> Result<impl alloy::providers::Provider + Clone> {
    let signer: PrivateKeySigner = private_key
        .trim()
        .parse()
        .context("Invalid Ethereum private key (expected 0x-prefixed hex)")?;
    let wallet = EthereumWallet::from(signer);
    let url: reqwest::Url = rpc_url.parse().context("Invalid RPC URL")?;
    let provider = ProviderBuilder::new().wallet(wallet).connect_http(url);
    Ok(provider)
}

fn build_read_provider(rpc_url: &str) -> Result<impl alloy::providers::Provider + Clone> {
    let url: reqwest::Url = rpc_url.parse().context("Invalid RPC URL")?;
    Ok(ProviderBuilder::new().connect_http(url))
}

// ── Commands ──────────────────────────────────────────────────────────────────

async fn cmd_register(
    name: String,
    private_key: String,
    rpc_url: String,
    contract: String,
    dir: Option<PathBuf>,
) -> Result<()> {
    let did = load_did(dir)?;

    let provider = build_write_provider(&private_key, &rpc_url)?;
    let chain_id = provider
        .get_chain_id()
        .await
        .context("eth_chainId failed")?;
    let network = network_label(chain_id);

    println!("Registering name on {network}...");
    println!("  Name:     {name}");
    println!("  DID:      {did}");
    println!("  RPC:      {rpc_url}");
    println!("  Contract: {contract}");
    println!();

    let addr: Address = contract.parse().context("Invalid contract address")?;
    let registry = GitlawbNameRegistry::new(addr, provider);

    let pending = registry
        .register(name.clone(), did.clone())
        .send()
        .await
        .context("Transaction failed — name may already be taken or invalid")?;

    let tx_hash = pending.tx_hash().to_string();
    println!("Transaction submitted: {tx_hash}");
    println!("Waiting for confirmation...");

    let receipt = pending
        .get_receipt()
        .await
        .context("Failed to get transaction receipt")?;

    if receipt.status() {
        println!();
        println!("✓ '{}' is yours on {network}", name);
        println!("  DID:   {did}");
        println!("  Block: {}", receipt.block_number.unwrap_or_default());
        println!("  Tx:    {tx_hash}");
        if let Some(url) = explorer_tx_url(chain_id, &tx_hash) {
            println!("  View:  {url}");
        }
        println!();
        println!(
            "Others see this name as verified only after `twigpine name register-did` from the same wallet."
        );
    } else {
        anyhow::bail!("Transaction reverted — name may be taken or invalid");
    }

    Ok(())
}

async fn resolve_report(
    name: String,
    rpc_url: String,
    contract: String,
    did_contract: String,
) -> Result<String> {
    let provider = build_read_provider(&rpc_url)?;
    let addr: Address = contract.parse().context("Invalid contract address")?;
    let did_addr: Address = did_contract
        .parse()
        .context("Invalid DID registry address")?;
    let chain_id = provider
        .get_chain_id()
        .await
        .context("eth_chainId failed")?;
    let registry = GitlawbNameRegistry::new(addr, &provider);

    let result = registry
        .resolve(name.clone())
        .call()
        .await
        .context("eth_call failed")?;

    if result.owner == Address::ZERO {
        return Ok(format!("Name '{name}' is not registered."));
    }
    let verdict =
        name_binding_verdict(&provider, chain_id, did_addr, &result.did, result.owner).await;
    Ok([
        format!("Name:         {name}"),
        format!("Network:      {}", network_label(chain_id)),
        format!("Owner:        {}", result.owner),
        format!("DID:          {}", sanitize_node_msg(&result.did)),
        format!("Registered:   {}", result.registeredAt),
        format!("Updated:      {}", result.updatedAt),
        verified_line(verdict),
    ]
    .join("\n"))
}

async fn lookup_report(
    did: String,
    rpc_url: String,
    contract: String,
    did_contract: String,
) -> Result<String> {
    let provider = build_read_provider(&rpc_url)?;
    let addr: Address = contract.parse().context("Invalid contract address")?;
    let did_addr: Address = did_contract
        .parse()
        .context("Invalid DID registry address")?;
    let chain_id = provider
        .get_chain_id()
        .await
        .context("eth_chainId failed")?;
    let registry = GitlawbNameRegistry::new(addr, &provider);

    let name = registry
        .reverseLookup(did.clone())
        .call()
        .await
        .context("eth_call failed")?;

    if name.is_empty() {
        return Ok(format!("No name registered for DID: {did}"));
    }
    // Anyone can point the reverse mapping at their own name, so the forward
    // record has to agree and be held by a wallet the DID authorized.
    let record = registry
        .resolve(name.clone())
        .call()
        .await
        .context("eth_call failed")?;
    let verdict = if record.did != did {
        Err("the name does not point back to this DID")
    } else {
        name_binding_verdict(&provider, chain_id, did_addr, &did, record.owner).await
    };
    Ok([
        format!("DID:          {did}"),
        format!("Name:         {}", sanitize_node_msg(&name)),
        format!("Network:      {}", network_label(chain_id)),
        verified_line(verdict),
    ]
    .join("\n"))
}

async fn cmd_available(name: String, rpc_url: String, contract: String) -> Result<()> {
    let provider = build_read_provider(&rpc_url)?;
    let addr: Address = contract.parse().context("Invalid contract address")?;
    let registry = GitlawbNameRegistry::new(addr, provider);

    let available = registry
        .isAvailable(name.clone())
        .call()
        .await
        .context("eth_call failed")?;

    if available {
        println!("✓ '{}' is available", name);
    } else {
        println!("✗ '{}' is already taken", name);
    }

    Ok(())
}

async fn cmd_register_did(
    private_key: String,
    rpc_url: String,
    contract: String,
    dir: Option<PathBuf>,
) -> Result<()> {
    let keypair = load_keypair(dir)?;
    let did = keypair.did().to_string();
    let owner = private_key
        .trim()
        .parse::<PrivateKeySigner>()
        .context("Invalid Ethereum private key (expected 0x-prefixed hex)")?
        .address();

    let provider = build_write_provider(&private_key, &rpc_url)?;
    let addr: Address = contract.parse().context("Invalid contract address")?;
    let chain_id = provider
        .get_chain_id()
        .await
        .context("eth_chainId failed")?;
    let network = network_label(chain_id);
    let registry = GitlawbDIDRegistry::new(addr, provider);
    let document = document_with_proof(&keypair, chain_id, addr, owner)?;

    println!("Anchoring DID on {network}...");
    println!("  DID:      {did}");
    println!("  RPC:      {rpc_url}");
    println!("  Contract: {contract}");
    println!();

    // A record this wallet already holds is rewritten, which is how a document
    // anchored without a proof gets one.
    let current = registry
        .resolve(did.clone())
        .call()
        .await
        .context("eth_call failed")?;
    let pending = if current.owner == owner {
        registry.update(did.clone(), document).send().await
    } else if current.owner == Address::ZERO {
        registry.register(did.clone(), document).send().await
    } else {
        anyhow::bail!(
            "DID is already registered by another wallet ({})",
            current.owner
        );
    }
    .context("Transaction failed")?;

    let tx_hash = pending.tx_hash().to_string();
    println!("Transaction submitted: {tx_hash}");
    println!("Waiting for confirmation...");

    let receipt = pending
        .get_receipt()
        .await
        .context("Failed to get transaction receipt")?;

    if receipt.status() {
        println!();
        println!("✓ DID anchored on {network}");
        println!("  DID:   {did}");
        println!("  Block: {}", receipt.block_number.unwrap_or_default());
        println!("  Tx:    {tx_hash}");
        if let Some(url) = explorer_tx_url(chain_id, &tx_hash) {
            println!("  View:  {url}");
        }
    } else {
        anyhow::bail!("Transaction reverted");
    }

    Ok(())
}

async fn resolve_did_report(did: String, rpc_url: String, contract: String) -> Result<String> {
    let provider = build_read_provider(&rpc_url)?;
    let addr: Address = contract.parse().context("Invalid contract address")?;
    let chain_id = provider
        .get_chain_id()
        .await
        .context("eth_chainId failed")?;
    let registry = GitlawbDIDRegistry::new(addr, provider);

    let result = registry
        .resolve(did.clone())
        .call()
        .await
        .context("eth_call failed")?;

    if result.owner == Address::ZERO {
        return Ok(format!("DID '{did}' is not registered on-chain."));
    }
    let verdict = check_owner_proof(&result.document, chain_id, addr, &did, result.owner);
    Ok([
        format!("DID:          {did}"),
        format!("Network:      {}", network_label(chain_id)),
        format!("Owner:        {}", result.owner),
        verified_line(verdict),
        format!(
            "Document: {}",
            twigpine_core::sanitize::strip_terminal_controls_multiline(&result.document)
        ),
    ]
    .join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{hex, U256};
    use alloy::sol_types::SolCall;

    const CHAIN: u64 = 84532;

    fn addr(n: u8) -> Address {
        Address::repeat_byte(n)
    }

    fn document(keypair: &Keypair, owner: Address) -> String {
        document_with_proof(keypair, CHAIN, addr(0xd1), owner).unwrap()
    }

    #[test]
    fn proof_verifies_only_for_the_signed_chain_registry_did_and_owner() {
        let kp = Keypair::generate();
        let other = Keypair::generate();
        let did = kp.did().to_string();
        let doc = document(&kp, addr(1));
        let check = |chain, reg, did: &str, owner| check_owner_proof(&doc, chain, reg, did, owner);

        assert!(check(CHAIN, addr(0xd1), &did, addr(1)).is_ok());
        let mismatch = Err("the owner proof does not match the registering wallet");
        assert_eq!(check(8453, addr(0xd1), &did, addr(1)), mismatch);
        assert_eq!(check(CHAIN, addr(0xd2), &did, addr(1)), mismatch);
        assert_eq!(check(CHAIN, addr(0xd1), &did, addr(2)), mismatch);
        assert_eq!(
            check(CHAIN, addr(0xd1), other.did().as_str(), addr(1)),
            mismatch
        );
    }

    #[test]
    fn a_squatter_signing_with_their_own_key_does_not_verify() {
        let victim = Keypair::generate();
        let attacker = Keypair::generate();
        let forged = document(&attacker, addr(9));
        assert!(
            check_owner_proof(&forged, CHAIN, addr(0xd1), victim.did().as_str(), addr(9)).is_err()
        );
    }

    #[test]
    fn documents_without_a_usable_proof_do_not_verify() {
        let did = Keypair::generate().did().to_string();
        let check = |doc: &str, did: &str| check_owner_proof(doc, CHAIN, addr(0xd1), did, addr(1));
        let tagged = |sig: &str| {
            format!(r#"{{"{OWNER_PROOF_FIELD}":{{"type":"{OWNER_PROOF_V1}","signature":{sig}}}}}"#)
        };
        for doc in ["", "not json", "[]", "{}", r#"{"id":"x"}"#] {
            assert!(check(doc, &did).is_err(), "{doc}");
        }
        for sig in [r#""""#, r#""!!""#, r#""AAAA""#, "7", "null"] {
            assert!(check(&tagged(sig), &did).is_err(), "{sig}");
        }
        assert_eq!(
            check("{}", "did:web:example.com"),
            Err("only did:key identities can be checked")
        );
    }

    /// A JSON-RPC node that answers `eth_chainId` and each given contract call.
    async fn rpc(calls: Vec<(Address, [u8; 4], Option<Vec<u8>>)>) -> mockito::ServerGuard {
        let mut server = mockito::Server::new_async().await;
        server
            .mock("POST", "/")
            .with_header("content-type", "application/json")
            .with_body_from_request(move |req| {
                let body: serde_json::Value = serde_json::from_slice(req.body().unwrap()).unwrap();
                let id = body["id"].clone();
                let result = if body["method"] == "eth_chainId" {
                    Some(format!("{CHAIN:#x}"))
                } else {
                    let tx = &body["params"][0];
                    let to: Address = tx["to"].as_str().unwrap().parse().unwrap();
                    let data = tx["input"].as_str().or(tx["data"].as_str()).unwrap();
                    let data = hex::decode(data).unwrap();
                    calls
                        .iter()
                        .find(|(a, sel, _)| *a == to && data.starts_with(sel))
                        .and_then(|(_, _, out)| out.as_ref())
                        .map(|out| format!("0x{}", hex::encode(out)))
                };
                let reply = match result {
                    Some(r) => serde_json::json!({"jsonrpc":"2.0","id":id,"result":r}),
                    None => serde_json::json!({"jsonrpc":"2.0","id":id,
                        "error":{"code":-32000,"message":"boom"}}),
                };
                reply.to_string().into_bytes()
            })
            .create_async()
            .await;
        server
    }

    fn name_record(owner: Address, did: &str) -> (Address, [u8; 4], Option<Vec<u8>>) {
        let out = GitlawbNameRegistry::resolveCall::abi_encode_returns(
            &GitlawbNameRegistry::resolveReturn {
                owner,
                did: did.to_string(),
                registeredAt: U256::from(1),
                updatedAt: U256::from(1),
            },
        );
        (
            addr(0xa1),
            GitlawbNameRegistry::resolveCall::SELECTOR,
            Some(out),
        )
    }

    fn did_record(owner: Address, document: &str) -> (Address, [u8; 4], Option<Vec<u8>>) {
        let out = GitlawbDIDRegistry::resolveCall::abi_encode_returns(
            &GitlawbDIDRegistry::resolveReturn {
                owner,
                document: document.to_string(),
            },
        );
        (
            addr(0xd1),
            GitlawbDIDRegistry::resolveCall::SELECTOR,
            Some(out),
        )
    }

    async fn resolve(server: &mockito::ServerGuard) -> String {
        resolve_report(
            "alice".into(),
            server.url(),
            addr(0xa1).to_string(),
            addr(0xd1).to_string(),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn resolve_says_whether_the_did_authorized_the_name_owner() {
        let kp = Keypair::generate();
        let did = kp.did().to_string();
        let doc = document(&kp, addr(1));

        let ok = rpc(vec![name_record(addr(1), &did), did_record(addr(1), &doc)]).await;
        let out = resolve(&ok).await;
        assert!(out.contains("Verified:     yes"), "{out}");
        assert!(out.contains("Base Sepolia (testnet)"), "{out}");

        let cases = [
            // Another wallet claims a name for a DID that did anchor itself.
            vec![name_record(addr(9), &did), did_record(addr(1), &doc)],
            // The DID was never anchored.
            vec![name_record(addr(9), &did), did_record(Address::ZERO, "")],
            // The wallet that anchored the DID replayed the subject's proof.
            vec![name_record(addr(9), &did), did_record(addr(9), &doc)],
            // The DID registry call fails: that is not a pass.
            vec![
                name_record(addr(1), &did),
                (addr(0xd1), GitlawbDIDRegistry::resolveCall::SELECTOR, None),
            ],
        ];
        for calls in cases {
            let out = resolve(&rpc(calls).await).await;
            assert!(out.contains("Verified:     NO"), "{out}");
        }
        let never = rpc(vec![
            name_record(addr(9), &did),
            did_record(Address::ZERO, ""),
        ])
        .await;
        let out = resolve(&never).await;
        assert!(out.contains("not anchored in the DID registry"), "{out}");
    }

    #[tokio::test]
    async fn lookup_does_not_trust_the_reverse_mapping() {
        let kp = Keypair::generate();
        let did = kp.did().to_string();
        let doc = document(&kp, addr(1));
        let reverse = (
            addr(0xa1),
            GitlawbNameRegistry::reverseLookupCall::SELECTOR,
            Some(GitlawbNameRegistry::reverseLookupCall::abi_encode_returns(
                &"evil".to_string(),
            )),
        );
        let server = rpc(vec![
            reverse,
            name_record(addr(9), &did),
            did_record(addr(1), &doc),
        ])
        .await;
        let out = lookup_report(
            did,
            server.url(),
            addr(0xa1).to_string(),
            addr(0xd1).to_string(),
        )
        .await
        .unwrap();
        assert!(out.contains("Verified:     NO"), "{out}");

        // A reverse entry whose forward record names a different DID.
        let server = rpc(vec![
            (
                addr(0xa1),
                GitlawbNameRegistry::reverseLookupCall::SELECTOR,
                Some(GitlawbNameRegistry::reverseLookupCall::abi_encode_returns(
                    &"evil".to_string(),
                )),
            ),
            name_record(addr(1), "did:key:zSomeoneElse"),
            did_record(addr(1), ""),
        ])
        .await;
        let out = lookup_report(
            Keypair::generate().did().to_string(),
            server.url(),
            addr(0xa1).to_string(),
            addr(0xd1).to_string(),
        )
        .await
        .unwrap();
        assert!(out.contains("does not point back"), "{out}");
    }
}
