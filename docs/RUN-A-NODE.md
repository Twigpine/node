# Running a Twigpine node

Step-by-step guide to staking $GITLAWB, registering your node on-chain, and earning protocol fees as a PoS operator.

---

## Prerequisites

- A wallet with at least **10,000 $GITLAWB** (minimum stake) plus a small amount of ETH on Base for gas
- Docker or Rust 1.94.1+ (for running the node process)
- PostgreSQL 16+ — the node uses `pg_input_is_valid`, which exists only on PostgreSQL 16 and later. The bundled `docker-compose.yml` pins `postgres:16-alpine`; if you supply your own `DATABASE_URL`, the server must be 16+.
- Git 2.37+ (64-bit Linux or macOS when running outside Docker). Peer sync and upstream mirroring require Git 2.37+ for `http.curloptResolve` DNS pinning (2.31+ for `GIT_CONFIG_COUNT`, 2.36+ for `git fetch --refetch`, and 2.17+ for `--filter=blob:limit=<size>` partial clones), and both check `git --version` before fetching. Promisor sync passes `--filter=blob:limit=10g`, which Git parses into an `unsigned long`; on 32-bit platforms and Windows (where `unsigned long` is 32-bit, capped below 4 GiB), Git rejects `10g` regardless of version. The shipped Docker image (`debian:bookworm-slim`) already bundles Git 2.39+.
- A public HTTP URL (your-host.com) — can be a VPS, Fly.io app, or anything reachable. A Fly.io config is provided at `infra/fly/fly.toml` (deploy from the repo root with `fly deploy -c infra/fly/fly.toml`)

---

## 1. Install the CLI

```bash
curl -fsSL https://twigpine.com/install.sh | sh
# or build from source:
cargo install --path crates/twigpine-cli
```

## 2. Create a Twigpine identity

Every node is identified by an Ed25519 DID keypair:

```bash
twigpine identity new
twigpine identity show
# → did:key:z6Mk...
```

To bind this DID to a post-quantum keygraft log, or rotate or revoke it, use
`twigpine identity bind`, `rotate`, and `revoke` (see the README).

This is your **node DID** — it's distinct from your Ethereum wallet.

## 3. Register your node on-chain

This stakes $GITLAWB and links your node DID to your operator wallet:

```bash
export TWIGPINE_OPERATOR_PRIVATE_KEY=0xYOUR_KEY
export TWIGPINE_TOKEN=0x5F980Dcfc4c0fa3911554cf5ab288ed0eb13DBa3
export TWIGPINE_CONTRACT_NODE_STAKING=0xNODE_STAKING_ADDR
export TWIGPINE_CHAIN_RPC_URL=https://mainnet.base.org

twigpine node register \
  --stake 10000 \
  --http-url https://my-node.example.com
```

What this does:
1. Checks your $GITLAWB balance
2. Calls `token.approve(NodeStaking, 10000e18)` if needed
3. Calls `NodeStaking.registerNode(didHash, httpUrl, 10000e18)`
4. Transfers 10,000 $GITLAWB into escrow

## 4. Run the node

### Option A — Docker

```bash
docker run -d \
  --name twigpine-node \
  -p 7545:7545 \
  -p 7546:7546/udp \
  -v gitlawb-data:/data \
  -e DATABASE_URL=postgresql://user:pass@host/gitlawb \
  -e TWIGPINE_PUBLIC_URL=https://my-node.example.com \
  -e TWIGPINE_OPERATOR_PRIVATE_KEY=$TWIGPINE_OPERATOR_PRIVATE_KEY \
  -e TWIGPINE_CONTRACT_NODE_STAKING=$TWIGPINE_CONTRACT_NODE_STAKING \
  -e TWIGPINE_CHAIN_RPC_URL=$TWIGPINE_CHAIN_RPC_URL \
  -e TWIGPINE_OPERATOR_STRICT_MODE=true \
  ghcr.io/twigpine/node:latest
```

### Option B — docker-compose

See [`docker-compose.yml`](../docker-compose.yml) — bundles node + Postgres.

### Option C — From source

```bash
cargo run -p twigpine-node --release
```

Required env for on-chain PoS mode:
- `TWIGPINE_CONTRACT_NODE_STAKING` — contract address
- `TWIGPINE_OPERATOR_PRIVATE_KEY` — key that posts heartbeats
- `TWIGPINE_CHAIN_RPC_URL` — Base RPC URL (default Sepolia)

Optional:
- `TWIGPINE_OPERATOR_STRICT_MODE=true` — refuse to start if not registered or not currently active
- `TWIGPINE_HEARTBEAT_INTERVAL_HOURS=20` — how often to post heartbeats (must be < 24)
- `TWIGPINE_RECONCILIATION_SWEEP=true` — enable the hourly durability sweep that re-pins/backstops missing objects (default `true`; disabled when no IPFS/Pinata backend is configured). Public pin repair runs against any configured backend. Encrypted recovery repair requires local IPFS (`TWIGPINE_IPFS_API`); Pinata-only nodes reconcile public pins only. Set `=false` to disable. Non-empty `TWIGPINE_IPFS_API` or `TWIGPINE_PINATA_JWT` require building with the `ipfs` feature (see the [README integration table](../README.md#building-from-source)).

### Reuse an identity key without `p2p`

On Unix, before reusing an existing identity key with a build that omits
`p2p`, check that the account running the node owns both the key file and its
dedicated directory. Use mode `0700` for the directory and `0600` for the key.
The default key path is `~/.twigpine/identity.pem`. If `~/.twigpine` is absent
and the legacy `~/.gitlawb` directory exists, the default is
`~/.gitlawb/identity.pem`. Set `TWIGPINE_KEY` to use a different file.

Without `p2p`, startup skips the libp2p key initialization that can tighten a
directory shared by the two keys. Loading an existing identity key does not
change its permissions or those of its directory. If the key is in a shared
system directory, move it to a dedicated private directory and update
`TWIGPINE_KEY` rather than changing permissions on the shared directory.

Move `ucan.json` into the new private key parent directory. If you no longer
have it, you can recreate it by registering again. Move any per-repo
delegation files under `delegations/` alongside it, or re-import the
delegations after the move.
Also move any keygraft state files (`keygraft-pq.json`, `keygraft-next.json`,
and `keygraft-pending.json`) alongside the PEM so keygraft revocation still
works.

### Source limits by IPv4 host or native IPv6 /64

Source limits use the socket peer unless you configure both halves of a verified proxy boundary:

```bash
TWIGPINE_TRUSTED_PROXY=x-forwarded-for
TWIGPINE_TRUSTED_PROXY_CIDRS=10.0.0.8/32
```

`TWIGPINE_TRUSTED_PROXY` selects the header (`fly` for `Fly-Client-IP`, `x-forwarded-for` for the rightmost `X-Forwarded-For` hop). `TWIGPINE_TRUSTED_PROXY_CIDRS` is a comma-separated list of exact IPv4/IPv6 addresses or CIDR ranges whose socket peers may assert that header. Exact addresses are host prefixes. Blank trusts no proxy peer, and one malformed entry invalidates the whole list, so both cases fail closed: forwarded headers are ignored. Behind a proxy without a verified peer range, clients collapse onto the proxy socket-peer bucket and the node logs a startup warning.

Use the narrowest range you control, preferably the proxy's exact address. Do not guess broad platform ranges. Fly sets `Fly-Client-IP`, but Fly does not publish stable proxy source ranges, so a stock Fly deployment cannot provide verified per-client keying unless the operator can measure and accept a trustworthy range. After proxy verification, native IPv6 sources share one budget per `/64`; IPv4 and IPv4-mapped IPv6 are keyed by host. Prefix lengths are fixed. Missing or malformed forwarded IPs fall back to the socket peer.

The signed repo owner reserve for receive-pack advertisements uses the same source key. By default an IPv4 host (including IPv4-mapped IPv6) or native IPv6 `/64` gets one concurrent reserved advertisement. Owners behind one NAT share that slot, but minting more owner DIDs cannot buy more reserved capacity.

Outbound requests to URLs other people choose (peer announce and ping, bootstrap, webhook delivery, and the sync worker's git fetch of a peer) resolve each hostname and connect only when every resolved address passes the node's outbound address policy. The policy refuses loopback, private and unique-local, link-local (which covers the `169.254.169.254` cloud metadata address), carrier-grade NAT, multicast, and the documentation, benchmarking and other non-global special-purpose ranges the node lists. It is narrower than every IANA special-purpose range: an address in the well-known NAT64 prefix `64:ff9b::/96` is allowed when the IPv4 address it embeds is public. Every refused lookup is logged at `warn`. An IP-literal URL never reaches a resolver. The URL check at registration and at webhook delivery refuses loopback, private, link-local and carrier-grade NAT literals, and the sync worker and the periodic gossip ping also apply the full policy to a literal before sending anything. The manual `GET /api/v1/peers/{did}/ping` diagnostic makes no outbound request and returns the readiness the periodic gossip ping last recorded. The node ignores `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` for that traffic. Endpoints you configure yourself (`TWIGPINE_IPFS_API`, Pinata and Irys) are unaffected and keep working on a private or loopback hostname, on the push path and in the reconciliation sweep alike.

The sync worker writes the same hardening into each peer mirror's own git config, so a later lazy fetch of a promisor mirror (for example a read of an object the peer withheld) stays pinned to the last checked addresses with proxy, redirect, credential and bundle channels off. If the peer legitimately moves to new addresses, that lazy fetch fails until the next sync refresh writes a fresh pin.

### Which peers can start a mirror

The first sync of a repo records which peer it came from, and later syncs are accepted only from that peer. Anyone can announce a peer, so the first sync is limited to nodes you chose:

```bash
TWIGPINE_MIRROR_ORIGINS=https://node.example.com,https://other.example.org
```

The peer's announced URL must be on the list, that URL must answer with the peer's DID, and that node must host the repo itself: a listed node that only holds a mirror of it is refused. If the URL does not answer, the sync stays queued and is retried. The Twigpine-run seed nodes are added to the list unless `TWIGPINE_BOOTSTRAP_DISABLE_SEEDS=true`. Other seeds and `TWIGPINE_BOOTSTRAP_PEERS` entries are not. A listed node can supply the first copy of any repo, under any owner's name, so list only nodes you trust. Entries must use `https`; the node does not start with an `http` entry.

When upgrading, add any other node whose new repos you want to mirror. A refused sync is logged with `peer is not a configured mirror origin` and is not retried by itself; after listing the node, run a sync trigger or wait for its next push. Mirrors that already have a recorded origin keep syncing from it, and the list does not correct an origin that was recorded wrongly before the upgrade.

### Mirrors are read-only

A node refuses pushes, pull request merges, and opening or closing issues on a repo it only mirrors, with a `409`. Each sync replaces the mirror's refs with the origin's, so those changes would be lost. Make them on the node that hosts the repo.

### Peer mirror visibility

When an upgraded mirror verifies that its recorded origin no longer serves a repo publicly or now has withheld paths, the mirror stops serving the whole repo. A later signed confirmation that the repo is fully public lifts that hold, but does not override local quarantine. Checks run during sync and in the background, including without a ref update or with auto-sync disabled. Larger mirror sets take more than one sweep tick to check.

Both nodes must support signed visibility checks. Older origins, outages, and unsigned errors leave the mirror's last serving state unchanged. The hold does not erase disk copies or recall previously shared objects, pins, or clones.

### Public URL and signature binding

A client can bind a request signature to the authority it is calling by covering `@authority`, the lowercase host and non-default port of the URL it dialed (HTTP defaults to port 80, HTTPS to 443). The node checks that value against its configured authorities, never against the request's `Host` header. A node refuses a signature whose signed authority is not in its accepted set. Nodes sharing an accepted authority can still replay signatures across nodes, even if they sit under different path prefixes.

Set `TWIGPINE_PUBLIC_URL`, `TWIGPINE_SIGNATURE_AUTHORITIES`, or both to the `http://` or `https://` URLs clients actually use. If clients reach the node under more than one name (a custom domain and a `fly.dev` name, say), list additional URLs as comma-separated aliases. An alias list also works without a usable public URL:

```bash
TWIGPINE_SIGNATURE_AUTHORITIES=https://my-node.fly.dev
```

List only names that reach this node. A name another node serves lets that node's operator replay its clients' signed requests here. The public URL and the aliases together may name at most 8 distinct authorities. If neither setting supplies a usable authority, the node refuses every bound signature with `500 signature_authority_unconfigured` and logs a startup warning when it starts.

`TWIGPINE_REQUIRE_SIGNATURE_AUTHORITY=true` refuses every signed request, reads included, that does not cover `@authority` (`400 signature_authority_required`). It defaults to off for rolling upgrades. A node signs outbound HTTP peer announces, sync notifications, and replica registrations with the authority of the URL it dials. It never retries without the binding, so a peer that predates `@authority` or has no authority configured refuses those requests until it is upgraded or configured. Set the requirement after your clients and peers have upgraded, or their unbound requests will fail. With it on and no public URL or alias, the node refuses to start.

## 5. Verify

```bash
twigpine node onchain-status
```

Expected output:
```
On-chain status for did:key:z6Mk...

  Operator wallet:  0x...
  Staked:           10000 $GITLAWB
  HTTP URL:         https://my-node.example.com
  Last heartbeat:   1760000000 (unix)
  Active flag:      true
  Currently active: true
  Pending rewards:  0 $GITLAWB
```

Check your node logs — you should see `operator heartbeat loop starting` and a heartbeat tx within a few seconds of startup.

## 6. Earn rewards

The node's heartbeat loop runs every 20 hours. As long as you stay active:
- Every Sunday, the `FeeDistributor` distributes accumulated fees.
- 75% of the weekly pot is split across all active nodes (pro-rata by stake).
- Your share accrues as `pendingRewards` on-chain — claim anytime without unstaking.

```bash
twigpine node claim
```

## 7. Unstake (if you want out)

7-day cooldown, two steps:

```bash
# Step 1: request unstake (starts 7-day timer)
twigpine node unstake-request

# ... wait 7 days ...

# Step 2: complete — returns stake + any pending rewards
twigpine node unstake
```

During the cooldown your node still earns rewards if it keeps heartbeating.

---

## Owner-only push

On the `git-receive-pack` POST — the push itself — the node requires the
authenticated pusher to be the repo owner, or to present a UCAN whose proof chain
roots at the owner and carries `git/push` for this repository (see *Delegating
push to a CI agent* below). Anyone else is rejected with HTTP 403 before any ref
update is applied, on **every** branch. The owner is matched in both the full
`did:key:z6Mk…` form and its bare `z6Mk…` suffix.

This is on by default, and the default is the point. The node authenticates every
`git-receive-pack` push with a valid RFC 9421 `did:key` signature, but `did:key`
is self-certifying: any party can generate a key, derive its DID and sign.
Authentication is not authorization, so without this gate every signed caller can
push to every repository — private ones included — on any branch that is not
explicitly protected.

A `git push` crosses two independent gates, and this section is about the second:

1. **Read visibility**, enforced twice on a push: on the `info/refs` advertisement
   that precedes every fetch *and* every push, and again on the `git-receive-pack`
   POST itself, because a client can skip the advertisement entirely. The
   owner always passes. A visibility rule that matches `/` is an allow-list:
   only the DIDs in its reader list pass, on a public repository as much as on
   a private one. With no matching rule the repository's own flag decides:
   public admits everyone, private denies every non-reader with the same 404 a
   missing repository gets. A UCAN plays no part here — a delegation grants
   no read access.
2. **Push authorization**, on the `git-receive-pack` POST: the owner, or an
   owner-rooted, bounded, repository-scoped push delegation.

Both must pass. With no `/` rule on a public repository the first is open to
everyone, so a delegation alone is enough; with a `/` rule, or on a private
repository, the delegate must also be a reader — see *Private repositories and
`/` rules* below.

### Turning it off

```bash
TWIGPINE_ENFORCE_OWNER_PUSH=false
```

Both the environment variable and `--enforce-owner-push false` disable it; the
bare `--enforce-owner-push` flag still means `true`.

Do this only for a rolling upgrade whose pushers are not yet the repo owner, and
treat it as temporary: while it is off, your node accepts a push to any repository
from anyone who can generate a keypair.

- **When `true`** — a push whose authenticated DID is not the repo owner is
  rejected (HTTP 403) before any ref update is applied, unless it carries a
  valid delegation (the next bullet). The owner is matched in
  both the full `did:key:z6Mk…` form and its bare `z6Mk…` suffix.
- **A delegated key can still push.** A non-owner clears this gate by presenting a
  UCAN whose proof chain roots at the repo owner and which carries `git/push` for
  this repository. See *Delegating push to a CI agent* below.

### Delegating push to a CI agent

The owner issues a capability, the agent stores it, and the git helper presents it
automatically on every push:

Before anything below, set `TWIGPINE_KEY` to an **absolute** path to the
identity PEM (`twigpine identity new` prints it). `twigpine ucan import` and
`git-remote-twigpine` both resolve the delegation store from that key's parent
directory, so do not pass `import --dir` pointing anywhere else: an import that
succeeds elsewhere leaves the push unsigned. The README and `.env.example`
cover the layout.

```bash
# Owner, once per agent per repo:
twigpine ucan delegate --to did:key:z6MkAgent… \
  --cap gitlawb://repos/<owner-did>/<repo> --can git/push --expiry 168

# Agent:
twigpine ucan import <token-or-path>
git push origin main          # git-remote-twigpine attaches it as X-Ucan
```

`--expiry` is measured in hours: 168 is 7 days, 720 is 30.

`<repo>` is the repository's canonical name: the record name without a `.git`
suffix. A trailing `.git` in the capability (or pasted from the remote URL) is
stripped the same way the git remote strips it, at most once, so
`gitlawb://repos/<owner-did>/myrepo.git` delegates to `myrepo`.

What the node requires, and why:

| Requirement | Reason |
|---|---|
| The chain's **root issuer** is the repo owner | A `did:key` is self-certifying, so anyone can mint a chain. The owner is the only anchor the node holds independently of the token. |
| **Every link** names this repository | A delegation's scope is fixed when it is issued. The node walks the whole proof chain, so a `*` resource authorizes nothing — not in the leaf and not in any proof behind it. Refusing only the leaf would not have been enough: attenuation permits narrowing a `*` parent to a concrete child, so one wildcard grant could otherwise reach every repository the owner has or later creates. `twigpine ucan delegate` therefore refuses to issue a push-class `*` at all. |
| **Every link carries an expiry** | There is no revocation path yet. An unbounded delegation could never be withdrawn once leaked, so the node refuses one outright. `twigpine ucan delegate` defaults to 30 days. |
| No `nb` constraints | Constraints are reserved but not yet interpreted, so a capability carrying them authorizes nothing rather than silently granting more than the owner intended. |
| The token is addressed to the pusher | The node requires the proof's audience to equal the invocation's issuer, and `twigpine ucan import` refuses a token addressed to another identity rather than storing one that can only fail. |

**Private repositories and `/` rules.** A delegation clears the push gate
only. The `info/refs` advertisement that `git push` fetches first is read-gated,
and a UCAN grants no read access, so on a private repository the delegate must
also be a reader — and the same holds on a public repository that has a `/`
rule, because a matching rule is an allow-list that replaces the public flag:

```bash
# Owner: check the existing rules first — a `/` rule you already set has a mode
# you want to keep, and `set` replaces its reader list wholesale.
twigpine visibility list --repo <repo>

# Then grant read to the agent AND every existing reader on `/`. The mode
# (`a`/`b`) must match what `list` showed; only reach for `b` when no `/`
# rule exists yet.
twigpine visibility set / --repo <repo> --mode <a|b> --readers did:key:z6MkReader1,did:key:z6MkAgent…
```

Without it the agent's push fails with a 404 — the same answer a stranger gets,
because a private repository is not confirmed to exist for a non-reader. A
normal `git push` sees it at the `info/refs` advertisement; a client that skips
the advertisement sees the identical denial on the `git-receive-pack` POST
itself. Either way the delegation is valid and would clear the push gate: the
read gate is what refused it. On a public repository with no `/` rule this
step is unnecessary. The two gates are
independent in the other direction as well: a reader with no delegation is still
refused on the push.

**One repository per token.** `twigpine ucan delegate` issues one capability per token,
and `twigpine ucan import` stores one repository per token. A hand-built token that
names several repositories is refused at import rather than applied to some of
them; ask the owner for one delegation per repository.

**A delegation does not override branch protection.** A protected branch is your
explicit marker that even routine writes should stop, so a delegate is still
refused there and only the owner may push. That is deliberate: if a delegation
overrode it, issuing any capability would weaken every protection you had set.

**Withdrawal is by expiry only.** There is no revocation today. If a delegated
token leaks, it remains valid until its `exp`, and the only faster remedy is
rotating the owner DID the repository is keyed on. Choose `--expiry` accordingly —
short lifetimes reissued often are safer than one long-lived grant.

---

## Recover a local repository with no stored archive

A disconnected first write after enabling Tigris can leave a local repository
quarantined before any archive was uploaded. If there is no stored archive,
the node refuses to serve or publish the quarantined tree.

1. Stop the node and any other daemon using the same repository directory.
   Locate a trusted, self-contained bare backup of the last good generation.
   Verify its refs and objects before using it. Do not use the quarantined tree
   as the backup.
2. In the live repository's parent directory, stage a **copy** of the backup
   as `.<repo>.git.recovery`. For example, for
   `<repos-dir>/did_key_<key>/project.git`, stage `.project.git.recovery`
   in that same `did_key_<key>` directory.
3. With the node's normal database and Tigris settings, run:

   ```sh
   twigpine-node recover-quarantined-repo '<owner DID>' '<repo>' --repos-dir '<repos-dir>'
   ```

   The command takes the repository advisory lock and requires a no-attempt
   quarantine and no stored archive. It moves the quarantined tree to
   `.<repo>.git.quarantined-*/repo.git`, installs the staged copy, and clears
   the marker. It does not upload anything. Restart the node after it succeeds.

If there is no trusted backup, leave the tree quarantined. If installing the
staged copy fails after the old tree has been moved, the preserved copy stays
in the quarantine directory and the marker stays in place. Fix the staging
problem and retry the command before restarting the node.

## Model hosting

A node can host open-weight models: a model is a fully public repo whose
releases are signed manifests, with weights stored as content-addressed
blocks outside git. Off by default. Enabling it also mounts an
HF-compatible read surface and, once a release's durability jobs pin and
anchor it, independent consumer fetch from Arweave and IPFS with no node in
the loop. The full operator and consumer guide, including the warm
tier/Irys configuration off-node fetch needs, is
[docs/MODEL-HOSTING.md](MODEL-HOSTING.md).

The model routes mount only when hosting is enabled and a block store
initialized (the filesystem dir above, or the S3 bucket). They are the upload
session and block PUT endpoints, the release claim endpoint, and the release
status and reconstruction reads under
`/api/v1/repos/{owner}/{repo}/models/...`; with hosting off or no store they
answer as though the routes did not exist.

For S3 operators: the multipart writer leaves incomplete uploads behind when
an abort cannot be confirmed. Give the `model-blocks/` prefix an
`AbortIncompleteMultipartUpload` lifecycle rule so abandoned parts do not
bill forever.

- `TWIGPINE_MODEL_HOSTING_ENABLED=false` - the master switch.
- `TWIGPINE_MODEL_QUOTA_BYTES` - per-identity quota for claimed blocks (default 256 GiB).
- `TWIGPINE_MODEL_NODE_QUOTA_BYTES` - total model bytes this node will hold (default 1 TiB).
- `TWIGPINE_MODEL_UNCLAIMED_TTL_SECS` - grace period before unclaimed blocks are swept (default 86400). Must exceed the session TTL; the node refuses to start otherwise.
- `TWIGPINE_MODEL_SESSION_TTL_SECS` - base upload-session lifetime, renewed by each accepted block (default 43200).
- `TWIGPINE_MODEL_MAX_SESSION_BYTES` - optional cap on one identity's open sessions (defaults to the quota).
- `TWIGPINE_BLOCKSTORE_DIR` - where blocks live on disk (default `./data/model-blocks`).
- `TWIGPINE_BLOCKSTORE_S3_BUCKET` - set to store blocks in S3 instead; reuses the same `AWS_*` endpoint and credentials as the Tigris repo backend.
- `TWIGPINE_IRYS_URL` - Irys endpoint for the Arweave release anchor consumers discover with `twigpine model fetch` (empty disables anchoring; `https://devnet.irys.xyz` for devnet).

## Arweave ref anchoring

- `TWIGPINE_BUNDLER_URL` - Full signed ANS-104 upload endpoint for ref updates. Empty by default. For Turbo, use `https://upload.ardrive.io/v1/tx/solana` with the node's Ed25519 signer. The endpoint must accept an `application/octet-stream` data item and return HTTP 200 with a JSON receipt containing the same item ID.
- `TWIGPINE_ARWEAVE_GATEWAY` - Gateway for ref-anchor links and `twigpine verify`. Defaults to `https://ardrive.net`. Verification needs AR.IO item offsets and byte-range reads of the root bundle; the ordinary item URL only exposes the payload.

Ref anchoring publishes accepted transitions on fully public repositories
only when the push passes the same announce gate as gossip and GraphQL.
On archive-backed nodes, the archive must also be confirmed before the
effects drain can queue a signed item or the uploader can claim it.
An IPFS pin is not required. Ref anchoring no longer uses `TWIGPINE_IRYS_URL`;
model releases and encrypted manifests still do. The signed item uses the
`gitlawb/ref-update/v2` tag and carries the existing signed v1 certificate.
Private repos, mirrors and repos with visibility rules are not eligible.

List accepted uploads with the signed `GET /api/v1/arweave/anchors` request.
Use `arweave_tx_id` with an independently known issuer:

```sh
twigpine verify "$ITEM_ID" --expect-node "$ISSUER_DID"
```

This verifies the item ID, envelope and certificate signatures. It does not
verify Arweave settlement, pusher authorization, continuity or the served head.
An item can be accepted by the bundler before the gateway indexes it. The
node stores the original receipt in `anchor_jobs.receipt`, not as proof of
settlement. It retries connection failures up to three total attempts, but
does not resend after a lost or unverifiable response. If releasing a
known-unsent claim fails, the worker retries that database update while it
is running and does not resend until the release succeeds. Jobs that cannot read
repo policy stay pending with a diagnostic. If a valid receipt cannot be
saved, the worker retries the local write without uploading again. After
those attempts are exhausted, the job remains uncertain.
An `uploaded_off_index` job retains its receipt but has no index entry because
its repo disappeared during the upload. Inspect `item_id`,
`status` and `last_error` in `anchor_jobs` for gaps. A `NULL` status means
the bundler was unset when the job was queued. A `pending` job has a signed
item ready to upload. A `skipped` job was ineligible; `last_error` gives
the reason. Skipped jobs are not automatically re-queued if the repo later
becomes public. If visibility rules can't be read at enqueue time, the
effects drain records the error on the push request and retries instead
of creating a skipped job. For `uncertain` jobs, use
the stored item ID to verify independently once the gateway indexes it. A
gateway miss does not prove the upload failed.

---

## Operational checklist

| Concern | Recommendation |
|---|---|
| Heartbeat gas | ~$0.03/month on Base L2 — negligible |
| Missed heartbeats | After 3 days without one, you're excluded from rewards until you beat again |
| Operator key | Dedicated wallet, small ETH balance, not your main treasury |
| Monitoring | Watch `lastHeartbeat` on-chain; alert if > 22h since last beat |
| Public URL | Must resolve and serve `/health` for liveness and DB-aware `/ready` for peer readiness |
| Rolling upgrade (advisory-lock algorithm) | The SHA-256 advisory-lock key swap (replacing `DefaultHasher`) re-keys every repo in the first release that carries it. During a shared-Postgres rolling upgrade, old nodes compute a different `i64` key than new nodes for the same repo, so PostgreSQL treats them as independent locks and cross-machine write-exclusion is lost. **Drain in-flight writes** or cut over through a **single node** before bringing new-binary nodes online. |
| Rolling upgrade (pusher evidence) | Pushes from the new `git-remote-twigpine` carry a detached `Twigpine-Push-Evidence` signature that the node stores and attaches to the ref certificate. Not every new-client push carries it: the helper omits the header when the URL fails its segment allow-list (a percent-encoded segment, for example) or the commands fail strict parsing, and that push still goes through and reads as `node_only`. A node on the older binary ignores the header, so a single node that has not been upgraded records `node_only` for direct pushes too, the same as a push with no evidence; run the new binary on every node to keep evidence. If an older node that shares the database also finishes a request another node deferred (a certificate write that failed and is waiting to retry), that certificate is issued without evidence. The same cutover as the advisory-lock row avoids it: drain in-flight and retrying pushes, or run a single node, until every node shares the new binary. |
| Rolling upgrade (ref certificate history) | The migration copies the receipts still present in the latest-per-ref table. Older nodes sharing that database can still push, but won't write to history after the migration. Drain in-flight and retrying pushes before upgrading, and route writes to upgraded nodes once the migration runs to avoid gaps. |

---

## Troubleshooting

**"insufficient $GITLAWB balance"** — fund the operator wallet with at least 10,000 $GITLAWB.

**Node refuses to start with "strict-mode operator check failed"** — either `twigpine node register` first, or set `TWIGPINE_OPERATOR_STRICT_MODE=false`. Unsetting it is not enough if the setting is also present under its old name, `GITLAWB_OPERATOR_STRICT_MODE`.

**Node refuses to start with "TWIGPINE_DB_LOCK_POOL_MAX_CONNECTIONS (20) must be at least max_concurrent_git_pushes (32) plus 8 for non-push mutations that share the lock pool"**: raise `TWIGPINE_DB_LOCK_POOL_MAX_CONNECTIONS` to at least the push cap plus 8 (40 with the default cap of 32, which is also the shipped default), or lower `TWIGPINE_MAX_CONCURRENT_GIT_PUSHES`. The check is deliberate: each concurrent push pins one connection from the lock pool for its whole receive-pack, so a lock pool that does not clear the push cap lets a burst of slow pushes starve every other mutation that needs a lock.

**Node refuses to start with "TWIGPINE_DB_MAX_CONNECTIONS (4) must be at least 8 for non-git database paths"**: raise `TWIGPINE_DB_MAX_CONNECTIONS` to 8 or more (48 is the shipped default). This is the main pool, which serves everything other than held write locks; pushes no longer count against it.

**Rewards are 0 after a week** — run `twigpine node onchain-status`. If `currentlyActive: false`, check your heartbeat loop (node logs for `operator heartbeat sent`).

**Want to rotate operator wallet** — requires unstake → re-register with new wallet. No in-place rotation in v1.

---

See [ECONOMICS.md](./ECONOMICS.md) for the full reward math.
