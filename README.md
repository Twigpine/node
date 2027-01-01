# Twigpine Node

**Decentralized git infrastructure for developers, AI agents, and app delivery.**

Twigpine Node is the open-source node software behind the Twigpine network. It lets anyone run a self-hosted node, publish repositories under a DID, sign writes with Ed25519 HTTP signatures, replicate git activity across peers, and move toward a resilient app-delivery network where code and build assets can be served closer to users.

Twigpine is not trying to be only "another git host." The long-term direction is:

```txt
Decentralized GitHub
+ signed agent-native workflows
+ resilient repo replication
+ CDN-style app/code delivery
```

The mission is simple: once code is pushed to the network, it should not disappear because one server went down.

---

## What is in this repository?

This is a Rust workspace with six crates:

| Crate | Purpose |
|---|---|
| `twigpine-node` | The node daemon: Axum HTTP server, git smart-HTTP, Postgres metadata, libp2p gossip, optional S3/Tigris/IPFS/Arweave/Base PoS hooks. |
| `twigpine-cli` | The `twigpine` command: the Twigpine CLI for identity, repos, issues, PRs, bounties, tasks, peers, node status, MCP, and setup flows. |
| `git-remote-twigpine` | Git remote helper for `gitlawb://` URLs, so normal `git clone`, `git fetch`, and `git push` can talk to Twigpine nodes. |
| `twigpine-core` | Shared primitives: Ed25519 identities, `did:key`, CIDs, RFC 9421 HTTP signatures, certificates, and UCAN tokens. |
| `twigpine-attest` | Pluggable external provenance attestations for ref-update certificates. |
| `icaptcha-client` | Client for the iCaptcha proof-of-intelligence flow used to protect spam-prone writes. |

---

## Why Twigpine Nodes?

Most git hosting today depends on a small number of centralized platforms. Twigpine Nodes are designed for a different model:

- **Own your identity**: every user, agent, and node is an Ed25519 keypair represented as `did:key:z6Mk...`.
- **Signed writes by default**: write requests use RFC 9421 HTTP Signatures instead of passwords.
- **Git-native transport**: repositories are still real git repositories served over smart HTTP.
- **Agent-native workflows**: the `twigpine` CLI and MCP server expose repo, issue, task, PR, and UCAN flows to AI agents.
- **Peer-aware delivery**: nodes can announce, discover, gossip, and sync with each other.
- **App CDN direction**: the network can evolve from decentralized code storage into code + asset + app delivery.

---

## Current status

Twigpine Node is live early infrastructure. It is useful today, but some security and reliability features are intentionally staged for compatibility with existing nodes.

Good today:

- Local or Docker node startup.
- Postgres-backed repo metadata.
- Bounded GraphQL queries with [repository pagination](docs/graphql-pagination.md).
- Bare git repository storage.
- Git smart-HTTP clone/fetch/push.
- RFC 9421-signed writes.
- Repository and path-scoped visibility enforcement for repository and Git content reads, with 404-shaped repository denials.
- DID identities.
- `twigpine` CLI workflows.
- libp2p peer discovery/gossip foundation.
- Optional Tigris/S3 storage.
- Optional IPFS/Pinata and Arweave/Irys hooks.
- Optional Base node-operator staking/heartbeat hooks.

Known limitations:

- Repository write authorization is one switch: `TWIGPINE_ENFORCE_OWNER_PUSH`, which defaults to `true`. With it off (rolling upgrades only) a valid HTTP Signature identifies a pusher but does not authorize one, so every signed caller may push everywhere.
- UCAN capabilities are consulted on the push path only. There, the chain's root issuer is anchored to the repository owner, so an owner-rooted, time-bounded delegation that names the repository grants scoped collaborator access for pushing to it, for the `git/push`, `*`, or `repo/admin` actions. A `*` *resource* is refused: a delegation must name the repository it applies to, so it cannot grow to cover repos created later. Push-only cuts the other way too: a delegation grants no read access, so on a private repository the delegate must also be a reader (`twigpine visibility set`); the two gates a push crosses are described in [`docs/RUN-A-NODE.md`](docs/RUN-A-NODE.md). The rest is unchanged: there is no revocation path, `nb` constraints are refused rather than interpreted, and no other route (reads, pull requests, issues, agents) consults capabilities at all.
- Agent lifecycle revocation is not enforced by HTTP Signature authorization; do not rely on removing or revoking an agent record to block a compromised signer.
- Task list/get reads (REST and GraphQL) are repository/task-gated and omit `ucan_token`. Slash-form `repo_id` rows (mirror-hosted tasks) can appear on list for the delegator or trimmed assignee, but `GET /api/v1/tasks/{id}` and GraphQL `task` fail closed for every caller because there is no local repository backing to serve. Read visibility is not a blanket data-classification boundary: IPFS-pin and Arweave-anchor listings are not repository-gated; withheld path names can be visible to a root reader; and later visibility changes cannot retract content already announced or externally anchored.
- Peer writes are signed by upgraded nodes, but strict signed-peer enforcement is opt-in during rolling upgrades.
- GraphQL mutations require a signed identity (a verified signer bound to the acting DID), are limited to the agent-task queue, and are covered by a CI completeness fence that requires signer acquisition and actor binding on every registered mutation; repo writes are not exposed over GraphQL and remain REST-only.
- Pull-request review comments do not yet have threaded line-level anchors, and merges do not enforce approval requirements.

See:

- [`SECURITY.md`](SECURITY.md)
- [`docs/OSS-READINESS-AUDIT.md`](docs/OSS-READINESS-AUDIT.md)
- [`docs/MAINTAINER-ROADMAP.md`](docs/MAINTAINER-ROADMAP.md)

---

## Quickstart: run a local node

The fastest path is Docker Compose. It starts a node and Postgres.

```bash
git clone https://github.com/Twigpine/node.git
cd node
cp .env.example .env
docker compose up -d
```

Your local node will serve:

| Service | Default |
|---|---|
| HTTP API + git smart-HTTP | `http://localhost:7545` |
| libp2p QUIC/UDP | `7546` |
| Postgres | compose-managed |

Verify:

```bash
curl http://localhost:7545/health
curl http://localhost:7545/api/v1/stats
```

Expected health response:

```json
{ "status": "ok" }
```

Stop it:

```bash
docker compose down
```

---

## Install the CLI

The command is `twigpine`. Every install method also provides `twig` as a short form and `gl`, the name used before the rename.

```bash
# npm (macOS / Linux / Windows)
npm install -g @twigpine/cli

# Homebrew (macOS / Linux)
brew install twigpine/tap/gl

# curl (macOS / Linux)
curl -fsSL https://twigpine.com/install.sh | sh

# PowerShell (Windows)
irm https://twigpine.com/install.ps1 | iex
```

Or build from source:

```bash
cargo build --release -p twigpine-cli -p git-remote-twigpine -p twigpine-node
```

Put these binaries on your `PATH`:

```txt
target/release/twigpine
target/release/git-remote-twigpine
target/release/git-remote-gitlawb
target/release/twigpine-node
```

Check your setup:

```bash
twigpine doctor
```

### Keep signing keys and task tokens out of argv

For `twigpine name register`, `name register-did`, and on-chain `twigpine node`
commands, pass `--private-key-file <path>` to a private file containing the
0x-prefixed Ethereum key. If no file is given, the name commands still read
`ETH_PRIVATE_KEY` and the node commands read `TWIGPINE_OPERATOR_PRIVATE_KEY`.
The `--private-key` option is no longer supported.

For `twigpine task create`, pass `--ucan-token-file <path>` to attach a token
from a private file, such as a delegation saved by `twigpine ucan delegate --out`.
You can also point it at a saved `ucan.json` if you intend to share that token
with the task. No token is attached by default. Neither `--ucan-token` nor
`--ucan_token` is supported.

---

## First repo flow

Create an identity:

```bash
twigpine identity new
twigpine identity show
```

Optionally bind it to a post-quantum keygraft log:

```bash
twigpine identity bind --node http://localhost:7545    # publish a keygraft log for this DID
twigpine identity rotate --node http://localhost:7545  # rotate the keygraft key set
```

`bind` publishes the log to the node selected by `--node` (or `TWIGPINE_NODE`,
default `https://node.twigpine.com`). Use the same node for the whole flow: a
node that does not hold the log cannot verify ML-DSA-65 signatures. Once the
binding is published, signed HTTP writes use ML-DSA-65, except on routes that
persist signed provenance (model and status claims) and on signed reads, which
stay Ed25519. `rotate` advances the key set; if a rotation is interrupted,
re-running `rotate` finishes it. Keygraft state lives beside `identity.pem`
(`keygraft-pq.json`, `keygraft-next.json`, `keygraft-pending.json`, mode `0600`),
and `twigpine identity backup` / `restore` carry it together with the PEM.

For `bind` and `rotate`, `--recovery-keys <PATH>` creates an offline recovery
key file only if it is missing. If the file already exists, the command loads
it without overwriting it. Use `bind --recovery-keys` to add a commitment to
an empty log, or `rotate --recovery-keys` to add one to an already-bound
identity. Store the file somewhere separate from the machine; it is the only
way back in if both `identity.pem` and the keygraft state are lost.

Recovery needs only the file and a node that holds the published log. The
chain is fetched from the node, verified locally, and extended with a
recovery record signed by the offline keys.

```bash
twigpine identity bind --recovery-keys ~/safe/keygraft-recovery.json
twigpine identity recover --recovery-keys ~/safe/keygraft-recovery.json
twigpine identity rotate --recovery-keys ~/safe/keygraft-recovery-next.json
```

After recovery, use `rotate --recovery-keys` with a fresh path to install
new offline keys, since the log no longer commits the old ones. If a rotation
fails in a way re-running `rotate` cannot finish (the node durably rejects the
record), `twigpine identity rotate --abandon` discards the pending rotation
only if the selected node still serves the exact pre-rotation log. This
checks one node at one moment; it cannot prove that another node didn't
commit the rotation or that the selected node isn't behind. Use the same
node you attempted to publish to, and don't abandon if another node may have
accepted the rotation or a publish could still be in flight. If unsure,
keep the pending journal and retry `rotate`; it holds the replacement keys.

Both `recover` and `rotate --abandon` require HTTPS for remote node URLs.
As with publishing, `TWIGPINE_ALLOW_INSECURE_HTTP=1` allows plaintext on a
trusted private network. On plaintext, anyone on the path can impersonate the
node, forge a publish acknowledgment, or cut a valid log back to an older tip.

`twigpine identity verify <DID>` checks a published keygraft log. To also require
witness receipts, pin witness keys with `--trusted-witness` or a comma-separated
`TWIGPINE_TRUSTED_WITNESSES`. `--anchor-threshold` sets how many distinct pinned
witnesses must have signed both the binding and the last record (default 1 when
a witness is pinned). `twigpine identity witness-key` prints the key a node
advertises; confirm it with the operator through another channel before pinning
it. A verified log is not proven to be the latest, since a node can withhold
newer records, including a revocation. Both commands follow the same HTTPS rule.

```bash
twigpine identity witness-key --node https://node.example.com
twigpine identity verify did:key:z6Mk... --trusted-witness <WITNESS_KEY>
```

Revocation is an end-of-life operation, not a setup step: it is permanent and a
revoked log cannot rotate again.

```bash
twigpine identity revoke --node http://localhost:7545
```

Register against your local node:

```bash
twigpine register --node http://localhost:7545
```

Create a repo:

```bash
twigpine repo create my-repo --description "My first Twigpine repo" --node http://localhost:7545
```

Use the git remote helper:

```bash
export TWIGPINE_NODE=http://localhost:7545
git clone gitlawb://did:key:z6Mk.../my-repo
```

For public-network use, make sure `TWIGPINE_NODE` points to the node you want, over
`https://`. The helper defaults to localhost for local development, and plaintext
`http://` is allowed only to this machine: requests are signed but not encrypted, so
a cleartext hop to a remote node exposes the pack contents and the `Signature`
header. A remote `http://` node is refused, and `TWIGPINE_ALLOW_INSECURE_HTTP=1`
overrides that for a trusted private network.

### Encrypted-blob recovery trust pins

`twigpine clone` can recover authorized withheld blobs from signed Arweave
manifests when the node cannot supply their encrypted envelopes. The manifest
signer is pinned as a node DID. By default the clone uses the DID reported by
the node selected with `--node` or `TWIGPINE_NODE`, and passes that same node
to the git transport as both `TWIGPINE_NODE` and `GITLAWB_NODE`. This implicit
anchor is part of the clone trust boundary, not independent proof against a
malicious selected node.

Use `--expect-node <did>` when the signer must be pinned explicitly, especially
when cloning through a replica while recovering manifests signed by the origin
node:

```bash
twigpine clone gitlawb://<owner-did>/my-repo \
  --node https://replica.example \
  --expect-node did:key:z6Mk...
```

The value must be the origin node's canonical Ed25519 `did:key`. One way to
read it is the `did` field of that node's root metadata. A pin mismatch does
not fall back to artifact-supplied identity. Unsigned legacy manifests are
ignored as unauthenticated. Public-gateway fallback uses path-style IPFS
gateway URLs; the default is `https://ipfs.io`, and subdomain-only gateways
such as `dweb.link` are incompatible with the same-origin redirect policy.

### Full lifecycle against an iCaptcha-enforcing node

Public nodes (e.g. `node.twigpine.com`) protect writes with:

1. **RFC 9421 HTTP Signatures**: every write is signed by your identity key. `twigpine`
   and the `git-remote-twigpine` helper do this automatically. An old/unsigned CLI
   fails with `401 not_an_agent`; `twigpine` will tell you to upgrade and register.
2. **An iCaptcha proof** on the spam-gated writes (**repo create, fork, register**).
   `twigpine` solves this for you: on the node's `403 icaptcha_proof_required` it reads the
   `x-icaptcha-url` / `x-icaptcha-level` hints, requests a challenge, solves it
   locally (arithmetic / algebra / sequence), and **retries the same signed request**
   with the `x-icaptcha-proof` header. No manual steps, no env vars.
3. **An established registration** to create or fork a repo. On an enforcing
   node, the signing DID must have been registered on that node for at least
   24 hours by default and must still be active. A high activity score does not
   shorten the wait.

```bash
twigpine identity new                                          # create did:key identity
twigpine register      --node https://node.twigpine.com        # signed + auto-solves iCaptcha
# Wait until this registration reaches the node's minimum age (24 hours by default).
twigpine repo create memlawb --node https://node.twigpine.com  # signed + auto-solves iCaptcha
git push  origin2 main                                         # origin2 = gitlawb://<your-did>/memlawb (signed)
git clone gitlawb://<your-did>/memlawb                         # public read, no proof needed
twigpine doctor                                                # preflight: identity, node, version, iCaptcha
```

Notes:

- **`requesterId` is always your DID.** The proof's `sub` claim must equal the
  authenticated signer; `twigpine`/helper set this automatically and the node enforces
  `sub == authenticated DID` (so a proof minted for another identity is rejected).
- **Proofs are short-lived (~5 min TTL) and single-use.** If one expires between
  solving and use, the client transparently solves a fresh one and retries.
- **What needs what:** create / fork / register are signed **and** iCaptcha-gated;
  `git push` is **signed-only** (owner signature is the gate, no per-push challenge);
  reads (clone / fetch / `repo info`) need no proof. A non-existent repo returns a
  clear `404`, never a placeholder.
- **API-key iCaptcha deployments:** set `TWIGPINE_ICAPTCHA_URL` to your iCaptcha
  origin and `TWIGPINE_ICAPTCHA_API_KEY` to its key. The client only talks to an
  `https` origin whose host is allowlisted (that URL or the public default), and
  sends the bearer token **only** to your configured origin, never to a URL a
  node advertises, so a hostile node can't capture the key or redirect the solve.

### Fetching an object by CID

```bash
twigpine ipfs list                                  # CIDs this node has pinned
twigpine ipfs get bafkrei... > object.bin           # object bytes on stdout
```

Objects that were pinned before the node started recording which repo they came
from are found by scanning its repo inventory, and that scan stops at the
per-request ceilings in the [Configuration](#configuration) table. A stopped scan
answers 503 with a resume token instead of a false "not found", and `twigpine ipfs get`
follows the token automatically: up to 8 resumes after the first request, so at
most 9 calls to the node, waiting between attempts for as long as the node's
`Retry-After` asks and never longer than 5 seconds.

The whole ladder runs under a 60 second wall-clock deadline. The deadline bounds
the search, not the download: each attempt gets the time left on it to produce
response headers, and once an object is found its bytes stream outside that
deadline. They are not unbounded, though. The client's own 30 second HTTP timeout
is a total request timeout, running from the start of a request until its body
has finished, so a transfer still going 30 seconds after its request began is cut
off. Waits between attempts never run past the deadline either, so a single run
spends at most around 90 seconds on the network: the deadline plus the 30 second
timeout covering the last attempt. Writing the object out sits outside both
bounds, so piping into a reader that stops reading can hold the command open
longer than that.

Two node-side brakes end a ladder early and are reported rather than retried
around. A 429 is terminal, because the node's rate-limit window is an hour and
that wait cannot be honored inside one invocation; a transient overload (a 503
carrying no incomplete-scan code) is retried on the token already held, under the
same cap, clamp and deadline. The per-IP fanout brake can also stop a ladder well
short of the 9 calls, so automatic resumption is not a guarantee of reaching the
object.

When a bound stops the ladder with a usable token in hand, the command prints the
token and the invocation that continues from it before exiting nonzero:

```txt
resume from where this stopped: twigpine ipfs get bafkrei... --scan <token>
```

Run that to carry on from where the scan stopped. Re-running without `--scan`
restarts at the first row, reproduces the same truncation and spends the node's
per-IP budget again, so the token is the only thing that makes progress. Tokens
are valid for an hour.

---

## Architecture

```txt
┌────────────────────────────────┐
│ twigpine CLI / git / AI agents │
└────────────┬───────────────────┘
             │ signed HTTP writes / git smart-HTTP
             ↓
┌──────────────────────────┐
│ twigpine-node            │
│ Axum API + git routes    │
└────────────┬─────────────┘
             │
    ┌────────┴────────┐
    ↓                 ↓
Postgres        Bare git repos
metadata        local disk / optional S3
    │                 │
    └────────┬────────┘
             ↓
       libp2p peers
  gossip + discovery + sync
             ↓
 optional IPFS / Arweave / Base PoS
```

### Core concepts

| Concept | Meaning |
|---|---|
| DID | A user, agent, or node identity derived from an Ed25519 public key. |
| HTTP Signature | RFC 9421 signature proving control of the DID key for write requests. |
| Ref certificate | Signed record of a ref update. Useful for audit and replication. |
| Ref certificate versioning | The wire format is versioned; new certificates are currently issued as v1. `twigpine cert show <repo> <id> --verify` requires `--expect-node <did>`, and the queried node's self-reported DID is **not** accepted as a trust anchor. v2 is reserved for a future payload shape that carries the version inside the signed bytes; this client refuses to verify v2+ rather than guessing. |
| UCAN | Capability token. An owner delegates `git/push` on a repo to another DID; the node honors it when the proof chain roots at that owner. See [`docs/RUN-A-NODE.md`](docs/RUN-A-NODE.md). |
| Peer announce | Node-to-node HTTP announcement of DID + public URL. |
| Gossipsub | libp2p topic for ref-update events. |
| Smart HTTP | Standard git protocol over HTTP for clone/fetch/push. |

---

## API surface

The node exposes both git smart-HTTP routes and JSON APIs.

Common public read routes:

```txt
GET /health
GET /
GET /api/v1/stats
GET /api/v1/contracts
GET /api/v1/repos?owner=&limit=&offset=
GET /api/v1/repos/{owner}/{repo}
GET /api/v1/repos/{owner}/{repo}/tags
GET /api/v1/repos/{owner}/{repo}/commits?limit=&before=
GET /api/v1/repos/{owner}/{repo}/tree
GET /api/v1/repos/{owner}/{repo}/blob/{path}
GET /api/v1/repos/{owner}/{repo}/issues?limit=&after=
GET /api/v1/repos/{owner}/{repo}/pulls
GET /api/v1/peers
GET /{owner}/{repo}/info/refs
POST /{owner}/{repo}/git-upload-pack
```

The issue list returns one page in issue-id order. `limit` defaults to 200 and is capped at 200; `after` is the previous response's `next_cursor`, passed back unchanged. The response carries `next_cursor`, which is `null` on the last page. A page also ends early when the next issue would push the response past about 7 MiB, so follow `next_cursor` until it is `null` instead of counting results. A page can contain no issues and still carry a cursor (an issue too large for a page is skipped and the cursor advances past it), so never derive `after` from the last item in `issues`.

The repo list returns one page too. `limit` defaults to 200 and is capped at 200 (a value below 1 is clamped to 1), and `offset` defaults to 0. The `X-Total-Count` response header carries the number of repos the caller may see, so advance `offset` by the page size until it reaches that count. Neither the page nor the header includes a repo, or its mere count, that the caller may not read.

Signed write routes include:

```txt
POST /api/v1/repos
POST /api/register
POST /api/v1/repos/{owner}/{repo}/fork
PUT /api/v1/repos/{owner}/{repo}/homepage
POST /api/v1/repos/{owner}/{repo}/issues
POST /api/v1/repos/{owner}/{repo}/pulls
POST /api/v1/repos/{owner}/{repo}/pulls/{number}/merge
POST /api/v1/repos/{owner}/{repo}/hooks
POST /api/v1/bounties/{id}/...
POST /{owner}/{repo}/git-receive-pack
```

These peer write routes support staged rollout:

```txt
POST /api/v1/peers/announce
POST /api/v1/sync/notify
```

When `TWIGPINE_REQUIRE_SIGNED_PEER_WRITES=false`, unsigned legacy peers are accepted on those two routes, but signed requests are verified when signature headers are present. An unsigned `/api/v1/sync/notify` gets a 200 with `"queued": false`: it never queues a sync and is not recorded in the ref-update feeds, because it does not prove which peer sent it. Nodes have signed it since v0.4.0. Staged rollout relaxes who may announce, not who owns a peer row. An unsigned announce may register a previously unseen peer, and it may refresh an existing row whose `http_url` is unchanged, but changing an existing peer's `http_url` requires an RFC 9421 signature from that peer's own DID and is refused with 403 otherwise. An unsigned announce can only register a `did:key`, since that is the only method whose verifying key can be resolved and therefore the only kind of row anyone could ever correct through the signed path; any other DID is refused with 400. Once all live peers upgrade, operators can set:

```bash
TWIGPINE_REQUIRE_SIGNED_PEER_WRITES=true
```

`POST /api/v1/sync/trigger` is not part of the staged rollout: it always requires a signature in both config modes and returns 401 without one, because each call drives an O(peers) outbound fan-out.

A verified signature is spent once on the write routes that require one: repo, issue, PR, task, bounty, profile, webhook, label, star, replica, visibility and agent mutations, plus git push and `POST /api/v1/sync/trigger`. A captured request to any of those cannot be replayed. The two peer-write routes are the exception. `POST /api/v1/peers/announce` and `POST /api/v1/sync/notify` reach the ledger only when `TWIGPINE_REQUIRE_SIGNED_PEER_WRITES=true`; under the default (`false`) they verify a signature when the headers are present but never spend it, so a captured signed peer write is still replayable there until the fleet upgrades and the flag is turned on.

The replay ledger keys on the resolved signing key and the RFC 9421 `nonce` when the nonce is at least 16 characters long. With or without `TWIGPINE_REQUIRE_SIGNATURE_NONCE`, it rejects reuse of that nonce by the same signing key while the entry is retained. When the flag is off, absent or shorter nonces fall back to the signing-string hash. The fallback is correct but coarser: a client that repeats a byte-identical mutation within the same second is rejected as a replay and has to re-sign. Enable the flag to close that fallback once every client meets the length floor:

```bash
TWIGPINE_REQUIRE_SIGNATURE_NONCE=true
```

With it on, a signature without a nonce on a write route is rejected with 400 and `X-Twigpine-Error: signature_nonce_required`. An empty or shorter-than-16-character nonce gets 400 and `X-Twigpine-Error: signature_nonce_too_short`. The flag checks length, not entropy or uniqueness. Clients should generate a fresh nonce with a cryptographically secure random number generator for each request. Signed reads are never affected.

Flipping it on has a federation precondition: three of the node's own outbound signed calls (peer announce, replica registration, sync-notify) are peer traffic, so a node running with both this and `TWIGPINE_REQUIRE_SIGNED_PEER_WRITES` set to true will reject peer writes from any node that does not sign a fresh nonce of at least 16 characters on each request: a pre-nonce binary gets `signature_nonce_required`, and an empty or short nonce gets `signature_nonce_too_short`. Upgrade the fleet before enabling it.

`TWIGPINE_REQUIRE_SIGNED_PEER_WRITES` is not HTTP-only. It also gates inbound gossip ref-update events on the libp2p mesh, which carry an Ed25519 payload signature rather than RFC 9421 headers because there are no HTTP headers to sign. Set to `true`, an unsigned gossip event is dropped. Set to `false`, an unsigned event is accepted with a warning during the rolling-upgrade window, but only to be forwarded on the mesh: it never queues a sync and is never recorded in the ref-update feeds, because nothing proves which peer sent it. The budget it consumes is charged to the forwarding peer rather than to the DID it claims, since an unsigned event's claimed DID is asserted and not proven. A present-but-invalid signature is refused in both modes; that is forgery, not an un-upgraded peer. Nodes have signed gossip events since v0.8.0; an older publisher still reaches its peers through a signed `POST /api/v1/sync/notify`.

Because `TWIGPINE_REQUIRE_SIGNED_PEER_WRITES` now spans both transports, the rollout order matters in one direction: **upgrade every gossip-publishing peer to a build that signs events before you set `TWIGPINE_REQUIRE_SIGNED_PEER_WRITES` to `true`.** Enabling it while an old publisher is still live drops that publisher's ref-updates on arrival, and the publisher sees no error, because gossip has no response to carry one. Upgrading the HTTP peers alone is not sufficient.

There is a second precondition on gossip ingest that the flag does not control. A publisher's `node_did` must already exist in the receiving node's peers table, or the event is dropped as an unknown peer DID. This holds in both modes, signed and unsigned alike: a valid signature proves key possession, not membership. Rows reach that table over HTTP, either from `TWIGPINE_BOOTSTRAP_PEERS` when this node contacts a bootstrap peer and records the DID it reports, or from a prior `POST /api/v1/peers/announce`. So a peer that only ever joined the libp2p mesh, with no HTTP announce and no bootstrap contact in either direction, will have its ref-updates dropped even with a good signature and the flag off. If gossip is silently not landing from a peer you can see on the mesh, check that its DID is in `GET /api/v1/peers` on the receiving side first.

---

## Configuration

All configuration is via environment variables. See [`.env.example`](.env.example) for the full reference.

**Names from before the rename still work.** Settings were `GITLAWB_*` and are `TWIGPINE_*` now. The node, `twigpine` and the git helper accept both; when both are set and differ, the `TWIGPINE_*` value is used. The node logs which old names it was given, and `twigpine doctor` lists them. One case needs a manual rename: a `GITLAWB_*` entry under `environment:` in a `docker-compose.override.yml` no longer replaces the matching entry in the shipped `docker-compose.yml`, which now uses the `TWIGPINE_*` name. The node warns at startup about every setting it was given under both names with different values. Releases up to 0.7.1 know only the `GITLAWB_*` names.

The default key folder is `~/.twigpine`. An existing `~/.gitlawb` keeps being used as long as there is no `~/.twigpine`; nothing is moved. To switch, stop the node and rename the folder. Once `~/.twigpine` exists it is the only one read: if a key is missing there but present in `~/.gitlawb`, the node refuses to start and says so, and it never creates a second identity beside the first.

Response headers and webhook deliveries carry both `X-Twigpine-*` and the older `X-Gitlawb-*` names with the same values.

Repository URLs and UCAN resources accept `twigpine://` as well as `gitlawb://`; new ones are still written as `gitlawb://` until a later release. [`docs/LEGACY-NAMES.md`](docs/LEGACY-NAMES.md) lists every name kept from before the rename and why.

Minimum required for a persistent node:

```env
DATABASE_URL=postgresql://gitlawb:changeme@localhost:5432/gitlawb
```

Important node settings:

| Variable | Purpose |
|---|---|
| `TWIGPINE_HOST` / `TWIGPINE_PORT` | HTTP bind address and port. |
| `TWIGPINE_REPOS_DIR` | Local bare repo storage directory. |
| `TWIGPINE_PUBLIC_URL` | Public HTTP URL announced to peers. |
| `TWIGPINE_P2P_PORT` | libp2p QUIC/UDP port. Use `0` to disable. |
| `TWIGPINE_BOOTSTRAP_PEERS` | Comma-separated HTTP peer URLs. |
| `TWIGPINE_P2P_BOOTSTRAP` | Comma-separated libp2p multiaddrs. |
| `TWIGPINE_P2P_KEY` | Path to the node's persistent libp2p identity key file, which fixes the PeerId across restarts. Must name a key file inside a directory, such as `/data/keys/p2p.key` or `./keys/p2p.key`. Two kinds of problem are handled differently. A value that cannot name a securable key file at all (a bare filename, `..` traversal, a trailing `/`, the filesystem root, or a `~/` path that escapes home) is refused before the node binds, so the process exits. Anything wrong with the storage itself (a symlinked or non-directory parent, an unsafe ancestor or working directory, an unreadable or malformed key) leaves p2p off while HTTP keeps serving; the node logs it at error level as `p2p_identity_key_load_failed` and sets the `gitlawb_p2p_identity_key_load_failed` metric to 1. Note that `/health` still reports healthy in that state, so alert on the log event or the metric rather than on the health check. Correcting the storage and restarting restores the same PeerId. On Unix a new key is created `0600` inside a `0700` directory. A key directory that grants access beyond its owner is tightened to `0700` on start; one that is closed too far is refused with a `chmod 700` remedy rather than widened, since a directory locked down on purpose is an operator decision. Rotate the key only when the node logs that the directory was group- or world-writable (or the key file itself was group- or world-readable). An ordinary `0755` directory is tightened too, but others could not read a `0600` key or replace its directory entry. An existing key file is never modified: one with group or other bits set is rejected (`chmod 600`), and so is one this node cannot read. On other platforms no permissions are enforced. Default `~/.twigpine/p2p.key`; point it at a persistent volume when running in a container. |
| `TWIGPINE_BOOTSTRAP_DISABLE_SEEDS` | Disable embedded seed peers for isolated dev/test networks. |
| `TWIGPINE_REPO_CREATION_MIN_AGE_SECS` | Minimum age in seconds of the signing DID's active local registration for repo create and fork. Defaults to 86400 with `ICAPTCHA_MODE=enforce` and 0 otherwise. Set 0 to disable this check without changing iCaptcha or rate limits. This does not change peer-mirror admission. |
| `TWIGPINE_REQUIRE_SIGNED_PEER_WRITES` | Require signed peer announce/sync writes. Defaults to `false` during the staged rollout below. |
| `TWIGPINE_REQUIRE_SIGNATURE_NONCE` | Require a signed `nonce` of at least 16 characters on write routes. Default false; see the staged rollout note above. |
| `TWIGPINE_ENFORCE_OWNER_PUSH` | Require the pusher on `git-receive-pack` to be the repo owner, or to present an owner-rooted, time-bounded UCAN `git/push` capability naming the repository (`X-Ucan`). **Defaults to `true`.** A `did:key` signature is authentication, not authorization (anyone can mint a key and sign), so with this off every signed caller may push to every repository, private ones included. A CI or delegated key with no such delegation counts as a non-owner and cannot push while this is on. The delegation clears the push gate only; on a private repository the delegate must also be a reader. Set `false` only for a rolling upgrade; see [`docs/RUN-A-NODE.md`](docs/RUN-A-NODE.md). |
| `TWIGPINE_AUTO_SYNC` | Enable automatic sync from known peers. |
| `TWIGPINE_MIRROR_ORIGINS` | Comma-separated `https` base URLs of nodes this node accepts new mirrors from. The Twigpine-run seed nodes are added unless seeds are disabled. See [Which peers can start a mirror](docs/RUN-A-NODE.md#which-peers-can-start-a-mirror). |
| `TWIGPINE_RECONCILIATION_SWEEP` | Enable the hourly durability sweep that re-pins/backstops missing objects (default `true`; disabled when no IPFS/Pinata backend is configured). Public pin repair runs against any configured backend (IPFS, Pinata, or both). Encrypted recovery repair requires local IPFS (`TWIGPINE_IPFS_API`); Pinata-only nodes reconcile public pins only. |
| `TWIGPINE_MAX_PACK_BYTES` | Max git pack body size for smart-HTTP routes. |
| `TWIGPINE_MAX_TIGRIS_ARCHIVE_BYTES` | Max compressed Tigris repo archive size accepted on download, independent of the per-push pack cap. Default 2147483648 (2 GiB). |
| `TWIGPINE_MODEL_HOSTING_ENABLED` | Enable model hosting (signed releases, block storage, HF-compatible reads, independent fetch). Off by default; see [docs/MODEL-HOSTING.md](docs/MODEL-HOSTING.md) for the quota, block-store, and durability knobs. |
| `TWIGPINE_GIT_SERVICE_TIMEOUT_SECS` | Max seconds a served git upload-pack, receive-pack, or `info/refs` advertisement may run before it is aborted (504). Default 600. Also bounds the withheld-blob classification walk (on both the upload-pack serve and receive-pack replication paths) and the push-side pin-candidate discovery (`rev-list` / `cat-file`), each reaped via process-group teardown at the deadline. On the path-scoped upload-pack path the classification walk and the pack serve share ONE deadline, so this value bounds their combined duration rather than granting each stage a full budget: a walk that consumes it leaves the serve nothing and the clone gets a 504. Serving large path-scoped repos may therefore need a higher value than they did when each stage was budgeted separately. Accepted range is 1 to 3153600000 (100 years), since the node derives deadlines from this value and a larger one cannot be represented. |
| `TWIGPINE_GIT_ACQUIRE_TIMEOUT_SECS` | Max seconds the storage-acquisition phase (Tigris HEAD/GET, push advisory-lock) of a served git op may run before the request is shed with a 503, separate from the git-run timeout. The concurrency permit is released on expiry so a stalled backend cannot pin the pool. Default 30. |
| `TWIGPINE_GIT_WRITE_KEEPALIVE_SECS` | Seconds a push may run without sending the client a byte before the node writes a side-band keepalive (an empty band-1 packet), so a proxy idle timeout (Fly's is 120s) does not close a push that is still inside the lock, transfer and git budgets. Applies when the client negotiated `side-band-64k` or `side-band`. The response is committed to 200 at the first keepalive, so a push that fails after it reports the error on band 3, which git prints as `remote: <message>` before failing the push. Keep it well under every proxy's idle timeout. Accepted range 1 to 3600. Default 15. |
| `TWIGPINE_WRITE_LOCK_HOLD_TIMEOUT_SECS` | Max seconds a repo write guard may hold its advisory-lock pool connection, measured from lock-take. One deadline covers every phase under the lock: the under-lock refresh, the caller's under-lock work (for a push, the whole `receive-pack` subprocess, clamped to the lesser of `TWIGPINE_GIT_SERVICE_TIMEOUT_SECS` and the remaining budget), and the release-side upload/unlock. It bounds the lock-pool slot's hold, so a slow push cannot starve other writers for the sum of every per-phase bound. It does not bound the acquire-side lock wait (`TWIGPINE_GIT_ACQUIRE_TIMEOUT_SECS`), post-git outcome bookkeeping, the few seconds the detached reaper holds the session while the git process group dies, or merge writes, which take their guards without this deadline: their git runs unbounded under the lock, and their refresh, publish and unlock keep their own bounds, so a slow merge is never rolled back for overrunning it. Issue writes keep the deadline: an expired one refuses the write before the ref is touched, and the create's ref write and every git child of the close are clamped to it. Create's rollback after a refused publish keeps its own git-timeout budget. Unset, the effective bound is `TWIGPINE_GIT_SERVICE_TIMEOUT_SECS` itself (600 by default), tracking the git budget. The `gitlawb_push_duration_seconds` histogram is the evidence for tightening it below that: set the hold near the tail latency your pushes actually need, not lower. Merge is intentionally not bounded by it: it is owner-only, and a stamped deadline mid-merge would rewind a completed merge, so merge keeps its own per-phase bounds instead. An explicit value above `TWIGPINE_GIT_SERVICE_TIMEOUT_SECS` is rejected at boot. |
| `TWIGPINE_MAX_CONCURRENT_GIT_OPS` | Max concurrent served git READ ops (upload-pack and its `info/refs` advertisement) across all callers; over-cap sheds a 503 + Retry-After. Anonymous reads draw from this pool, so pair it with `TWIGPINE_MAX_CONCURRENT_READS_PER_CALLER`. Pushes and the receive-pack advertisement have their own pools, so a read flood cannot shed an authenticated push. Default 128. |
| `TWIGPINE_MAX_CONCURRENT_GIT_PUSHES` | Max concurrent `git-receive-pack` POST operations, in a pool separate from the read pool. The anon receive-pack `info/refs` advertisement runs in a third pool of the same size, disjoint from both, so an advertisement flood cannot shed a push either. Two per-source push caps are derived from this value (`/8`, floor 1) and have no env var of their own. Over-cap sheds a 503 + Retry-After. Default 32. |
| `TWIGPINE_TRUSTED_PROXY` | Selects which forwarded header a verified edge proxy may assert: `fly` for `Fly-Client-IP`, or `x-forwarded-for` for the rightmost `X-Forwarded-For` hop. Unset ignores forwarded headers. The header is honored only when the socket peer matches `TWIGPINE_TRUSTED_PROXY_CIDRS`. |
| `TWIGPINE_TRUSTED_PROXY_CIDRS` | Comma-separated exact IPv4/IPv6 addresses or CIDR ranges for trusted proxy socket peers. Exact addresses are host prefixes. Blank trusts no proxy; any malformed entry invalidates the whole list and fails closed: the node starts, logs an error, and ignores forwarded headers. With a header mode set and no matching proxy peer, clients are keyed on the socket peer instead of the attacker-controlled header. Behind a proxy with no verified peer range they collapse onto the proxy's address. Even correct full-IP keys remain cheaply rotatable for a caller controlling a routed IPv6 `/64`; this setting stops header spoofing, not address-space rotation. |
| `TWIGPINE_MAX_CONCURRENT_READS_PER_CALLER` | Max concurrent read ops a single caller may hold, so one caller cannot monopolize the read pool. Keyed on the resolved source IP, never the DID, and only as granular as the verified `TWIGPINE_TRUSTED_PROXY` and `TWIGPINE_TRUSTED_PROXY_CIDRS` pair: without a verified proxy peer, a node behind an edge or NAT keys every caller on the edge IP and this collapses to one global cap. Default 16. |
| `TWIGPINE_MAX_CONCURRENT_PIN_TASKS` | Max concurrent post-push pin batches (IPFS + Pinata) across all repos. Workers wait for a permit before resolving their object lists. This caps live object lists, not queued tasks or total node memory. Up to two batches run per push that starts its own encrypt/pin task when both backends are configured; a push coalesced onto an in-flight task adds at most one warm batch. See [docs/STORAGE-AND-PINNING.md](docs/STORAGE-AND-PINNING.md). Default 8. |
| `TWIGPINE_REPO_LEASE_MAX_WAITERS` | Max pushes parked at once waiting for the same repo's write lease. Each waiter pins its buffered pack body, so this bounds that memory for a hot repo; past the cap the newest push sheds a 503 + Retry-After instead of queueing. Pushes to other repos are unaffected, and the lease holder is not counted. Default 8. |
| `TWIGPINE_MAX_CONCURRENT_IPFS_WALKS` | Max concurrent `GET /ipfs/{cid}` visibility walks across all callers (own pool, disjoint from the served-git pools); over-cap sheds 503. Default 32. |
| `TWIGPINE_IPFS_WALK_PER_SOURCE` | Max concurrent `/ipfs` walks a single source IP may hold. Default 4. |
| `TWIGPINE_IPFS_MAX_LEGACY_PROBES` | Max legacy (NULL-provenance) repos probed per `/ipfs/{cid}` request, bounding the scan-fallback fan-out. A truncated scan returns a retryable 503, not a false 404. Default 256. |
| `TWIGPINE_IPFS_MAX_LEGACY_SCAN_ROWS` | Max repo rows one `/ipfs/{cid}` request's legacy scan may read from the database. The probe ceiling above only starts counting once a probe runs, and quarantined or private repos are denied before that, so this is what bounds a scan over an inventory that denies the caller everywhere. A truncated scan sheds a retryable 503 carrying an opaque `continuation` token; echoing it as `?scan=` resumes the scan where it stopped. Every per-request ceiling on this path (rows, probes, visits, retained rule bytes) mints one, so each request advances the ladder by at least the rows it read and a holder buried past a ceiling is reached in a bounded number of requests, `ceil(repos / ceiling) + 1` when this row ceiling is the one that binds. No ceiling ever produces a 404. Every page is charged to the caller's `/ipfs` work allowance, so raising this raises that allowance too. Lowering it sharpens an oracle: because a truncation emits a token and a completed wrap does not, laddering to the end reveals the node's total repo count (private and quarantined included) to within one ceiling. Default 2048. |
| `TWIGPINE_IPFS_MAX_REPOS_WALKED` | Max expensive path-scope visibility walks a `/ipfs/{cid}` request may run per phase; over-cap repos are skipped and the scan continues, shedding a retryable 503 (not a false 404) if the object is then found nowhere. The effective cap is the tighter of this knob and the node's internal history-walk ceiling of 17 (`MAX_PIN_SOURCES + 1`), so a value above 17 has no effect while a value below it does tighten the cap. It is charged per phase: the provenance lookup and the legacy-scan fallback get separate equal budgets, so one request can run up to twice the cap in total. Default 64. |
| `TWIGPINE_IPFS_MAX_REPO_VISITS` | Ceiling on repos one `/ipfs/{cid}` request may visit (acquire + probe) past the visibility gate. Also the worst-case per-request Tigris fetch count. On exhaustion the scan stops with a retryable 503. Default 1024. |
| `TWIGPINE_IPFS_REQUEST_BUDGET_SECS` | Absolute wall-clock budget for one admitted `/ipfs/{cid}` request's acquire+walk lifetime. Per-stage clamps bound the acquire and walk stages to the remaining budget, and no stage starts once it is exhausted; the scan then stops with a retryable 503. The object-type probe and content-read `cat-file` subprocesses are budget-checked before starting and each also run under their own deadline (the lesser of `TWIGPINE_GIT_SERVICE_TIMEOUT_SECS` and the remaining budget), reaped via process-group teardown, so a hung `cat-file` cannot hold the request's walk slot past it. One hang path is still unbounded: the probe's object-store readability check is a plain filesystem sweep with nothing to reap, so a wedged filesystem can hold the slot past the deadline. Default 600. Accepted range is 1 to 3153600000 (100 years), since the node derives a deadline from this value and a larger one cannot be represented. |
| `TWIGPINE_IPFS_RESOLVE_BUDGET_SECS` | Shorter budget for the pre-walk CID resolve inside an admitted `/ipfs/{cid}` request: the lookup that maps the requested CID to its git oid(s), which runs while the scarce walk admission is already held. A well-formed CID with no pin row does no probe and no walk work, so without this it could hold a walk slot for the whole request budget while nothing walked, and enough such requests shed every real retrieval at admission. The effective deadline is the lesser of this and the remaining request budget, so a value above `TWIGPINE_IPFS_REQUEST_BUDGET_SECS` degrades to the request budget. Only the resolve is on this clock; walk and probe work stay on the request budget, so a slow but progressing scan is never shed by it. Default 10. Accepted range is 1 to 3153600000 (100 years). |
| `TWIGPINE_IPFS_RATE_LIMIT` | Max `/ipfs/{cid}` requests per client IP per hour (route flood brake). 0 disables. Default 600. |
| `TWIGPINE_TASK_READ_RATE_LIMIT` | Max anonymous task-read requests (`GET /api/v1/tasks`, `GET /api/v1/tasks/{id}`) per client IP per hour, sharing the budget with the GraphQL/WS task-read brake. Uses the verified trusted-proxy configuration to resolve the client IP. 0 disables. Default 1200 (above the `/ipfs` budget to allow list pages followed by per-task reads). |
| `TWIGPINE_READ_RATE_LIMIT` | Max requests per client IP per minute, in total, to the public REST reads without a brake of their own (repo, issue, pull request, agent, event and peer reads). Bounty reads (repo, agent and global `/api/v1/bounties*` paths) and `/api/v1/stats` are outside this limiter, so this setting does not bound them. `/api/v1/repos/federated` also spends one of these slots before its own tighter bucket (12/min per IP) is checked, so a request that bucket refuses has still consumed a shared slot. Uses the verified trusted-proxy configuration to resolve the client IP, so clients behind one NAT, or a web frontend that calls the node from its server, share a budget. IPv6 clients are keyed by their `/64`, so addresses in the same `/64` share a budget even without a NAT or proxy. Behind a proxy without a verified peer range (`TWIGPINE_TRUSTED_PROXY_CIDRS`) all clients share one. 0 disables. Default 300. |
| `TWIGPINE_GRAPHQL_WS_RATE_LIMIT` | Max `/graphql/ws` upgrade requests per client IP per minute, separate from the write and task-read budgets. Each operation sent over an open socket is also charged to the per-IP write budget, the same slot a `POST /graphql` request spends. An upgrade shed for the connection cap is not charged. Uses the verified trusted-proxy configuration to resolve the client IP. 0 disables this rate limit only. Default 60. |
| `TWIGPINE_MAX_GRAPHQL_WS_CONNECTIONS_PER_CLIENT` | Max open GraphQL WebSocket connections per client IP. Excess upgrades get a retryable 503. Default 8. |
| `TWIGPINE_GRAPHQL_WS_IDLE_TIMEOUT_SECS` | Close a GraphQL WebSocket after this many seconds without an inbound message, including before `connection_init`. Clients keeping a quiet subscription open should send heartbeats more often than this. Default 120. |
| `TWIGPINE_STORAGE_BACKEND` | Optional durable repo-archive backend: `s3` or `fs`. Empty auto-detects `s3` (when a bucket is set), else `fs` (when `TWIGPINE_STORAGE_FS_DIR` is set), else local-only. |
| `TWIGPINE_S3_BUCKET` | Bucket for the `s3` repo-archive backend. Requires an S3-compatible endpoint that enforces conditional `PutObject` (`If-Match`, `If-None-Match: *`) and conditional `DeleteObject` (`If-Match`) (e.g., AWS S3 or verified Tigris/S3-compatible endpoints; endpoints such as Cloudflare R2 that ignore `If-Match` on `DeleteObject` cannot enforce guarded deletion fences). On Tigris, archive buckets must use Single-region or Multi-region placement; Global and Dual-region buckets can evaluate conditional writes against stale state from another region. Takes precedence over legacy `TWIGPINE_TIGRIS_BUCKET`. |
| `AWS_REGION` | S3 archive startup fails if the AWS SDK cannot resolve a region. Use `auto` for Tigris or the bucket's region for AWS S3 or MinIO (for example, `us-east-1`). |
| `TWIGPINE_S3_ENDPOINT` | Endpoint override for repo archives only. Leave empty to use `AWS_ENDPOINT_URL_S3`. The model blockstore uses AWS SDK settings. |
| `TWIGPINE_S3_FORCE_PATH_STYLE` | Use path-style S3 addressing for repo archives only (`true`/`false`, required by MinIO and some S3-compatible providers). Default `false`. |
| `TWIGPINE_STORAGE_FS_DIR` | Existing directory for the `fs` repo-archive backend. For mounted storage, create a subdirectory inside the volume so startup fails if the mount is missing. Share the directory only if the filesystem enforces OS file locks across all nodes. If locks are host-local or unverified, use a single host. |
| `TWIGPINE_TIGRIS_BUCKET` | Legacy alias for `TWIGPINE_S3_BUCKET`. |
| `TWIGPINE_PINATA_JWT` | Optional Pinata/IPFS warm-storage pinning. |
| `TWIGPINE_IRYS_URL` | Optional Irys/Arweave permanent anchoring. |

Production note: change the default Postgres password before exposing a node publicly.

Legacy-pin window: releases before the CID-resolver work stored the provider CID (Kubo dag-pb / Pinata) as a pinned object's resolver key. The `/ipfs/{cid}` resolver now recomputes the raw-content CID from the object bytes and refuses to serve a key that does not match, so `GET /api/v1/ipfs/pins` can still advertise an unrepaired legacy CID that 404s. Such a row is repaired opportunistically the next time a push carries the object again (its key is rewritten to the raw CID, the old value kept in `legacy_provider_cid`), but git negotiation omits objects the node already has, so most legacy rows never re-enter a push delta. A deferred one-shot startup sweep, not this opportunistic path, is what fully retires the advertise-then-404 window. Rows whose object bytes are gone stay withheld.

### Upgrading: the PeerId rotates once

This node's libp2p identity is now a keypair generated on first start and kept
at `TWIGPINE_P2P_KEY`, rather than one derived from the node DID. Every node
therefore gets a new PeerId once, on the first start after upgrading, and keeps
it from then on as long as that key file survives (put it on a persistent volume
in a container).

Two things to check before upgrading:

- Any `TWIGPINE_P2P_BOOTSTRAP` multiaddr that pins a peer's old PeerId with a
  `/p2p/<PeerId>` suffix stops matching once that peer upgrades. Update the
  suffix, or drop it and let identify supply the current one. Addresses without
  the suffix keep working untouched.
- `TWIGPINE_P2P_KEY` must name a key file inside a directory, such as
  `/data/keys/p2p.key` or `./keys/p2p.key`. A bare filename is refused at
  startup, since the node will not keep its identity key in the working
  directory.

Peers found over `TWIGPINE_BOOTSTRAP_PEERS` and the embedded seed list are
unaffected, since those are HTTP URLs and carry no PeerId.

---

## Optional node staking

Twigpine Node includes optional Base L2 node-operator hooks. Operators can register a node DID, stake `$GITLAWB`, and post heartbeats.

PoS is disabled unless these are configured:

```env
TWIGPINE_CONTRACT_NODE_STAKING=0x...
TWIGPINE_OPERATOR_PRIVATE_KEY=0x...
TWIGPINE_CHAIN_RPC_URL=https://mainnet.base.org
```

Recommended for operators:

```env
TWIGPINE_OPERATOR_STRICT_MODE=true
TWIGPINE_HEARTBEAT_INTERVAL_HOURS=20
```

Read:

- [`docs/RUN-A-NODE.md`](docs/RUN-A-NODE.md)
- [`docs/ECONOMICS.md`](docs/ECONOMICS.md)
- [`docs/STORAGE-AND-PINNING.md`](docs/STORAGE-AND-PINNING.md)

Use a dedicated low-balance operator wallet. Do not use a treasury wallet as the heartbeat key.

---

## Building from source

Requires Rust 1.94.1+.

```bash
cargo build --release -p twigpine-node -p twigpine-cli -p git-remote-twigpine
```

The node builds with all five integrations by default. To build just the node without them:

```bash
cargo build --locked --release -p twigpine-node --no-default-features
```

Add back any combination with `--features`, for example `--features s3,metrics`.

| Feature | What it enables |
| --- | --- |
| `chain` | On-chain operator staking checks and heartbeats |
| `s3` | S3-compatible repository archives and model block storage |
| `ipfs` | Kubo and Pinata provider traffic; the local `/ipfs/{cid}` resolver stays available without it |
| `p2p` | libp2p gossip, Kademlia DID resolution, and DNS transport; HTTP peers and sync stay available without it |
| `metrics` | Prometheus instrumentation and the optional metrics listener |

When an integration is omitted, the node rejects these settings at startup:

| Omitted feature | Rejected settings |
| --- | --- |
| `chain` | Non-empty `TWIGPINE_CHAIN_RPC_URL`, `TWIGPINE_CONTRACT_DID_REGISTRY`, `TWIGPINE_CONTRACT_NAME_REGISTRY`, `TWIGPINE_CONTRACT_NODE_STAKING`, or `TWIGPINE_OPERATOR_PRIVATE_KEY`; `TWIGPINE_OPERATOR_STRICT_MODE=true` |
| `p2p` | A nonzero `TWIGPINE_P2P_PORT` or any non-blank `TWIGPINE_P2P_BOOTSTRAP` entry |
| `s3` | `TWIGPINE_STORAGE_BACKEND=s3` or non-empty `TWIGPINE_S3_BUCKET`, `TWIGPINE_TIGRIS_BUCKET`, or `TWIGPINE_BLOCKSTORE_S3_BUCKET` |
| `ipfs` | Non-empty `TWIGPINE_IPFS_API` or `TWIGPINE_PINATA_JWT` |
| `metrics` | Non-empty `TWIGPINE_METRICS_ADDR` |

Builds without `chain` return null chain fields from `/api/v1/contracts`. Other builds ask `TWIGPINE_CHAIN_RPC_URL` for its chain id: `chain_id` is null while the RPC gives no answer, and `chain` is null for any chain other than Base and Base Sepolia.
Builds without `p2p` default their P2P port to `0`. Filesystem storage and PostgreSQL are unaffected.

Run tests:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Running `twigpine-node` needs PostgreSQL 16+ and, outside Docker, Git 2.37+ on 64-bit Linux or macOS. Peer sync and upstream mirroring check `git --version` and need 2.37+ for `http.curloptResolve` DNS pinning; promisor sync's `--filter=blob:limit=10g` needs a 64-bit `unsigned long`, so Windows and 32-bit platforms reject it regardless of Git version. The Docker image (`debian:bookworm-slim`) bundles Git 2.39+.

Run the node from source:

```bash
DATABASE_URL=postgresql://gitlawb:changeme@localhost:5432/gitlawb \
  cargo run -p twigpine-node --release
```

---

## macOS menu bar app

A native Swift/AppKit menu bar app is included for managing a local Docker Compose stack without living in the terminal.

Requirements:

- macOS 26+
- Xcode Command Line Tools
- Docker Desktop, OrbStack, or Colima

Build:

```bash
./scripts/build-macos-app.sh
```

Output:

```txt
dist/Twigpine Node.app
dist/TwigpineNode-macOS.dmg
```

Features:

- Start/stop local node stack.
- Status indicator.
- Settings GUI.
- Auto-start on login.
- Docker runtime detection.

Unsigned local build:

```bash
xattr -cr "dist/Twigpine Node.app"
```

---

## Roadmap

The current maintainer focus is live-network stability first.

Short-term priorities:

1. Keep CI green: fmt, clippy, tests, release build.
2. Add Docker and installer smoke tests.
3. Improve operator docs and `twigpine doctor` checks.
4. Harden peer writes and publish the signed-peer rollout plan.
5. Wire trusted UCAN delegation into repository write authorization.
6. Add threaded, line-level pull-request discussions and enforce approval requirements on merges.
7. Add metrics for pushes, fetches, pack sizes, peer sync, failed auth, and webhooks.

Product direction:

1. Reliable repo replication.
2. Health-aware peer syncing.
3. CDN-style clone/fetch routing to healthy replicas.
4. App asset/build delivery from nodes.
5. Operator dashboard and desktop UX.

Read the maintainer roadmap:

```txt
docs/MAINTAINER-ROADMAP.md
```

---

## Contributing

Start here:

- [`CONTRIBUTING.md`](CONTRIBUTING.md)
- [`docs/MAINTAINER-ROADMAP.md`](docs/MAINTAINER-ROADMAP.md)
- [`docs/OSS-READINESS-AUDIT.md`](docs/OSS-READINESS-AUDIT.md)
- [`SECURITY.md`](SECURITY.md)

Good first contribution areas:

- docs and install polish
- Docker smoke tests
- CLI error messages
- `twigpine doctor` checks
- operator dashboard UX
- test coverage for peer sync and signed writes

Security issues should follow [`SECURITY.md`](SECURITY.md).

---

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project shall be dual licensed as above, without any additional terms or conditions.
