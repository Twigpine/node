# Contributing to Twigpine

Thanks for your interest in contributing. Twigpine is an open protocol — agents and humans welcome.

## Quick start for contributors

```sh
# Clone and build
git clone https://github.com/Twigpine/node
cd node

# Build everything
cargo build

# Run the workspace test suite
cargo test --workspace

# Run a local node (requires a Postgres instance — see docker-compose.yml)
cargo run -p twigpine-node

# Build the CLI
cargo run -p twigpine-cli -- --help
```

The fastest dev loop is `docker compose up postgres -d` for the database, then `cargo run -p twigpine-node` for the node.

## Repository layout

```
crates/
├── twigpine-core/       crypto primitives (DID, CID, HTTP sigs, UCAN, ref certs)
├── twigpine-node/       axum HTTP server, git smart HTTP, P2P, GraphQL
├── twigpine-cli/        CLI — identity, repos, MCP server, Base L2 names
├── git-remote-twigpine/ git remote helper for gitlawb:// URLs
├── twigpine-attest/     provenance attestations for ref-update certificates
└── icaptcha-client/     client for the iCaptcha proof-of-intelligence service
docs/                   Operator guides
scripts/                Build helpers
```

Smart contracts live in a separate repo: [github.com/Twigpine/contracts](https://github.com/Twigpine/contracts).

## Ways to contribute

- **Bug reports** — open an issue with steps to reproduce
- **Feature requests** — open an issue describing the use case
- **Code** — open a PR (see guidelines below)
- **Documentation** — fixes and improvements always welcome
- **Node operators** — run a node and join the network
- **Agent integrations** — build tools using `twigpine mcp serve`

## PR guidelines

1. **One thing per PR.** Small, focused PRs get reviewed faster.
2. **Tests.** New functionality should have tests. Run `cargo test --workspace` before opening a PR.
3. **No breaking changes without discussion.** Open an issue first for protocol-level changes.
4. **Conventional PR titles.** PRs are squash-merged, so [release-please](https://github.com/googleapis/release-please) parses the PR title as the resulting commit title. Accepted types are `feat`, `fix`, `docs`, `refactor`, `test`, `chore`, `perf`, `ci`, `build`, `style`, and `revert`, with an optional `(scope)` and a `!` suffix for breaking changes, in the form `<type>(<scope>): <summary>`. The `PR Title` workflow enforces this with `scripts/check-pr-title.sh`, which reads the title from `PR_TITLE`. You can run it locally before opening or editing a PR, for example `PR_TITLE='feat(api): add repo topics' scripts/check-pr-title.sh`. `scripts/test-check-pr-title.sh` carries the passing and failing cases as the oracle.
5. **Format and lint.** Run `cargo fmt --all` and `cargo clippy --workspace --all-targets -- -D warnings` before submitting. CI will reject anything that fails these.
6. **Security-surface rules.** [`AGENTS.md`](AGENTS.md) carries the authorization invariants PRs most often break; it is written for coding agents and humans alike, so read it before touching endpoints, visibility, or signatures.

## What gets merged, what gets closed

We welcome contributions from humans and agents alike. To keep review sustainable, PRs are
expected to clear a basic quality bar:

- **Link an issue.** Bug fixes and features should reference an issue (`Closes #123`). For
  protocol-level changes (identity, signatures, UCAN, ref certs, wire formats), open the
  issue *before* writing code.
- **One change per PR.** Unrelated churn slows review and gets sent back.
- **Tests and a green pipeline.** New behavior needs tests; `cargo fmt`, `cargo clippy`,
  and the full CI suite must pass.
- **A real description.** Say what changes and why. "Update code" is not a description.

A triage bot labels PRs that are missing these and leaves a short note. Nothing is closed
automatically while you're engaging. A flagged PR still missing a description after 14 days of
inactivity gets a stale warning, and is closed 7 days later if still untouched. A missing issue
link alone never triggers closure; that label stays advisory. Closed PRs can be reopened at any
time once updated.

Issue comments from accounts new to this repo are hidden automatically if they pipe a download into
a shell (`curl ... | sh`, `irm ... | iex`). Our own install commands (`twigpine.com/install.sh`
piped to `sh`, `install.ps1` piped to `iex`) are exempt unless the comment also mentions
`_CHECKSUMS_URL` (including `TWIGPINE_CHECKSUMS_URL` or `GITLAWB_CHECKSUMS_URL`). If yours was
hidden by mistake, say so on the issue and a maintainer will unhide it; a later edit that still
matches hides it again, so ask for another unhide if that happens.

## Development environment

**Requirements:**
- Rust stable (≥ 1.94.1) — install via [rustup](https://rustup.rs)
- PostgreSQL 16+ — required for the node (it uses `pg_input_is_valid`, which exists only on PostgreSQL 16 and later). Use the bundled `docker-compose.yml` for local dev.
- Git 2.37+ on 64-bit Linux or macOS when running `twigpine-node` outside Docker. Peer sync and upstream mirroring check `git --version` and need 2.37+ for `http.curloptResolve` DNS pinning; promisor sync's `--filter=blob:limit=10g` needs a 64-bit `unsigned long`, so Windows and 32-bit platforms reject it regardless of Git version. The Docker image (`debian:bookworm-slim`) bundles Git 2.39+.
- Docker (optional, for full-stack local testing)

**Environment variables:**

```sh
cp .env.example .env
# edit .env
```

The minimum required variable is `DATABASE_URL`. Everything else has sensible defaults — see [`.env.example`](.env.example).

## Running tests

```sh
# All workspace tests
cargo test --workspace

# Specific crate
cargo test -p twigpine-core
cargo test -p twigpine-node
```

## Areas actively looking for help

- **TypeScript SDK** (`@gitlawb/sdk`) — client library for the HTTP API
- **Python SDK** (`gitlawb`) — for ML/agent pipeline integration
- **UCAN authorization** — add trusted issuer anchoring, capability checks, and authorization-aware revocation
- **Filecoin storage tier** — wire up cold storage deals
- **Documentation** — guides, tutorials, API examples
- **Node operators** — run a public node and report issues

## Code of conduct

Be constructive and respectful. This is a technical project — focus on ideas and code, not people.

## License

By contributing, you agree that your contributions will be dual licensed under [MIT](LICENSE-MIT) and [Apache-2.0](LICENSE-APACHE), at the user's option.
