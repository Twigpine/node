# Contributor guide for coding agents

This file carries rules that require judgment rather than mechanical checks. Build, test, and PR basics are in `CONTRIBUTING.md`. The `authz_guard` tests, the deny harness, the migration digest and append-only pin checks, the MSRV CI job, the PR-title check, cargo fmt, and clippy enforce their own rules and say how to fix what they catch.

## Authorization

- Content reads (blobs, trees, raw files) call `authorize_repo_read` with the exact path served, so a withheld subtree stays denied on a public repo. Repo-level reads pass `"/"`. The source scans cannot see this argument.
- A route that reaches repo data through a global id, or through an extractor the scans do not recognize, still needs the gate.
- A caller who may not read a repo or subtree gets the same 404 as a missing repo, never a 403.
- Some writes are deliberately not owner-only: stars bind to the signer, replica registration to the replica's DID, bounties have multi-party rules, and closing a PR or issue is owner-or-author. Do not add owner gates to these.
- A new gated route gets tests for an unauthorized signed caller and an anonymous caller, each asserting the exact status and that the body leaks nothing.

## Signatures and certificates

- Take the verifying key from outside the artifact: the node's own DID, a pinned value, a peers lookup. A key read from the artifact itself proves only self-consistency, since anyone can mint a DID. A mismatch fails the result.
- Test a positive case with an independently anchored artifact and a rejection for a well-formed forgery. Invalid-only suites pass an implementation that rejects everything.
- Signed fields are a versioned format: version the payload, keep verifying the old form, and test an artifact signed before your change.

## Other

- When a fix removes a serving path, add a test asserting the path now denies.
- Clients (`twigpine`, `git-remote-twigpine`) surface a node's denial to the user, never as an empty list or silent success.
