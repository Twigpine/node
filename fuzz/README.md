# Fuzz targets

libFuzzer targets for the parsers that consume attacker-controlled input.
They need a nightly toolchain and the `cargo-fuzz` subcommand:

```
rustup toolchain install nightly
cargo install cargo-fuzz
```

Then run from the repository root:

```
cargo +nightly fuzz run <target> -- -max_total_time=30
```

| Target | Parser |
| --- | --- |
| `git_ref_updates` | `receive_pack::parse_ref_updates` (pkt-line ref commands, strict and permissive) |
| `http_path` | `http_sig::authority_from_url`, `ucan::push::parse_repo_resource`, `url_scheme` helpers |
| `http_signature` | `http_sig::HttpSignature::parse` (`Signature-Input` and `Signature` headers) |
| `icaptcha` | `icaptcha_client::Challenge` / `pow::PowChallenge` JSON, plus `solvers::solve` for the arithmetic, algebra and sequence prompts (`pow::solve` is not called) |

Each corpus in `fuzz/corpus/<target>/` holds a few hand-written seeds
shaped like the inputs in the corresponding unit tests, not exact copies of
them. `http_path` uses representative `http(s)`, `twigpine://` and `gitlawb://`
URLs, and `http_signature` uses a `Signature-Input` and `Signature` pair with a
placeholder `did:key:z6MkExample` key and a zeroed signature, separated by a NUL
byte. For `icaptcha` there are two kinds of seed: the JSON files are challenge
responses (`arithmetic`, `algebra` and `sequence` carry the solver test prompts,
`pow` is a synthetic challenge with a difficulty 0 PoW block), and the `*_prompt`
files are those prompts on their own, so libFuzzer reaches the solvers without
having to build valid JSON. The seeds are committed and everything a run adds
there is ignored, so a new seed needs `git add -f`.

`git_ref_updates` and `http_signature` call only parsing functions.
`http_path` calls its parsers and then asserts that `twigpine://repos/<input>`
and `gitlawb://repos/<input>` are the same resource under
`url_scheme::same_resource` in both directions, so a mismatch is reported as a
crash. `icaptcha` also runs the deterministic solvers on every UTF-8 input, so
it does more work per input than the others. None of the targets need a
database, network or filesystem.
