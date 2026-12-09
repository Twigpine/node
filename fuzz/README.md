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

Each corpus in `fuzz/corpus/<target>/` is seeded from the inputs in the
corresponding unit tests. For `icaptcha` there are two kinds of seed: the JSON
files are challenge responses (`arithmetic`, `algebra` and `sequence` carry the
solver test prompts, `pow` adds a PoW block), and the `*_prompt` files are
those prompts on their own, so libFuzzer reaches the solvers without having to
build valid JSON. The seeds are committed and
everything a run adds there is ignored, so a new seed needs `git add -f`.

`git_ref_updates`, `http_path` and `http_signature` call only parsing
functions. `icaptcha` also runs the deterministic solvers on every UTF-8
input, so it does more work per input than the others. None of the targets
need a database, network or filesystem.
