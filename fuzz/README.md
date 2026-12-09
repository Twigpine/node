# Fuzz targets

libFuzzer targets for the parsers that consume attacker-controlled input.
Run from the repository root:

```
cargo +nightly fuzz run <target> -- -max_total_time=30
```

| Target | Parser |
| --- | --- |
| `git_ref_updates` | `receive_pack::parse_ref_updates` (pkt-line ref commands, strict and permissive) |
| `http_path` | `http_sig::authority_from_url`, `ucan::push::parse_repo_resource`, `url_scheme` helpers |
| `http_signature` | `http_sig::HttpSignature::parse` (`Signature-Input` and `Signature` headers) |
| `icaptcha` | `icaptcha_client::Challenge` / `pow::PowChallenge` JSON and the deterministic solver prompts |

Each corpus in `fuzz/corpus/<target>/` is seeded from the corresponding unit
tests. The seeds are committed and everything a run adds there is ignored, so
a new seed needs `git add -f`. The targets call only pure parsing functions, so a run is fast and needs
no database, network or filesystem.
