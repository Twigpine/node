#!/usr/bin/env bash
# Fixture test for scripts/check-crate-boundaries.py. Drives the checker with
# synthetic `cargo metadata` JSON so every policy decision (allowed edge,
# forbidden edge, unknown member, dev-only dependency kind) is pinned by exit
# status and diagnostic. No manifests are read and nothing is compiled.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
checker="$repo_root/scripts/check-crate-boundaries.py"
test_tmp="$(mktemp -d)"
trap 'rm -r -- "$test_tmp"' EXIT
failures=0

# A workspace that satisfies the matrix: normal edges for the client/CLI chain
# and dev-only edges where the design says so.
base="$test_tmp/base.json"
cat >"$base" <<'JSON'
{"packages": [
  {"name": "twigpine-core", "dependencies": []},
  {"name": "icaptcha-client", "dependencies": [{"name": "twigpine-core"}]},
  {"name": "twigpine-attest", "dependencies": [{"name": "twigpine-core", "kind": "dev"}]},
  {"name": "git-remote-twigpine", "dependencies": [{"name": "twigpine-core"}]},
  {"name": "twigpine-cli", "dependencies": [{"name": "twigpine-core"}, {"name": "icaptcha-client"}]},
  {"name": "twigpine-node", "dependencies": [{"name": "twigpine-core"}, {"name": "twigpine-cli", "kind": "dev"}]}
]}
JSON

# mutate OUT EXPR : write a copy of base.json after running EXPR over `data`
# (the parsed metadata) and `pkg` (packages indexed by name).
mutate() {
  local out="$1" expr="$2"
  python3 - "$base" "$out" "$expr" <<'PY'
import json
import sys

base, out, expr = sys.argv[1], sys.argv[2], sys.argv[3]
data = json.load(open(base))
pkg = {package["name"]: package for package in data["packages"]}
exec(expr)
json.dump(data, open(out, "w"))
PY
}

# expect NAME EXIT STATUS TEXT METADATA : assert the checker's exit status and
# that its combined output contains TEXT.
expect() {
  local name="$1" want_status="$2" want_text="$3" metadata="$4"
  local status=0 out
  out="$(python3 "$checker" --metadata "$metadata" 2>&1)" || status=$?
  if [ "$status" -ne "$want_status" ]; then
    printf 'FAIL %s: want exit %s, got %s:\n%s\n' \
      "$name" "$want_status" "$status" "$out" >&2
    failures=$((failures + 1))
    return
  fi
  if ! grep -qF -- "$want_text" <<<"$out"; then
    printf 'FAIL %s: output lacks %q:\n%s\n' "$name" "$want_text" "$out" >&2
    failures=$((failures + 1))
  fi
}

expect 'matrix-satisfying workspace' 0 'crate boundary check: OK' "$base"

mutate "$test_tmp/forbidden.json" \
  'pkg["twigpine-core"]["dependencies"].append({"name": "twigpine-node"})'
expect 'forbidden edge' 1 'twigpine-core -> twigpine-node (normal): not allowed' \
  "$test_tmp/forbidden.json"

mutate "$test_tmp/unknown.json" \
  'data["packages"].append({"name": "rogue-crate", "dependencies": []})'
expect 'unknown member' 1 'workspace crate(s) missing from the layering matrix' \
  "$test_tmp/unknown.json"

mutate "$test_tmp/dev.json" 'pkg["twigpine-node"]["dependencies"][1]["kind"] = "dev"'
expect 'dev-only edge as dev' 0 'crate boundary check: OK' "$test_tmp/dev.json"

mutate "$test_tmp/normal.json" \
  'pkg["twigpine-node"]["dependencies"][1]["kind"] = "normal"'
expect 'dev-only edge as normal' 1 \
  'twigpine-node -> twigpine-cli (normal): dev-dependency only' \
  "$test_tmp/normal.json"

mutate "$test_tmp/build.json" \
  'pkg["twigpine-node"]["dependencies"][1]["kind"] = "build"'
expect 'dev-only edge as build' 1 \
  'twigpine-node -> twigpine-cli (build): dev-dependency only' \
  "$test_tmp/build.json"

mutate "$test_tmp/stale.json" 'data["packages"].remove(pkg["git-remote-twigpine"])'
expect 'stale matrix entry is a note, not a failure' 0 \
  'matrix entries for crates no longer in the workspace' "$test_tmp/stale.json"

status=0
out="$(python3 "$checker" --bogus 2>&1)" || status=$?
if [ "$status" -ne 2 ] || ! grep -qF -- 'usage: check-crate-boundaries.py' <<<"$out"; then
  printf 'FAIL rejects unknown arguments: want exit 2 and usage, got %s:\n%s\n' \
    "$status" "$out" >&2
  failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
  printf '%s crate boundary fixture(s) failed\n' "$failures" >&2
  exit 1
fi
printf 'crate boundary checker fixtures: OK\n'
