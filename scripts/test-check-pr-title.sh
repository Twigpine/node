#!/usr/bin/env bash
# Cases for scripts/check-pr-title.sh. Titles that landed on main and that
# release-please could not parse are kept as must-fail rows.
set -euo pipefail

checker="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/check-pr-title.sh"
fail=0

expect() {
  local want="$1" title="$2" got=pass
  PR_TITLE="$title" "$checker" >/dev/null 2>&1 || got=fail
  if [ "$got" != "$want" ]; then
    printf 'want %s, got %s: %q\n' "$want" "$got" "$title" >&2
    fail=1
  fi
}

expect pass 'fix(git): validate literal branch refs and node URLs'
expect pass 'feat: add repo topics'
expect pass 'perf!: drop the v1 cursor'
expect pass 'chore(deps): bump ws'
expect pass 'fix(api,sync): delimit positional arguments'
expect pass 'docs: shrink AGENTS.md'
expect pass 'revert: "feat: add repo topics"'

expect fail 'SWF(perf): Bucket ref-update visibility by repo name'
expect fail 'Add a completeness fence over the GraphQL mutation surface'
expect fail 'gl: add --icaptcha-proof flag to register command'
expect fail 'fix:no space'
expect fail 'fix: '
expect fail 'Fix: capitalised type'
expect fail 'feature: not a type'
expect fail ''
expect fail $'fix: ok\nsecond line'
expect fail $'fix: ok\r'
expect fail $'fix: ok\rmore'

exit "$fail"
