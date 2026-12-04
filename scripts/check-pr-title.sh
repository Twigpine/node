#!/usr/bin/env bash
# PRs are squash-merged, so the PR title becomes the commit release-please
# parses. A title it cannot parse drops the change from the release notes and
# the version bump. Reads the title from $PR_TITLE (never interpolated into
# shell source, since titles are attacker-controlled).
set -euo pipefail

title="${PR_TITLE-}"
types='feat|fix|docs|refactor|test|chore|perf|ci|build|style|revert'
pattern="^(${types})(\([a-z0-9._/,-]+\))?!?: [^[:space:]].*$"

if [[ "$title" == *$'\n'* ]] || [[ "$title" == *$'\r'* ]] || ! [[ "$title" =~ $pattern ]]; then
  printf 'PR title is not a Conventional Commit: %q\n' "$title" >&2
  printf 'Expected "<type>(<scope>): <summary>" with type one of: %s\n' "${types//|/, }" >&2
  exit 1
fi
