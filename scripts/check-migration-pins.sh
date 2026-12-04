#!/usr/bin/env bash
# Compare MERGED_MIGRATION_DIGESTS between a base and head copy of db/mod.rs.
# Existing rows must survive unchanged, in order; new rows may only append new,
# higher versions. CI supplies the base file because a unit test cannot see the
# branch's merge history.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <base-db-mod.rs> <head-db-mod.rs>" >&2
  exit 2
fi

base_file="$1"
head_file="$2"

rows_from_file() {
  local file="$1" section compact prefix rest inside residual
  if [ ! -r "$file" ]; then
    echo "cannot read $file" >&2
    return 1
  fi

  section=$(awk '
    !in_table && index($0, "const MERGED_MIGRATION_DIGESTS") { in_table=1 }
    in_table { print }
    in_table && index($0, "];") { exit }
  ' "$file")
  if [ -z "$section" ]; then
    echo "$file: missing MERGED_MIGRATION_DIGESTS table" >&2
    return 3
  fi

  compact=$(printf '%s\n' "$section" | tr -d '[:space:]')
  prefix='MERGED_MIGRATION_DIGESTS:&[(i64,&str)]=&['
  rest="${compact#*"$prefix"}"
  if [ "$rest" = "$compact" ]; then
    echo "$file: malformed MERGED_MIGRATION_DIGESTS declaration" >&2
    return 1
  fi
  if ! printf '%s' "$rest" | grep -qF '];'; then
    echo "$file: unterminated MERGED_MIGRATION_DIGESTS table" >&2
    return 1
  fi
  inside="${rest%%];*}"
  if [ -z "$inside" ]; then
    echo "$file: empty MERGED_MIGRATION_DIGESTS table" >&2
    return 1
  fi

  residual=$(printf '%s' "$inside" | sed -E 's/\([0-9]+,"[0-9a-f]{64}",?\),//g')
  if [ -n "$residual" ]; then
    echo "$file: malformed row in MERGED_MIGRATION_DIGESTS" >&2
    return 1
  fi
  printf '%s' "$inside" | grep -oE '\([0-9]+,"[0-9a-f]{64}",?\)' | sed -E 's/^\(([0-9]+),"([0-9a-f]{64})",?\)$/(\1,"\2")/'
}

version_of() {
  local row="$1"
  row="${row#(}"
  printf '%s\n' "${row%%,*}"
}

tmp_dir=$(mktemp -d)
trap 'rm -r -- "$tmp_dir"' EXIT
base_rows_file="$tmp_dir/base-rows"
head_rows_file="$tmp_dir/head-rows"
base_missing=0
if rows_from_file "$base_file" > "$base_rows_file"; then
  base_rc=0
else
  base_rc=$?
fi
if [ "$base_rc" -eq 3 ]; then
  # This PR introduces the table. Once it merges, a missing base table means
  # the guard itself was removed and the nonzero path below fails closed.
  base_missing=1
  : > "$base_rows_file"
elif [ "$base_rc" -ne 0 ]; then
  exit 1
fi
if ! rows_from_file "$head_file" > "$head_rows_file"; then
  exit 1
fi
mapfile -t base_rows < "$base_rows_file"
mapfile -t head_rows < "$head_rows_file"

if [ "$base_missing" -eq 0 ] && [ "${#base_rows[@]}" -eq 0 ]; then
  echo "$base_file: no digest rows found" >&2
  exit 1
fi
if [ "${#head_rows[@]}" -eq 0 ]; then
  echo "$head_file: no digest rows found" >&2
  exit 1
fi
if [ "${#head_rows[@]}" -lt "${#base_rows[@]}" ]; then
  echo "migration pin table shrank: ${#base_rows[@]} base rows, ${#head_rows[@]} head rows" >&2
  exit 1
fi

declare -A seen_versions=()
for row in "${head_rows[@]}"; do
  version=$(version_of "$row")
  if [ -n "${seen_versions[$version]:-}" ]; then
    echo "migration pin version $version appears more than once" >&2
    exit 1
  fi
  seen_versions[$version]=1
done

for ((i = 0; i < ${#base_rows[@]}; i++)); do
  if [ "${head_rows[$i]}" != "${base_rows[$i]}" ]; then
    echo "existing migration pin row $((i + 1)) changed, moved, or was removed" >&2
    echo "base: ${base_rows[$i]}" >&2
    echo "head: ${head_rows[$i]}" >&2
    exit 1
  fi
done

last=0
for row in "${base_rows[@]}"; do
  version=$(version_of "$row")
  if [ "$version" -gt "$last" ]; then
    last="$version"
  fi
done
for ((i = ${#base_rows[@]}; i < ${#head_rows[@]}; i++)); do
  version=$(version_of "${head_rows[$i]}")
  if [ "$version" -le "$last" ]; then
    echo "new migration pin version $version is not appended after existing version $last" >&2
    exit 1
  fi
  last="$version"
done

printf 'migration pin table is append-only: %s existing rows unchanged, %s appended\n' \
  "${#base_rows[@]}" "$((${#head_rows[@]} - ${#base_rows[@]}))"
