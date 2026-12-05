#!/usr/bin/env bash
# Fixture test for scripts/check-migration-pins.sh. Covers the pass cases and
# each mutation that must fail closed.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
checker="$repo_root/scripts/check-migration-pins.sh"
test_tmp="$(mktemp -d)"
trap 'rm -r -- "$test_tmp"' EXIT
failures=0

digest_a="$(printf 'a%.0s' {1..64})"
digest_b="$(printf 'b%.0s' {1..64})"
digest_c="$(printf 'c%.0s' {1..64})"
digest_d="$(printf 'd%.0s' {1..64})"
digest_e="$(printf 'e%.0s' {1..64})"

base="$test_tmp/base.rs"
head="$test_tmp/head.rs"

write_table() {
  local file="$1" row version digest
  shift
  {
    echo 'mod tests {'
    echo '    const MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &['
    for row in "$@"; do
      version="${row%%:*}"
      digest="${row#*:}"
      printf '        (\n            %s,\n            "%s",\n        ),\n' "$version" "$digest"
    done
    echo '    ];'
    echo '}'
  } > "$file"
}

write_one_line_table() {
  local file="$1" row version digest
  shift
  printf 'mod tests { const MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &[' > "$file"
  for row in "$@"; do
    version="${row%%:*}"
    digest="${row#*:}"
    printf '(%s, "%s"),' "$version" "$digest" >> "$file"
  done
  printf ']; }\n' >> "$file"
}

write_base() {
  write_table "$base" "1:$digest_a" "2:$digest_b" "4:$digest_c"
}

expect() {
  local want="$1" name="$2" got=pass
  "$checker" "$base" "$head" >/dev/null 2>&1 || got=fail
  if [ "$got" != "$want" ]; then
    printf 'FAIL %s: want %s, got %s\n' "$name" "$want" "$got" >&2
    failures=$((failures + 1))
  fi
}

write_base
write_table "$head" "1:$digest_a" "2:$digest_b" "4:$digest_c"
expect pass 'unchanged table'

write_base
cat > "$head" <<EOF
mod tests {
    // const MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &[
    //     (1, "$digest_a"),
    // ];
    const MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &[
        (1, "$digest_a"),
        (2, "$digest_b"),
        (4, "$digest_c"),
    ];
}
EOF
expect pass 'line-commented table copy ignored'

write_base
cat > "$head" <<EOF
mod tests {
    const SQL: &str = r#"SELECT '/* not a comment */'; // not a comment"#;
    const TEXT: &str = "// and /* are not comments here */";
    const MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &[
        (1, "$digest_a"),
        (2, "$digest_b"),
        (4, "$digest_c"),
    ];
}
EOF
expect pass 'comment markers inside strings ignored'

write_base
cat > "$head" <<EOF
mod tests {
    const SHADOW: &[u8] = br##"
    "
    const MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &[
        (1, "$digest_a"),
        (2, "$digest_b"),
        (4, "$digest_c"),
    ];
    "##;
    const MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &[
        (1, "$digest_a"),
        (2, "$digest_b"),
        (4, "$digest_c"),
    ];
}
EOF
expect pass 'byte raw string contents ignored'

write_base
cat > "$head" <<EOF
mod tests {
    const SHADOW: &[u8] = cr##"
    "
    const MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &[
        (1, "$digest_a"),
        (2, "$digest_b"),
        (4, "$digest_c"),
    ];
    "##;
    const MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &[
        (1, "$digest_a"),
        (2, "$digest_b"),
        (4, "$digest_c"),
    ];
}
EOF
expect pass 'c raw string contents ignored'

write_base
write_one_line_table "$head" "1:$digest_a" "2:$digest_b" "4:$digest_c" "5:$digest_d"
expect pass 'one valid append in one-line layout'

printf 'mod tests {\n}\n' > "$base"
write_table "$head" "1:$digest_a" "2:$digest_b" "4:$digest_c"
expect pass 'initial pin table introduction'

write_base
write_table "$head" "1:$digest_a" "2:$digest_d" "4:$digest_c"
expect fail 'changed digest'

write_base
cat > "$head" <<EOF
mod tests {
    const SHADOW: &str = r#"
    const MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &[
        (1, "$digest_a"),
        (2, "$digest_b"),
        (4, "$digest_c"),
    ];
    "#;
    #[rustfmt::skip] const
    MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &[
        (1, "$digest_a"),
        (2, "$digest_d"),
        (4, "$digest_c"),
    ];
}
EOF
expect fail 'raw-string shadow with split declaration'

write_base
write_table "$head" "1:$digest_a" "2:$digest_b"
expect fail 'removed row'

write_base
write_table "$head" "1:$digest_a" "4:$digest_c" "2:$digest_b"
expect fail 'reordered rows'

write_base
write_table "$head" "1:$digest_a" "2:$digest_b" "2:$digest_d" "4:$digest_c"
expect fail 'duplicate version'

write_base
cat > "$head" <<EOF
mod tests {
    /*
    const MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &[
        (1, "$digest_a"),
        (2, "$digest_b"),
        (4, "$digest_c"),
    ];
    */
    const MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &[
        (1, "$digest_a"),
        (2, "$digest_d"),
        (4, "$digest_c"),
    ];
}
EOF
expect fail 'block-comment shadow table'

write_base
cat > "$head" <<EOF
mod tests {
    const MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &[
        (1, "$digest_a"),
        (2, "$digest_b"),
        (4, "$digest_c"),
    ];
    const MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &[
        (1, "$digest_a"),
        (2, "$digest_b"),
        (4, "$digest_c"),
    ];
}
EOF
expect fail 'duplicate active declaration'

write_base
write_table "$head" "1:$digest_a" "2:$digest_b" "4:$digest_c" "3:$digest_d"
expect fail 'non-appended lower version'

write_base
printf 'mod tests {\n}\n' > "$head"
expect fail 'missing table'

write_base
cat > "$head" <<'EOF'
mod tests {
    const MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &[
        (1, "not-a-sha256"),
    ];
}
EOF
expect fail 'malformed row'

write_base
cat > "$head" <<EOF
mod tests {
    const MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &[
        (1, "$digest_a"),
EOF
expect fail 'unterminated table'

write_base
cat > "$head" <<EOF
mod tests {
    const MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &[
    ];
}
EOF
expect fail 'empty table'

cat > "$base" <<EOF
mod tests {
    const MERGED_MIGRATION_DIGESTS: &[(i64, &str)] = &[
        (1, "$digest_a"),
        (1, "$digest_b"),
    ];
}
EOF
write_table "$head" "1:$digest_a" "1:$digest_b"
expect fail 'duplicate version in base'

if [ "$failures" -ne 0 ]; then
  echo "$failures migration pin check(s) failed" >&2
  exit 1
fi
echo "migration pin checks: all checks passed"
