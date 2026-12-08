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
  local file="$1"
  if [ ! -r "$file" ]; then
    echo "cannot read $file" >&2
    return 1
  fi

  # Token-aware extraction: a small Rust lexer strips line and nested block
  # comments, keeps string literals opaque so their contents never count as
  # declarations or rows, and recognizes the const declaration across
  # whitespace and newlines. Rows are parsed from the token stream, so the
  # digest values come from the one active table only.
  python3 - "$file" <<'PYLEX'
import re
import sys

path = sys.argv[1]


def fail(message, code):
    print(f"{path}: {message}", file=sys.stderr)
    sys.exit(code)


src = open(path).read()

tokens = []
i = 0
n = len(src)
hexdigest = re.compile(r"^[0-9a-f]{64}$")
decimal = re.compile(r"^[0-9]+$")
identifier = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
integer = re.compile(r"[0-9][0-9A-Za-z_]*")
raw_literal = re.compile(r"[bc]?r(#{0,255})\"")
string_literal = re.compile(r"(?:b|c)?\"")
char_literal = re.compile(
    r"'(?:\\(?:[nrt0\\'\"]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\})|[^\\'])'"
)
while i < n:
    c = src[i]
    if c.isspace():
        i += 1
        continue
    if src.startswith("//", i):
        nl = src.find("\n", i)
        i = n if nl == -1 else nl + 1
        continue
    if src.startswith("/*", i):
        depth = 1
        i += 2
        while i < n and depth:
            if src.startswith("/*", i):
                depth += 1
                i += 2
            elif src.startswith("*/", i):
                depth -= 1
                i += 2
            else:
                i += 1
        continue
    raw = raw_literal.match(src, i)
    if raw:
        closer = '"' + raw.group(1)
        start = i + len(raw.group(0))
        end = src.find(closer, start)
        if end == -1:
            fail("unterminated raw string literal", 1)
        tokens.append(("rawstring", src[start:end]))
        i = end + len(closer)
        continue
    string = string_literal.match(src, i)
    if string:
        plain = string.group(0) == '"'
        j = i + len(string.group(0))
        buf = []
        escaped = False
        closed = False
        while j < n:
            ch = src[j]
            if ch == "\\":
                escaped = True
                j += 2
                continue
            if ch == '"':
                closed = True
                j += 1
                break
            buf.append(ch)
            j += 1
        if not closed:
            fail("unterminated string literal", 1)
        tokens.append(("string", "".join(buf) if plain and not escaped else None))
        i = j
        continue
    if c == "'":
        m = char_literal.match(src, i)
        if m:
            i += len(m.group(0))
        else:
            i += 1
        continue
    m = identifier.match(src, i)
    if m:
        tokens.append(("ident", m.group(0)))
        i += len(m.group(0))
        continue
    m = integer.match(src, i)
    if m:
        tokens.append(("int", m.group(0)))
        i += len(m.group(0))
        continue
    tokens.append(("punct", c))
    i += 1

decls = [
    k
    for k in range(len(tokens) - 1)
    if tokens[k] == ("ident", "const")
    and tokens[k + 1] == ("ident", "MERGED_MIGRATION_DIGESTS")
]
if not decls:
    fail("missing MERGED_MIGRATION_DIGESTS table", 3)
if len(decls) > 1:
    fail("more than one active MERGED_MIGRATION_DIGESTS declaration", 1)

pos = decls[0] + 2
shape = [
    ("punct", ":"),
    ("punct", "&"),
    ("punct", "["),
    ("punct", "("),
    ("ident", "i64"),
    ("punct", ","),
    ("punct", "&"),
    ("ident", "str"),
    ("punct", ")"),
    ("punct", "]"),
    ("punct", "="),
    ("punct", "&"),
    ("punct", "["),
]
if tokens[pos:pos + len(shape)] != shape:
    fail("malformed MERGED_MIGRATION_DIGESTS declaration", 1)
pos += len(shape)


def malformed_row():
    fail("malformed row in MERGED_MIGRATION_DIGESTS", 1)


rows = []
while True:
    if pos >= len(tokens):
        fail("unterminated MERGED_MIGRATION_DIGESTS table", 1)
    if tokens[pos] == ("punct", "]"):
        if pos + 1 < len(tokens) and tokens[pos + 1] == ("punct", ";"):
            break
        fail("unterminated MERGED_MIGRATION_DIGESTS table", 1)
    if tokens[pos] != ("punct", "("):
        malformed_row()
    pos += 1
    if pos >= len(tokens) or tokens[pos][0] != "int" or not decimal.match(tokens[pos][1]):
        malformed_row()
    version = tokens[pos][1]
    pos += 1
    if pos >= len(tokens) or tokens[pos] != ("punct", ","):
        malformed_row()
    pos += 1
    if (
        pos >= len(tokens)
        or tokens[pos][0] != "string"
        or tokens[pos][1] is None
        or not hexdigest.match(tokens[pos][1])
    ):
        malformed_row()
    digest = tokens[pos][1]
    pos += 1
    if pos < len(tokens) and tokens[pos] == ("punct", ","):
        pos += 1
    if pos >= len(tokens) or tokens[pos] != ("punct", ")"):
        malformed_row()
    pos += 1
    if pos >= len(tokens):
        fail("unterminated MERGED_MIGRATION_DIGESTS table", 1)
    if tokens[pos] == ("punct", ","):
        pos += 1
    elif tokens[pos] != ("punct", "]"):
        malformed_row()
    rows.append((version, digest))

if not rows:
    fail("empty MERGED_MIGRATION_DIGESTS table", 1)
for version, digest in rows:
    print(f'({version},"{digest}")')
PYLEX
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
