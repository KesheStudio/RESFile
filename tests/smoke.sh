#!/usr/bin/env bash
set -euo pipefail
BIN="${1:-./res}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/input/a" "$WORK/input/b"
printf 'hello\n' > "$WORK/input/a/x.txt"
printf 'world\n' > "$WORK/input/b/y.txt"

"$BIN" pack "$WORK/input" "$WORK/basic.res" --volume-size 0 --jobs 4
"$BIN" list "$WORK/basic.res" > "$WORK/list.txt"
grep -q '/a/x.txt' "$WORK/list.txt"
grep -q '/b/y.txt' "$WORK/list.txt"
"$BIN" unpack "$WORK/basic.res" "$WORK/out" --jobs 4
diff -r "$WORK/input" "$WORK/out"
"$BIN" extract "$WORK/basic.res" /a/x.txt "$WORK/one.txt"
cmp "$WORK/input/a/x.txt" "$WORK/one.txt"

python3 - "$WORK/basic.res" "$WORK/tampered.res" <<'PY'
import sys
p, q = sys.argv[1:]
b = bytearray(open(p, 'rb').read())
b[len(b)//2] ^= 0x80
open(q, 'wb').write(b)
PY
if "$BIN" list "$WORK/tampered.res"; then
  echo 'tampered archive was accepted' >&2
  exit 1
fi

printf '%s|/bad//path\n' "$WORK/input/a/x.txt" > "$WORK/bad.txt"
if "$BIN" pack "$WORK/bad.txt" "$WORK/bad.res" --volume-size 0; then
  echo 'invalid manifest path was accepted' >&2
  exit 1
fi

"$BIN" pack "$WORK/input" "$WORK/encrypted.res" --volume-size 0 --password test123
"$BIN" extract "$WORK/encrypted.res" /a/x.txt "$WORK/encrypted.txt" --password test123
cmp "$WORK/input/a/x.txt" "$WORK/encrypted.txt"
if "$BIN" extract "$WORK/encrypted.res" /a/x.txt "$WORK/wrong.txt" --password wrong; then
  echo 'wrong password was accepted' >&2
  exit 1
fi

python3 - "$WORK/input/b/big.bin" <<'PY'
import os, sys
with open(sys.argv[1], 'wb') as f:
    f.write(os.urandom(7 * 1024 * 1024 + 13))
PY
"$BIN" pack "$WORK/input" "$WORK/vol.res" --volume-size 2097152 --frame-size 1048576 --jobs 4
"$BIN" list "$WORK/vol.res.001" >/dev/null
"$BIN" extract "$WORK/vol.res.001" /b/big.bin "$WORK/big.out"
cmp "$WORK/input/b/big.bin" "$WORK/big.out"
echo 'RES v2 smoke tests passed.'
