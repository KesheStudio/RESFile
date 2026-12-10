#!/usr/bin/env bash
set -euo pipefail
RES_BIN="${1:-./res}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/input/sub"
printf 'hello RES v3\n' > "$TMP/input/a.txt"
: > "$TMP/input/empty.bin"
python3 - "$TMP/input/sub/random.bin" <<'PY'
import os, sys
with open(sys.argv[1], 'wb') as f:
    f.write(os.urandom(280000))
PY

# Plain v3, multiple independent frames, extraction, recursive output and unpack.
"$RES_BIN" pack "$TMP/input" "$TMP/plain.res" --volume-size 0 --frame-size 65536 --jobs 4 --disk-usage 0 >/dev/null
"$RES_BIN" list "$TMP/plain.res" | grep -q 'RES version: 3'
"$RES_BIN" extract "$TMP/plain.res" /a.txt "$TMP/extract/deep/a.txt" >/dev/null
cmp "$TMP/input/a.txt" "$TMP/extract/deep/a.txt"
"$RES_BIN" unpack "$TMP/plain.res" "$TMP/plain-out" --jobs 4 >/dev/null
diff -r "$TMP/input" "$TMP/plain-out"
printf '%s|/bad//path\n' "$TMP/input/a.txt" > "$TMP/bad-path.txt"
if "$RES_BIN" pack "$TMP/bad-path.txt" "$TMP/bad-path.res" --volume-size 0 --disk-usage 0 >/dev/null 2>&1; then
  echo 'invalid archive path unexpectedly accepted' >&2; exit 1
fi
# Extraction must not follow a pre-existing symlink outside the chosen destination.
mkdir -p "$TMP/symlink-out" "$TMP/outside"
if ln -s "$TMP/outside" "$TMP/symlink-out/sub" 2>/dev/null; then
  if "$RES_BIN" unpack "$TMP/plain.res" "$TMP/symlink-out" >/dev/null 2>&1; then
    echo 'symlink traversal unexpectedly accepted' >&2; exit 1
  fi
  [ ! -e "$TMP/outside/random.bin" ]
fi

# Password-protected v3: encrypted path/size table, Argon2id, and env password.
export RES_TEST_PASSWORD='a high entropy test password 2026!'
"$RES_BIN" pack "$TMP/input" "$TMP/encrypted.res" --volume-size 0 --frame-size 65536 \
  --password-env RES_TEST_PASSWORD --argon2-memory 8192 --argon2-time 1 --argon2-parallelism 1 --disk-usage 0 >/dev/null
"$RES_BIN" list "$TMP/encrypted.res" > "$TMP/encrypted-hidden.list"
grep -q 'File list is encrypted' "$TMP/encrypted-hidden.list"
if grep -q '/a.txt' "$TMP/encrypted-hidden.list"; then
  echo 'encrypted archive leaked a file path' >&2; exit 1
fi
"$RES_BIN" list "$TMP/encrypted.res" --password-env RES_TEST_PASSWORD | grep -q '/a.txt'
if "$RES_BIN" list "$TMP/encrypted.res" --password wrong >/dev/null 2>&1; then
  echo 'wrong password unexpectedly accepted' >&2; exit 1
fi
"$RES_BIN" unpack "$TMP/encrypted.res" "$TMP/encrypted-out" --password-env RES_TEST_PASSWORD --jobs 4 >/dev/null
diff -r "$TMP/input" "$TMP/encrypted-out"
# The default KDF profile is Argon2id t=3, m=64 MiB, p=1.
if [ "${RES_SKIP_DEFAULT_KDF:-0}" != "1" ]; then
  "$RES_BIN" pack "$TMP/input" "$TMP/default-kdf.res" --volume-size 0 --password 'default Argon2id test passphrase 2026!' --disk-usage 0 >/dev/null
  "$RES_BIN" extract "$TMP/default-kdf.res" /a.txt "$TMP/default-kdf-a.txt" --password 'default Argon2id test passphrase 2026!' >/dev/null
  cmp "$TMP/input/a.txt" "$TMP/default-kdf-a.txt"
fi
# Malformed KDF parameters are rejected before any expensive KDF allocation.
cp "$TMP/encrypted.res" "$TMP/oversized-kdf.res"
python3 - "$TMP/oversized-kdf.res" <<'PY2'
import struct, sys
p=sys.argv[1]
b=bytearray(open(p,'rb').read())
# Default test copyright is four NUL bytes; KdfParam2 is absolute offset 85.
struct.pack_into('<I', b, 85, 262145)
open(p,'wb').write(b)
PY2
if "$RES_BIN" list "$TMP/oversized-kdf.res" >/dev/null 2>&1; then
  echo 'oversized KDF parameters unexpectedly accepted' >&2; exit 1
fi
# GCM must still reject a changed frame even if an attacker recalculates the public SHA-256 checksum.
cp "$TMP/encrypted.res" "$TMP/tampered-frame.res"
python3 - "$TMP/tampered-frame.res" <<'PY2'
import hashlib, struct, sys
p=sys.argv[1]
b=bytearray(open(p,'rb').read())
meta_len=struct.unpack_from('<I',b,4)[0]
frame_start=8+meta_len+256
b[frame_start]^=1
b[12:44]=b'\0'*32
b[12:44]=hashlib.sha256(b[12:]).digest()
open(p,'wb').write(b)
PY2
if "$RES_BIN" extract "$TMP/tampered-frame.res" /a.txt "$TMP/tampered-frame.txt" --password-env RES_TEST_PASSWORD >/dev/null 2>&1; then
  echo 'tampered GCM frame unexpectedly accepted' >&2; exit 1
fi
# MappingTable GCM authentication is independent of the ordinary archive hash.
cp "$TMP/encrypted.res" "$TMP/tampered-mapping.res"
python3 - "$TMP/tampered-mapping.res" <<'PY2'
import hashlib, struct, sys
p=sys.argv[1]
b=bytearray(open(p,'rb').read())
# Copyright is four NUL bytes in this test; MappingOffset is at Meta-relative 93.
mapping_off=struct.unpack_from('<Q',b,8+93)[0]
b[mapping_off]^=1
b[12:44]=b'\0'*32
b[12:44]=hashlib.sha256(b[12:]).digest()
open(p,'wb').write(b)
PY2
if "$RES_BIN" list "$TMP/tampered-mapping.res" --password-env RES_TEST_PASSWORD >/dev/null 2>&1; then
  echo 'tampered MappingTable unexpectedly accepted' >&2; exit 1
fi

# Ed25519 signing, encrypted private PEM, trusted-key verification, and tamper rejection.
export RES_SIGN_PASSPHRASE='signing key passphrase'
"$RES_BIN" keygen "$TMP/private.pem" "$TMP/public.pem" --passphrase-env RES_SIGN_PASSPHRASE >/dev/null
"$RES_BIN" pack "$TMP/input" "$TMP/signed.res" --volume-size 0 --password-env RES_TEST_PASSWORD \
  --argon2-memory 8192 --argon2-time 1 --sign-key "$TMP/private.pem" \
  --sign-key-passphrase-env RES_SIGN_PASSPHRASE --disk-usage 0 >/dev/null
"$RES_BIN" verify "$TMP/signed.res" --public-key "$TMP/public.pem" >/dev/null
"$RES_BIN" unpack "$TMP/signed.res" "$TMP/signed-out" --password-env RES_TEST_PASSWORD \
  --public-key "$TMP/public.pem" --require-signature >/dev/null
diff -r "$TMP/input" "$TMP/signed-out"
cp "$TMP/signed.res" "$TMP/tampered-signature.res"
python3 - "$TMP/tampered-signature.res" <<'PY'
import sys
p=sys.argv[1]
b=bytearray(open(p,'rb').read()); b[-1]^=1; open(p,'wb').write(b)
PY
if "$RES_BIN" verify "$TMP/tampered-signature.res" --public-key "$TMP/public.pem" >/dev/null 2>&1; then
  echo 'tampered signature unexpectedly accepted' >&2; exit 1
fi
cp "$TMP/signed.res" "$TMP/tampered-data.res"
python3 - "$TMP/tampered-data.res" <<'PY2'
import sys
p=sys.argv[1]
b=bytearray(open(p,'rb').read()); b[len(b)//2]^=1; open(p,'wb').write(b)
PY2
if "$RES_BIN" verify "$TMP/tampered-data.res" --public-key "$TMP/public.pem" >/dev/null 2>&1; then
  echo 'tampered archive data unexpectedly accepted' >&2; exit 1
fi
"$RES_BIN" keygen "$TMP/wrong-private.pem" "$TMP/wrong-public.pem" >/dev/null
if "$RES_BIN" verify "$TMP/signed.res" --public-key "$TMP/wrong-public.pem" >/dev/null 2>&1; then
  echo 'wrong trusted public key unexpectedly accepted' >&2; exit 1
fi

# Multi-volume read/verify/extract. Random payload ensures the archive spans volumes.
"$RES_BIN" pack "$TMP/input" "$TMP/vol.res" --volume-size 50000 --password-env RES_TEST_PASSWORD \
  --argon2-memory 8192 --argon2-time 1 --sign-key "$TMP/private.pem" \
  --sign-key-passphrase-env RES_SIGN_PASSPHRASE --disk-usage 0 >/dev/null
[ -f "$TMP/vol.res.001" ] && [ -f "$TMP/vol.res.002" ]
"$RES_BIN" verify "$TMP/vol.res.001" --public-key "$TMP/public.pem" >/dev/null
"$RES_BIN" extract "$TMP/vol.res.001" /sub/random.bin "$TMP/volume-random.bin" \
  --password-env RES_TEST_PASSWORD --public-key "$TMP/public.pem" --require-signature >/dev/null
cmp "$TMP/input/sub/random.bin" "$TMP/volume-random.bin"

# PBKDF2 is not a supported RES v3 KDF or CLI option.
if "$RES_BIN" pack "$TMP/input" "$TMP/pbkdf2.res" --volume-size 0 --password test --kdf pbkdf2 --disk-usage 0 >/dev/null 2>&1; then
  echo 'PBKDF2 option unexpectedly accepted' >&2; exit 1
fi

# RES v2 and unknown versions must be rejected by the v3-only reader.
python3 - "$TMP/plain.res" "$TMP/v2-relabel.res" <<'PY2'
import sys
src,dst=sys.argv[1:]
b=bytearray(open(src,'rb').read())
# The version is the first U16 in Meta, at absolute offset 8.
b[8:10]=b'\x02\x00'
open(dst,'wb').write(b)
PY2
if "$RES_BIN" list "$TMP/v2-relabel.res" >/dev/null 2>&1; then
  echo 'RES v2 archive unexpectedly accepted' >&2; exit 1
fi
cp "$TMP/plain.res" "$TMP/unknown-version.res"
python3 - "$TMP/unknown-version.res" <<'PY2'
import sys
p=sys.argv[1]; b=bytearray(open(p,'rb').read()); b[8:10]=b'\x63\x00'; open(p,'wb').write(b)
PY2
if "$RES_BIN" list "$TMP/unknown-version.res" >/dev/null 2>&1; then
  echo 'unknown archive version unexpectedly accepted' >&2; exit 1
fi

# Recalculated ordinary hash is not treated as a signature: require-signature rejects unsigned.
if "$RES_BIN" unpack "$TMP/plain.res" "$TMP/unsigned-reject" --public-key "$TMP/public.pem" --require-signature >/dev/null 2>&1; then
  echo 'unsigned archive unexpectedly accepted with require-signature' >&2; exit 1
fi

echo 'RES v3 standalone smoke tests passed.'
