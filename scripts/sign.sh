#!/usr/bin/env bash
# sign.sh — Sign a binary with ECDSA-SHA3-256 and emit a .sig sidecar.
# Usage: sign.sh <binary_path>
# Requires: openssl 3.x, sha3sum

set -euo pipefail

BIN="${1:?Usage: sign.sh <binary>}"
KEY="${SIGN_KEY:-signing-key.pem}"
SIG="${BIN}.sig"
HASH_FILE="${BIN}.sha3-256"

if [[ ! -f "$KEY" ]]; then
  echo "ERROR: Signing key not found at $KEY"
  echo "  Set SIGN_KEY env var or place signing-key.pem in current directory."
  exit 1
fi

# Compute SHA3-256 digest
sha3sum -a 256 "$BIN" | awk '{print $1}' > "$HASH_FILE"
echo "SHA3-256: $(cat $HASH_FILE)  $BIN"

# Sign the digest file with ECDSA-P384
openssl dgst -sha384 -sign "$KEY" -out "$SIG" "$HASH_FILE"
echo "Signature written to: $SIG"
