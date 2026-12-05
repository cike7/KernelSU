#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
KEYSTORE_FILE="$REPO_ROOT/manager/key.jks"
: "${KEY_ALIAS:?}"
: "${KEYSTORE_PASSWORD:?}"
: "${KEY_PASSWORD:?}"
: "${EXPECTED_SIZE:?}"
: "${EXPECTED_HASH:?}"

if [ -n "${KEYSTORE_B64:-}" ]; then
  printf '%s' "$KEYSTORE_B64" | base64 --decode > "$KEYSTORE_FILE"
fi
if [ ! -s "$KEYSTORE_FILE" ]; then
  echo '::error::Set the KEYSTORE Actions secret to the base64-encoded manager/key.jks.'
  exit 1
fi

CERT_FILE=$(mktemp)
trap 'rm -f "$CERT_FILE"' EXIT
keytool -exportcert -keystore "$KEYSTORE_FILE" -alias "$KEY_ALIAS" \
  -storepass:env KEYSTORE_PASSWORD -file "$CERT_FILE"
python3 - "$CERT_FILE" "$EXPECTED_SIZE" "$EXPECTED_HASH" <<'PY'
import hashlib
import sys
from pathlib import Path

certificate = Path(sys.argv[1]).read_bytes()
size = len(certificate)
digest = hashlib.sha256(certificate).hexdigest()
if size != int(sys.argv[2], 0) or digest != sys.argv[3].lower():
    sys.exit(f"Signing certificate mismatch: size={size:#x}, sha256={digest}")
print(f"Verified manager certificate: size={size:#x}, sha256={digest}")
PY

{
  printf '\nKEYSTORE_FILE=key.jks\n'
  printf 'KEY_ALIAS=%s\n' "$KEY_ALIAS"
  printf 'KEYSTORE_PASSWORD=%s\n' "$KEYSTORE_PASSWORD"
  printf 'KEY_PASSWORD=%s\n' "$KEY_PASSWORD"
} >> "$REPO_ROOT/manager/gradle.properties"

{
  printf 'SIGN_KEYSTORE_FILE=%s\n' "$KEYSTORE_FILE"
  printf 'SIGN_KEY_ALIAS=%s\n' "$KEY_ALIAS"
  printf 'SIGN_KEYSTORE_PASSWORD=%s\n' "$KEYSTORE_PASSWORD"
  printf 'SIGN_KEY_PASSWORD=%s\n' "$KEY_PASSWORD"
} >> "${GITHUB_ENV:?}"
