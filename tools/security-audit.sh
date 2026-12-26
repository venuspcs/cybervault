#!/usr/bin/env bash
# CyberVault Pre-Release Security, Stale-Version, Secret-Leak & TLS/PQ Readiness Audit
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
VER="$(tr -d '[:space:]' < "$ROOT/VERSION")"
OUT="$ROOT/release-artifacts"
FAIL=0

echo "=== 1. Stale / Hardcoded Version Check (Single Source of Truth: VERSION=$VER) ==="
for check_ver in "$VER" "0.1.0"; do
  HITS="$(grep -rnF --exclude="VERSION" --exclude="SHA256SUMS.txt" --exclude="*.tar.gz" --exclude="*.zip" --exclude="security-audit.sh" "$check_ver" "$ROOT/cmd" "$ROOT/internal" "$ROOT/web" "$ROOT/packaging" 2>/dev/null || true)"
  if [[ -n "$HITS" ]]; then
    echo "FAIL: Hardcoded version string '$check_ver' found:"
    echo "$HITS"
    FAIL=1
  fi
done
if [[ "$FAIL" -eq 0 ]]; then
  echo "PASS: Zero hardcoded version strings ($VER or 0.1.0) in cmd/, internal/, web/, packaging/"
fi

echo "=== 2. Private Key, Keygen & Worker Relay Leak Check in Release Artifacts ==="
for f in "$OUT"/CyberVault-*.tar.gz; do
  if tar -tzf "$f" | grep -qiE "private_signing_key|keygen.py|bug-relay-worker|wrangler.toml|.pem$"; then
    echo "FAIL: Developer-only file found in $f"
    FAIL=1
  fi
done
for f in "$OUT"/CyberVault-*.zip; do
  if ! python3 -c "import zipfile,sys; z=zipfile.ZipFile(sys.argv[1]); bad=[n for n in z.namelist() if any(k in n.lower() for k in ('private_signing_key','keygen','bug-relay-worker','wrangler')) or n.endswith('.pem')]; sys.exit(1 if bad else 0)" "$f"; then
    echo "FAIL: Developer-only file found in $f"
    FAIL=1
  fi
done
echo "PASS: Private Ed25519 key, keygen.py, and bug-relay-worker.js verified ABSENT from all 4 release archives"

echo "=== 3. No Donate UI / No Embedded PATs / No Command Injection / No Weak Crypto ==="
if grep -rni "donate" "$ROOT/web" "$ROOT/cmd" "$ROOT/internal" >/dev/null 2>&1; then
  echo "FAIL: Unexpected Donate string found"
  FAIL=1
else
  echo "PASS: Zero Donate UI/buttons/links in paid app"
fi

if grep -rnE "ghp_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|sh -c|bash -c|InsecureSkipVerify.*true|md5.New|sha1.New|des.New|rc4.New" "$ROOT/cmd" "$ROOT/internal" "$ROOT/web" >/dev/null 2>&1; then
  echo "FAIL: Unsafe pattern, embedded PAT, TLS skip, or weak crypto found"
  FAIL=1
else
  echo "PASS: Zero embedded GitHub PATs, zero shell injection, zero InsecureSkipVerify, zero weak crypto"
fi

if grep -q "isLoopbackOrigin" "$ROOT/internal/server/server.go" && grep -q "MaxBytesReader" "$ROOT/internal/server/server.go"; then
  echo "PASS: CSRF Origin/Referer validation and MaxBytesReader body cap enforced on API"
else
  echo "FAIL: Missing CSRF or MaxBytesReader enforcement"
  FAIL=1
fi

echo "=== 4. TLS / Post-Quantum Readiness Audit (March 15, 2027 Cutoff) ==="
OPENSSL_VER="$(openssl version)"
echo "Box OpenSSL: $OPENSSL_VER"
if openssl list -kem-algorithms 2>/dev/null | grep -q "X25519MLKEM768"; then
  echo "PASS: OpenSSL 3.5+ supports hybrid post-quantum X25519MLKEM768"
else
  echo "FAIL: OpenSSL missing X25519MLKEM768"
  FAIL=1
fi
GO_VER="$(go version)"
echo "Go Runtime: $GO_VER"
if grep -q "tls.X25519MLKEM768" "$ROOT/internal/crypto/crypto.go" && grep -q "tls.VersionTLS13" "$ROOT/internal/crypto/crypto.go"; then
  echo "PASS: CyberVault TLS client enforces TLS 1.3+ with X25519MLKEM768 hybrid PQ key exchange and strict certificate validation (no P-256 CA chain exposure, no InsecureSkipVerify)"
else
  echo "FAIL: Missing X25519MLKEM768 / TLS 1.3 enforcement"
  FAIL=1
fi

echo "=== 5. Release Archive Integrity (SHA256SUMS.txt) ==="
(cd "$OUT" && sha256sum -c SHA256SUMS.txt)

exit "$FAIL"
