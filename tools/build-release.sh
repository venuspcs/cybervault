#!/usr/bin/env bash
# Builds CyberVault release packages for Linux (x86-64, ARM64) and Windows (x64, ARM64)
# Outputs durable release artifacts into /workspace/cybervault/release-artifacts/
# (NOT dist/ or build/) and generates SHA256SUMS.txt.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VER="$(tr -d '[:space:]' < "$ROOT/VERSION")"
OUT="$ROOT/release-artifacts"
RESTORE_BINS="$ROOT/restore-bins"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

STORE_FLAG="${STORE_EDITION:-false}"

echo "=== Building CyberVault v${VER} (STORE_EDITION=${STORE_FLAG}) ==="
mkdir -p "$OUT" "$RESTORE_BINS"
rm -f "$OUT"/CyberVault-*.tar.gz "$OUT"/CyberVault-*.zip "$OUT"/SHA256SUMS.txt

# 1. Build all 4 self-contained CyberVault-Restore portable binaries first
echo "--- Building CyberVault-Restore portable binaries ---"
declare -A RESTORE_MAP=(
  ["linux/amd64"]="CyberVault-Restore-linux-x86_64"
  ["linux/arm64"]="CyberVault-Restore-linux-arm64"
  ["windows/amd64"]="CyberVault-Restore-windows-x64.exe"
  ["windows/arm64"]="CyberVault-Restore-windows-arm64.exe"
)
for pair in "linux/amd64" "linux/arm64" "windows/amd64" "windows/arm64"; do
  goos="${pair%/*}"
  goarch="${pair#*/}"
  name="${RESTORE_MAP[$pair]}"
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath     -ldflags="-s -w -X github.com/venuspcs/cybervault/internal/version.BuildTarget=${goos}-${goarch}"     -o "$RESTORE_BINS/$name" ./cmd/cybervault-restore
done

# 2. Build all 4 main CyberVault packages
declare -A TARGET_LABELS=(
  ["linux/amd64"]="linux-x86_64"
  ["linux/arm64"]="linux-arm64"
  ["windows/amd64"]="windows-x64"
  ["windows/arm64"]="windows-arm64"
)

for pair in "linux/amd64" "linux/arm64" "windows/amd64" "windows/arm64"; do
  goos="${pair%/*}"
  goarch="${pair#*/}"
  label="${TARGET_LABELS[$pair]}"
  pkg_name="CyberVault-${VER}-${label}"
  pkg_dir="$STAGE/${pkg_name}"
  mkdir -p "$pkg_dir/restore-bins"

  bin_name="CyberVault"
  if [[ "$goos" == "windows" ]]; then
    bin_name="CyberVault.exe"
  fi

  echo "--- Compiling ${pkg_name} ---"
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath     -ldflags="-s -w -X github.com/venuspcs/cybervault/internal/version.StoreEdition=${STORE_FLAG} -X github.com/venuspcs/cybervault/internal/version.BuildTarget=${label}"     -o "$pkg_dir/$bin_name" ./cmd/cybervault

  # Bundle all portable restore binaries inside restore-bins/ so backups created on any OS
  # can restore on any Linux or Windows machine!
  cp "$RESTORE_BINS"/CyberVault-Restore-* "$pkg_dir/restore-bins/"
  cp "$ROOT/VERSION" "$pkg_dir/VERSION"
  cp "$ROOT/README.md" "$pkg_dir/README.md"

  if [[ "$goos" == "linux" ]]; then
    cp "$ROOT/packaging/launch-cybervault.sh" "$pkg_dir/launch-cybervault.sh"
    cp "$ROOT/packaging/org.veteranprepper.cybervault.policy" "$pkg_dir/org.veteranprepper.cybervault.policy"
    chmod 755 "$pkg_dir/$bin_name" "$pkg_dir/launch-cybervault.sh" "$pkg_dir/restore-bins"/CyberVault-Restore-linux-*
    tar -C "$STAGE" -czf "$OUT/${pkg_name}.tar.gz" "$pkg_name"
  else
    cp "$ROOT/packaging/CyberVault.exe.manifest" "$pkg_dir/CyberVault.exe.manifest"
    cp "$ROOT/packaging/Launch-CyberVault.bat" "$pkg_dir/Launch-CyberVault.bat"
    (cd "$STAGE" && python3 -c "
import os, zipfile, sys
root = sys.argv[1]
out_zip = sys.argv[2]
with zipfile.ZipFile(out_zip, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for dp, _, files in os.walk(root):
        for fn in sorted(files):
            full = os.path.join(dp, fn)
            zf.write(full, os.path.relpath(full, os.path.dirname(root)))
" "$pkg_dir" "$OUT/${pkg_name}.zip")
  fi
done

# 3. Also keep a local runnable copy for live testing
cp "$RESTORE_BINS"/CyberVault-Restore-linux-x86_64 "$ROOT/CyberVault-Restore"
CGO_ENABLED=0 go build -trimpath   -ldflags="-s -w -X github.com/venuspcs/cybervault/internal/version.StoreEdition=${STORE_FLAG} -X github.com/venuspcs/cybervault/internal/version.BuildTarget=linux-x86_64"   -o "$ROOT/CyberVault" ./cmd/cybervault

# 4. Generate SHA256SUMS.txt
(cd "$OUT" && sha256sum CyberVault-${VER}-*.tar.gz CyberVault-${VER}-*.zip > SHA256SUMS.txt)
echo "=== Release Artifacts Built ==="
ls -lh "$OUT"
cat "$OUT/SHA256SUMS.txt"
