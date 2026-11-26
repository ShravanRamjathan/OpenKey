#!/usr/bin/env bash
set -euo pipefail

# Builds the Linux release binary and bundles it into dist/openkey-<version>-linux-x86_64.tar.gz

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
# Read version from Cargo.toml (single source of truth)
VERSION="$(grep -m1 '^version[[:space:]]*=' "${REPO_ROOT}/Cargo.toml" | sed -E 's/.*"([^"]+)".*/\1/')"
if [[ -z "${VERSION}" ]]; then
    echo "Error: could not read version from Cargo.toml" >&2
    exit 1
fi
ARCH="$(uname -m)"
PKG_NAME="openkey-${VERSION}-linux-${ARCH}"
STAGE_DIR="${REPO_ROOT}/dist/${PKG_NAME}"

cd "${REPO_ROOT}"

echo "1/3 Building Linux release binary..."
cargo build --release

echo "2/3 Packaging ${PKG_NAME}.tar.gz..."
rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}"

cp "${REPO_ROOT}/target/release/openkey" "${STAGE_DIR}/openkey"
cp "${REPO_ROOT}/assets/icon.png" "${STAGE_DIR}/icon.png"
cp "${SCRIPT_DIR}/openkey.desktop" "${STAGE_DIR}/openkey.desktop"
cp "${SCRIPT_DIR}/install.sh" "${STAGE_DIR}/install.sh"
cp "${SCRIPT_DIR}/uninstall.sh" "${STAGE_DIR}/uninstall.sh"
chmod +x "${STAGE_DIR}/openkey" "${STAGE_DIR}/install.sh" "${STAGE_DIR}/uninstall.sh"

tar -C "${REPO_ROOT}/dist" -czf "${REPO_ROOT}/dist/${PKG_NAME}.tar.gz" "${PKG_NAME}"
rm -rf "${STAGE_DIR}"

echo "3/3 Generating SHA-256 checksum..."
(cd "${REPO_ROOT}/dist" && sha256sum "${PKG_NAME}.tar.gz" > "${PKG_NAME}.tar.gz.sha256")

echo ""
echo "Done! Ready to upload to your website or GitHub Releases:"
echo "  Archive : ${REPO_ROOT}/dist/${PKG_NAME}.tar.gz"
echo "  SHA-256 : ${REPO_ROOT}/dist/${PKG_NAME}.tar.gz.sha256"
