#!/usr/bin/env bash
# GoPilot install script.
#
# This script downloads and installs the GoPilot Master and Agent. It verifies
# the SHA256 checksum and the cosign signature BEFORE installing. It will
# refuse to install if verification fails.
#
# Usage:
#   ./install.sh                  # install latest stable
#   ./install.sh --version v0.1.0 # install a specific version
#   ./install.sh --dry-run        # download + verify, don't install
#
# Security: this script does NOT recommend `curl | bash`. Download it, read
# it, then run it. See docs/INSTALL.md.

set -euo pipefail

# --- Config ---
REPO="mrmhthegreat/gopilot"
GITHUB_BASE="https://github.com/${REPO}/releases"
INSTALL_DIR="/usr/local/bin"
BINARY_NAME="gopilot-master"
VERSION=""
DRY_RUN=false

# --- Parse args ---
while [[ $# -gt 0 ]]; do
    case "$1" in
        --version) VERSION="$2"; shift 2 ;;
        --dry-run) DRY_RUN=true; shift ;;
        --help|-h)
            echo "Usage: $0 [--version vX.Y.Z] [--dry-run]"
            exit 0
            ;;
        *) echo "Unknown option: $1"; exit 1 ;;
    esac
done

# --- Detect platform ---
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) echo "Unsupported architecture: $ARCH"; exit 1 ;;
esac
case "$OS" in
    linux) OS="linux" ;;
    darwin) OS="darwin" ;;
    *) echo "Unsupported OS: $OS"; exit 1 ;;
esac

# --- Determine version ---
if [[ -z "$VERSION" ]]; then
    echo "Detecting latest version..."
    VERSION=$(curl -fsSL -o /dev/null -w '%{url_effective}' "${GITHUB_BASE}/latest" | sed 's|.*/||')
    echo "Latest version: ${VERSION}"
fi

# --- Download ---
# The Agent is installed beside the Master, which uploads it to the servers
# you add.
ARCHIVES=("gopilot-master" "gopilot-agent")
RELEASE_URL="${GITHUB_BASE}/download/${VERSION}"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

sha256() {
    if command -v sha256sum &>/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{print $1}'
}

echo "Downloading checksums..."
curl -fsSL -o "${WORK}/checksums.txt" "${RELEASE_URL}/checksums.txt"

# --- Verify checksums ---
# The Agent always runs on Linux, also when the Master runs on macOS.
archive_name() {
    if [[ "$1" == "gopilot-agent" ]]; then echo "$1-linux-${ARCH}.tar.gz"; else echo "$1-${OS}-${ARCH}.tar.gz"; fi
}

for name in "${ARCHIVES[@]}"; do
    tarball="$(archive_name "$name")"
    echo "Downloading ${tarball}..."
    curl -fsSL -o "${WORK}/${tarball}" "${RELEASE_URL}/${tarball}"
    expected=$(awk -v f="${tarball}" '$2 == f || $2 == "*" f {print $1}' "${WORK}/checksums.txt")
    if [[ -z "$expected" ]]; then
        echo "ERROR: ${tarball} not found in checksums.txt"
        exit 1
    fi
    if [[ "$expected" != "$(sha256 "${WORK}/${tarball}")" ]]; then
        echo "ERROR: checksum mismatch for ${tarball}"
        exit 1
    fi
done
echo "Checksums OK."

# --- Verify signature (if cosign is available) ---
if command -v cosign &>/dev/null; then
    echo "Downloading signature..."
    curl -fsSL -o "${WORK}/checksums.txt.sig" "${RELEASE_URL}/checksums.txt.sig"
    curl -fsSL -o "${WORK}/checksums.txt.pem" "${RELEASE_URL}/checksums.txt.pem"
    echo "Verifying cosign signature..."
    # Only a workflow of this repository can produce a matching identity.
    if cosign verify-blob \
        --certificate "${WORK}/checksums.txt.pem" \
        --signature "${WORK}/checksums.txt.sig" \
        --certificate-identity-regexp "^https://github\.com/mrmhthegreat/gopilot/\.github/workflows/" \
        --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
        "${WORK}/checksums.txt"; then
        echo "Signature OK."
    else
        echo "ERROR: signature verification failed!"
        exit 1
    fi
else
    echo "WARNING: cosign not found; skipping signature verification."
    echo "  Install cosign (https://github.com/sigstore/cosign) to verify the signature."
    echo "  Refusing to install without signature verification."
    exit 1
fi

# --- Extract ---
for name in "${ARCHIVES[@]}"; do
    tar xzf "${WORK}/$(archive_name "$name")" -C "${WORK}"
    if [[ ! -f "${WORK}/${name}" ]]; then
        echo "ERROR: ${name} not found in its archive"
        exit 1
    fi
done

# --- Install ---
if $DRY_RUN; then
    echo "Dry run: the release is verified. Run again without --dry-run to install it."
    exit 0
fi

SUDO=""
[[ -w "$INSTALL_DIR" ]] || SUDO="sudo"
for name in "${ARCHIVES[@]}"; do
    $SUDO install -m 0755 "${WORK}/${name}" "${INSTALL_DIR}/${name}"
    echo "Installed ${INSTALL_DIR}/${name}"
done

echo ""
echo "Next steps:"
echo "  1. Set the address your servers use to reach this machine:"
echo "       export GOPILOT_MASTER_PUBLIC_URL=https://<this-host>:8444"
echo "  2. Start the Master: ${BINARY_NAME}"
echo "  3. Choose a vault passphrase. The Master writes a setup token to ~/.gopilot/setup-token."
echo "  4. Open https://<this-host>:8443 and create the first admin with that token."
echo ""
echo "See docs/INSTALL.md for full instructions."
