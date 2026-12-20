#!/usr/bin/env bash
# GoPilot install script.
#
# This script downloads and installs the GoPilot Master binary. It verifies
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
REPO="mhmhthegreat/gopilot"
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
TARBALL="${BINARY_NAME}-${OS}-${ARCH}.tar.gz"
DOWNLOAD_URL="${GITHUB_BASE}/download/${VERSION}/${TARBALL}"
CHECKSUMS_URL="${GITHUB_BASE}/download/${VERSION}/checksums.txt"
SIG_URL="${GITHUB_BASE}/download/${VERSION}/checksums.txt.sig"
CERT_URL="${GITHUB_BASE}/download/${VERSION}/checksums.txt.pem"

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

echo "Downloading ${TARBALL}..."
curl -fsSL -o "${TMPDIR}/${TARBALL}" "${DOWNLOAD_URL}"

echo "Downloading checksums..."
curl -fsSL -o "${TMPDIR}/checksums.txt" "${CHECKSUMS_URL}"

# --- Verify checksum ---
echo "Verifying SHA256 checksum..."
EXPECTED=$(grep "${TARBALL}" "${TMPDIR}/checksums.txt" | awk '{print $1}')
if [[ -z "$EXPECTED" ]]; then
    echo "ERROR: ${TARBALL} not found in checksums.txt"
    exit 1
fi
ACTUAL=$(sha256sum "${TMPDIR}/${TARBALL}" | awk '{print $1}')
if [[ "$EXPECTED" != "$ACTUAL" ]]; then
    echo "ERROR: checksum mismatch!"
    echo "  Expected: ${EXPECTED}"
    echo "  Actual:   ${ACTUAL}"
    exit 1
fi
echo "Checksum OK."

# --- Verify signature (if cosign is available) ---
if command -v cosign &>/dev/null; then
    echo "Downloading signature..."
    curl -fsSL -o "${TMPDIR}/checksums.txt.sig" "${SIG_URL}"
    curl -fsSL -o "${TMPDIR}/checksums.txt.pem" "${CERT_URL}"
    echo "Verifying cosign signature..."
    # COSIGN fix (v0.1.1): --certificate-identity must match the OIDC subject
    # of the GitHub Actions signing job, which is the WORKFLOW URL — not a login.
    # "mhmhthegreat@github" never matched, so verification could only ever fail.
    # The regexp anchors the workflow path so a tag on a fork whose workflow
    # URL merely CONTAINS the repo name cannot pass.
    if cosign verify-blob \
        --certificate "${TMPDIR}/checksums.txt.pem" \
        --signature "${TMPDIR}/checksums.txt.sig" \
        --certificate-identity-regexp "^https://github\.com/mhmhthegreat/gopilot/\.github/workflows/" \
        --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
        "${TMPDIR}/checksums.txt"; then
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
echo "Extracting..."
tar xzf "${TMPDIR}/${TARBALL}" -C "${TMPDIR}"
if [[ ! -f "${TMPDIR}/${BINARY_NAME}" ]]; then
    echo "ERROR: ${BINARY_NAME} not found in tarball"
    exit 1
fi

# --- Install ---
if $DRY_RUN; then
    echo "Dry run: binary verified and ready at ${TMPDIR}/${BINARY_NAME}"
    echo "Re-run without --dry-run to install."
    exit 0
fi

if [[ -w "$INSTALL_DIR" ]]; then
    SUDO=""
else
    SUDO="sudo"
fi

echo "Installing to ${INSTALL_DIR}/${BINARY_NAME}..."
$SUDO install -m 0755 "${TMPDIR}/${BINARY_NAME}" "${INSTALL_DIR}/${BINARY_NAME}"

echo ""
echo "GoPilot Master installed to ${INSTALL_DIR}/${BINARY_NAME}"
echo ""
echo "Next steps:"
echo "  1. Create a data directory: mkdir -p ~/.gopilot"
echo "  2. Start the Master: ${BINARY_NAME}"
echo "  3. It will prompt for a vault passphrase and print a setup token."
echo "  4. Register the first admin using the setup token."
echo ""
echo "See docs/INSTALL.md for full instructions."
