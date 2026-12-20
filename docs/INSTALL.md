# GoPilot Installation Guide

## Prerequisites

- **Master host:** Linux (Ubuntu 22.04+ recommended), 1 GB RAM minimum, 10 GB disk
- **Managed servers:** Linux (Ubuntu 22.04+), SSH access (key-based recommended)
- **Go 1.26+** (only if building from source)

## Option 1: Install from release (recommended)

Download the latest release from https://github.com/mhmhthegreat/gopilot/releases.

### Verify the checksum and signature (mandatory)

**Do NOT pipe to shell without verification.** Always download the checksum file and verify:

```bash
# Download the binary, checksums, and signature.
wget https://github.com/mhmhthegreat/gopilot/releases/latest/download/gopilot-master-linux-amd64.tar.gz
wget https://github.com/mhmhthegreat/gopilot/releases/latest/download/checksums.txt
wget https://github.com/mhmhthegreat/gopilot/releases/latest/download/checksums.txt.pem
wget https://github.com/mhmhthegreat/gopilot/releases/latest/download/checksums.txt.sig

# Verify the checksum.
sha256sum -c checksums.txt --ignore-missing

# Verify the signature (requires cosign).
cosign verify-blob --certificate checksums.txt.pem --signature checksums.txt.sig \
  --certificate-identity-regexp '^https://github\.com/mhmhthegreat/gopilot/\.github/workflows/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt

# Extract.
tar xzf gopilot-master-linux-amd64.tar.gz
sudo mv gopilot-master /usr/local/bin/
```

### Using install.sh

```bash
# Download install.sh (do NOT pipe to bash).
curl -fsSLO https://github.com/mhmhthegreat/gopilot/releases/latest/download/install.sh
chmod +x install.sh
# Review it, then run:
./install.sh
```

`install.sh` verifies the checksum and signature before installing. It will refuse to install if verification fails.

Every release also contains the Agent (`gopilot-agent-*`) and CLI (`gopilot-cli-*`) archives, a software bill of materials (`*.spdx.json`), and signed build-provenance attestations. To check an archive against its attestation:

```bash
gh attestation verify gopilot-master-linux-amd64.tar.gz --repo mhmhthegreat/gopilot
```

## Option 2: Docker

A multi-architecture image (amd64 and arm64) is published to GitHub Container Registry with every release.

```bash
# Create the vault key once and keep it safe. Without it the vault cannot be unsealed.
openssl rand -base64 32 > gopilot-vault.key
chmod 600 gopilot-vault.key

docker run -d --name gopilot-master --restart unless-stopped \
  -p 8443:8443 -p 8444:8444 \
  -v gopilot-data:/var/lib/gopilot \
  -e GOPILOT_VAULT_KEY="$(cat gopilot-vault.key)" \
  ghcr.io/mhmhthegreat/gopilot:latest

# The one-time setup token is printed at first start:
docker logs gopilot-master
```

Or use the `docker-compose.yml` in the repository: put `GOPILOT_VAULT_KEY=...` in a `.env` file next to it and run `docker compose up -d`.

Port `8444` is the Agent listener. Expose it directly: it must not sit behind a proxy that terminates TLS, because Agents authenticate with client certificates.

## Option 3: Build from source

```bash
git clone https://github.com/mhmhthegreat/gopilot.git
cd gopilot

# Build all three binaries.
CGO_ENABLED=0 go build -ldflags="-s -w" -o gopilot-master ./cmd/master
CGO_ENABLED=0 go build -ldflags="-s -w" -o gopilot-agent   ./cmd/agent
CGO_ENABLED=0 go build -ldflags="-s -w" -o gopilot          ./cmd/cli

# Move to /usr/local/bin.
sudo mv gopilot-master gopilot-agent gopilot /usr/local/bin/
```

## First run

### 1. Start the Master

```bash
# Create the data directory.
mkdir -p ~/.gopilot

# Start (interactive — it will prompt for a vault passphrase).
gopilot-master
```

On first start, the Master:
1. Generates an internal CA (Ed25519).
2. Generates a TLS certificate (self-signed, TLS 1.3).
3. Prompts for a **vault passphrase** (this protects all secrets; choose a strong one and back it up).
4. Prints a **one-time setup token** to stdout and writes it to `~/.gopilot/setup-token` (mode 0600).
5. Starts listening on `:8443` (web/API) and `:8444` (Agent mTLS).

### 2. Register the first admin

```bash
SETUP=$(cat ~/.gopilot/setup-token)
curl -k -X POST https://localhost:8443/api/auth/register \
  -H 'Content-Type: application/json' \
  -d "{\"setup_token\":\"$SETUP\",\"username\":\"admin\",\"password\":\"your-strong-password\"}"
```

Or use the `init-admin` subcommand (no HTTP):

```bash
gopilot-master --init-admin --init-admin-user admin --init-admin-pass your-strong-password
```

After the first admin is registered, the setup endpoint is permanently closed.

### 3. Log in

Open `https://your-master-ip:8443/` in your browser. You'll see a certificate warning (self-signed). Accept it (or install a Let's Encrypt cert — see DEPLOY.md).

Log in with the admin credentials.

### 4. Unseal the vault (after restarts)

If you restart the Master, the vault starts **sealed**. Unseal it:

- **Interactive:** `gopilot-master` will prompt for the passphrase.
- **Env var (CI/automation):** `GOPILOT_VAULT_KEY=$(openssl rand -base64 32)` — set this on first run to initialize with a key, then on every restart. **Warning:** this weakens the at-rest story; prefer the passphrase for interactive deployments. See ARCHITECTURE.md section 7.

## Installing the Agent on a managed server

The Master installs the Agent automatically when you add a server via the UI ("+ Add Server"). The flow:

1. Master SSH-connects to the server (key or password).
2. Verifies the host key (TOFU — you confirm the fingerprint).
3. Installs the Agent binary + systemd unit.
4. Creates a one-time enrollment token.
5. The Agent generates its own Ed25519 keypair, sends a CSR to the Master.
6. The Master signs the CSR, returns the certificate.
7. The Agent connects over mTLS and is ready.
8. **The bootstrap SSH key is deleted from the vault** (unless you check "retain").

## systemd services

### Master

`/etc/systemd/system/gopilot-master.service`:

```ini
[Unit]
Description=GoPilot Master
After=network.target

[Service]
Type=simple
User=gopilot
ExecStart=/usr/local/bin/gopilot-master --data-dir /var/lib/gopilot
Environment=GOPILOT_VAULT_KEY_FILE=/etc/gopilot/vault-key
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/gopilot
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

### Agent

Installed automatically by the Master on each managed server at `/etc/systemd/system/gopilot-agent.service`.

## Configuration

Config precedence: **flags > env (`GOPILOT_` prefix) > config file > defaults**.

See `.env.example` for all environment variables.

## Upgrading

1. Download the new release (verify checksum + signature).
2. Stop the Master: `systemctl stop gopilot-master`.
3. Replace the binary: `sudo mv gopilot-master /usr/local/bin/`.
4. Start the Master: `systemctl start gopilot-master`.
5. Unseal the vault (if not using `GOPILOT_VAULT_KEY`).

Migrations run automatically on startup.

## Getting help

- **Docs:** https://mhmhthegreat.github.io/gopilot/
- **Issues:** https://github.com/mhmhthegreat/gopilot/issues
- **Security:** mrmhthegreat@gmail.com (see SECURITY.md)
