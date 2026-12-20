<div align="center">

# GoPilot

**Manage many Linux servers from one secure panel.**

One Master, plus a lightweight Agent on every server.<br>
Run Nginx sites, SSL, deployments, databases, backups and monitoring from a web UI or a CLI.

<p>
  <a href="https://github.com/mhmhthegreat/gopilot/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/mhmhthegreat/gopilot/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white"></a>
  <a href="https://github.com/mhmhthegreat/gopilot/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/mhmhthegreat/gopilot?include_prereleases&label=release&color=0b7a75"></a>
  <a href="go.mod"><img alt="Go version" src="https://img.shields.io/github/go-mod/go-version/mhmhthegreat/gopilot?logo=go&logoColor=white"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <a href="https://mhmhthegreat.github.io/gopilot/"><img alt="Documentation" src="https://img.shields.io/badge/docs-website-0b7a75"></a>
  <a href="SECURITY.md"><img alt="Security policy" src="https://img.shields.io/badge/security-policy-0b7a75"></a>
</p>

<p>
  <a href="https://mhmhthegreat.github.io/gopilot/"><b>Website</b></a> &nbsp;|&nbsp;
  <a href="docs/INSTALL.md"><b>Install</b></a> &nbsp;|&nbsp;
  <a href="https://mhmhthegreat.github.io/gopilot/docs/"><b>Documentation</b></a> &nbsp;|&nbsp;
  <a href="https://github.com/mhmhthegreat/gopilot/releases"><b>Releases</b></a> &nbsp;|&nbsp;
  <a href="SECURITY.md"><b>Security</b></a>
</p>

</div>

---

## What is GoPilot?

GoPilot is a self-hosted control panel for Linux servers. You run one **Master** (a single Go binary with a web UI and an API) and install a small **Agent** on each server you want to manage. The Agents connect out to the Master, so your servers do not need an open management port.

## Features

| Area | What you get |
|---|---|
| **Servers** | Add a server over SSH and the Agent is installed for you. One list with every server and its status. |
| **Deployments** | Python, Node, Go, Rust and Laravel apps from Git, with branch and commit pinning, deploy keys for private repositories, encrypted environment variables, live build logs, health-checked releases and automatic rollback. |
| **Sites and SSL** | Nginx site management and editing, HTTP to HTTPS redirects, security headers, gzip, and Let's Encrypt certificates that renew themselves. |
| **Databases** | PostgreSQL, MySQL, MongoDB and Redis instances with generated credentials. |
| **Backups** | Encrypted archives (AES-256-GCM), retention pruning and a test restore that verifies an archive in a scratch directory. |
| **Monitoring** | CPU, memory and disk history, offline detection, and alerts to Slack, Telegram or email. |
| **Access control** | Per-server roles (viewer, developer, admin), two-factor authentication with an optional require-for-everyone policy, and scoped API tokens. |
| **Interface** | Dark mode, a command palette (`Ctrl`/`Cmd` + `K`), CSV export on tables and a mobile layout. |

## How it works

```mermaid
flowchart LR
    You["Browser or CLI"] -- "HTTPS :8443" --> Master
    subgraph Servers["Your servers"]
        A1["Agent"]
        A2["Agent"]
        A3["Agent"]
    end
    A1 -- "mTLS :8444 (outbound)" --> Master
    A2 --> Master
    A3 --> Master
    Master["Master: web UI, API, CA, vault"]
```

- Each Agent generates its own key and enrolls with a one-time token. The Master signs its certificate.
- Every command the Master sends is signed with Ed25519, and the Agent only runs commands from a fixed list of actions.
- Secrets (environment variables, deploy keys, credentials) are stored in an encrypted vault.

## Install

**Release binaries (recommended).** The installer checks the SHA-256 checksum and the cosign signature before it installs anything:

```bash
curl -fsSLO https://github.com/mhmhthegreat/gopilot/releases/latest/download/install.sh
less install.sh      # read it first
bash install.sh
```

**Docker:**

```bash
openssl rand -base64 32 > gopilot-vault.key && chmod 600 gopilot-vault.key

docker run -d --name gopilot-master --restart unless-stopped \
  -p 8443:8443 -p 8444:8444 \
  -v gopilot-data:/var/lib/gopilot \
  -e GOPILOT_VAULT_KEY="$(cat gopilot-vault.key)" \
  ghcr.io/mhmhthegreat/gopilot:latest
```

> Keep `gopilot-vault.key` safe and backed up. Without it the vault cannot be unsealed after a restart. The [install guide](docs/INSTALL.md) has more options, including an interactive passphrase.

**From source** (Go 1.26 or newer):

```bash
git clone https://github.com/mhmhthegreat/gopilot.git && cd gopilot
CGO_ENABLED=0 go build -ldflags="-s -w" -o gopilot-master ./cmd/master
```

### First run

```bash
./gopilot-master          # asks for a vault passphrase, then prints a one-time setup token
```

Open `https://<your-host>:8443`, accept the self-signed certificate warning, and create the first admin with the setup token. Then use **Add server** to enroll your first machine. The [install guide](docs/INSTALL.md) covers each step, systemd units and upgrades.

## The three binaries

| Binary | Role |
|---|---|
| `gopilot-master` | The Master: web UI, API and the Agent listener. |
| `gopilot-agent` | Runs on each managed server and connects out to the Master. |
| `gopilot` | The command-line client. |

## Security

GoPilot can change your servers as root, so security is part of the design: TLS 1.3 only, Argon2id password hashing, rotating refresh tokens, mutual TLS between Master and Agents, signed commands, an encrypted vault and a hash-chained audit log you can export. Every release is built in CI, checksummed and signed with [cosign](https://github.com/sigstore/cosign), and ships with an SBOM and build-provenance attestation.

No system is perfectly secure. The [threat model](docs/THREAT_MODEL.md) lists what GoPilot protects against and the risks that remain.

**Found a vulnerability?** Please do not open a public issue. Use [private vulnerability reporting](https://github.com/mhmhthegreat/gopilot/security/advisories/new) or follow [SECURITY.md](SECURITY.md).

## Project status

GoPilot is young (version 0.x). Minor releases may include breaking changes until 1.0. Because it manages servers with root privileges, try it on a test server first and read the threat model before using it in production.

## Documentation

| | |
|---|---|
| [Installation](docs/INSTALL.md) | Install, first run, systemd, upgrades |
| [Deployments](docs/DEPLOY.md) | Projects, releases, health checks, rollback |
| [Operations](docs/OPERATIONS.md) | Key rotation, per-server access, API tokens |
| [Command line](docs/CLI.md) | The `gopilot` CLI |
| [Monitoring](docs/MONITORING.md) | Metrics and alert channels |
| [Architecture](docs/ARCHITECTURE.md) | How the parts fit together |
| [Threat model](docs/THREAT_MODEL.md) | Attackers, mitigations and residual risk |
| [Data model](docs/DATA_MODEL.md) | Database schema and migrations |
| [API reference](docs/API_OUTLINE.md) | Endpoints and roles ([OpenAPI](docs/openapi.yaml)) |

## Contributing

Bug reports, ideas and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first, and check the [changelog](CHANGELOG.md) to see what is new.

## License

[MIT](LICENSE) &copy; 2026 mhmhthegreat
