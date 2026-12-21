<div align="center">

# GoPilot

**Manage all your Linux servers from one place.**

One Master, plus a lightweight Agent on every server.<br>
Run Nginx sites, SSL, deployments, databases, backups and monitoring from a web UI or a CLI.

<p>
  <a href="https://github.com/mrmhthegreat/gopilot/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/mrmhthegreat/gopilot/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white"></a>
  <a href="https://github.com/mrmhthegreat/gopilot/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/mrmhthegreat/gopilot?include_prereleases&label=release&color=0b7a75"></a>
  <a href="go.mod"><img alt="Go version" src="https://img.shields.io/github/go-mod/go-version/mrmhthegreat/gopilot?logo=go&logoColor=white"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <a href="https://mrmhthegreat.github.io/gopilot/"><img alt="Documentation" src="https://img.shields.io/badge/docs-website-0b7a75"></a>
  <a href="SECURITY.md"><img alt="Security policy" src="https://img.shields.io/badge/security-policy-0b7a75"></a>
</p>

<p>
  <a href="https://mrmhthegreat.github.io/gopilot/"><b>Website</b></a> &nbsp;|&nbsp;
  <a href="docs/INSTALL.md"><b>Install</b></a> &nbsp;|&nbsp;
  <a href="https://mrmhthegreat.github.io/gopilot/docs/"><b>Documentation</b></a> &nbsp;|&nbsp;
  <a href="https://github.com/mrmhthegreat/gopilot/releases"><b>Releases</b></a> &nbsp;|&nbsp;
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
| **Deployments** | Python, Node, Go, Rust and Laravel apps from Git, with branch and commit pinning, deploy keys for private repositories, encrypted environment variables, live build logs, health checks and automatic rollback. |
| **Sites and SSL** | Nginx site management and editing, HTTP to HTTPS redirects, security headers, gzip, and Let's Encrypt certificates that renew themselves. |
| **Databases** | Create PostgreSQL, MySQL, MongoDB and Redis databases with generated credentials. |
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

## Try it

**Docker:**

```bash
openssl rand -base64 32 > gopilot-vault.key && chmod 600 gopilot-vault.key

docker run -d --name gopilot-master --restart unless-stopped \
  -p 8443:8443 -p 8444:8444 \
  -v gopilot-data:/var/lib/gopilot \
  -e GOPILOT_VAULT_KEY="$(cat gopilot-vault.key)" \
  -e GOPILOT_MASTER_PUBLIC_URL="https://<this-host>:8444" \
  ghcr.io/mrmhthegreat/gopilot:latest

docker exec gopilot-master cat /var/lib/gopilot/setup-token
```

**From source** (Go 1.26 or newer):

```bash
git clone https://github.com/mrmhthegreat/gopilot.git && cd gopilot
go build -o gopilot-master ./cmd/master && go build -o gopilot-agent ./cmd/agent
GOPILOT_MASTER_PUBLIC_URL=https://<this-host>:8444 ./gopilot-master
```

Open `https://<this-host>:8443`, accept the certificate warning, create the first admin with the setup token, and choose **Add Server**.

The [install guide](docs/INSTALL.md) covers signed release binaries, running as a service, and upgrades. Keep the vault key or passphrase safe: without it, stored secrets are lost.

## The three binaries

| Binary | Role |
|---|---|
| `gopilot-master` | The Master: web UI, API and the Agent listener. |
| `gopilot-agent` | Runs on each managed server and connects out to the Master. |
| `gopilot` | The command-line client. |

## Security

GoPilot can change your servers as root, so security is part of the design: TLS 1.3 only, Argon2id password hashing, rotating refresh tokens, mutual TLS between Master and Agents, signed commands, an encrypted vault and a hash-chained audit log you can export. Every release is built in CI, checksummed and signed with [cosign](https://github.com/sigstore/cosign), and ships with an SBOM and build-provenance attestation.

No system is perfectly secure. The [threat model](docs/THREAT_MODEL.md) lists what GoPilot protects against and the risks that remain.

**Found a vulnerability?** Please do not open a public issue. Use [private vulnerability reporting](https://github.com/mrmhthegreat/gopilot/security/advisories/new) or follow [SECURITY.md](SECURITY.md).

## Project status

GoPilot is young (version 0.x). Minor releases may include breaking changes until 1.0. Because it manages servers with root privileges, try it on a test server first and read the threat model before using it in production.

## Documentation

| | |
|---|---|
| [Installation](docs/INSTALL.md) | Install, first run, settings, upgrades |
| [Deployments](docs/DEPLOY.md) | Projects, health checks, rollback, webhooks |
| [Operations](docs/OPERATIONS.md) | Access, API tokens, backups, scheduled jobs |
| [Monitoring](docs/MONITORING.md) | Metrics and alerts |
| [Command line](docs/CLI.md) | The `gopilot` tool |
| [API reference](docs/API.md) | Every endpoint, with roles and scopes |
| [Architecture](docs/ARCHITECTURE.md) | How the parts fit together |
| [Threat model](docs/THREAT_MODEL.md) | What is protected, and what is not |

## Contributing

Bug reports, ideas and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first, and check the [changelog](CHANGELOG.md) to see what is new.

## License

[MIT](LICENSE) &copy; 2026 Hassaan Ahmad
