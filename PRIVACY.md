# GoPilot Privacy Policy

**GoPilot does not collect, store, or transmit any telemetry, analytics, or tracking data.**

## Zero data collection

- **No telemetry.** GoPilot never sends usage data, crash reports, or analytics to any server.
- **No tracking.** No cookies, no tracking pixels, no fingerprinting.
- **No phone-home.** The Master and Agent do not contact any external service except:
  - Cloud provider APIs (Hetzner, DigitalOcean, Vultr) — only when you explicitly create a server from a provider, using your vault-stored token.
  - Docker Hub — only when you explicitly pull a private image, using your vault-stored credentials.
  - Let's Encrypt — only when you explicitly request a certificate.
  - Your configured alert channels (email/Telegram) — only when an alert fires.

## Where your data lives

All GoPilot data lives on **your** Master host:

- **Main database** (SQLite or PostgreSQL) — users, servers, projects, audit journal, vault entries (encrypted).
- **Metrics database** (separate SQLite file) — time-series metrics.
- **Vault** — secrets encrypted with AES-256-GCM, master key derived from your passphrase (Argon2id). The master key is in memory only when the vault is unsealed.
- **Agent data** — each Agent stores its own private key, client cert, and nonce store locally on the managed server. The Master never holds an Agent's private key.

## What GoPilot stores

- Your username and password hash (Argon2id).
- Your 2FA TOTP secret (encrypted at rest).
- Server connection details (IP, SSH port, host key fingerprint).
- Project configurations (runtime, source URL, env vars — env vars are vault-encrypted).
- Audit journal entries (who, when, what, which server, source IP, result).
- Metrics (CPU, RAM, disk, network, load — operational data, no personal data).

## What GoPilot does NOT store

- Your vault passphrase (it's only used to derive the master key; never stored).
- Agent private keys (they never leave the managed server).
- Your SSH private keys (the bootstrap key is deleted after Agent install by default).
- Any data about you or your usage patterns beyond what's listed above.

## Logs

GoPilot logs to stdout (Master) and stderr (Agent). Logs include:
- Request logs (method, path, status, duration, IP) — no request bodies.
- Audit events (who, what, server, result).
- Error messages.

**Secrets are never logged.** The masking slog handler redacts any field named `password`, `token`, `secret`, `key`, `credential`, etc.

## Backups

Backups are encrypted with age or AES-256-GCM (you choose). The encryption key is in the vault. GoPilot cannot decrypt your backups without the vault master key.

## Your responsibilities

- **Protect your vault passphrase.** If lost, all secrets are unrecoverable.
- **Protect your recovery codes.** Store them offline.
- **Harden your Master host.** OS patches, firewall, disk encryption.
- **Review the audit journal** periodically for unauthorized access.

## Changes to this policy

Any changes will be documented in [CHANGELOG.md](CHANGELOG.md) and this file. GoPilot will never silently add telemetry.

## Contact

Questions about privacy? Email mrmhthegreat@gmail.com.
