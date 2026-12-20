# GoPilot CLI Reference

The `gopilot` CLI lets you manage your servers from the terminal. It stores an encrypted, scoped API token in the OS keyring (or an encrypted file fallback).

## Installation

See [INSTALL.md](INSTALL.md).

## Authentication

### `gopilot login`

```bash
gopilot login --master https://master.example.com:8443
```

Prompts for:
- Master URL (if not passed with `--master`)
- Username
- Password
- 2FA code (if 2FA is enabled)

On success, stores a scoped API token in the OS keyring. If no keyring is available, falls back to `~/.gopilot/token` (mode 0600), documented as obfuscation rather than strong protection.

### `gopilot logout`

Clears the stored token.

### Environment variables

- `GOPILOT_TOKEN` — API token (for CI/automation; documented as less safe because visible in `/proc`).
- `GOPILOT_MASTER_URL` — Master URL.

Precedence: `GOPILOT_TOKEN` env > OS keyring > file fallback.

## Server management

### `gopilot server list`

```bash
gopilot server list
```

Lists all servers with their status.

### `gopilot server add`

```bash
gopilot server add --ip 203.0.113.10 --key ~/.ssh/id_rsa --name web-01 --port 22 --user root
```

Adds an existing server via SSH. The Master connects, verifies the host key, installs the Agent, and creates an enrollment token. The bootstrap SSH key is deleted from the vault after the Agent is online (unless `--retain` is passed).

### `gopilot server use <name|id>`

Sets the current server context for subsequent commands.

### `gopilot server ssh <name|id>` (Admin-only)

```bash
gopilot server ssh web-01
```

Opens an SSH session to the server. The Master generates a temporary SSH key, asks the Agent to install its public key, returns the command + private key (shown once), and removes the key when the session ends. No long-lived root key is stored on the Master.

**Admin-only** (matches the web terminal rule).

### `gopilot server remove <name|id>` (Admin-only)

```bash
gopilot server remove web-01 --confirm YES
```

Removes a server. Requires `--confirm YES`. Also revokes the Agent's certificate.

## Global flags

- `--master <url>` — Master URL (overrides config).

## Examples

```bash
# Log in.
gopilot login --master https://master.example.com:8443

# Add a server.
gopilot server add --ip 203.0.113.10 --key ~/.ssh/id_rsa --name web-01

# List servers.
gopilot server list

# Set context.
gopilot server use web-01

# SSH (Admin-only).
gopilot server ssh web-01

# Remove (Admin-only, requires confirmation).
gopilot server remove web-01 --confirm YES

# Log out.
gopilot logout
```
