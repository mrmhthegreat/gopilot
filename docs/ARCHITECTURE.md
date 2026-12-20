# Architecture

GoPilot has three programs, all written in Go.

| Program | Where it runs | What it does |
|---|---|---|
| `gopilot-master` | One machine | Web UI, API, database, vault, certificate authority, scheduler |
| `gopilot-agent` | Every managed server | Connects to the Master and carries out commands |
| `gopilot` | Your computer | Command line client for the API |

```mermaid
flowchart LR
    You["Browser or CLI"] -- "HTTPS, port 8443" --> Master
    Agent1["Agent"] -- "mutual TLS, port 8444" --> Master
    Agent2["Agent"] -- "mutual TLS, port 8444" --> Master
```

Agents always open the connection. A managed server needs no open port for GoPilot, apart from SSH while you add it.

## Adding a server

1. The Master logs in over SSH. It shows you the server's host key and stops until you confirm it.
2. It copies the Agent, a systemd unit, its own CA fingerprint and a one-time token to the server.
3. The Agent creates a private key, which never leaves the server, and sends a certificate request with the token.
4. The Master signs the certificate. From then on the Agent logs in with it.

Agent certificates last 90 days and renew themselves.

## Commands

A command is a fixed action with checked parameters, for example `nginx.reload` or `backup.create`. There is no action that runs a shell command.

1. The Master signs the command with its Ed25519 key.
2. The Agent checks the signature, the time and a one-time number, so a recorded command cannot be sent again.
3. The Agent checks the parameters itself, including every path, and runs the action.
4. The answer goes back over the same connection.

The web terminal is the one exception. It is off by default, only for admins, and asks for a two-factor code for every session.

## Files

The Agent only touches files in a few directories, such as `/var/www`. Paths are checked again after following symbolic links, so a link cannot lead it somewhere else.

## Deployments

Each release is built in its own directory as an unprivileged user. Switching versions means changing one symbolic link and restarting the service, which also makes going back fast. See [Deployments](DEPLOY.md).

## Stored data

The Master keeps everything in one SQLite database in its data directory. Passwords are hashed with Argon2id.

Secrets such as environment variables, deploy keys and backup keys are encrypted with AES-256-GCM before they are stored. The key comes from your passphrase, or from `GOPILOT_VAULT_KEY`, and exists only in memory. While the vault is sealed, the API refuses requests.

The database structure is in [internal/db/migrations](../internal/db/migrations/000001_init.up.sql).

## Source code

| Directory | Contents |
|---|---|
| `cmd/` | The three programs |
| `internal/server` | HTTP API, WebSockets and pages |
| `internal/agent` | Everything the Agent can do |
| `internal/agenthub` | Connections between Master and Agents |
| `internal/scheduler` | Backups, scheduled jobs, monitoring, certificate renewal |
| `internal/deploy` | Deployments and rollback |
| `internal/vault`, `internal/auth`, `internal/ca` | Secrets, login, certificates |
| `web/` | Templates, styles and scripts, built into the Master |
| `tests/e2e` | Browser tests against a real Master and Agent |
