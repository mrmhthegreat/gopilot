# Installation

You install the **Master** once. GoPilot then installs the **Agent** on each server you add.

## What you need

| | Requirements |
|---|---|
| Master | Linux, 1 GB of memory, ports 8443 and 8444 reachable |
| Managed servers | Linux with systemd, and SSH access as root (key or password) |
| For backups | `tar` and `zstd` on the managed server |
| For deployments | `git` and the language tools (for example `node` and `npm`) on the managed server |

## Option 1: release binaries

Install [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) first: the installer refuses to continue if it cannot check the signature.

```bash
curl -fsSLO https://github.com/mrmhthegreat/gopilot/releases/latest/download/install.sh
less install.sh      # read it first
bash install.sh
```

This installs `gopilot-master` and `gopilot-agent` in `/usr/local/bin`. The Master needs the Agent file to set up your servers. `bash install.sh --dry-run` only downloads and checks the files.

Each release also has the [command line tool](CLI.md) (`gopilot-cli-*`).

## Option 2: Docker

```bash
# Create the vault key once. Keep a copy somewhere safe.
openssl rand -base64 32 > gopilot-vault.key && chmod 600 gopilot-vault.key

docker run -d --name gopilot-master --restart unless-stopped \
  -p 8443:8443 -p 8444:8444 \
  -v gopilot-data:/var/lib/gopilot \
  -e GOPILOT_VAULT_KEY="$(cat gopilot-vault.key)" \
  -e GOPILOT_MASTER_PUBLIC_URL="https://<this-host>:8444" \
  ghcr.io/mrmhthegreat/gopilot:latest

docker exec gopilot-master cat /var/lib/gopilot/setup-token
```

There is also a `docker-compose.yml` in the repository. Put `GOPILOT_VAULT_KEY` and `GOPILOT_MASTER_PUBLIC_URL` in a `.env` file beside it.

## Option 3: from source

You need Go 1.26 or newer.

```bash
git clone https://github.com/mrmhthegreat/gopilot.git && cd gopilot
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o gopilot-master ./cmd/master
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o gopilot-agent  ./cmd/agent
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o gopilot        ./cmd/cli
```

Keep `gopilot-master` and `gopilot-agent` in the same directory.

## First run

**1. Start the Master.** Set the address your servers will use to reach it:

```bash
export GOPILOT_MASTER_PUBLIC_URL=https://<this-host>:8444
gopilot-master
```

It asks for a **vault passphrase**, which protects all stored secrets. Choose a strong one and back it up: it cannot be recovered. The Master then writes a one-time **setup token** to `~/.gopilot/setup-token`. It is valid for 15 minutes; restart the Master to get a new one.

**2. Create the first admin.** Open `https://<this-host>:8443`. Your browser warns about the certificate because the Master uses its own certificate authority. Continue, and fill in the form with the setup token, a username and a password. After that, the form is gone.

You can also create the admin without a browser:

```bash
gopilot-master --init-admin --init-admin-user admin --init-admin-pass '<password>'
```

**3. Add a server.** Open **Servers, Add Server** and enter its address and SSH login. GoPilot shows the server's SSH host key. Compare it with the key on the server, then confirm. The server is online a few seconds later.

The SSH login is only used for this step and is not stored.

## Run the Master as a service

Create a user, a data directory and a file with the settings:

```bash
sudo useradd --system --home /var/lib/gopilot --create-home gopilot
sudo install -d -m 0700 /etc/gopilot
sudo tee /etc/gopilot/master.env >/dev/null <<EOF
GOPILOT_DATA_DIR=/var/lib/gopilot
GOPILOT_MASTER_PUBLIC_URL=https://<this-host>:8444
GOPILOT_VAULT_KEY=$(openssl rand -base64 32)
EOF
sudo chmod 600 /etc/gopilot/master.env
```

`/etc/systemd/system/gopilot-master.service`:

```ini
[Unit]
Description=GoPilot Master
After=network-online.target
Wants=network-online.target

[Service]
User=gopilot
EnvironmentFile=/etc/gopilot/master.env
ExecStart=/usr/local/bin/gopilot-master
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/gopilot

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable --now gopilot-master
sudo cat /var/lib/gopilot/setup-token
```

A vault key in a file lets the Master restart without you. Anyone who can read that file and the data directory can read your secrets. If you prefer to type a passphrase, start the Master by hand instead.

## Settings

Flags win over environment variables, which win over the config file.

| Variable | Default | Meaning |
|---|---|---|
| `GOPILOT_MASTER_PUBLIC_URL` | `https://localhost:8444` | Address your servers use to reach the Master. **Set this.** |
| `GOPILOT_WEB_ADDR` | `:8443` | Web UI and API |
| `GOPILOT_AGENT_ADDR` | `:8444` | Agent connections |
| `GOPILOT_DATA_DIR` | `~/.gopilot` | Database, keys and certificates |
| `GOPILOT_VAULT_KEY` | none | Base64 vault key, instead of a passphrase |
| `GOPILOT_AGENT_BINARY_PATH` | beside the Master | Agent file to install on servers |
| `GOPILOT_TRUSTED_PROXIES` | none | Proxies whose `X-Forwarded-For` is trusted (CIDR list) |
| `GOPILOT_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

Port 8444 must not sit behind a proxy that ends TLS: Agents log in with client certificates.

If your servers have a different CPU type than the Master, point `GOPILOT_AGENT_BINARY_PATH` at the Agent for that type before adding them.

## Upgrade

1. Back up the data directory.
2. Install the new version the same way as before.
3. Restart the Master. Database changes are applied on start.

## Uninstall

On a managed server:

```bash
sudo systemctl disable --now gopilot-agent
sudo rm -rf /etc/systemd/system/gopilot-agent.service /usr/local/bin/gopilot-agent /etc/gopilot /var/lib/gopilot
```

Your sites and apps keep running. Then remove the server in the web UI.

## Help

- Questions and bugs: [GitHub issues](https://github.com/mrmhthegreat/gopilot/issues)
- Security problems: see the [security policy](../SECURITY.md)
