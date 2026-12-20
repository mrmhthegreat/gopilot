# Command line

`gopilot` manages your servers from a terminal. Download `gopilot-cli-*` from the [releases page](https://github.com/mrmhthegreat/gopilot/releases), or [build it from source](INSTALL.md#option-3-from-source).

## Log in

```bash
gopilot login --master https://master.example.com:8443
```

The first time, the CLI shows the fingerprint of the Master's certificate authority. Compare it with the one on the Master:

```bash
curl -k https://localhost:8443/api/master/fingerprint
```

Type `yes` to trust it. The CLI then refuses to talk to any other machine at that address.

Your session is saved in `~/.gopilot`, readable only by you, and renewed while you use it. It ends after seven days without use, or with `gopilot logout`.

## Commands

| Command | What it does |
|---|---|
| `gopilot login` | Log in to a Master |
| `gopilot logout` | End the session and delete the saved token |
| `gopilot me` | Show the current user |
| `gopilot server list` | List your servers |
| `gopilot server add` | Add a server and install the Agent |
| `gopilot server use <name>` | Choose the default server for `server ssh` |
| `gopilot server ssh [name]` | Open an SSH session with your own SSH key |
| `gopilot server remove <name>` | Remove a server from GoPilot |

Servers can be given by name or by id. Commands exit with a non-zero status when they fail, so they work in scripts.

## Add a server

```bash
gopilot server add --ip 203.0.113.10 --key ~/.ssh/id_ed25519 --name web-01
```

| Flag | Default | Meaning |
|---|---|---|
| `--ip` | | Address of the server (required) |
| `--name` | the address | Name in GoPilot |
| `--key` | | SSH private key file. Without it, the CLI asks for a password. |
| `--user` | `root` | SSH user |
| `--port` | `22` | SSH port |

The CLI shows the server's host key and waits for your confirmation before it installs anything. The key is sent to the Master for this one connection and is not stored.

## Remove a server

```bash
gopilot server remove web-01 --confirm YES
```

This revokes the Agent's certificate. It does not delete anything on the server.

## Use it in scripts

Create an [API token](OPERATIONS.md#api-tokens) and set two variables:

```bash
export GOPILOT_MASTER_URL=https://master.example.com:8443
export GOPILOT_TOKEN=gp_tok_...
gopilot server list
```

`gopilot me` needs a login session and does not work with an API token.
