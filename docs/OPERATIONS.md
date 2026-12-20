# Operations

Day-to-day administration of a running GoPilot Master: rotating the command-signing key, controlling who can see which server, and using API tokens.

## Rotating the command-signing key

Every command the Master sends to an Agent is signed with Ed25519. Agents verify the signature against a pinned Master public key (`GOPILOT_MASTER_PUBKEY` in the Agent's environment file) and against any keys they have learned through rotation.

A global admin rotates the key without restarting any Agent:

```bash
curl -k -X POST https://localhost:8443/api/admin/signing-keys/rotate \
  -H "Authorization: Bearer <session-or-JWT>"
# {"key_id":"sk-1737...","pub_b64":"...","overlap_days":7,"agents_notified":N}
```

How it works:

- The Master first sends a `key.rotate` command, **signed by the old key** that every connected Agent already trusts. It carries the new public key. Agents add it to their trusted set and save it to `<dataDir>/trusted-master-pubkeys`.
- Only after that does the Master start signing new commands with the new key.
- The previous key stays valid for a **7-day overlap window**, so an Agent that was offline during the rotation can still verify commands when it comes back.
- Agents installed **after** a rotation receive the newest active key automatically: the SSH bootstrap writes the key and its id (`GOPILOT_MASTER_PUBKEY` and `GOPILOT_MASTER_KEY_ID`) into the new Agent's environment file. No command-line flags change.

## Who can see which server

- A global **admin** sees every server.
- Any other user only sees a server when they have an entry in that server's access list. Admins manage the list with the **Access** button on the Servers page.
- Each entry carries a per-server role: `viewer`, `developer` or `admin`.

| Role | Typical use |
|---|---|
| `viewer` | Read dashboards, status and lists. Cannot read file contents. |
| `developer` | Deploy projects, read and edit files, run backups. |
| `admin` | Everything on that server, including deleting resources. |

## API tokens

Create tokens under **Settings, API Tokens**. A token looks like `gp_tok_...` and acts as the user who created it, narrowed by its **scopes** and an optional **read-only** flag.

- Scopes limit what the token can call, for example `servers:read`, `deploy:write` or `*`.
- A read-only token cannot change anything, whatever its scopes say.
- The web terminal, admin endpoints, settings and account pages are never reachable with a token.
- The token is shown once when you create it. Store it in a secret manager; revoke it from the same page if it leaks.

```bash
curl -H "Authorization: Bearer gp_tok_..." https://master.example.com:8443/api/servers
```
