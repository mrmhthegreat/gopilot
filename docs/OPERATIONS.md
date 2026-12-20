# Operations

Day-to-day administration: access, API tokens, backups, scheduled jobs and keys.

## Who can see which server

- A global **admin** sees every server.
- Any other user only sees a server when they have an entry in that server's access list. Admins manage the list with the **Access** button on the Servers page.
- Each entry carries a per-server role: `viewer`, `developer` or `admin`.

| Role | Typical use |
|---|---|
| `viewer` | See status, lists and charts. Cannot read file contents. |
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

## Two-factor authentication

Each user turns it on under **Security & Password**. An admin can require it for everyone under **Admin Settings, Security**: users without it can then only reach the page that sets it up.

Save the recovery codes. Each one works once when the phone is lost.

## Backups

Create a job under **Backups** with the directory to save, for example `/var/www/myapp`, and a schedule.

- Archives are stored on the same server in `/var/backups/gopilot`. **Copy them to another machine**: a backup on the same disk does not survive losing that disk.
- They are encrypted with AES-256 by default. The key is in the Master's vault, so back up the Master too.
- Only the newest archives are kept. The default is seven.
- **Test restore** unpacks an archive into a temporary directory and reports the number of files. The live files are not touched. Do this once for every job.
- **Restore** writes the files back to their original place, with their owners and permissions. Files that were added later are left alone.

Only directories GoPilot manages can be backed up: `/var/www`, `/etc/nginx/sites-available`, `/etc/letsencrypt` and `/etc/gopilot`. Databases are not included yet. Use the database's own tools, such as `pg_dump`.

## Back up the Master

Stop the Master and copy its data directory (`~/.gopilot`, or `/var/lib/gopilot` as a service). Keep the vault passphrase or key in a different place. You need both to restore.

## Scheduled jobs

Under **Cron Jobs** you can run a backup, a deployment, a certificate renewal or a health check on a schedule. Shell commands are not possible by design.

Schedules have five fields: minute, hour, day, month, weekday. **Times are in UTC.**

| Schedule | Runs |
|---|---|
| `*/5 * * * *` | every five minutes |
| `0 3 * * *` | every day at 03:00 |
| `0 9 * * 1-5` | Monday to Friday at 09:00 |

## Audit log

Changes and logins are recorded under **Audit Log**. Each entry contains a hash of the one before it, so a changed or deleted entry can be detected. Admins can download the log as CSV or JSON. Export it regularly and keep the copies elsewhere.

## Rotate the signing key

The Master signs every command, and the Agents check the signature. To replace the key, log in with the [command line tool](CLI.md) as an admin and run:

```bash
curl -k -X POST https://<master>:8443/api/admin/signing-keys/rotate \
  -H "Authorization: Bearer $(tail -n 1 ~/.gopilot/token)"
```

Connected Agents learn the new key at once. The old key stays valid for seven days so that Agents that were offline can catch up.

## Cut off a server

Revoke a server's Agent if you think the server was taken over. Its connection closes at once and it cannot connect again. Removing the server from GoPilot does the same.
