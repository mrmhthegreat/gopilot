# API reference

The web UI and the CLI use this HTTP API. The Master serves it on port 8443. Requests and responses are JSON.

## Authentication

Create a token under **Settings, API Tokens** and send it as a bearer token:

```bash
curl -H "Authorization: Bearer gp_tok_..." https://master.example.com:8443/api/servers
```

- A token acts as the user who created it, limited to its **scopes**. The tables below list the scope each endpoint needs; `*` grants all of them.
- A read-only token cannot change anything, whatever its scopes say.
- Endpoints without a scope (`-`) need a login session, unless their role is `public`.
- Paths below `/api/servers/:id` also need access to that server. See [who can see which server](OPERATIONS.md#who-can-see-which-server).
- The role is your global role or your role on that server, whichever is higher.

## Errors

Every error has the same shape:

```json
{"error": {"code": "no_server_access", "message": "you do not have access to this server"}}
```

| Status | Meaning |
|---|---|
| `400` | The request is invalid. |
| `401` | Not logged in, or the session has expired. |
| `403` | Not allowed: role, scope or server access. |
| `404` | It does not exist, or it belongs to another server. |
| `429` | Too many requests. See the `X-RateLimit-*` headers. |
| `503` | The vault is sealed. |

The server and backup lists accept `?page=` and `?per_page=` (20 by default, 100 at most) and return the total in `X-Total-Count`.

## Login and account

| Endpoint | Role | Token scope | What it does |
|---|---|---|---|
| `POST /api/auth/register` | public | - | Create the first admin with the setup token |
| `POST /api/auth/login` | public | - | Log in; answers 202 when a 2FA code is needed |
| `POST /api/auth/2fa/verify` | public | - | Finish a login with a 2FA code |
| `POST /api/auth/refresh` | public | - | Renew the session |
| `POST /api/auth/logout` | public | - | End the session |
| `GET /api/auth/me` | any user | - | The current user |
| `POST /api/auth/password` | any user | - | Change your password |
| `POST /api/auth/2fa/setup` | any user | - | Start 2FA enrollment |
| `POST /api/auth/2fa/confirm` | any user | - | Finish 2FA enrollment |
| `POST /api/auth/2fa/disable` | any user | - | Turn 2FA off |
| `POST /api/auth/2fa/recovery-codes` | any user | - | Create new recovery codes |

## API tokens

| Endpoint | Role | Token scope | What it does |
|---|---|---|---|
| `GET /api/tokens` | any user | - | List your API tokens |
| `POST /api/tokens` | any user | - | Create a token (shown once) |
| `DELETE /api/tokens/:id` | any user | - | Revoke a token |

## Users

| Endpoint | Role | Token scope | What it does |
|---|---|---|---|
| `GET /api/users` | admin | - | List users |
| `POST /api/users` | admin | - | Create a user |
| `PUT /api/users/:id/role` | admin | - | Change a user's role |
| `POST /api/users/:id/reset-password` | admin | - | Reset a user's password |
| `POST /api/users/:id/revoke-sessions` | admin | - | Log a user out everywhere |
| `DELETE /api/users/:id` | admin | - | Delete a user |

## Servers and groups

| Endpoint | Role | Token scope | What it does |
|---|---|---|---|
| `GET /api/servers` | any user | `servers:read` | List the servers you can access (`?search=`, `?group=`) |
| `GET /api/servers/overview` | any user | `servers:read` | Server and site counts |
| `GET /api/servers/:id` | any user | `servers:read` | Get one server |
| `POST /api/servers/existing` | admin | `servers:write` | Add a server over SSH and install the Agent |
| `POST /api/servers/provider` | admin | `servers:write` | Reserved for cloud providers; answers 501 for now |
| `POST /api/servers/:id/delete` | admin | `servers:write` | Remove a server (`confirm`) |
| `POST /api/servers/:id/agent/revoke` | admin | `servers:write` | Revoke the Agent's certificate and disconnect it |
| `GET /api/servers/:id/acl` | admin | - | List who can access the server |
| `PUT /api/servers/:id/acl` | admin | - | Give a user access, or change it |
| `DELETE /api/servers/:id/acl/:userId` | admin | - | Remove a user's access |
| `GET /api/server-groups` | any user | `servers:read` | List groups |
| `POST /api/server-groups` | admin | `servers:write` | Create a group |
| `DELETE /api/server-groups/:id` | admin | `servers:write` | Delete a group |

## Projects and deployments

| Endpoint | Role | Token scope | What it does |
|---|---|---|---|
| `GET /api/servers/:id/projects` | any user | `deploy:read` | List projects |
| `POST /api/servers/:id/projects` | admin or developer | `deploy:write` | Create a project |
| `GET /api/servers/:id/projects/:projectId` | any user | `deploy:read` | Get one project |
| `PUT /api/servers/:id/projects/:projectId` | admin or developer | `deploy:write` | Change the branch or start command |
| `POST /api/servers/:id/projects/:projectId/delete` | admin | `deploy:write` | Delete a project (`confirm`) |
| `POST /api/servers/:id/projects/:projectId/deploy` | admin or developer | `deploy:write` | Start a deployment (optional `commit`) |
| `POST /api/servers/:id/projects/:projectId/rollback` | admin or developer | `deploy:write` | Go back to the previous release |
| `GET /api/servers/:id/projects/:projectId/deployments` | any user | `deploy:read` | List deployments |
| `GET /api/servers/:id/projects/:projectId/deployments/:deploymentId/log` | any user | `deploy:read` | Build and deploy log |
| `GET /api/servers/:id/projects/:projectId/env` | any user | `deploy:read` | List environment variable names, never values |
| `PUT /api/servers/:id/projects/:projectId/env` | admin or developer | `deploy:write` | Set an environment variable |
| `DELETE /api/servers/:id/projects/:projectId/env/:name` | admin or developer | `deploy:write` | Delete an environment variable |
| `GET /api/servers/:id/projects/:projectId/deploy-key` | any user | `deploy:read` | Get the public deploy key |
| `POST /api/servers/:id/projects/:projectId/deploy-key` | admin or developer | `deploy:write` | Create or replace the deploy key |
| `POST /api/servers/:id/projects/:projectId/webhook/setup` | admin or developer | `deploy:write` | Create the webhook secret (shown once) |
| `POST /api/servers/:id/projects/:projectId/webhook` | public | - | GitHub push webhook, authenticated by its signature |
| `POST /api/servers/:id/projects/:projectId/upload` | admin or developer | `deploy:write` | Check a zip archive; deploying from it is not supported yet |

## Sites, domains and certificates

| Endpoint | Role | Token scope | What it does |
|---|---|---|---|
| `GET /api/servers/:id/sites` | any user | `sites:read` | List sites |
| `POST /api/servers/:id/sites` | admin | `sites:write` | Create a site |
| `GET /api/servers/:id/sites/:siteId` | any user | `sites:read` | Get one site |
| `PUT /api/servers/:id/sites/:siteId` | admin or developer | `sites:write` | Change a site |
| `POST /api/servers/:id/sites/:siteId/delete` | admin | `sites:write` | Delete a site |
| `POST /api/servers/:id/sites/:siteId/reload` | admin or developer | `sites:write` | Reload Nginx |
| `POST /api/servers/:id/sites/:siteId/test` | admin or developer | `sites:write` | Test the Nginx configuration |
| `POST /api/servers/:id/sites/:siteId/stop` | admin | `sites:write` | Take a site offline |
| `POST /api/servers/:id/sites/:siteId/enable-ssl` | admin | `sites:write` | Switch a site to HTTPS |
| `GET /api/servers/:id/domains/:domain/check` | any user | `sites:read` | Check DNS, certificate and HTTP status |
| `GET /api/servers/:id/ssl` | any user | `sites:read` | List certificates |
| `GET /api/servers/:id/ssl/expiring` | any user | `sites:read` | Certificates that expire soon |
| `POST /api/servers/:id/ssl/issue` | admin or developer | `sites:write` | Request a Let's Encrypt certificate |
| `POST /api/servers/:id/ssl/:certId/renew` | admin or developer | `sites:write` | Renew a certificate |

## Databases

| Endpoint | Role | Token scope | What it does |
|---|---|---|---|
| `GET /api/servers/:id/databases` | any user | `databases:read` | List database engines |
| `POST /api/servers/:id/databases` | admin or developer | `databases:write` | Install an engine |
| `DELETE /api/servers/:id/databases/:dbId` | admin | `databases:write` | Remove an engine from GoPilot |
| `GET /api/servers/:id/databases/:dbId/instances` | any user | `databases:read` | List databases |
| `POST /api/servers/:id/databases/:dbId/instances` | admin or developer | `databases:write` | Create a database and user |
| `DELETE /api/servers/:id/databases/:dbId/instances/:instanceId` | admin | `databases:write` | Drop a database (PostgreSQL) |

## Docker

| Endpoint | Role | Token scope | What it does |
|---|---|---|---|
| `GET /api/servers/:id/docker/settings` | any user | `docker:read` | Get Docker settings |
| `PUT /api/servers/:id/docker/settings` | admin | `docker:write` | Change Docker settings |
| `POST /api/servers/:id/docker/projects/:projectId/run` | admin or developer | `docker:write` | Run a container with the hardened options |
| `POST /api/servers/:id/docker/projects/:projectId/scan` | admin or developer | `docker:write` | Scan an image |

## Files

| Endpoint | Role | Token scope | What it does |
|---|---|---|---|
| `GET /api/servers/:id/files` | any user | `files:read` | List a directory |
| `GET /api/servers/:id/files/read` | admin or developer | `files:read` | Read a file |
| `GET /api/servers/:id/files/download` | admin or developer | `files:read` | Download a file (8 MiB limit) |
| `PUT /api/servers/:id/files` | admin or developer | `files:write` | Write a file |
| `POST /api/servers/:id/files/upload` | admin or developer | `files:write` | Upload a file (8 MiB limit) |
| `POST /api/servers/:id/files/mkdir` | admin or developer | `files:write` | Create a directory |
| `POST /api/servers/:id/files/rename` | admin or developer | `files:write` | Rename or move |
| `POST /api/servers/:id/files/git-pull` | admin or developer | `files:write` | Run `git pull` in a directory |
| `DELETE /api/servers/:id/files` | admin | `files:write` | Delete a file |

## Backups

| Endpoint | Role | Token scope | What it does |
|---|---|---|---|
| `GET /api/backups` | any user | `backups:read` | List backup jobs (`?server_id=`) |
| `POST /api/backups` | admin | `backups:write` | Create a backup job |
| `GET /api/backups/:backupId/files` | any user | `backups:read` | List the archives of a job |
| `POST /api/backups/:backupId/run` | admin or developer | `backups:write` | Run a backup now |
| `POST /api/backups/:backupId/files/:fileId/test-restore` | admin or developer | `backups:write` | Check an archive without touching the original |
| `POST /api/backups/:backupId/restore` | admin | `backups:write` | Restore an archive over the original files (`confirm`) |

## Scheduled jobs

| Endpoint | Role | Token scope | What it does |
|---|---|---|---|
| `GET /api/servers/:id/cron` | any user | `cron:read` | List scheduled jobs |
| `POST /api/servers/:id/cron` | admin or developer | `cron:write` | Create a job |
| `POST /api/servers/:id/cron/:jobId/toggle` | admin or developer | `cron:write` | Turn a job on or off |
| `DELETE /api/servers/:id/cron/:jobId` | admin | `cron:write` | Delete a job |

## Monitoring

| Endpoint | Role | Token scope | What it does |
|---|---|---|---|
| `GET /api/servers/:id/monitor` | any user | `monitor:read` | Get monitoring settings |
| `PUT /api/servers/:id/monitor` | admin or developer | `monitor:write` | Change monitoring settings |
| `POST /api/servers/:id/monitor/collect` | admin or developer | `monitor:write` | Collect metrics now |
| `GET /api/servers/:id/monitor/history` | any user | `monitor:read` | Stored metrics of the last 1 to 24 hours |
| `GET /api/servers/:id/monitor/alerts` | any user | `monitor:read` | List alerts |
| `POST /api/servers/:id/monitor/alerts/:alertId/acknowledge` | any user | `monitor:write` | Acknowledge an alert |
| `GET /api/servers/:id/keepalive` | any user | `keepalive:read` | Get keep-alive settings |
| `PUT /api/servers/:id/keepalive` | admin or developer | `keepalive:write` | Change keep-alive settings |
| `POST /api/servers/:id/keepalive/run` | admin or developer | `keepalive:write` | Run the keep-alive job now |

## Server security

| Endpoint | Role | Token scope | What it does |
|---|---|---|---|
| `GET /api/servers/:id/security` | admin | `security:read` | Get the server's security settings |
| `POST /api/servers/:id/security/ufw` | admin | `security:write` | Turn the firewall on or off |
| `POST /api/servers/:id/security/port` | admin | `security:write` | Open or close a port |
| `POST /api/servers/:id/security/ssh-port` | admin | `security:write` | Change the SSH port |
| `POST /api/servers/:id/security/fail2ban` | admin | `security:write` | Turn Fail2Ban on or off |
| `POST /api/servers/:id/security/auto-updates` | admin | `security:write` | Turn automatic security updates on or off |
| `POST /api/servers/:id/security/root-password-login` | admin | `security:write` | Allow or forbid root login with a password |
| `POST /api/servers/:id/security/rollback/cancel` | admin | `security:write` | Confirm an SSH change so it is not reverted |

## Web terminal

| Endpoint | Role | Token scope | What it does |
|---|---|---|---|
| `GET /api/terminal/state` | admin | - | Is the web terminal enabled? |
| `POST /api/terminal/enable` | admin | - | Enable the web terminal |
| `POST /api/terminal/disable` | admin | - | Disable the web terminal |
| `POST /api/terminal/session` | admin | - | Get a one-time ticket for a terminal session |

## Audit log

| Endpoint | Role | Token scope | What it does |
|---|---|---|---|
| `GET /api/audit` | any user | - | Recent audit entries, newest first (`?limit=`) |
| `GET /api/audit/export` | admin | - | Download the full audit log (`?format=csv` or `json`) |

## Administration

| Endpoint | Role | Token scope | What it does |
|---|---|---|---|
| `GET /api/master/fingerprint` | public | - | The Master's CA fingerprint and signing key |
| `GET /api/admin/settings` | admin | - | Get the Master's settings |
| `PUT /api/admin/settings` | admin | - | Change the Master's settings |
| `GET /api/admin/vault/state` | admin | - | Vault state |
| `POST /api/admin/vault/unseal` | admin | - | Unseal the vault |
| `POST /api/admin/vault/seal` | admin | - | Seal the vault |
| `POST /api/admin/signing-keys/rotate` | admin | - | Rotate the command-signing key |
| `GET /api/admin/setup-token` | admin | - | Create a new setup token |

## Machine-readable description

A running Master serves an OpenAPI description at `/openapi.json` and an interactive page at `/docs`. It covers the most used endpoints. [Download the file](openapi.yaml).
