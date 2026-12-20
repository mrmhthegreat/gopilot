# GoPilot Deployment Guide

This guide covers deploying apps with GoPilot: Python, Node, Go, Rust, Laravel, and Docker.

## Project types

When you create a project, you choose a **deploy mode**:

- **Direct Go** — the app runs directly on the server under a systemd service.
- **Docker** — the app runs in a container with hardening flags.

## Direct Go deployments

### Supported runtimes

| Runtime | Versions | Build steps |
|---|---|---|
| Python | 3.10, 3.11, 3.12 | `git.clone` → `pip.install` (venv) → write `.env` → systemd unit |
| Node | 18, 20, 22 | `git.clone` → `npm.install` → `npm.build` → systemd unit |
| Go | any | `git.clone` → `go.build` → systemd unit |
| Rust | any | `git.clone` → `cargo.build --release` → systemd unit |
| Laravel/PHP | 8.1, 8.2, 8.3 | `git.clone` → `composer.install` → write `.env` → systemd unit |

### Sources

- **Git URL** — must be `https://...git` (validated).
- **Zip upload** — safe extraction with zip-slip protection.

### Zero-downtime deploy

```
/var/www/<project>/
  releases/
    20261208-143000/   <- new release
    20261208-120000/   <- previous release (rollback target)
  current -> releases/20261208-143000/   (symlink)
```

1. Build the new release in `releases/<timestamp>/`.
2. Health-check the new release (`GET http://127.0.0.1:PORT/healthz`).
3. If healthy: atomically swap the `current` symlink (`ln -sfn`).
4. Restart the systemd service.
5. If unhealthy: remove the new release, keep the previous one.

### Rollback

One-click rollback to the previous successful release. The symlink is swapped back and the service restarted.

### GitHub webhook auto-deploy

1. In your project settings, enable the webhook.
2. A per-project secret is generated (shown once — copy it).
3. In your GitHub repo, add a webhook to `https://your-master:8443/api/servers/:id/projects/:projectId/webhook` with the secret.
4. On every push, GitHub sends a webhook. GoPilot verifies the HMAC-SHA256 signature and triggers a deploy.

**Security:**
- The webhook only triggers a deploy of an **existing** project; it cannot create projects or change settings.
- The deploy goes through the same typed-action path as manual deploys.
- Webhook deploys are marked in the audit journal as "triggered by webhook from IP X".

### .env management

- Env vars are set from the UI and stored **vault-encrypted** at rest.
- They are decrypted only for the deploy, written to the release dir, and never logged.
- The masking slog handler redacts any field named `password`, `token`, `secret`, `key`, etc.

### Sandboxing (I3)

Build scripts (npm install, pip install, cargo build, go build, composer install) run **untrusted repo code**. They run in the Agent's sandboxed build worker as a **per-project unprivileged user** (`gopilot-<name>`), NOT as root. The generated systemd unit has:

```ini
User=gopilot-<name>
NoNewPrivileges=yes
ProtectSystem=strict
PrivateTmp=yes
```

## Docker deployments

### Sources

1. **Upload Dockerfile** — build from a Dockerfile you provide.
2. **Build from GitHub repo** — clone the repo and build the Dockerfile in it.
3. **Pull from Docker Hub image** — pull `username/image:tag`.

### Image pinning

- When you pull by tag, GoPilot resolves the digest and pins it. Subsequent deploys use the digest unless you explicitly re-pin.
- This prevents a later malicious push to the same tag from being used.

### Docker Hub credentials

- Stored in the vault, shown once, never displayed again.
- Login uses `docker login --password-stdin` with a temporary `DOCKER_CONFIG` directory.
- The password is **never** in process args or logs.

### Container hardening

Every `docker run` command includes ALL of these flags (always present, never optional):

```
--cap-drop ALL
--security-opt no-new-privileges
--memory <limit>
--cpus <limit>
--pids-limit <limit>
--restart <policy>
--read-only                    (when possible)
--network <per-project-network>
-p 127.0.0.1:HOST:CONTAINER    (bound to localhost ONLY)
```

- **No `--privileged`**, no `--network host`.
- **docker.sock is never exposed** to the web UI, containers, or users. Only the Agent talks to Docker via typed actions.
- Each Docker project gets its own network. Containers cannot reach each other unless explicitly connected.

### Optional Trivy scan

The UI offers an optional Trivy vulnerability scan of the image before deployment.

### Rollback

Rollback to the previous image tag. Old images and containers are cleaned up per a retention setting.

## Nginx + SSL

After deploying, use the **Sites** page to create an Nginx site that proxies to your app:

- **Static** — serves files directly.
- **PHP** — PHP-FPM.
- **Node** — reverse proxy to `127.0.0.1:3000`.
- **Python** — reverse proxy to `127.0.0.1:8000`.
- **Go** — reverse proxy to `127.0.0.1:8080`.
- **Laravel** — PHP-FPM with Laravel routing.

Then use the **SSL** page for 1-click Certbot. The Agent runs `certbot certonly --webroot` on the managed server (which has its own port 80). Auto-renew is enabled by default; you'll get an alert 7 days before expiry.

## Domain setup

1. Point your domain's A record to the server's IP.
2. Create the site in GoPilot.
3. Issue the SSL cert.
4. The domain check page shows: DNS IP, expected IP, SSL expiry, HTTP health.
