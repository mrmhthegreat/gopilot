# Deployments

GoPilot builds your app on the server from a Git repository, runs it as a systemd service, checks that it works, and goes back to the previous version if it does not.

## Create a project

Open a server, then **Deploy, Create Project**.

| Field | What to enter |
|---|---|
| Name | Lowercase letters, digits and dashes. The service is called `gopilot-<name>`. |
| Runtime | Python, Node, Go, Rust or Laravel |
| Version | For Python (3.10 to 3.12), Node (18, 20, 22) and Laravel/PHP (8.1 to 8.3) |
| Git URL | `https://github.com/you/app.git`, or `ssh://git@github.com/you/app.git` for a private repository |
| Port | The port your app listens on. GoPilot uses it for the health check. |

Then press **Deploy**. The log shows every step while it runs.

## What each runtime does

| Runtime | Build | Default start command |
|---|---|---|
| Python | creates a virtual environment, installs `requirements.txt` | `python app.py` |
| Node | `npm install`, then `npm run build` if there is a build script | `node dist/server.js` |
| Go | `go build` | the built program |
| Rust | `cargo build --release` | `target/release/app` |
| Laravel | `composer install` | `php artisan serve` on the project's port |

The language tools must already be installed on the server.

If the default does not fit, set your own start command through the [API](API.md#projects-and-deployments). It runs in the release directory and must begin with a command name or an absolute path:

```bash
curl -X PUT https://<master>:8443/api/servers/1/projects/1 \
  -H "Authorization: Bearer gp_tok_..." -H "Content-Type: application/json" \
  -d '{"start_command": "/usr/bin/node /var/www/myapp/current/server.js"}'
```

## What happens during a deployment

1. The code is cloned and built in a new directory. The running version is not touched. If the build fails, the deployment stops here.
2. The `current` link is switched to the new release and the service restarts.
3. GoPilot requests `http://127.0.0.1:<port>/healthz` for up to 30 seconds.
4. If the app does not answer, or answers with an error, the previous release is started again.

An app without a `/healthz` page counts as healthy as soon as it answers. Without a port there is no health check.

```text
/var/www/myapp/
  .env
  current -> releases/20261220-123945-ecb12a8e
  releases/
    20261220-123858-bd46addd/
    20261220-123945-ecb12a8e/
```

## Roll back

**Rollback** starts the release that was deployed before the current one. Press it again to go back one more.

## Environment variables

Open **Env** on the project. Names use capital letters, digits and underscores. Values are stored encrypted and never shown again. They are written to the project's `.env` file, which only root can read, at the next deployment.

## Private repositories

Create a deploy key for the project, then add the public key from the reply to the repository on GitHub or GitLab. Read access is enough.

```bash
curl -X POST https://<master>:8443/api/servers/1/projects/1/deploy-key \
  -H "Authorization: Bearer gp_tok_..."
```

Use the `ssh://` address of the repository. The private key is stored encrypted and is on the server only while the code is cloned.

## Deploy on every push

1. Create the webhook secret. It is shown once.

   ```bash
   curl -X POST https://<master>:8443/api/servers/1/projects/1/webhook/setup \
     -H "Authorization: Bearer gp_tok_..." -H "Content-Type: application/json" -d '{}'
   ```

2. In the GitHub repository, open **Settings, Webhooks, Add webhook**.
3. Payload URL: `https://<master>:8443/api/servers/<server id>/projects/<project id>/webhook`
4. Content type: `application/json`. Secret: the one from step 1.

Pushes to the project's branch start a deployment. Other branches are ignored. Requests without a valid signature are rejected.

GitHub must be able to reach the Master and trust its certificate, so put a proxy with a public certificate in front of port 8443.

## How builds are isolated

Build scripts and your app run as an unprivileged user that exists only for that project, never as root. The service runs with `NoNewPrivileges`, a private `/tmp` and a read-only file system outside the project directory.

A project's user can still use the network and the server's CPU and memory. Only deploy code you trust.

## Put a domain in front

1. Point the domain's A record at the server.
2. Create a site under **Sites** and pick the template for your app.
3. Request a certificate under **SSL**. Let's Encrypt must reach the server on port 80.

Certificates renew themselves. You get an alert if a renewal fails.

## Not supported yet

- Deploying from an uploaded zip file
- Building Docker images as part of a project
