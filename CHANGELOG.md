# Changelog

All notable changes to GoPilot. Versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-20

### Upgrade notes

- Set `GOPILOT_MASTER_PUBLIC_URL` to the address your servers use to reach the Master. Adding a server now stops with a clear message if it is missing.
- API tokens need the `sites:write` scope to change sites and certificates. `sites:read` is no longer enough.
- The command line tool asks you to log in again.

### Added

- A form in the web UI that creates the first admin.
- Monitoring settings and limits in the web UI, and alert channels (Slack, Telegram, email) in the admin settings.
- `gopilot server ssh` opens a session with your own SSH key. The command line tool renews its session, accepts server names, and checks the Master's certificate authority.
- The installer and the Docker image include the Agent, which the Master needs to set up servers.

### Security

- Python dependencies are installed as the project's user, no longer as root.
- Users only see servers, backups, projects and live updates of servers they have access to.
- Revoking an Agent or removing a server ends its connection immediately.
- The Agent no longer follows symbolic links out of the allowed directories when it creates new directories.
- Builds no longer receive the Agent's environment.
- Telegram tokens no longer appear in error logs.

### Fixed

- Deployments work on servers again: the Agent refused the project's `.env` file.
- A failed health check or restart now really returns to the previous release.
- Builds, backups and installations may take longer than 30 seconds.
- Private repositories and deploying a chosen commit work.
- Rolling back twice goes back two releases.
- Restoring a backup works for projects with hidden files and symbolic links, and keeps owners and permissions.
- Schedules such as `*/5 * * * *` and `0 9 * * 0-5` are accepted.
- A server no longer appears offline after its Agent reconnects.
- Alerts close when the problem is over, so the next one is reported.
- Saving the admin settings no longer overwrites the SMTP password.
- Old metrics are deleted after seven days.
- The exported audit log is valid CSV.
- Download links, image names and signature checks point to the right GitHub account.

## [0.1.3] - 2026-12-20

### Security

- A start command can no longer escape the project's user.

### Fixed

- Setting up a server over SSH stops after a time limit instead of hanging.
- A crash in a background job no longer stops the Master.
- Failed scheduled jobs are recorded as errors.

## [0.1.2] - 2026-12-20

### Added

- Deployments in the background with live logs, branch and commit selection, and deploy keys.
- Encrypted environment variables.
- MySQL, MongoDB and Redis databases.
- Editing Nginx sites, with HTTPS redirects and security headers.
- Backup retention and test restores.
- Audit log export, a policy that requires two-factor authentication, dark mode and a command palette.

### Security

- Sessions expire on the server.
- Containers cannot be started with dangerous options.
- Viewers can no longer read files.
- Request sizes are limited.

## [0.1.1] - 2026-12-18

### Added

- Scheduler for backups, scheduled jobs, monitoring and certificate renewal.
- Encrypted backups and restore.

### Security

- Agents pin the Master's certificate authority, and SSH changes revert unless confirmed.

## [0.1.0] - 2026-12-08

First public release.
