# Threat model

GoPilot can change your servers as root. This page explains what it protects, how, and what it cannot protect. No system is perfectly secure.

## What we assume

- The Master's machine is patched, has a firewall and is used only by people you trust.
- You choose a strong vault passphrase and keep it safe.
- The network between you, the Master and the servers may be hostile.
- Any single managed server may be taken over.
- Clocks are correct to within a few minutes.

## Attacks and defenses

### Someone on the internet finds the Master

- Creating the first admin needs a one-time setup token that is stored in a file on the Master.
- Passwords are hashed with Argon2id. Failed logins cause growing delays, and requests are limited per address.
- Two-factor authentication is available and can be required for everyone.
- All connections use TLS 1.3.

**What remains:** a weak password without two-factor authentication. Limit port 8443 to your own network if you can.

### Someone steals a session or API token

- Sessions last 15 minutes and renew with a token that works once. Using an old one ends the whole session.
- API tokens can be limited to certain actions or to reading, and can be revoked.
- The web terminal and admin pages never accept API tokens.

**What remains:** until it expires or is revoked, the token can do what its owner may do.

### A team member goes too far

- Users other than admins only reach servers they were given, with a role for each server.
- Deleting things needs the admin role.
- Actions are recorded in the audit log.

**What remains:** a developer on a server can deploy code there, and that code can do whatever the project's user can do.

### A managed server is taken over

- Every Agent has its own certificate and can only speak for its own server.
- An Agent cannot send commands to the Master or to other servers.
- Revoking its certificate closes the connection at once.

**What remains:** the attacker has that server, including the environment variables of the apps on it. Change those secrets.

### The Master is taken over

This is the worst case. With the vault open, the attacker can read stored secrets and send commands to every server. Agents still only accept the fixed actions, but those include deploying code and changing system settings.

Protect the Master like your most important server: no other services, restricted access, current updates, and audit log copies kept elsewhere.

### A deployed app or its dependencies are malicious

- Builds and apps run as a separate unprivileged user for each project, never as root.
- Builds do not see the Agent's own environment.
- Services cannot gain privileges and can only write to their own project.
- The Agent does not follow symbolic links out of the allowed directories.

**What remains:** the code can use the network, the CPU and any weakness in the kernel.

### A release is tampered with

- Releases are built by GitHub Actions and come with checksums, a cosign signature, a list of components and proof of where they were built.
- The installer refuses to continue if a check fails.

## Limits you should know

- **Backups stay on the server they came from.** Copy them elsewhere.
- **The audit log shows tampering but cannot prevent it.** Someone who controls the Master can replace the whole log. Compare it with your exports.
- **A vault key in a file** lets the Master start by itself, but anyone who can read that file can open the vault.
- **The first connection** to a new server relies on you comparing the SSH host key.

## Report a problem

Please do not open a public issue. Follow the [security policy](../SECURITY.md).
