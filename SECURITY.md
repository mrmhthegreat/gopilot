# GoPilot Security Policy

**Maintainer:** mhmhthegreat
**Security contact:** mrmhthegreat@gmail.com

## Reporting a Vulnerability

**Do NOT open a public GitHub issue for security vulnerabilities.**

Report vulnerabilities either:

1. By email to **mrmhthegreat@gmail.com**, or
2. Via [GitHub private vulnerability reporting](https://github.com/mhmhthegreat/gopilot/security/advisories/new).

Please include:
- A description of the issue and its impact.
- Steps to reproduce (proof of concept, if possible).
- Affected version(s).
- Suggested fix (optional).

## Response Time Goals

| Severity | Acknowledgment | Initial assessment | Fix target |
|---|---|---|---|
| Critical | 48 hours | 5 business days | 7 days |
| High | 48 hours | 5 business days | 14 days |
| Medium | 48 hours | 5 business days | 30 days |
| Low | 48 hours | best effort | best effort |

Public disclosure: after a fix is released, or after 90 days if no fix is forthcoming (coordinated disclosure).

## Supported Versions

| Version | Supported |
|---|---|
| Latest release | Yes (active support) |
| Previous minor | Yes (security fixes only) |
| Older | No (upgrade required) |

## Threat Model

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the full threat model, attacker profiles, invariants, and residual risks.

## Security Design Principles

- **"100% secure" is not claimed.** Every feature has a documented residual risk.
- **Secure defaults.** Dangerous features (web terminal, root password disable, keep-alive) are OFF by default.
- **Least privilege.** Agents cannot command each other. Developers cannot delete servers. Viewers see only dashboards.
- **Defense in depth.** A single failure must not be sufficient to compromise the system.

## Key Invariants

1. **I1:** One compromised Agent never gives access to other servers or the Master.
2. **I2:** Secrets never appear in logs, process arguments, or UI after being saved.
3. **I3 (honest):** No arbitrary shell, but deploys run untrusted code, sandboxed. Builds and apps run as per-project unprivileged users with systemd hardening.

## Static-analysis rule exclusions

CI runs `gosec -tests=false -conf .gosec.config ./...` and
`govulncheck ./...` (which must report zero reachable vulnerabilities).
The checked-in `.gosec.config` suppresses the following rules **at the
rule level**, each with the reason. Everything else stays active and any
finding that is reviewed as intentional carries an inline `#nosec`
justification in the source (e.g. the TOFU pin check's
`InsecureSkipVerify`, RFC 6238 TOTP's mandated SHA-1, keep-alive
scheduling jitter using math/rand).

| Rule | Why it is excluded repo-wide |
|---|---|
| G104 (unhandled errors) | Deliberate best-effort calls (audit writes, notification fan-out, log pruning) are logged and intentionally ignored — failing a request because its audit row could not be written would turn the audit trail into a denial-of-service vector. |
| G115 (integer conversion) | Every flagged conversion is a reviewed bounded case (wall-clock seconds, small loop counters). |
| G204 (subprocess with variable) | The typed-action executor runs a fixed allowlist of binaries (`git`, `npm`, `pip`, `systemctl`, …) with per-action validated argument arrays — never a shell. Non-obvious sites carry per-line `#nosec` comments. |
| G301/G306 (file permissions) | Directories are 0755 and non-secret files 0644 by design (shared project trees, world-readable unit files); secrets (`.env`, deploy keys, vault data) are explicitly 0600. |
| G304 (file inclusion via variable) | Every agent-side file operation passes `validatePath` (lexical allowlist **plus** `EvalSymlinks` re-check); master-side paths come from operator configuration, never from requests. |
| G305 (file traversal on extract) | The flagged functions *are* the zip-slip guard itself — the rule fires on the protection, not a bypass. |
| G703 (taint analysis) | Remaining hits are constant, operator-set paths (`/etc/ssh/sshd_config`, the `-config-file` flag) that no request can influence. |
| G505 (SHA-1 import) | RFC 6238 TOTP is defined over HMAC-SHA1; the "weakness" is the protocol, not a choice we can change without breaking authenticator compatibility. |

If you add code that trips one of these rules for a *new* reason, do not
rely on the exclusion — annotate it with `#nosec` and a justification so
reviewers see the analysis.
