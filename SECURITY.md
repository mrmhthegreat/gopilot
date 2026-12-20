# Security policy

## Report a vulnerability

**Please do not open a public issue.** Use one of these:

- [Private vulnerability reporting on GitHub](https://github.com/mrmhthegreat/gopilot/security/advisories/new)
- Email: **mrmhthegreat@gmail.com**

Please include what the problem is, how to reproduce it, and which version you use.

## What happens next

| Severity | First reply | Goal for a fix |
|---|---|---|
| Critical | 48 hours | 7 days |
| High | 48 hours | 14 days |
| Medium | 48 hours | 30 days |
| Low | 48 hours | when possible |

Please give us up to 90 days before you publish the details. We will credit you if you like.

## Supported versions

Security fixes go into the latest release. Please update before you report a problem.

## How GoPilot is protected

The [threat model](docs/THREAT_MODEL.md) explains the design, the attacks it considers and the risks that remain.

Every change is tested and scanned with `gosec` and `govulncheck`. The reasons for the few disabled `gosec` rules are in `.gosec.config`.
