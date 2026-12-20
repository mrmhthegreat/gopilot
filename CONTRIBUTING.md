# Contributing to GoPilot

**Maintainer:** [mhmhthegreat](https://github.com/mhmhthegreat)

Thank you for your interest in contributing to GoPilot! This project is built with a security-first mindset, so contributions must follow the guidelines below.

## Before You Start

- Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) to understand the design constraints.
- Read [SECURITY.md](SECURITY.md) — report security issues privately as described there, never as public issues.

## Development Setup

```bash
git clone https://github.com/mhmhthegreat/gopilot.git
cd gopilot
go mod tidy
go build ./...
go test ./...
```

Requirements: Go 1.26+.

## Code Style

- Run `gofmt -s .` and `go vet ./...` before committing.
- Follow effective Go: https://go.dev/doc/effective_go.
- Comment every exported identifier (beginner-friendly explanations welcome).
- No secrets in code, logs, or commit messages. The masking slog handler is mandatory for any logger that might see secret values.

## Pull Request Checklist

- [ ] Tests added for new behavior.
- [ ] `go test ./...` passes.
- [ ] `go vet ./...` passes.
- [ ] No secrets in logs (verify with the masking handler).
- [ ] Input validation on every new endpoint/action.
- [ ] Documentation updated (docs/, API.md, etc.).
- [ ] SECURITY.md updated if the change affects the threat model.

## Security-First Rules

1. **No shell strings.** The Agent accepts only typed actions validated against strict schemas. Never add a `shell.exec` action.
2. **No secrets in args.** Use stdin, env vars, or files. Never pass secrets as command-line arguments.
3. **Validate everything.** Domains, paths, image names, ports — all validated before use.
4. **Least privilege.** New endpoints must declare a role and enforce it server-side.
5. **Defense in depth.** A single control failure must not compromise the system.

## Commit Messages

Use the conventional format:

```
type(scope): short description

Longer explanation if needed.
```

Types: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`, `security`.
