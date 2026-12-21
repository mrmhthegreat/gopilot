# Contributing to GoPilot

**Maintainer:** Hassaan Ahmad ([mrmhthegreat](https://github.com/mrmhthegreat)) — mrmhthegreat@gmail.com

Thank you for your interest in contributing to GoPilot! This project is built with a security-first mindset, so contributions must follow the guidelines below.

## Before You Start

- Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) to understand the design constraints.
- Read [SECURITY.md](SECURITY.md): report security issues privately as described there, never as public issues.

## Development Setup

```bash
git clone https://github.com/mrmhthegreat/gopilot.git
cd gopilot
go build ./...
go test ./...
golangci-lint run      # the same checks as CI
```

You need Go 1.26 or newer. The browser tests are described in [tests/e2e](https://github.com/mrmhthegreat/gopilot/tree/main/tests/e2e).

## Code Style

- Run `gofmt -w .` and `go vet ./...` before committing.
- Follow effective Go: https://go.dev/doc/effective_go.
- Comment every exported identifier.
- No secrets in code, logs, or commit messages.

## Pull Request Checklist

- [ ] Tests added for new behavior.
- [ ] `go test ./...` passes.
- [ ] `go vet ./...` passes.
- [ ] No secrets in logs.
- [ ] Input validation on every new endpoint/action.
- [ ] Documentation updated. A new API route needs a line in `docs/API.md`; a test checks this.
- [ ] `docs/THREAT_MODEL.md` updated if the change affects security.

## Security-First Rules

1. **No shell strings.** The Agent accepts only typed actions validated against strict schemas. Never add a `shell.exec` action.
2. **No secrets in args.** Use stdin, env vars, or files. Never pass secrets as command-line arguments.
3. **Validate everything.** Domains, paths, image names, ports: all validated before use.
4. **Least privilege.** New endpoints must declare a role and enforce it server-side.
5. **Defense in depth.** A single control failure must not compromise the system.

## Commit Messages

Use the conventional format:

```
type(scope): short description

Longer explanation if needed.
```

Types: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`, `security`.
