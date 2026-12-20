# GoPilot end-to-end tests (Playwright)

These specs run against a REAL master + agent booted from this repository:

1. `gopilot-master` starts with an unattended vault key on a test port.
2. The admin user is registered through the real first-run setup-token flow.
3. A server row + one-time enrollment token are seeded (`./seed/main.go`).
4. `gopilot-agent` enrolls over mTLS, pinning the master's published CA
   fingerprint (the R-rot2b flow).
5. The specs drive the login form, the add-server page (honesty contract),
   and the web terminal (a live PTY round-trip).

## Run locally

```bash
go build ./cmd/master ./cmd/agent        # sanity build (global-setup rebuilds them)
cd tests/e2e
npm install
npx playwright install chromium
npm test
```

Set `E2E_VERBOSE=1` to stream master/agent logs, `E2E_PORT` to change the port.

## What each spec proves

- `login.spec.js` — wrong credentials show a real error; correct ones reach
  the dashboard; the session-expired notice renders.
- `add-server.spec.js` — the cloud-provider form is visibly not-implemented
  (disabled + badge); the SSH bootstrap reports honest failures.
- `terminal.spec.js` — with a live agent, a PTY opens and a typed command
  round-trips browser -> master -> agent -> shell -> back.

CI runs this suite in `.github/workflows/ci.yml` (`e2e` job).
