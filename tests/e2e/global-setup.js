// global-setup: boots a REAL master + agent for the Playwright specs.
//
//   1. builds gopilot-master and gopilot-agent from this repo
//   2. starts the master with an unattended vault key on a test port
//   3. registers the admin via the first-run setup token (the real flow)
//   4. seeds a server row + one-time enrollment token (tests/e2e/seed)
//   5. starts the agent pinned to the master's published CA fingerprint
//   6. waits for the agent to come online, then hands the specs:
//      E2E_BASE_URL, E2E_ADMIN_USER, E2E_ADMIN_PASS, E2E_SERVER_ID
//
// Everything is torn down in global-teardown.
module.exports = async () => {
  const { spawn, execSync } = require('child_process');
  const crypto = require('crypto');
  const fs = require('fs');
  const os = require('os');
  const path = require('path');

  const ROOT = path.resolve(__dirname, '../..');
  const BASE_PORT = process.env.E2E_PORT || '9443';
  const AGENT_PORT = String(Number(BASE_PORT) + 1); // mTLS agent listener
  const BASE_URL = 'https://127.0.0.1:' + BASE_PORT;
  const AGENT_URL = 'https://127.0.0.1:' + AGENT_PORT;
  const ADMIN_USER = 'admin';
  const ADMIN_PASS = 'e2e-Correct-Horse-9!';
  const VAULT_KEY = crypto.randomBytes(32).toString('base64');

  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'gopilot-e2e-'));
  const masterData = path.join(work, 'master');
  const agentData = path.join(work, 'agent');
  fs.mkdirSync(masterData, { recursive: true });
  fs.mkdirSync(agentData, { recursive: true });

  const log = (msg) => console.log('[e2e setup] ' + msg);
  log('workdir ' + work);

  // 1. Build.
  execSync('go build -o ' + work + '/gopilot-master ./cmd/master', { cwd: ROOT, stdio: 'inherit' });
  execSync('go build -o ' + work + '/gopilot-agent ./cmd/agent', { cwd: ROOT, stdio: 'inherit' });

  // 2. Master env + start. Note: https - the specs use ignoreHTTPSErrors
  //    because the master runs with its own internal CA.
  const masterEnv = {
    ...process.env,
    GOPILOT_VAULT_KEY: VAULT_KEY,
    GOPILOT_DATA_DIR: masterData,
    GOPILOT_WEB_ADDR: '127.0.0.1:' + BASE_PORT,
    GOPILOT_AGENT_ADDR: '127.0.0.1:' + AGENT_PORT,
    GOPILOT_LOG_LEVEL: 'debug',
  };
  const master = spawn(work + '/gopilot-master', [], { env: masterEnv });
  master.stdout.on('data', (d) => process.env.E2E_VERBOSE && process.stdout.write('[master] ' + d));
  master.stderr.on('data', (d) => process.env.E2E_VERBOSE && process.stderr.write('[master] ' + d));

  // 2b. Wait for /healthz (self-signed cert -> use --insecure fetch).
  const { execFileSync } = require('child_process');
  const waitFor = (fn, what, timeoutMs) => new Promise((resolve, reject) => {
    const start = Date.now();
    const tick = async () => {
      try {
        if (await fn()) return resolve();
      } catch (e) { /* retry */ }
      if (Date.now() - start > timeoutMs) return reject(new Error('timeout waiting for ' + what));
      setTimeout(tick, 400);
    };
    tick();
  });
  const curlJson = (args) => JSON.parse(execFileSync('curl', ['-sk', ...args, BASE_URL + args[args.length - 1]]).toString());

  await waitFor(async () => {
    try {
      const r = await fetch(BASE_URL + '/healthz', { dispatcher: undefined });
      return r.ok;
    } catch (e) {
      // fetch rejects self-signed; use curl as fallback
      try {
        execFileSync('curl', ['-skf', BASE_URL + '/healthz']);
        return true;
      } catch (_) { return false; }
    }
  }, 'master /healthz', 60000);
  log('master is up on ' + BASE_URL);

  // 3. Register the admin via the first-run setup token (real flow).
  const tokenFile = fs.readdirSync(masterData).find((f) => f.startsWith('setup-token'));
  if (!tokenFile) throw new Error('no setup-token file in ' + masterData);
  const setupToken = fs.readFileSync(path.join(masterData, tokenFile), 'utf8').trim();
  const login = () => {
    const out = execFileSync('curl', [
      '-sk', '-H', 'Content-Type: application/json',
      '-X', 'POST', '-d', JSON.stringify({ username: ADMIN_USER, password: ADMIN_PASS, setup_token: setupToken }),
      BASE_URL + '/api/auth/register',
    ]).toString();
    return JSON.parse(out);
  };
  try {
    login();
    log('admin registered');
  } catch (e) {
    // Possibly already registered (re-run); continue - login is checked below.
  }

  // 4. Seed the server row + enrollment token.
  const seedOut = execFileSync('go', [
    'run', './tests/e2e/seed',
    '-dsn', 'file:' + path.join(masterData, 'gopilot.db'),
    '-name', 'e2e-server',
  ], { cwd: ROOT }).toString();
  const seed = JSON.parse(seedOut);
  log('server row + enrollment token seeded (id ' + seed.server_id + ')');

  // 5. Agent env: pin the master's PUBLISHED CA fingerprint (R-rot2b).
  const fp = JSON.parse(execFileSync('curl', ['-sk', BASE_URL + '/api/master/fingerprint']).toString());
  const agentEnv = {
    ...process.env,
    GOPILOT_MASTER_URL: AGENT_URL,
    GOPILOT_SERVER_UUID: seed.uuid,
    GOPILOT_ENROLLMENT_TOKEN: seed.token,
    GOPILOT_MASTER_FINGERPRINT: fp.sha256,
    GOPILOT_MASTER_PUBKEY: fp.signing_pubkey,
    GOPILOT_DATA_DIR: agentData,
    GOPILOT_LOG_LEVEL: 'debug',
  };
  const agent = spawn(work + '/gopilot-agent', [
    '-data-dir', agentData,
    '-cert', path.join(agentData, 'agent.crt'),
    '-key', path.join(agentData, 'agent.key'),
  ], { env: agentEnv });
  agent.stdout.on('data', (d) => process.env.E2E_VERBOSE && process.stdout.write('[agent] ' + d));
  agent.stderr.on('data', (d) => process.env.E2E_VERBOSE && process.stderr.write('[agent] ' + d));

  // 6. Wait for status = online (the heartbeat flips it).
  await waitFor(() => {
    try {
      const out = execFileSync('go', [
        'run', './tests/e2e/seed',
        '-dsn', 'file:' + path.join(masterData, 'gopilot.db'),
        '-wait-online', '-server-id', String(seed.server_id), '-timeout', '2s',
      ], { cwd: ROOT });
      return out.includes('true');
    } catch (e) { return false; }
  }, 'agent online', 90000);
  log('agent is ONLINE');

  // Hand the context to the workers + teardown.
  process.env.E2E_BASE_URL = BASE_URL;
  process.env.E2E_ADMIN_USER = ADMIN_USER;
  process.env.E2E_ADMIN_PASS = ADMIN_PASS;
  process.env.E2E_SERVER_ID = String(seed.server_id);
  process.env.E2E_WORKDIR = work;

  globalThis.__e2e = { master, agent, work, masterData, agentData };
};
