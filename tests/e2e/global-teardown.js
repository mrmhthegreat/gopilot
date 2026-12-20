// global-teardown: stop the master + agent spawned by global-setup.
module.exports = async () => {
  const g = globalThis.__e2e;
  if (!g) return;
  for (const p of [g.agent, g.master]) {
    if (p && !p.killed) {
      try { p.kill('SIGTERM'); } catch (e) { /* already gone */ }
    }
  }
  await new Promise((r) => setTimeout(r, 500));
  console.log('[e2e teardown] master + agent stopped');
};
