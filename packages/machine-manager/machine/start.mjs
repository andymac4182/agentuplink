/**
 * What a cloud machine runs: it has T3 Code ask to join its person's account,
 * once, and then serves it.
 *
 * `AGENTUPLINK_BOOT` is JSON with `join`, a pass that the relay takes once in
 * place of a person's yes, `env`, T3 Code's settings for the server, `git`, its
 * repository (git-access.mjs), and `wait`, files that have to be there first.
 * T3 Code never gets the account's sign-in.
 */

import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const STATE = join(homedir(), '.agentuplink');
/** T3 Code's own switch, which it has no command for (`PUBLISH_AGENT_ACTIVITY_SECRET`). */
const SAYS_WHEN_AT_WORK = join(homedir(), '.t3/userdata/secrets/cloud-publish-agent-activity.bin');
const ASKED = join(STATE, 'asked');

const boot = JSON.parse(process.env.AGENTUPLINK_BOOT ?? '{}');
delete process.env.AGENTUPLINK_BOOT;
const env = {
  ...process.env,
  T3CODE_RELAY_CONNECTOR_PATH: '/usr/local/bin/tunnel-exit-node',
  ...boot.env,
};

async function run(command, ...options) {
  const child = spawn(command, options, { env, stdio: 'inherit' });
  return new Promise((resolve) => child.once('exit', resolve));
}

while (!(boot.wait ?? []).every((file) => existsSync(file))) {
  await sleep(200);
}
mkdirSync(STATE, { recursive: true, mode: 0o700 });
if (boot.join !== undefined && !existsSync(ASKED)) {
  // The relay may be out of reach for a moment.
  for (let tries = 0; await run('t3', 'connect', '--for', boot.join) !== 0; tries += 1) {
    if (tries === 5) {
      throw new Error('T3 Code could not ask to join');
    }
    await sleep(2000 * 2 ** tries);
  }
  // A machine on which an agent works must not be paused as idle.
  writeFileSync(SAYS_WHEN_AT_WORK, 'true', { mode: 0o600 });
  writeFileSync(ASKED, '');
}
let isEnding = false;
let git;
/** Beside T3 Code, which goes on without it. */
function holdGit() {
  if (boot.git === undefined || isEnding) {
    return;
  }
  git = spawn(process.execPath, [join(import.meta.dirname, 'git-access.mjs'), 'serve'], {
    env: { ...env, AGENTUPLINK_GIT: JSON.stringify(boot.git) }, stdio: 'inherit',
  });
  git.once('exit', () => setTimeout(holdGit, 1000));
}
holdGit();
const serve = spawn('t3', ['serve', '--host', '127.0.0.1', '--port', '3773'], { env, stdio: 'inherit' });
for (const signal of ['SIGTERM', 'SIGINT']) {
  process.on(signal, () => {
    isEnding = true;
    git?.kill(signal);
    serve.kill(signal);
  });
}
serve.once('exit', (code) => process.exit(code ?? 1));
