/**
 * What a cloud machine runs: it links T3 Code to the person's account once, and
 * then serves it.
 *
 * `AGENTUPLINK_BOOT` is JSON with `env`, T3 Code's settings for the server, and
 * `wait`, files that have to be there first.
 */

import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, renameSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const STATE = join(homedir(), '.agentuplink');
const LINKED = join(STATE, 'linked');
/** Where to approve the machine, until it joins with a pass of its own. */
const APPROVE = join(STATE, 'approve');
const LINK_SECONDS = 15 * 60;

const boot = JSON.parse(process.env.AGENTUPLINK_BOOT ?? '{}');
delete process.env.AGENTUPLINK_BOOT;
const env = {
  ...process.env,
  T3CODE_RELAY_CONNECTOR_PATH: '/usr/local/bin/tunnel-exit-node',
  ...boot.env,
};

function put(file, content) {
  writeFileSync(`${file}.new`, content, { mode: 0o600 });
  renameSync(`${file}.new`, file);
}

async function link() {
  // It asks as if someone sat there, so it wants a terminal.
  const child = spawn('script', ['-qec', 't3 connect link --headless', '/dev/null'], {
    env: { ...env, TERM: 'dumb', COLUMNS: '1000' }, stdio: ['ignore', 'pipe', 'inherit'],
  });
  const timer = setTimeout(() => child.kill('SIGKILL'), LINK_SECONDS * 1000);
  let said = '';
  child.stdout.on('data', (data) => {
    process.stdout.write(data);
    if (said !== null) {
      said += data;
      const address = said.match(/https:\/\/[^\s\u001b]+(?=\s)/gu)?.find((it) => it.startsWith(env.T3CODE_RELAY_URL));
      if (address !== undefined) {
        put(APPROVE, address);
        said = null;
      }
    }
  });
  const code = await new Promise((resolve) => child.once('exit', resolve));
  clearTimeout(timer);
  if (code !== 0) {
    throw new Error(`T3 Code could not be linked (${code})`);
  }
  put(LINKED, '');
}

while (!(boot.wait ?? []).every((file) => existsSync(file))) {
  await sleep(200);
}
mkdirSync(STATE, { recursive: true, mode: 0o700 });
if (!existsSync(LINKED)) {
  await link();
}
const serve = spawn('t3', ['serve', '--host', '127.0.0.1', '--port', '3773'], { env, stdio: 'inherit' });
for (const signal of ['SIGTERM', 'SIGINT']) {
  process.on(signal, () => serve.kill(signal));
}
serve.once('exit', (code) => process.exit(code ?? 1));
