/**
 * A real container with the programs of machine/, a pretend GitHub and a pretend
 * relay.  `t3` is a script that only writes down its calls.
 */

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHmac, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { cpSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

import { DockerDriver, Manager, RedisStore, Vault, accessTicket } from '../src/index.ts';
import { PretendGitHub } from '../src/testing/index.ts';
import { DOCKER_TESTS } from './image.ts';
import { REDIS_URL } from './support.ts';

const IMAGE = 'agentuplink-git-test';
export const skip = (!DOCKER_TESTS && 'MACHINES_TEST_DOCKER is not 1') || (REDIS_URL === undefined && 'TEST_REDIS_URL is not set');

const T3 = `#!/usr/bin/env node
const { appendFileSync, mkdirSync } = require('node:fs');
mkdirSync(process.env.HOME + '/.t3/userdata/secrets', { recursive: true });
appendFileSync('/tmp/t3-calls', process.argv.slice(2).join(' ') + '\\n');
if (process.argv[2] === 'serve') {
  require('node:http').createServer((_, response) => response.end('{}')).listen(3773, '127.0.0.1');
  process.on('SIGTERM', () => process.exit(0));
}
`;

/** As machine/Dockerfile, with that script for T3 Code. */
function buildImage(): void {
  const folder = mkdtempSync(join(tmpdir(), 'git-image-'));
  const machine = fileURLToPath(new URL('../machine/', import.meta.url));
  for (const file of ['Dockerfile', 'start.mjs', 'access.mjs', 'setup.mjs']) {
    cpSync(join(machine, file), join(folder, file));
  }
  execFileSync('mkdir', ['-p', join(folder, 't3')]);
  writeFileSync(join(folder, 't3/t3'), T3, { mode: 0o755 });
  writeFileSync(join(folder, 'tunnel-exit-node'), '');
  try {
    execFileSync('docker', ['build', '-q', '--target', 'machine', '-t', IMAGE, folder], { stdio: ['ignore', 'ignore', 'inherit'] });
  } finally {
    rmSync(folder, { recursive: true });
  }
}

/** Machines share this computer's network, where only one T3 Code gets its port: one test at a time, of all files. */
async function alone(t: TestContext): Promise<void> {
  for (;;) {
    const turn = createServer().listen(37_730, '127.0.0.1');
    if (await once(turn, 'listening').then(() => true, () => false)) {
      t.after(() => turn.close());
      return;
    }
    await sleep(200);
  }
}

export async function realMachine(t: TestContext, change: (github: PretendGitHub) => void = () => {}) {
  buildImage();
  const secret = randomBytes(32).toString('base64');
  // A remote on the machine itself is no safe place for work, so this one has another address.
  const github = await PretendGitHub.start(execFileSync('docker', [
    'network', 'inspect', 'bridge', '--format', '{{(index .IPAM.Config 0).Gateway}}',
  ], { encoding: 'utf8' }).trim());
  change(github);
  github.add('example/app', 'feature');
  github.add('example/other');
  github.installed.add('example/app').add('example/other');
  const namespace = `git-${randomBytes(4).toString('hex')}`;
  const driver = new DockerDriver({ network: 'host' });
  const store = await RedisStore.connect(REDIS_URL ?? '', namespace, () => {});
  const logs: string[] = [];

  // The part of the relay: whose ticket it is, by the manager's signature.
  const swaps: { ticket: string; status: number }[] = [];
  let manager: Manager;
  const relay = createServer(async (request, response) => {
    const parts: Buffer[] = [];
    for await (const part of request as AsyncIterable<Buffer>) {
      parts.push(part);
    }
    const { ticket } = JSON.parse(Buffer.concat(parts).toString()) as { ticket: string };
    const [payload = '', signature] = ticket.split('.');
    const right = createHmac('sha256', secret).update(`agentuplink-machine-access-v1\n${origin}\n${payload}`).digest('base64url');
    assert.equal(signature, right);
    const said = JSON.parse(Buffer.from(payload, 'base64url').toString()) as Record<string, string>;
    const answer = await manager.takeAccess({ tenant: 'acme', user: said['account'] ?? '' }, said['machine'] ?? '', said['ticket'] ?? '')
      .then((body) => ({ status: 200, body: body as object }), () => ({ status: 403, body: {} }));
    swaps.push({ ticket, status: answer.status });
    response.writeHead(answer.status).end(JSON.stringify(answer.body));
  }).listen(0, '127.0.0.1');
  await once(relay, 'listening');
  const origin = `http://127.0.0.1:${(relay.address() as AddressInfo).port}`;
  manager = new Manager({
    store,
    vault: new Vault(randomBytes(32)),
    installation: namespace,
    drivers: { docker: { needsKey: false, open: () => driver } },
    boot: (_, git) => JSON.stringify({ join: 'pass@machine.invalid', env: {}, git }),
    accessTicket: ({ id, user }, ticket, expiresAt) => accessTicket(secret, { origin, account: user, machine: id, expiresAt }, ticket),
    github: github.server,
    log: (event, about) => logs.push(JSON.stringify({ event, ...about })),
  });
  const containers = (): string[] => execFileSync(
    'docker', ['ps', '-aq', '--no-trunc', '--filter', `label=dev.agentuplink.owner=${namespace}.acme`], { encoding: 'utf8' },
  ).split('\n').filter((it) => it !== '');
  t.after(async () => {
    const left = containers();
    if (left.length > 0) {
      execFileSync('docker', ['rm', '-f', ...left], { stdio: 'ignore' });
    }
    relay.closeAllConnections();
    relay.close();
    await store.close();
    await github.stop();
  });
  await alone(t);

  const admin = { tenant: 'acme', origin, user: 'admin', admin: true };
  const ann = { ...admin, user: 'ann', admin: false };
  await manager.changeProvider(admin, { driver: 'docker' });
  await manager.changeSettings(admin, {
    image: { kind: 'oci', ref: IMAGE }, sizes: { small: { values: { cpus: 1, memoryGb: 1 } } },
    repositories: ['github.com/example/*'],
  });
  await manager.changeGitHub(admin, { clientId: github.clientId, privateKey: github.privateKey });
  const { id } = await manager.start(ann, {
    requestId: 'one', size: 'small', repository: 'github.com/example/app', branch: 'feature',
  });
  const see = async () => {
    const { machines: [machine] } = await manager.list(ann);
    assert.ok(machine !== undefined);
    return machine;
  };
  const until = async (what: string, holds: () => Promise<boolean>): Promise<void> => {
    for (const end = Date.now() + 60_000; ; await sleep(200)) {
      await manager.tick();
      if (await holds()) {
        return;
      }
      assert.ok(Date.now() < end, `${what}: ${JSON.stringify(await see())} ${logs.slice(-5).join('\n')}`);
    }
  };
  const inside = async (command: string): Promise<{ exitCode: number; output: string }> => (
    driver.run(containers()[0] ?? '', ['sh', '-c', `${command} 2>&1`], 40)
  );
  const right = async (command: string): Promise<string> => {
    const { exitCode, output } = await inside(command);
    assert.equal(exitCode, 0, `${command}: ${output}`);
    return output.trim();
  };
  return { github, manager, store, logs, swaps, containers, admin, ann, id, see, until, inside, right, driver };
}
