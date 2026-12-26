/**
 * The program that a machine runs for git, in a real container, with a pretend
 * GitHub and a pretend relay.  `t3` is a script that only writes down its calls.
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
import { it } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

import { DockerDriver, Manager, RedisStore, Vault, accessTicket } from '../src/index.ts';
import { PretendGitHub } from '../src/testing/index.ts';
import { DOCKER_TESTS } from './image.ts';
import { REDIS_URL } from './support.ts';

const IMAGE = 'agentuplink-git-test';
const skip = (!DOCKER_TESTS && 'MACHINES_TEST_DOCKER is not 1') || (REDIS_URL === undefined && 'TEST_REDIS_URL is not set');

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
  for (const file of ['Dockerfile', 'start.mjs', 'access.mjs']) {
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

it('a machine fetches its repository, pushes to it, and keeps no token', { skip, timeout: 240_000 }, async (t) => {
  buildImage();
  const secret = randomBytes(32).toString('base64');
  // A remote on the machine itself is no safe place for work, so this one has another address.
  const github = await PretendGitHub.start(execFileSync('docker', [
    'network', 'inspect', 'bridge', '--format', '{{(index .IPAM.Config 0).Gateway}}',
  ], { encoding: 'utf8' }).trim());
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

  const admin = { tenant: 'acme', origin, user: 'admin', admin: true };
  const ann = { ...admin, user: 'ann', admin: false };
  await manager.changeProvider(admin, { driver: 'docker' });
  await manager.changeSettings(admin, {
    image: { kind: 'oci', ref: IMAGE }, sizes: { small: { cpus: 1, memoryGb: 1, diskGb: 1 } },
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

  const began = Date.now();
  await until('it is fetched', async () => (await see()).checkout === 'ready');
  t.diagnostic(`fetched ${((Date.now() - began) / 1000).toFixed(1)} s after it was asked for`);
  assert.equal(await right('git -C /workspace/app branch --show-current'), 'feature');
  assert.match(await right('cat /tmp/t3-calls'), /^project add \/workspace\/app$/mu);

  await right('cd /workspace/app && echo hello > notes.txt && git add . && git commit -qm "From a machine" && git push -q');
  assert.equal(
    github.last('example/app', 'feature'),
    'our-machines[bot] <42+our-machines[bot]@users.noreply.github.com> From a machine',
  );
  // The App has the other repository too, and this machine has not.
  assert.notEqual((await inside(`GIT_TERMINAL_PROMPT=0 git ls-remote ${github.url}/example/other`)).exitCode, 0);
  assert.notEqual((await inside(`node /opt/agentuplink/access.mjs give ${swaps[0]?.ticket}`)).output.includes('"hasAccess":true'), true);
  assert.deepEqual(swaps.map(({ status }) => status), [200, 403]);

  /** Wherever a snapshot, an image or a log could have it. */
  const isNowhere = async (): Promise<void> => {
    const [container = ''] = containers();
    const kept = [
      execFileSync('docker', ['export', container], { maxBuffer: 4 * 1024 ** 3 }),
      execFileSync('docker', ['logs', container], { encoding: 'buffer', stdio: ['ignore', 'pipe', 'pipe'] }),
      execFileSync('docker', ['inspect', container]),
      Buffer.from(logs.join('\n')),
      Buffer.from(JSON.stringify([await store.machines('acme', null), await store.customer('acme')])),
    ];
    for (const token of github.issued) {
      assert.deepEqual(kept.map((it) => it.includes(token.slice(0, 40))), kept.map(() => false));
    }
  };
  await isNowhere();
  assert.ok(!(await right('cat /proc/*/environ /proc/*/cmdline 2>/dev/null | tr "\\0" "\\n" || true')).includes('ghs_'));

  await manager.pause(ann, id);
  await until('it is paused', async () => (await see()).state === 'paused');
  const paused = await see();
  assert.deepEqual([paused.unsaved, paused.work], [0, []], 'the look could ask the remote');
  assert.deepEqual([github.tokens.size, github.ended], [0, github.issued]);
  await isNowhere();

  await manager.resume(ann, id);
  await until('it has access again', async () => github.issued.length === 2 && (await see()).state === 'running');
  await until('it can push', async () => (
    await inside('cd /workspace/app && git commit -q --allow-empty -m "After a pause" && git push -q')
  ).exitCode === 0);
  assert.match(github.last('example/app', 'feature'), /After a pause$/u);

  // Its power is cut, so it cannot end its token, and it starts anew without its memory.
  execFileSync('docker', ['kill', ...containers()], { stdio: 'ignore' });
  await isNowhere();
  await manager.sweep();
  assert.equal((await see()).state, 'paused');
  await manager.resume(ann, id);
  await until('it has access once more', async () => github.issued.length >= 3 && (await see()).checkout === 'ready');
  assert.equal((await right('cat /tmp/t3-calls')).split('\n').filter((it) => it.startsWith('project')).length, 1);

  await manager.remove(ann, id, { confirmed: ['unsaved_work'] });
  await until('it is deleted', async () => (await see()).state === 'deleted');
  // GitHub ends that one within the hour.
  assert.deepEqual([...github.tokens.keys()], [github.issued[1]]);
});
