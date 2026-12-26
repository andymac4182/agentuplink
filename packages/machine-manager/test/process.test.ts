/**
 * The program itself, with real containers: several people with 30 machines
 * each, and a manager that is killed on the way.
 */

import assert from 'node:assert/strict';
import { type ChildProcess, execFileSync, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { it } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

import type { MachineView } from '../src/index.ts';
import { DOCKER_TESTS, IMAGE, buildImage } from './image.ts';
import { REDIS_URL } from './support.ts';

const PORT = 7461;
const PEOPLE = ['ann', 'bob', 'cat', 'dan'];
const EACH = Number(process.env['MACHINES_TEST_EACH'] ?? 30);
const MAIN = fileURLToPath(new URL('../src/main.ts', import.meta.url));

const skip = (!DOCKER_TESTS && 'MACHINES_TEST_DOCKER is not 1') || (REDIS_URL === undefined && 'TEST_REDIS_URL is not set');

it('several people have 30 machines each, and lose none to a crash', { skip, timeout: 280_000 }, async (t) => {
  buildImage();
  const directory = mkdtempSync(join(tmpdir(), 'machines-'));
  const secret = randomBytes(32).toString('base64');
  writeFileSync(join(directory, 'relay'), secret, { mode: 0o600 });
  writeFileSync(join(directory, 'vault'), randomBytes(32).toString('base64'), { mode: 0o600 });
  const namespace = `test-${randomBytes(4).toString('hex')}`;
  const owner = `${namespace}.acme`;
  const containers = (): string[] => execFileSync(
    'docker', ['ps', '-aq', '--filter', `label=dev.agentuplink.owner=${owner}`], { encoding: 'utf8' },
  ).split('\n').filter((it) => it !== '');

  const open = (): ChildProcess => spawn(process.execPath, [MAIN], {
    stdio: ['ignore', 'ignore', 'inherit'],
    env: {
      PATH: process.env['PATH'],
      MACHINES_NAMESPACE: namespace,
      MACHINES_LISTEN: `127.0.0.1:${PORT}`,
      MACHINES_RELAY_SECRET_FILE: join(directory, 'relay'),
      MACHINES_VAULT_KEY_FILE: join(directory, 'vault'),
      MACHINES_REDIS_URL: REDIS_URL,
      MACHINES_DOCKER: '1',
    },
  });
  let manager = open();
  t.after(() => {
    manager.kill('SIGKILL');
    const left = containers();
    if (left.length > 0) {
      execFileSync('docker', ['rm', '-f', ...left], { stdio: 'ignore' });
    }
    rmSync(directory, { recursive: true, force: true });
  });

  const ask = async (user: string, method: string, path: string, body?: object): Promise<unknown> => {
    const response = await fetch(`http://127.0.0.1:${PORT}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${secret}`, 'x-agentuplink-tenant': 'acme', 'x-agentuplink-account': user,
        'x-agentuplink-origin': 'https://acme.example.com',
        ...(user === 'admin' ? { 'x-agentuplink-admin': '1' } : {}),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const text = await response.text();
    assert.ok(response.ok, `${method} ${path}: ${response.status} ${text}`);
    return text === '' ? null : JSON.parse(text);
  };
  const ready = async (): Promise<void> => {
    for (;;) {
      const answer = await fetch(`http://127.0.0.1:${PORT}/healthz`).catch(() => null);
      if (answer?.ok === true) {
        return;
      }
      await sleep(100);
    }
  };
  const list = async (user: string): Promise<MachineView[]> => (
    await ask(user, 'GET', '/v1/machines') as { machines: MachineView[] }
  ).machines;
  const all = async (state: string): Promise<void> => {
    for (;;) {
      const lists = await Promise.all(PEOPLE.map(list));
      if (lists.every((it) => it.length === EACH && it.every((machine) => machine.state === state))) {
        return;
      }
      await sleep(200);
    }
  };
  const since = (start: number): string => `${((Date.now() - start) / 1000).toFixed(1)} s`;

  await ready();
  await ask('admin', 'PUT', '/v1/machine-provider', { driver: 'docker' });
  await ask('admin', 'PUT', '/v1/machine-settings', {
    image: { kind: 'oci', ref: IMAGE },
    sizes: { small: { values: { cpus: 1, memoryGb: 1 } } },
    repositories: ['github.com/example/app'],
  });

  let start = Date.now();
  await Promise.all(PEOPLE.flatMap((user) => Array.from({ length: EACH }, (_, number) => ask(user, 'POST', '/v1/machines', {
    requestId: `start-${number}`, size: 'small', repository: 'github.com/example/app',
  }))));
  t.diagnostic(`${PEOPLE.length * EACH} asked for in ${since(start)}`);
  while (containers().length < PEOPLE.length * EACH / 4) {
    await sleep(50);
  }
  manager.kill('SIGKILL');
  await once(manager, 'exit');
  const begun = containers().length;
  assert.ok(begun < PEOPLE.length * EACH, 'it was killed too late to show anything');
  t.diagnostic(`killed with ${begun} made`);
  manager = open();
  await ready();
  await all('running');
  t.diagnostic(`all run ${since(start)} after they were asked for, crash included`);
  assert.equal(containers().length, PEOPLE.length * EACH);

  for (const [verb, method, path, state] of [
    ['paused', 'POST', '/pause', 'paused'],
    ['resumed', 'POST', '/resume', 'running'],
    ['deleted', 'DELETE', '?confirm=unsaved_work', 'deleted'],
  ] as const) {
    start = Date.now();
    await Promise.all(PEOPLE.map(async (user) => Promise.all(
      (await list(user)).map(({ id }) => ask(user, method, `/v1/machines/${id}${path}`)),
    )));
    await all(state);
    t.diagnostic(`all ${verb} in ${since(start)}`);
  }
  assert.deepEqual(containers(), []);

  manager.kill('SIGTERM');
  const [code] = await once(manager, 'exit') as [number | null];
  assert.equal(code, 0);
});
