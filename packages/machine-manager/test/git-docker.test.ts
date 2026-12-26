/** The program that a machine runs for git, in a real container. */

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { it } from 'node:test';

import { realMachine, skip } from './real-machine.ts';

it('a machine fetches its repository, pushes to it, and keeps no token', { skip, timeout: 240_000 }, async (t) => {
  const { github, manager, store, logs, swaps, containers, ann, id, see, until, inside, right } = await realMachine(t);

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
