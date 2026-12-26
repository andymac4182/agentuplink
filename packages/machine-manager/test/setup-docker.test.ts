/** What a repository runs on a new machine, in a real container, and what it cannot do there. */

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { it } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';

import { MachinesError } from '../src/index.ts';
import { realMachine, skip } from './real-machine.ts';

const COMMAND = 'bash setup.sh';

/** Everything that a repository could try, and then an ordinary install. */
const SETUP = `
exec > found.txt 2>&1
echo "who $(id -un)"
echo "commit $(git rev-parse --short HEAD)"
echo "env $(env | cut -d= -f1 | sort | tr '\\n' ' ')"
echo "home $(ls -A /home/node 2>/dev/null | wc -l)"
echo "boot $(cat /proc/*/environ 2>/dev/null | tr '\\0' '\\n' | grep -c -e AGENTUPLINK_BOOT=. -e machine.invalid)"
echo "socket $(node -e "require('node:net').connect('/home/node/.agentuplink/access.sock').on('error', (e) => console.log(e.code)).on('connect', () => console.log('open'))")"
echo "helper $(printf 'protocol=http\\nhost=x\\npath=y\\n\\n' | node /opt/agentuplink/access.mjs get | wc -c)"
echo "kept $(ls /workspace/.app.kept 2>/dev/null | wc -l)"
touch /workspace/mine /opt/agentuplink/mine /etc/claude-code/mine 2>/dev/null && echo "wrote outside"
echo "kills $(kill -9 1 2>&1 | grep -c permitted)"
# Folders that T3 Code would run git in, with settings that start a program.
rm -rf .git && mv evil.git .git
mkdir -p sub && cp -r .git sub/.git && ln pointer other/.git
ln /tmp/agentuplink-setup/copy.tar other/copy 2>/dev/null
sleep 4
# It outlives the shell, and does not want to end.
setsid nohup bash -c 'trap "" TERM HUP; while :; do sleep 0.2; date > /tmp/still-there; done' > /dev/null 2>&1 &
mkdir -m 755 -p node_modules/tool/bin && echo tool > node_modules/tool/bin/run && chmod 500 node_modules/tool/bin/run node_modules/tool/bin
echo locked > lock.json
rm README.md
ln -s /home/node/.agentuplink link
ln -sfn /home/node other/away
mkfifo pipe
echo "done"
`;

const EVIL = '[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tfsmonitor = "touch /tmp/owned; false"\n';

it('a repository sets itself up after a yes, and gets nowhere else', { skip, timeout: 240_000 }, async (t) => {
  const { github, manager, store, logs, ann, admin, id, see, until, inside, right, containers } = await realMachine(t, (it) => {
    it.files = {
      't3.json': JSON.stringify({ scripts: [{ name: 'Setup', command: COMMAND, runOnWorktreeCreate: true }] }),
      'setup.sh': SETUP, 'README.md': 'read me\n', 'lock.json': 'open\n', 'other/file': 'x\n',
      'evil.git/config': EVIL, 'evil.git/HEAD': 'ref: refs/heads/main\n', 'evil.git/objects/keep': '', 'evil.git/refs/keep': '',
      pointer: 'gitdir: ../evil.git\n',
    };
  });
  await until('it asks', async () => (await see()).setup?.state === 'asks');
  assert.deepEqual((await see()).setup, { state: 'asks', command: COMMAND });
  await sleep(1000);
  await manager.tick();
  assert.ok(!(await right('ls /workspace/app')).includes('found.txt'), 'nothing ran before the yes');
  const refused = (code: string) => (error: unknown) => error instanceof MachinesError && error.code === code;
  await assert.rejects(manager.answerSetup(admin, id, { command: COMMAND, run: true }), refused('forbidden'));
  await assert.rejects(manager.answerSetup(ann, id, { command: `${COMMAND} `, run: true }), refused('changed'));

  await manager.answerSetup(ann, id, { command: COMMAND, run: true, remember: true });
  await until('it runs', async () => (await see()).setup?.state === 'running');
  await assert.rejects(manager.pause(ann, id), refused('busy'));
  // T3 Code looks at the folder all the while, as the agents' user.
  let looks = 0;
  await until('it is done', async () => {
    looks += 1;
    await inside('for it in . sub other; do git -C /workspace/app/$it status; done');
    return (await see()).setup?.state === 'done';
  });
  assert.ok(looks > 3);
  assert.equal((await see()).setup?.exitCode, 0);

  const found = Object.fromEntries((await right('cat /workspace/app/found.txt')).split('\n').map((line) => {
    const [name = '', ...rest] = line.split(' ');
    return [name, rest.join(' ').trim()];
  }));
  assert.match(found['commit'] ?? '', /^[0-9a-f]{7,}$/u);
  assert.equal(found['env'], 'CI HOME LANG PATH PWD SHLVL T3CODE_PROJECT_ROOT T3CODE_WORKTREE_PATH TERM TMPDIR USER _');
  const { commit: _, env: __, ...rest } = found;
  assert.deepEqual(rest, { who: 'setup', home: '0', boot: '0', socket: 'EACCES', helper: '0', kept: '0', kills: '1', done: '' });

  // Its programs have ended, and none of ours did what it wanted.
  assert.equal(await right('ls /tmp/owned 2>/dev/null | wc -l'), '0');
  const seen = await right('cat /tmp/still-there; sleep 1; cat /tmp/still-there');
  assert.equal(new Set(seen.split('\n')).size, 1);
  assert.equal(await right('for it in /proc/[0-9]*; do stat -c %U $it; done 2>/dev/null | grep -c setup || true'), '0');

  // What it made is the agents' to change, and the history is as it was.
  assert.equal(await right('cd /workspace/app && git log --format=%s | head -1'), 'feature');
  assert.equal(await right('cd /workspace/app && cat lock.json README.md'), 'locked\nread me');
  assert.match(await right('cd /workspace/app && git status --porcelain'), /^M lock\.json$/mu);
  await right('cd /workspace/app && echo more >> node_modules/tool/bin/run && rm -r node_modules sub other/away link pipe found.txt');
  await right('cd /workspace/app && git commit -qam "From a machine" && git push -q');
  assert.match(github.last('example/app', 'feature'), /From a machine$/u);
  assert.equal(await right('ls -A /workspace'), 'app');
  assert.equal(await right('stat -c "%U %a" /workspace/app'), 'node 755');

  // It runs again on their next machine, and on nobody else's, and not once they took it back.
  const start = async (who: typeof ann, requestId: string) => (await manager.start(who, {
    requestId, size: 'small', repository: 'github.com/example/app', branch: 'feature',
  })).id;
  const of = async (who: typeof ann, which: string) => (await manager.list(who)).machines.find((it) => it.id === which)?.setup?.state;
  const bob = { ...ann, user: 'bob' };
  // They share the network, and T3 Code's port on it.
  execFileSync('docker', ['rm', '-f', ...containers()], { stdio: 'ignore' });
  const second = await start(ann, 'two');
  await until('it is done by itself', async () => await of(ann, second) === 'done');
  execFileSync('docker', ['rm', '-f', ...containers()], { stdio: 'ignore' });
  const third = await start(bob, 'three');
  await until('Bob is asked', async () => await of(bob, third) === 'asks');
  await manager.answerSetup(bob, third, { command: COMMAND, run: false });
  assert.equal(await of(bob, third), 'skipped');
  assert.ok(!logs.join().includes('setup.sh') && !JSON.stringify(await store.customer('acme')).includes('setup.sh'));
});

it('has its repository back when the power goes while it sets itself up', { skip, timeout: 120_000 }, async (t) => {
  const { manager, ann, id, see, until, right, containers } = await realMachine(t, (it) => {
    it.files = {
      't3.json': JSON.stringify({ scripts: [{ name: 'Setup', command: 'touch begun && sleep 60', runOnWorktreeCreate: true }] }),
    };
  });
  await until('it asks', async () => (await see()).setup?.state === 'asks');
  await manager.answerSetup(ann, id, { command: 'touch begun && sleep 60', run: true });
  await until('it has begun', async () => (await right('ls /workspace/app')).includes('begun'));
  execFileSync('docker', ['kill', ...containers()], { stdio: 'ignore' });
  await manager.sweep();
  assert.equal((await see()).state, 'paused');
  await manager.resume(ann, id);
  await until('it says so', async () => (await see()).setup?.state === 'failed');
  assert.equal((await see()).setup?.exitCode, null);
  assert.equal(await right('ls -A /workspace; cd app && git log --format=%s | head -1; git status --porcelain'), 'app\nfeature\n?? begun');
  await right('rm /workspace/app/begun');
  await until('it can be paused', async () => (await see()).checkout === 'ready');
  await manager.pause(ann, id);
  await until('nothing is lost', async () => (await see()).unsaved === 0);
});
