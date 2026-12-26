/** What the program that looks for unsaved work finds, in real repositories with a real remote. */

import assert from 'node:assert/strict';
import { type ChildProcess, execFileSync, spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { type AddressInfo, connect, createServer } from 'node:net';
import { networkInterfaces, tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, beforeEach, describe, it } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { LOOK } from '../src/unsaved.ts';

// A remote on the machine itself keeps nothing, so the one here needs another address than loopback.
const HOST = Object.values(networkInterfaces()).flat().find((it) => it?.family === 'IPv4' && !it.internal)?.address;

describe('looking for unsaved work', { skip: HOST === undefined && 'this computer has no network' }, () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'unsaved-')));
  const env = {
    PATH: process.env['PATH'], GIT_CONFIG_NOSYSTEM: '1', GIT_AUTHOR_NAME: 'a', GIT_AUTHOR_EMAIL: 'a@example.com',
    GIT_COMMITTER_NAME: 'a', GIT_COMMITTER_EMAIL: 'a@example.com',
  };
  let remotes: ChildProcess;
  let port = 0;
  let count = 0;
  let home = '';
  let workspace = '';
  let app = '';
  let url = '';

  const git = (folder: string, ...args: string[]): string => execFileSync(
    'git', ['-C', folder, ...args], { encoding: 'utf8', env: { ...env, HOME: home }, stdio: ['ignore', 'pipe', 'pipe'] },
  ).trim();
  const write = (folder: string, name: string, content = name): void => writeFileSync(join(folder, name), content);
  const commit = (folder: string, name: string): void => {
    write(folder, name);
    git(folder, 'add', '.');
    git(folder, 'commit', '-qm', name);
  };
  const look = (): { unsaved: number | null; work: string[] } => JSON.parse(execFileSync(
    process.execPath, [...LOOK.slice(1, -1), workspace], { encoding: 'utf8', env: { ...env, HOME: home }, cwd: root },
  )) as { unsaved: number | null; work: string[] };
  const finds = (unsaved: number | null, ...work: string[]): void => assert.deepEqual(look(), { unsaved, work });

  before(async () => {
    const free = createServer().listen(0, HOST);
    await new Promise((resolve) => free.once('listening', resolve));
    ({ port } = free.address() as AddressInfo);
    await new Promise((resolve) => free.close(resolve));
    mkdirSync(join(root, 'remotes'));
    remotes = spawn('git', [
      'daemon', `--listen=${HOST}`, `--port=${port}`, '--export-all', '--enable=receive-pack', '--reuseaddr',
      `--base-path=${join(root, 'remotes')}`, join(root, 'remotes'),
    ], { env: { ...env, HOME: root }, stdio: 'ignore', detached: true });
    for (let tries = 0; ; tries += 1) {
      const isUp = await new Promise((resolve) => {
        const socket = connect(port, HOST).once('connect', () => { socket.destroy(); resolve(true); }).once('error', () => resolve(false));
      });
      if (isUp) {
        break;
      }
      assert.ok(tries < 100, 'the remote does not start');
      await sleep(50);
    }
  });

  after(() => {
    if (remotes.pid !== undefined) {
      process.kill(-remotes.pid);
    }
    rmSync(root, { recursive: true, force: true });
  });

  beforeEach(() => {
    count += 1;
    const here = join(root, `machine-${count}`);
    home = join(here, 'home');
    workspace = join(here, 'workspace');
    app = join(workspace, 'app');
    mkdirSync(home, { recursive: true });
    mkdirSync(workspace);
    git(root, 'init', '-q', '--bare', '-b', 'main', join('remotes', `app-${count}`));
    url = `git://${HOST}:${port}/app-${count}`;
    git(workspace, 'clone', '-q', url, app);
    git(app, 'checkout', '-qb', 'main');
    commit(app, 'first');
    git(app, 'push', '-qu', 'origin', 'main');
  });

  it('finds nothing where all is pushed', () => {
    write(app, '.gitignore', 'ignored\n');
    commit(app, 'second');
    write(app, 'ignored');
    git(app, 'push', '-q');
    finds(0);
  });

  it('finds an empty machine empty', () => {
    rmSync(app, { recursive: true });
    finds(0);
    rmSync(workspace, { recursive: true });
    finds(0);
  });

  it('finds what is not committed', () => {
    write(app, 'first', 'changed');
    mkdirSync(join(app, 'new'));
    write(join(app, 'new'), 'one');
    write(join(app, 'new'), 'two\nlines');
    finds(3, 'app: 3 files not committed');
  });

  it('finds commits on any branch, and with no branch', () => {
    git(app, 'checkout', '-qb', 'other');
    commit(app, 'second');
    git(app, 'checkout', '-q', '--detach', 'main');
    commit(app, 'third');
    finds(2, 'app: 2 commits not pushed');
  });

  it('finds work in a worktree elsewhere, and counts its commits once', () => {
    const tree = join(home, '.t3', 'worktrees', 'fix');
    git(app, 'worktree', 'add', '-qb', 'fix', tree);
    commit(tree, 'second');
    write(tree, 'third');
    finds(2, 'app: 1 commit not pushed', '.t3/worktrees/fix: 1 file not committed');
  });

  it('finds stashes, tags and a merge that is not finished', () => {
    write(app, 'first', 'changed');
    git(app, 'stash');
    git(app, 'tag', 'v1');
    git(app, 'checkout', '-qb', 'other');
    write(app, 'first', 'theirs');
    git(app, 'commit', '-qam', 'theirs');
    git(app, 'checkout', '-q', 'main');
    write(app, 'first', 'ours');
    git(app, 'commit', '-qam', 'ours');
    assert.throws(() => git(app, 'merge', 'other'));
    finds(
      6, 'app: 2 commits not pushed', 'app: 1 tag not pushed', 'app: 1 stash', 'app: 1 file not committed',
      'app: a merge or rebase that is not finished',
    );
  });

  it('finds a tag that was moved, or has another message', () => {
    git(app, 'tag', 'plain');
    git(app, 'tag', '-am', 'one', 'noted');
    git(app, 'push', '-q', '--tags');
    finds(0);
    commit(app, 'second');
    git(app, 'push', '-q');
    git(app, 'tag', '-f', 'plain');
    finds(1, 'app: 1 tag not pushed');
    git(app, 'tag', '-fam', 'two', 'noted', 'noted^{}');
    finds(2, 'app: 2 tags not pushed');
    git(app, 'push', '-qf', '--tags');
    finds(0);
  });

  it('finds a change that git was told not to see', () => {
    git(app, 'update-index', '--assume-unchanged', 'first');
    write(app, 'first', 'changed');
    finds(1, 'app: 1 file that git does not check');
  });

  it('finds files in no repository, and a repository in a folder', () => {
    write(workspace, 'notes.txt');
    mkdirSync(join(workspace, 'folder', 'deep'), { recursive: true });
    git(workspace, 'clone', '-q', url, join('folder', 'deep', 'app'));
    write(join(workspace, 'folder', 'deep', 'app'), 'second');
    write(home, 'report.md');
    write(home, '.bashrc');
    finds(3, 'workspace: 1 file in no repository', 'home: 1 file in no repository', 'folder/deep/app: 1 file not committed');
  });

  it('finds a repository inside another that ignores it', () => {
    write(app, '.gitignore', 'inner\n');
    commit(app, 'second');
    git(app, 'push', '-q');
    git(app, 'init', '-q', '-b', 'main', 'inner');
    commit(join(app, 'inner'), 'one');
    finds(1, 'app/inner: 1 commit not pushed');
  });

  it('counts a remote on the machine itself as none', () => {
    git(root, 'init', '-q', '--bare', join(workspace, '..', 'copy'));
    git(app, 'remote', 'set-url', 'origin', join(workspace, '..', 'copy'));
    git(app, 'push', '-q', 'origin', 'main');
    finds(1, 'app: 1 commit not pushed');
    git(app, 'remote', 'remove', 'origin');
    finds(1, 'app: 1 commit not pushed');
  });

  it('believes the remote, and not what git remembers of it', () => {
    git(app, 'checkout', '-qb', 'other');
    commit(app, 'second');
    git(app, 'push', '-q', 'origin', 'other');
    finds(0);
    git(join(root, 'remotes', `app-${count}`), 'branch', '-D', 'other');
    finds(1, 'app: 1 commit not pushed');
    // As GitHub does for a pull request, whatever became of its branch.
    git(app, 'push', '-q', 'origin', 'other:refs/pull/1/head');
    finds(0);
  });

  it('counts a branch that someone else went on with as saved', () => {
    commit(app, 'second');
    git(app, 'push', '-q');
    const theirs = join(root, `theirs-${count}`);
    git(root, 'clone', '-q', url, theirs);
    commit(theirs, 'third');
    git(theirs, 'push', '-q');
    finds(0);
  });

  it('leaves T3 Code’s own checkpoints out', () => {
    const tree = git(app, 'write-tree');
    git(app, 'update-ref', 'refs/t3/checkpoints/1/2', git(app, 'commit-tree', tree, '-m', 'checkpoint'));
    finds(0);
  });

  it('is not sure when it cannot ask the remote, and says what it found', () => {
    write(app, 'second');
    git(app, 'remote', 'set-url', 'origin', `${url}-gone`);
    finds(null, 'app: 1 file not committed', 'app: git ls-remote did not work');
  });

  it('is not sure when it cannot read a repository', () => {
    writeFileSync(join(app, '.git', 'HEAD'), 'nonsense');
    assert.equal(look().unsaved, null);
  });
});
