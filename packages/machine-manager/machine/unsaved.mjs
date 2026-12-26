/**
 * Says what would be lost if this machine were deleted now.
 *
 * The manager runs it on the machine through `node --eval`, with the folder to
 * look at besides the home folder.  So a machine image needs only `node` and
 * `git`, and it has to run as whoever the agents run as.  It prints
 * `{"unsaved": 3, "work": ["app: 3 files not committed"]}`.
 *
 * Only what a remote says that it has counts as saved.  `unsaved` is `null`
 * when it cannot be sure, and the machine is then kept.
 *
 * It does not count files that git ignores, hidden files in the home folder,
 * commits that only a reflog remembers, and T3 Code's own checkpoints.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join, relative, resolve } from 'node:path';

const DEADLINE = Date.now() + 50_000;
const MOST_LOOSE = 1000;

class Unsure extends Error {}

const work = [];
const unsure = [];
const repositories = new Set();
const looked = new Set();
let unsaved = 0;

function add(count, name, what) {
  if (count > 0) {
    unsaved += count;
    work.push(`${name}: ${what}`);
  }
}

const some = (count, one, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;

function git(folder, args, input) {
  const left = DEADLINE - Date.now();
  if (left <= 0) {
    throw new Unsure('there was no time to look at everything');
  }
  const ran = spawnSync('git', ['-C', folder, ...args], {
    encoding: 'utf8',
    input: input ?? '',
    timeout: left,
    killSignal: 'SIGKILL',
    maxBuffer: 256 * 1024 * 1024,
    env: {
      ...process.env,
      LC_ALL: 'C',
      GIT_OPTIONAL_LOCKS: '0',
      GIT_TERMINAL_PROMPT: '0',
      GIT_SSH_COMMAND: process.env.GIT_SSH_COMMAND ?? 'ssh -oBatchMode=yes',
    },
  });
  if (ran.error !== undefined || ran.status !== 0) {
    throw new Unsure(`git ${args.find((it) => /^[a-z]/u.test(it) && !it.includes('=')) ?? ''} did not work`);
  }
  return ran.stdout;
}

const parts = (text, by = '\0') => text.split(by).filter((it) => it !== '');

/** Finds repositories, and files that are in none. */
function walk(folder, { isInside = false, isHome = false } = {}) {
  let loose = 0;
  if (Date.now() > DEADLINE) {
    throw new Unsure('there was no time to look at everything');
  }
  const entries = readdirSync(folder, { withFileTypes: true });
  const isRepository = entries.some(({ name }) => name === '.git');
  if (isRepository) {
    repositories.add(folder);
  }
  for (const entry of entries) {
    const path = join(folder, entry.name);
    if (entry.name === '.git' || entry.name === 'node_modules' || entry.name === 'lost+found'
      || (isHome && entry.name.startsWith('.')) || looked.has(path)) {
      continue;
    }
    if (entry.isDirectory()) {
      loose += walk(path, { isInside: isInside || isRepository });
    } else if (!isInside && !isRepository) {
      loose += 1;
    }
  }
  return Math.min(loose, MOST_LOOSE);
}

function isElsewhere(url) {
  const host = /^(?:https?|ssh|git):\/\/(?:[^/@]*@)?(\[[^\]]*\]|[^/:]*)/u.exec(url)?.[1]
    ?? /^(?:[^/@:]+@)?([^/:]+):(?!\/\/)/u.exec(url)?.[1];
  return host !== undefined && host !== '' && !/^(?:localhost|127\..*|0\.0\.0\.0|\[::1?\])$/iu.test(host);
}

function lookAtFolder(folder, name) {
  const changed = parts(git(folder, [
    'status', '--porcelain', '-z', '--no-renames', '--untracked-files=all', '--ignore-submodules=none',
  ]));
  add(changed.length, name, `${some(changed.length, 'file')} not committed`);

  // Git was told not to look at these, so a change to one does not show.
  const hidden = parts(git(folder, ['ls-files', '-v', '-z']))
    .filter((line) => /^[a-z]/u.test(line) || (line.startsWith('S') && existsSync(join(folder, line.slice(2)))));
  add(hidden.length, name, `${some(hidden.length, 'file')} that git does not check`);

  const own = resolve(folder, git(folder, ['rev-parse', '--git-dir']).trim());
  const begun = ['rebase-merge', 'rebase-apply', 'MERGE_HEAD', 'CHERRY_PICK_HEAD', 'REVERT_HEAD', 'BISECT_LOG']
    .some((it) => existsSync(join(own, it)));
  add(begun ? 1 : 0, name, 'a merge or rebase that is not finished');
}

/** Commits, tags and stashes, once for all the worktrees of a repository. */
function lookAtCommits(folder, name) {
  const there = new Set();
  const tagsThere = new Set();
  for (const remote of parts(git(folder, ['remote']), '\n')) {
    if (!isElsewhere(git(folder, ['ls-remote', '--get-url', remote]).trim())) {
      continue;
    }
    // Its list has the pull requests too, so a branch that was squashed and deleted counts as saved.
    for (const line of parts(git(folder, ['ls-remote', '--quiet', remote]), '\n')) {
      const [id, ref] = line.split('\t');
      there.add(id);
      if (ref?.startsWith('refs/tags/')) {
        // With what it points at: a tag can be moved, or have another message.
        tagsThere.add(line);
      }
    }
    // Someone may have added to a branch since, and what we have is then below its tip.
    git(folder, [
      '-c', 'fetch.prune=false', '-c', `remote.${remote}.prune=false`,
      'fetch', '--quiet', '--no-tags', '--no-recurse-submodules', '--no-write-fetch-head', '--no-auto-maintenance', remote,
    ]);
  }
  const known = there.size === 0 ? [] : parts(
    git(folder, ['cat-file', '--batch-check=%(objectname) %(objecttype)'], `${[...there].join('\n')}\n`), '\n',
  ).filter((line) => / (?:commit|tag)$/u.test(line)).map((line) => line.split(' ')[0]);

  const heads = [];
  let isBare = false;
  for (const line of parts(git(folder, ['worktree', 'list', '--porcelain', '-z']))) {
    if (line.startsWith('worktree ')) {
      const path = line.slice('worktree '.length);
      if (existsSync(join(path, '.git'))) {
        repositories.add(realpathSync(path));
      }
      isBare = false;
    } else if (line === 'bare') {
      isBare = true;
    } else if (line.startsWith('HEAD ') && !isBare && !/^HEAD 0+$/u.test(line)) {
      heads.push(line.slice('HEAD '.length));
    }
  }
  const missing = Number(git(folder, [
    'rev-list', '--count', '--exclude=refs/remotes/*', '--exclude=refs/t3/*', '--exclude=refs/stash', '--all', '--stdin',
  ], [...heads, ...known.map((id) => `^${id}`), ''].join('\n')));
  add(missing, name, `${some(missing, 'commit')} not pushed`);

  const tags = parts(git(folder, ['for-each-ref', '--format=%(objectname)%09%(refname)', 'refs/tags']), '\n')
    .filter((line) => !tagsThere.has(line)).length;
  add(tags, name, `${some(tags, 'tag')} not pushed`);
  if (git(folder, ['for-each-ref', 'refs/stash']) !== '') {
    const stashed = parts(git(folder, ['stash', 'list', '--format=%H']), '\n').length;
    add(stashed, name, `${some(stashed, 'stash', 'stashes')}`);
  }
}

function attempt(name, look) {
  try {
    look();
  } catch (error) {
    unsure.push(`${name}: ${error instanceof Unsure ? error.message : 'it could not be read'}`);
  }
}

const home = realpathSync(homedir());
for (const given of [...process.argv.slice(1), home]) {
  attempt(basename(given) || given, () => {
    if (!existsSync(given)) {
      // The home folder is there, or this could not have started.
      return;
    }
    const folder = realpathSync(given);
    if (looked.has(folder)) {
      return;
    }
    if (dirname(folder) === folder) {
      throw new Unsure('it is the whole disk');
    }
    const loose = walk(folder, { isHome: folder === home });
    looked.add(folder);
    const count = loose === MOST_LOOSE ? `${MOST_LOOSE} or more files` : some(loose, 'file');
    add(loose, basename(folder), `${count} in no repository`);
  });
}

const commonFolders = new Set();
// It grows while it is read, by worktrees that are elsewhere.
for (const folder of repositories) {
  const from = [...looked].find((it) => folder.startsWith(`${it}/`));
  const name = from === undefined ? basename(folder) : relative(from, folder);
  attempt(name, () => {
    const common = realpathSync(resolve(folder, git(folder, ['rev-parse', '--git-common-dir']).trim()));
    if (!commonFolders.has(common)) {
      commonFolders.add(common);
      attempt(name, () => lookAtCommits(folder, name));
    }
    lookAtFolder(folder, name);
  });
}

console.log(JSON.stringify({ unsaved: unsure.length > 0 ? null : unsaved, work: [...work, ...unsure] }));
