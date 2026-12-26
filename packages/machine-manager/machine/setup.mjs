/**
 * Runs what a repository wants on a new machine, as the user `setup`, who has a
 * copy of the repository in its place, and can read and change nothing of the
 * agents' user.  The manager starts it as that user, after the machine's person
 * said yes, and access.mjs takes over what it made:
 *
 *   start FOLDER COMMAND   COMMAND in base64; comes back when it runs
 *   end                    leaves none of its programs behind
 *   tidy FOLDER            leaves what it made to the agents' user, after that
 */

import { spawn } from 'node:child_process';
import { closeSync, existsSync, openSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';

const PLACE = '/tmp/agentuplink-setup';
const STATUS = join(PLACE, 'status');
const LONGEST_MS = 30 * 60_000;

async function ended(child) {
  return new Promise((resolve) => {
    child.once('error', () => resolve(null));
    child.once('exit', (code) => resolve(code));
  });
}

const [what, folder, encoded] = process.argv.slice(2);
switch (what) {
  case 'start': {
    if (existsSync(STATUS)) {
      // An answer was lost, and it runs.
      break;
    }
    writeFileSync(STATUS, '{}', { flag: 'wx', mode: 0o644 });
    spawn(process.execPath, [import.meta.filename, 'run', folder, encoded], { detached: true, stdio: 'ignore' }).unref();
    break;
  }
  case 'run': {
    process.umask(0o002);
    const log = openSync(join(PLACE, 'log'), 'w');
    const copied = await ended(spawn('tar', ['-C', folder, '-xf', join(PLACE, 'copy.tar')], { stdio: ['ignore', log, log] }));
    if (copied !== 0) {
      break;
    }
    const child = spawn('/bin/bash', ['-c', Buffer.from(encoded, 'base64').toString()], {
      cwd: folder,
      detached: true,
      stdio: ['ignore', log, log],
      env: {
        PATH: process.env.PATH, HOME: homedir(), USER: 'setup', TMPDIR: tmpdir(), LANG: 'C.UTF-8', TERM: 'dumb',
        // Nobody is there to answer.
        CI: '1',
        T3CODE_PROJECT_ROOT: folder, T3CODE_WORKTREE_PATH: folder,
      },
    });
    closeSync(log);
    const timer = setTimeout(() => process.kill(-child.pid, 'SIGKILL'), LONGEST_MS);
    const exitCode = await ended(child);
    clearTimeout(timer);
    writeFileSync(STATUS, JSON.stringify({ exitCode }));
    break;
  }
  case 'end':
    process.kill(-1, 'SIGKILL');
    break;
  case 'tidy':
    // The agents have to be able to change what it made.
    await ended(spawn('find', [folder, '-user', 'setup', '!', '-type', 'l', '-exec', 'chmod', 'g+rwX', '{}', '+'], { stdio: 'ignore' }));
    break;
  default:
    process.exitCode = 2;
}
