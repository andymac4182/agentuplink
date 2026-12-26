#!/usr/bin/env node
/**
 * What a cloud machine may reach: its repository, which this fetches once, and
 * its customer's AI provider.  Git gets a token for that repository alone, and
 * Claude Code one of this machine, which the customer's key is put to elsewhere.
 *
 *   serve          runs beside T3 Code and holds the tokens, in memory only
 *   give [TICKET]  from the manager: swaps the ticket for tokens, says how far it is
 *   forget         from the manager, before a pause: ends git's token at GitHub too
 *   get            from git, which takes this for a credential helper
 *   park           from the manager, before the repository's own setup runs (setup.mjs)
 *   settle         from the manager, after it
 *   ai             from Claude Code, as its `apiKeyHelper`
 *
 * A ticket works once and for a minute, so one that shows up in a provider's log
 * is worth nothing.  Whatever runs on the machine as this user can ask for the
 * tokens, as git and Claude Code do.  They are for that repository only, and for
 * as long as this machine runs, and for an hour at most.
 */

import { spawn } from 'node:child_process';
import {
  chmodSync, closeSync, constants, existsSync, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, readSync,
  readdirSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { createConnection, createServer } from 'node:net';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const STATE = join(homedir(), '.agentuplink');
const SOCKET = join(STATE, 'access.sock');
const FETCHED = join(STATE, 'fetched');
const WORKSPACE = '/workspace';
const T3_CODE = 'http://127.0.0.1:3773/.well-known/t3/environment';
const ANSWER_WITHIN_MS = 15_000;
/** Where the user `setup` says how far it is. */
const SETUP = '/tmp/agentuplink-setup';
const SETTLED = join(STATE, 'setup.json');
const MOST_TAKEN = 64 * 1024 * 1024;
/** Goes before whatever a repository says, which could send the token elsewhere. */
const CLAUDE_CODE = '/etc/claude-code/managed-settings.json';

/** One question and one answer, each a line of JSON. */
async function ask(question) {
  return new Promise((resolve, reject) => {
    const socket = createConnection(SOCKET);
    let said = '';
    socket.setEncoding('utf8');
    socket.setTimeout(40_000, () => socket.destroy(new Error('no answer')));
    socket.on('data', (part) => { said += part; });
    socket.on('error', reject);
    socket.on('end', () => {
      try {
        resolve(JSON.parse(said));
      } catch (error) {
        reject(error);
      }
    });
    socket.write(`${JSON.stringify(question)}\n`);
  });
}

async function credential() {
  let asked = '';
  for await (const part of process.stdin.setEncoding('utf8')) {
    asked += part;
  }
  const wanted = Object.fromEntries(asked.split('\n').filter((line) => line.includes('=')).map((line) => {
    const at = line.indexOf('=');
    return [line.slice(0, at), line.slice(at + 1)];
  }));
  const { token } = await ask({ get: wanted });
  if (token !== undefined) {
    process.stdout.write(`username=x-access-token\npassword=${token}\n`);
  }
}

class Holder {
  /**
   * `origin`: the customer's own address.  `url`, `branch`: what to fetch.
   * `waits`: git's token is to come.  `ai`: so is one for the AI provider.
   */
  constructor({ origin, url, branch, waits, ai = false }) {
    Object.assign(this, { origin, url, branch, waits, waitsForAi: ai });
    this.setUpAi(ai);
    this.checkout = existsSync(FETCHED) ? 'ready' : 'waiting';
    this.access = undefined;
    this.ai = undefined;
    this.isWhole = false;
    this.listeners = [];
  }

  /** Resolves with the next answer to a ticket, whatever it was, or when the time is up. */
  async settled(milliseconds) {
    await Promise.race([new Promise((resolve) => this.listeners.push(resolve)), sleep(milliseconds)]);
  }

  async give(ticket) {
    const response = await fetch(`${this.origin}/v1/machine-access`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ticket }),
      redirect: 'error',
      signal: AbortSignal.timeout(ANSWER_WITHIN_MS),
    });
    const said = await response.json();
    if (response.ok) {
      this.ai = said.ai;
      this.setUpAi(said.ai !== undefined);
      if (said.isPart !== true) {
        const before = this.access;
        this.access = said.git;
        await this.end(before);
      }
      this.isWhole = said.isPart !== true;
    }
    this.waits = false;
    this.waitsForAi = false;
    this.listeners.splice(0).forEach((resolve) => resolve());
    return response.ok && this.isWhole;
  }

  /** False also when this has started again since, with nothing in its memory. */
  holdsAll() {
    const held = [this.access, this.ai].filter((it) => it !== undefined);
    return this.isWhole && held.length > 0 && held.every(({ expiresAt }) => Date.now() < expiresAt);
  }

  /** Without a key of the customer's, whoever uses the machine can sign in to Claude Code themselves. */
  setUpAi(isThere) {
    const settings = {
      apiKeyHelper: `${process.execPath} ${import.meta.filename} ai`,
      env: {
        ANTHROPIC_BASE_URL: `${this.origin}/v1/machine-ai/anthropic`,
        // Nor may a repository name another service, or a proxy that reads along.
        ...Object.fromEntries(['BEDROCK', 'VERTEX', 'FOUNDRY', 'ANTHROPIC_AWS'].map((it) => [`CLAUDE_CODE_USE_${it}`, '0'])),
        ...Object.fromEntries(['HTTPS_PROXY', 'HTTP_PROXY', 'ALL_PROXY', 'NO_PROXY'].flatMap((it) => (
          [it, it.toLowerCase()].map((name) => [name, process.env[name] ?? ''])
        ))),
        NODE_TLS_REJECT_UNAUTHORIZED: '1',
        NODE_EXTRA_CA_CERTS: process.env.NODE_EXTRA_CA_CERTS ?? '',
        DISABLE_AUTOUPDATER: '1',
      },
    };
    try {
      if (isThere) {
        writeFileSync(`${CLAUDE_CODE}.new`, JSON.stringify(settings, undefined, 2));
        renameSync(`${CLAUDE_CODE}.new`, CLAUDE_CODE);
      } else {
        rmSync(CLAUDE_CODE, { force: true });
      }
    } catch (error) {
      // An image without a place for it.
      console.error(`Claude Code was not set up: ${error.code}`);
    }
  }

  async aiToken() {
    if (this.ai === undefined && this.waitsForAi) {
      await this.settled(30_000);
    }
    return this.ai === undefined || Date.now() >= this.ai.expiresAt ? {} : { token: this.ai.token };
  }

  async forget() {
    const { access } = this;
    this.access = undefined;
    this.ai = undefined;
    return this.end(access);
  }

  async end(access) {
    if (access === undefined || Date.now() >= access.expiresAt) {
      return true;
    }
    const { status } = await fetch(`${access.api}/installation/token`, {
      method: 'DELETE',
      headers: { authorization: `Bearer ${access.token}`, 'user-agent': 'agentuplink' },
      signal: AbortSignal.timeout(ANSWER_WITHIN_MS),
    }).catch(() => ({ status: 0 }));
    return status === 204 || status === 401;
  }

  async get({ protocol, host, path = '' }) {
    const wanted = `${protocol}://${host}/${path}`.toLowerCase().replace(/\.git$/u, '');
    if (wanted !== this.url.toLowerCase()) {
      return {};
    }
    if (this.access === undefined && this.waits) {
      await this.settled(30_000);
    }
    return this.access === undefined || Date.now() >= this.access.expiresAt ? {} : { token: this.access.token };
  }

  get folder() {
    return join(WORKSPACE, this.url.split('/').at(-1));
  }

  /**
   * Where the repository is while anything of it runs unwatched, which gets a
   * copy.  If that one could touch files of ours, it could make a folder that git
   * trusts as ours, with settings that run a program when T3 Code looks at it.
   */
  get kept() {
    return join(WORKSPACE, `.${this.url.split('/').at(-1)}.kept`);
  }

  /** What the repository wants to run on a new machine, and how far that is. */
  setUp() {
    const isParked = existsSync(this.kept);
    let command;
    try {
      const { scripts } = JSON.parse(readFileSync(join(isParked ? this.kept : this.folder, 't3.json'), 'utf8'));
      command = scripts.find((it) => it.runOnWorktreeCreate === true)?.command;
    } catch {
      // It has none, or none that T3 Code would take.
    }
    const about = typeof command === 'string' ? { command: command.slice(0, 5000) } : {};
    if (!isParked) {
      return existsSync(SETTLED)
        ? { ...about, phase: 'settled', exitCode: JSON.parse(readFileSync(SETTLED, 'utf8')).exitCode } : about;
    }
    const said = theirs(join(SETUP, 'status'));
    let exitCode;
    try {
      ({ exitCode } = JSON.parse(said));
    } catch {
      // It has not begun, or this is its own doing.
    }
    if (Number.isInteger(exitCode)) {
      return { ...about, phase: 'ended', exitCode };
    }
    if (hasPrograms('setup')) {
      return { ...about, phase: 'running' };
    }
    return said === undefined ? { ...about, phase: 'parked' } : { ...about, phase: 'ended', exitCode: null };
  }

  /** Puts a copy for the user `setup` in the place of the repository. */
  async park() {
    const { folder, kept } = this;
    if (this.setUp().phase === 'running') {
      return { phase: 'running' };
    }
    rmSync(SETTLED, { force: true });
    if (!existsSync(kept)) {
      renameSync(folder, kept);
    }
    chmodSync(kept, 0o700);
    // An earlier try got this far.
    this.putAside(folder);
    mkdirSync(folder);
    chmodSync(folder, 0o2775);
    mkdirSync(SETUP, { recursive: true });
    chmodSync(SETUP, 0o1777);
    rmSync(join(SETUP, 'status'), { force: true });
    rmSync(join(SETUP, 'log'), { force: true });
    await run('tar', ['-C', kept, '-cf', join(SETUP, 'copy.tar'), '--', ...readdirSync(kept).map((it) => `./${it}`)]);
    return { phase: 'parked' };
  }

  /** Works whatever is in it, as a folder of ours in a folder of ours. */
  putAside(folder) {
    if (existsSync(folder)) {
      const aside = join(WORKSPACE, `.left-${Date.now()}`);
      renameSync(folder, aside);
      try {
        rmSync(aside, { recursive: true, force: true });
      } catch (error) {
        console.error(`something of the setup stays: ${error.code}`);
      }
    }
  }

  /** What it made becomes part of the repository's folder.  Only once nothing of it runs any more. */
  settle() {
    const said = this.setUp();
    if (said.phase === 'settled' || said.phase === undefined || hasPrograms('setup')) {
      return said;
    }
    const { folder, kept } = this;
    const { exitCode = null } = said;
    if (existsSync(folder)) {
      takeOver(folder, kept, true);
    }
    this.putAside(folder);
    rmSync(join(SETUP, 'copy.tar'), { force: true });
    writeFileSync(SETTLED, JSON.stringify({ exitCode }));
    chmodSync(kept, 0o755);
    renameSync(kept, folder);
    return { ...said, phase: 'settled', exitCode };
  }

  async answer({ give, forget, get, ai, park, settle }) {
    if (park !== undefined) {
      return { setup: await this.park() };
    }
    if (settle !== undefined) {
      return { setup: this.settle() };
    }
    if (ai !== undefined) {
      return this.aiToken();
    }
    if (get !== undefined) {
      return this.get(get);
    }
    if (forget !== undefined) {
      return { ended: await this.forget() };
    }
    const hasAccess = give === null ? this.holdsAll() : await this.give(give).catch(() => false);
    return { checkout: this.checkout, hasAccess, ...(this.checkout === 'ready' ? { setup: this.setUp() } : {}) };
  }

  async fetchOnce() {
    const name = this.url.split('/').at(-1);
    const folder = join(WORKSPACE, name);
    const fresh = join(WORKSPACE, `.${name}.fetching`);
    // Someone was faster, or put another in its place.
    if (!existsSync(folder)) {
      rmSync(fresh, { recursive: true, force: true });
      await git('clone', '--', this.url, fresh);
      if (this.branch !== undefined) {
        await git('-C', fresh, 'switch', this.branch).catch(() => git('-C', fresh, 'switch', '-c', this.branch));
      }
      if (this.access?.author !== undefined) {
        await git('-C', fresh, 'config', 'user.name', this.access.author.name);
        await git('-C', fresh, 'config', 'user.email', this.access.author.email);
      }
      renameSync(fresh, folder);
    }
    while (!(await fetch(T3_CODE, { signal: AbortSignal.timeout(2000) }).catch(() => ({ ok: false }))).ok) {
      await sleep(500);
    }
    await run('t3', ['project', 'add', folder]);
    writeFileSync(FETCHED, '');
  }

  async fetchUntilDone() {
    if (this.waits) {
      await this.settled(120_000);
    }
    for (let tries = 0; this.checkout !== 'ready'; tries += 1) {
      try {
        await this.fetchOnce();
        this.checkout = 'ready';
      } catch (error) {
        const isRefused = /not found|denied|authentication failed|could not read username|error: 40[134]/iu
          .test(error.message);
        this.checkout = isRefused ? 'no_access' : 'failed';
        console.error(`the repository was not fetched: ${this.checkout}`);
        await this.settled(Math.min(5000 * 2 ** tries, 300_000));
      }
    }
  }
}

/**
 * Moves what is only in `from` to `to`, and what is in both and differs as text.
 * It follows no link, and leaves the history alone.
 */
function takeOver(from, to, isTop = false) {
  for (const entry of readdirSync(from, { withFileTypes: true })) {
    const [there, here] = [join(from, entry.name), join(to, entry.name)];
    const ours = lstatSync(here, { throwIfNoEntry: false });
    if (isTop && entry.name === '.git') {
      continue;
    }
    try {
      if (ours === undefined) {
        renameSync(there, here);
      } else if (ours.isDirectory() && entry.isDirectory()) {
        takeOver(there, here);
      } else if (ours.isFile() && entry.isFile()) {
        // Nobody writes one so large, and ours is still there.
        const made = lstatSync(there).size > MOST_TAKEN ? undefined : readFileSync(there);
        if (made !== undefined && !made.equals(readFileSync(here))) {
          writeFileSync(here, made);
        }
      }
    } catch (error) {
      // One file that cannot be had must not keep the repository from coming back.
      console.error(`the setup made something that cannot be used: ${error.code}`);
    }
  }
}

/** A small file that someone else wrote, who could have put anything there. */
function theirs(path) {
  let file;
  try {
    file = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (error) {
    return error.code === 'ENOENT' ? undefined : '';
  }
  const start = Buffer.alloc(1000);
  try {
    return fstatSync(file).isFile() ? start.toString('utf8', 0, readSync(file, start)) : '';
  } finally {
    closeSync(file);
  }
}

/** Whether a program of this user of the image runs. */
function hasPrograms(user) {
  const uid = readFileSync('/etc/passwd', 'utf8').split('\n').map((it) => it.split(':')).find(([name]) => name === user)?.[2];
  return uid !== undefined && readdirSync('/proc').filter((it) => /^\d+$/u.test(it)).some((it) => {
    try {
      // One that has ended and that nobody has looked at yet does nothing more.
      return String(statSync(`/proc/${it}`).uid) === uid && !/^State:\tZ/mu.test(readFileSync(`/proc/${it}/status`, 'utf8'));
    } catch {
      return false;
    }
  });
}

async function run(command, options) {
  const child = spawn(command, options, {
    env: { ...process.env, LC_ALL: 'C', GIT_TERMINAL_PROMPT: '0' }, stdio: ['ignore', 'ignore', 'pipe'],
  });
  let said = '';
  child.stderr.setEncoding('utf8').on('data', (part) => { said = (said + part).slice(-4000); });
  const code = await new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', resolve);
  });
  if (code !== 0) {
    throw new Error(said);
  }
}
const git = (...options) => run('git', options);

async function serve() {
  const about = JSON.parse(process.env.AGENTUPLINK_ACCESS);
  delete process.env.AGENTUPLINK_ACCESS;
  const holder = new Holder(about);
  mkdirSync(STATE, { recursive: true, mode: 0o700 });
  if (existsSync(SOCKET)) {
    unlinkSync(SOCKET);
  }
  const server = createServer({ allowHalfOpen: true }, (socket) => {
    let asked = '';
    socket.setEncoding('utf8');
    socket.on('error', () => {});
    socket.on('data', (part) => {
      asked += part;
      if (!asked.includes('\n')) {
        return;
      }
      socket.pause();
      Promise.resolve().then(() => holder.answer(JSON.parse(asked)))
        .then((answer) => socket.end(JSON.stringify(answer)), () => socket.end('{}'));
    });
  });
  process.umask(0o077);
  await new Promise((resolve) => server.listen(SOCKET, resolve));
  process.umask(0o022);
  for (const signal of ['SIGTERM', 'SIGINT']) {
    process.on(signal, () => holder.forget().finally(() => process.exit(0)));
  }
  await holder.fetchUntilDone();
}

const [what, ticket] = process.argv.slice(2);
switch (what) {
  case 'serve':
    await serve();
    break;
  case 'give':
    process.stdout.write(JSON.stringify(await ask({ give: ticket ?? null })));
    break;
  case 'park':
  case 'settle':
    process.stdout.write(JSON.stringify(await ask({ [what]: true })));
    break;
  case 'forget':
    process.stdout.write(JSON.stringify(await ask({ forget: true })));
    break;
  case 'get':
    // Without a token git asks for none either, and a public repository needs none.
    await credential().catch(() => {});
    break;
  case 'ai': {
    const { token } = await ask({ ai: true }).catch(() => ({}));
    if (token === undefined) {
      console.error('This machine has no way to the AI provider now.');
      process.exitCode = 1;
    } else {
      process.stdout.write(token);
    }
    break;
  }
  default:
    // `store` and `erase`: there is nothing to keep.
}
