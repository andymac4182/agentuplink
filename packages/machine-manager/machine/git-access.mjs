#!/usr/bin/env node
/**
 * Git on a cloud machine: fetches its repository once, and answers git with a
 * token for that repository alone.
 *
 *   serve          runs beside T3 Code and holds the token, in memory only
 *   give [TICKET]  from the manager: swaps the ticket for a token, says how far it is
 *   forget         from the manager, before a pause: ends the token at GitHub too
 *   get            from git, which takes this for a credential helper
 *
 * A ticket works once and for a minute, so one that shows up in a provider's log
 * is worth nothing.  Whatever runs on the machine as this user can ask for the
 * token, as git does: it is for that repository only, and for an hour at most.
 */

import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, renameSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { createConnection, createServer } from 'node:net';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const STATE = join(homedir(), '.agentuplink');
const SOCKET = join(STATE, 'git.sock');
const FETCHED = join(STATE, 'fetched');
const WORKSPACE = '/workspace';
const T3_CODE = 'http://127.0.0.1:3773/.well-known/t3/environment';
const ANSWER_WITHIN_MS = 15_000;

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
  /** `origin`: the customer's own address.  `url`, `branch`: what to fetch.  `waits`: a token is to come. */
  constructor({ origin, url, branch, waits }) {
    Object.assign(this, { origin, url, branch, waits });
    this.checkout = existsSync(FETCHED) ? 'ready' : 'waiting';
    this.access = undefined;
    this.listeners = [];
  }

  /** Resolves with the next answer to a ticket, whatever it was, or when the time is up. */
  async settled(milliseconds) {
    await Promise.race([new Promise((resolve) => this.listeners.push(resolve)), sleep(milliseconds)]);
  }

  async give(ticket) {
    const response = await fetch(`${this.origin}/v1/machine-git`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ticket }),
      redirect: 'error',
      signal: AbortSignal.timeout(ANSWER_WITHIN_MS),
    });
    const said = await response.json();
    if (response.ok) {
      const before = this.access;
      this.access = said;
      await this.end(before);
    }
    this.waits = false;
    this.listeners.splice(0).forEach((resolve) => resolve());
    return response.ok;
  }

  async forget() {
    const { access } = this;
    this.access = undefined;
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

  async answer({ give, forget, get }) {
    if (get !== undefined) {
      return this.get(get);
    }
    if (forget !== undefined) {
      return { ended: await this.forget() };
    }
    const hasAccess = give === null
      ? this.access !== undefined && Date.now() < this.access.expiresAt
      : await this.give(give).catch(() => false);
    return { checkout: this.checkout, hasAccess };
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
  const about = JSON.parse(process.env.AGENTUPLINK_GIT);
  delete process.env.AGENTUPLINK_GIT;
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
  case 'forget':
    process.stdout.write(JSON.stringify(await ask({ forget: true })));
    break;
  case 'get':
    // Without a token git asks for none either, and a public repository needs none.
    await credential().catch(() => {});
    break;
  default:
    // `store` and `erase`: there is nothing to keep.
}
