/**
 * The calls of docs/cloud-machines.md, for the relay alone.
 *
 * The relay checks who asks and passes that on in headers, with a secret that
 * only the two know.  This listens on a private address, never a public one.
 */

import { createHash, timingSafeEqual } from 'node:crypto';
import { type IncomingMessage, type Server, type ServerResponse, createServer } from 'node:http';

import { fields, text } from './customer.ts';
import { MachinesError } from './errors.ts';
import type { Caller, Log, Manager } from './manager.ts';

const MAX_BODY = 256 * 1024;
const LONGEST_WAIT_MS = 25_000;
/** From a machine's agent, once the relay has checked its token. */
const TO_AI = /^\/internal\/machines\/([0-9a-f]{20})\/ai\/([a-z0-9-]{1,32})(\/.+)$/u;

export interface HttpOptions {
  manager: Manager;
  /** At least 32 characters. */
  secret: string;
  /** Whether Redis can be asked. */
  ready?: () => boolean;
  log?: Log;
}

interface Asked {
  request: IncomingMessage;
  url: URL;
  caller: Caller;
  signal: AbortSignal;
}

type Answer = { status: number; body?: unknown };
type Handler = (asked: Asked, id: string) => Promise<Answer>;

const digest = (text: string): Buffer => createHash('sha256').update(text).digest();

async function bodyOf(request: IncomingMessage): Promise<unknown> {
  const parts: Buffer[] = [];
  let size = 0;
  for await (const part of request as AsyncIterable<Buffer>) {
    size += part.length;
    if (size > MAX_BODY) {
      throw new MachinesError('invalid', 'The request is too large.');
    }
    parts.push(part);
  }
  if (size === 0) {
    return {};
  }
  try {
    return JSON.parse(Buffer.concat(parts).toString('utf8'));
  } catch {
    throw new MachinesError('invalid', 'The request is not JSON.');
  }
}

function numberOf(value: string | null): number | undefined {
  if (value === null) {
    return undefined;
  }
  if (!/^\d{1,15}$/u.test(value)) {
    throw new MachinesError('invalid', 'version and after are whole numbers.');
  }
  return Number(value);
}

function changeOf(url: URL): { version?: number; confirmed: string[] } {
  const version = numberOf(url.searchParams.get('version'));
  return {
    ...(version === undefined ? {} : { version }),
    confirmed: (url.searchParams.get('confirm') ?? '').split(',').filter((it) => it !== ''),
  };
}

const everyone = (url: URL): boolean => url.searchParams.get('everyone') === '1';
const ok = (body: unknown): Answer => ({ status: 200, body });

function routes(manager: Manager): [method: string, path: RegExp, handler: Handler][] {
  const machine = (rest = ''): RegExp => new RegExp(`^/v1/machines/([0-9a-f]{20})${rest}$`, 'u');
  return [
    ['GET', /^\/v1\/machine-options$/u, async ({ caller }) => ok(await manager.options(caller))],
    ['POST', /^\/v1\/machine-size$/u, async ({ caller, request }) => ok(await manager.size(caller, await bodyOf(request)))],
    ['GET', /^\/v1\/machines$/u, async ({ caller, url }) => ok(await manager.list(caller, everyone(url)))],
    ['POST', /^\/v1\/machines$/u, async ({ caller, request }) => ({
      status: 202, body: await manager.start(caller, await bodyOf(request)),
    })],
    ['GET', /^\/v1\/machines\/changes$/u, async ({ caller, url, signal }) => ok(await manager.changes(caller, {
      after: numberOf(url.searchParams.get('after')) ?? 0,
      everyone: everyone(url),
      waitMs: LONGEST_WAIT_MS,
      signal,
    }))],
    ['POST', machine('/pause'), async ({ caller, url }, id) => ({
      status: 202, body: await manager.pause(caller, id, changeOf(url)),
    })],
    ['POST', machine('/resume'), async ({ caller, url }, id) => ({
      status: 202, body: await manager.resume(caller, id, changeOf(url)),
    })],
    ['POST', machine('/setup'), async ({ caller, request }, id) => ok(await manager.answerSetup(caller, id, await bodyOf(request)))],
    ['POST', machine('/extend'), async ({ caller, url }, id) => ok(await manager.extend(caller, id, changeOf(url)))],
    ['DELETE', machine(), async ({ caller, url }, id) => ({
      status: 202, body: await manager.remove(caller, id, changeOf(url)),
    })],

    ['GET', /^\/v1\/unknown-machines$/u, async ({ caller }) => ok(await manager.unknown(caller))],
    ['POST', /^\/v1\/unknown-machines\/([0-9a-f]{20})\/keep$/u, async ({ caller }, id) => ok(
      await manager.keepUnknown(caller, id),
    )],
    ['DELETE', /^\/v1\/unknown-machines\/([0-9a-f]{20})$/u, async ({ caller, url }, id) => {
      await manager.removeUnknown(caller, id, changeOf(url));
      return { status: 204 };
    }],

    ['GET', /^\/v1\/machine-settings$/u, async ({ caller }) => ok(await manager.customer(caller))],
    ['PUT', /^\/v1\/machine-settings$/u, async ({ caller, request }) => ok(
      await manager.changeSettings(caller, await bodyOf(request)),
    )],
    ['PUT', /^\/v1\/machine-provider$/u, async ({ caller, request }) => ok(
      await manager.changeProvider(caller, await bodyOf(request)),
    )],
    ['DELETE', /^\/v1\/machine-provider$/u, async ({ caller }) => {
      await manager.removeProvider(caller);
      return { status: 204 };
    }],

    ['GET', /^\/v1\/machine-github$/u, async ({ caller }) => ok(await manager.githubReach(caller))],
    ['PUT', /^\/v1\/machine-github$/u, async ({ caller, request }) => ok(
      await manager.changeGitHub(caller, await bodyOf(request)),
    )],
    ['DELETE', /^\/v1\/machine-github$/u, async ({ caller }) => {
      await manager.removeGitHub(caller);
      return { status: 204 };
    }],

    ['PUT', /^\/v1\/machine-ai-keys\/([a-z0-9-]{1,32})$/u, async ({ caller, request }, name) => ok(
      await manager.changeAiKey(caller, name, await bodyOf(request)),
    )],
    ['DELETE', /^\/v1\/machine-ai-keys\/([a-z0-9-]{1,32})$/u, async ({ caller }, name) => {
      await manager.removeAiKey(caller, name);
      return { status: 204 };
    }],

    // From the relay itself, which must not pass these on for anyone.
    ['POST', /^\/internal\/machines\/([0-9a-f]{20})\/report$/u, async ({ caller, request }, id) => {
      await manager.report(caller.tenant, id, await bodyOf(request));
      return { status: 204 };
    }],
    ['POST', /^\/internal\/machines\/([0-9a-f]{20})\/access$/u, async ({ caller, request }, id) => {
      const { ticket } = fields(await bodyOf(request), 'the request', ['ticket']);
      return ok(await manager.takeAccess(caller, id, text(ticket, 'ticket', 64)));
    }],
    ['POST', /^\/internal\/person-left$/u, async ({ caller }) => {
      await manager.personLeft(caller.tenant, caller.user);
      return { status: 204 };
    }],
  ];
}

function callerOf(request: IncomingMessage): Caller {
  const header = (name: string): string => {
    const value = request.headers[name];
    if (typeof value !== 'string' || value === '' || value.length > 512) {
      throw new MachinesError('invalid', `${name} is missing`);
    }
    return value;
  };
  const origin = header('x-agentuplink-origin');
  if (!URL.canParse(origin) || new URL(origin).origin !== origin || !origin.startsWith('https://')) {
    throw new MachinesError('invalid', 'x-agentuplink-origin is not an address');
  }
  const tenant = header('x-agentuplink-tenant');
  if (!/^[A-Za-z0-9-]{1,64}$/u.test(tenant)) {
    throw new MachinesError('invalid', 'x-agentuplink-tenant is not a tenant');
  }
  return {
    tenant,
    origin,
    user: header('x-agentuplink-account'),
    admin: request.headers['x-agentuplink-admin'] === '1',
  };
}

export function serve({ manager, secret, ready = () => true, log = () => {} }: HttpOptions): Server {
  if (secret.length < 32) {
    throw new Error('the secret of the relay must be at least 32 characters');
  }
  const expected = digest(`Bearer ${secret}`);
  const table = routes(manager);

  /** Nothing when the answer has gone out already. */
  const answer = async (
    request: IncomingMessage, response: ServerResponse, signal: AbortSignal,
  ): Promise<Answer | undefined> => {
    const url = new URL(request.url ?? '/', 'http://machines.invalid');
    if (url.pathname === '/healthz' && request.method === 'GET') {
      return ready() ? ok({ ok: true }) : { status: 503, body: { ok: false } };
    }
    if (!timingSafeEqual(digest(request.headers.authorization ?? ''), expected)) {
      return { status: 401, body: { error: 'unauthorized', message: 'This is not the relay.' } };
    }
    const caller = callerOf(request);
    const [, id = '', name = '', path = ''] = TO_AI.exec(url.pathname) ?? [];
    if (id !== '') {
      await manager.passToAi({
        ...caller, id, name, request, response,
        path: `${path}${url.search}`,
        run: numberOf(String(request.headers['x-agentuplink-run'] ?? '')) ?? 0,
      });
      return undefined;
    }
    let isKnown = false;
    for (const [method, path, handler] of table) {
      const found = path.exec(url.pathname);
      if (found !== null) {
        isKnown = true;
        if (request.method === method) {
          return handler({ request, url, caller, signal }, found[1] ?? '');
        }
      }
    }
    return isKnown
      ? { status: 405, body: { error: 'invalid', message: 'There is no such method here.' } }
      : { status: 404, body: { error: 'not_found', message: 'There is nothing here.' } };
  };

  const send = (response: ServerResponse, { status, body }: Answer): void => {
    if (response.destroyed) {
      return;
    }
    response.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    response.end(body === undefined ? undefined : JSON.stringify(body));
  };

  return createServer((request, response) => {
    const left = new AbortController();
    response.on('close', () => left.abort());
    answer(request, response, left.signal).then(
      (it) => { if (it !== undefined) { send(response, it); } },
      (error: unknown) => {
        if (error instanceof MachinesError) {
          send(response, {
            status: error.status, body: { error: error.code, message: error.message, ...error.details },
          });
          return;
        }
        log('request_failed', { error: error instanceof Error ? error.name : 'unknown' });
        send(response, { status: 503, body: { error: 'unavailable', message: 'This did not work. Try again.' } });
      },
    );
  });
}
