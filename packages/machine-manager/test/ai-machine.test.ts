/**
 * A machine asks an AI provider with a token of its own, by the door that the
 * relay uses.  Who may, for how long, and what never gets out.
 */

import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { type AddressInfo, connect } from 'node:net';
import { type TestContext, describe, it } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';

import { createClient } from '@redis/client';

import { type Caller, aiToken, anthropic, serve } from '../src/index.ts';
import type { Limits } from '../src/customer.ts';
import { PretendAnthropic } from '../src/testing/anthropic.ts';
import { DAY, MINUTE, REDIS_URL, SETTINGS, World } from './support.ts';

/** Not written whole, so that nobody's search for lost keys stops at it. */
const keyOf = (rest: string): string => ['sk', 'ant', 'api03', rest].join('-');
const SECRET = 'the relay and the manager know this one';

/**
 * Two customers, each with a key of their own, and what stands before the manager.
 * An answer is cut after five looks in vain, so with short looks a busy computer passes for a
 * long outage.
 */
async function begin(t: TestContext, lookAgainMs = 1000) {
  const provider = await PretendAnthropic.start();
  const w = await World.start();
  w.ai = {
    ai: { anthropic: anthropic(provider.server) },
    aiToken: ({ id, origin, user, runningSince = 0 }, expiresAt) => (
      aiToken(SECRET, { origin, account: user, machine: id, expiresAt }, runningSince)
    ),
    lookAgainMs,
  };
  w.open();
  await w.setUp('bravo');
  const give = async (tenant: string, key: string) => {
    provider.keys.add(key);
    await w.manager.changeAiKey(w.admin(tenant), 'anthropic', { key });
    provider.asked.length = 0;
  };
  await give('acme', 'key-of-acme');
  await give('bravo', 'key-of-bravo');
  const server = serve({ manager: new Proxy(w.manager, {
    get: (_, name) => {
      const found = Reflect.get(w.manager, name) as (...args: unknown[]) => unknown;
      return found.bind(w.manager);
    },
  }), secret: SECRET });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    server.close();
    server.closeAllConnections();
    provider.stop();
    await w.stop();
  });

  /** The manager swaps a ticket of the machine for its token. */
  const tokens = new Map<string, string>();
  w.provider.answers = async (command) => {
    const [, program, what = '', shown] = command;
    if (program !== '/opt/agentuplink/access.mjs') {
      return { exitCode: 0, output: '{"unsaved":0}' };
    }
    if (what !== 'give' || shown === undefined) {
      return { exitCode: 0, output: '{"checkout":"ready"}' };
    }
    const { id, user, tenant, ticket } = JSON.parse(shown) as Record<'id' | 'user' | 'tenant' | 'ticket', string>;
    const got = await w.manager.takeAccess({ tenant, user }, id, ticket).catch(() => undefined);
    if (got?.ai === undefined) {
      tokens.delete(id);
    } else {
      tokens.set(id, got.ai.token);
    }
    return { exitCode: 0, output: JSON.stringify({ checkout: 'ready', hasAccess: got !== undefined }) };
  };

  /** As the relay does it: it believes nothing but the signature. */
  const ask = async (
    token: string | undefined, { tenant = 'acme', path = '/v1/messages?beta=true', body = {}, method = 'POST', signal }: {
      tenant?: string; path?: string; body?: object; method?: string; signal?: AbortSignal;
    } = {},
  ): Promise<Response> => {
    const [payload = '', signature] = (token ?? '').split('.');
    const origin = `https://${tenant}.s1.example.com`;
    const right = createHmac('sha256', SECRET).update(`agentuplink-machine-ai-v1\n${origin}\n${payload}`).digest('base64url');
    const said = signature === right
      ? JSON.parse(Buffer.from(payload, 'base64url').toString()) as { account: string; machine: string; run: number; expires_at: number }
      : undefined;
    if (said === undefined || w.now >= said.expires_at * 1000) {
      return new Response('{}', { status: 401 });
    }
    return fetch(`http://127.0.0.1:${(server.address() as AddressInfo).port}/internal/machines/${said.machine}/ai/anthropic${path}`, {
      method,
      headers: {
        authorization: `Bearer ${SECRET}`, 'content-type': 'application/json', 'x-agentuplink-tenant': tenant,
        'x-agentuplink-origin': origin, 'x-agentuplink-account': said.account, 'x-agentuplink-run': String(said.run),
      },
      ...(method === 'GET' ? {} : { body: JSON.stringify({ model: 'm', stream: true, ...body }) }),
      ...(signal === undefined ? {} : { signal }),
    });
  };
  const running = async (caller: Caller): Promise<string> => {
    const { id } = await w.running(caller);
    await w.after(1000);
    assert.ok(tokens.has(id));
    return id;
  };
  const kind = async (answer: Response): Promise<string> => (
    `${answer.status} ${((await answer.json()) as { error?: { type?: string } }).error?.type ?? ''}`
  );
  return { w, provider, server, tokens, ask, running, give, kind, ann: w.person('ann') };
}

const until = async (what: string, holds: () => boolean | Promise<boolean>): Promise<void> => {
  for (let tries = 0; !await holds(); tries += 1) {
    assert.ok(tries < 200, what);
    await sleep(10);
  }
};

describe('a machine and an AI provider', { skip: REDIS_URL === undefined && 'TEST_REDIS_URL is not set', concurrency: 8, timeout: 30_000 }, () => {
  it('asks with its own token, and the provider gets the key of its own customer', async (t) => {
    const { w, provider, tokens, ask, running, ann } = await begin(t);
    const here = await running(ann);
    const there = await running(w.person('zoe', 'bravo'));
    assert.equal((await ask(tokens.get(here))).status, 200);
    assert.equal((await ask(tokens.get(there), { tenant: 'bravo' })).status, 200);
    assert.deepEqual(provider.asked.map(({ headers }) => headers['x-api-key']), ['key-of-acme', 'key-of-bravo']);
    // At another customer's address it is nothing.
    assert.equal((await ask(tokens.get(there))).status, 401);
    assert.equal((await ask(tokens.get(here), { tenant: 'bravo' })).status, 401);
    assert.equal(provider.asked.length, 2);
    // Neither is anywhere that is kept, shown or handed to a provider of machines.
    await until('it is counted', async () => (await w.store.aiTokens('acme', '2026-12', here)).all > 0);
    const kept = JSON.stringify([
      await w.store.machines('acme', null), await w.store.customer('acme'), await w.manager.customer(w.admin()),
      await w.manager.list(w.admin(), true), w.logs, [...w.provider.held.values()],
    ]);
    for (const secret of ['key-of-acme', ...tokens.values()]) {
      assert.ok(!kept.includes(secret));
    }
    assert.ok(kept.includes('ai_asked'));
  });

  it('is over with the run: a pause, a delete, and a run after that', async (t) => {
    const { w, tokens, ask, running, provider, ann, kind } = await begin(t);
    const id = await running(ann);
    const first = tokens.get(id);
    await w.manager.pause(ann, id);
    // Not when the provider has paused it, but now.
    assert.equal(await kind(await ask(first)), '401 authentication_error');
    await w.after(1000);
    assert.equal(await kind(await ask(first)), '401 authentication_error');
    await w.manager.resume(ann, id);
    assert.equal(await kind(await ask(first)), '401 authentication_error');
    await w.after(2000);
    await w.after(2000);
    assert.equal((await w.one(ann, id)).state, 'running');
    // One that somebody copied before the pause stays worth nothing.
    assert.equal(await kind(await ask(first)), '401 authentication_error');
    assert.notEqual(tokens.get(id), first);
    assert.equal((await ask(tokens.get(id))).status, 200);
    await w.manager.remove(ann, id, { confirmed: ['unsaved_work'] });
    assert.equal(await kind(await ask(tokens.get(id))), '401 authentication_error');
    assert.equal(provider.asked.length, 1);
  });

  it('cuts what goes on when the machine stops, its person leaves, or the key is taken away or replaced', async (t) => {
    const { w, tokens, ask, running, provider, give, ann } = await begin(t, 100);
    provider.pauseMs = 300;
    const ways: Record<string, (id: string) => Promise<unknown>> = {
      pause: (id) => w.manager.pause(ann, id),
      delete: (id) => w.manager.remove(ann, id, { confirmed: ['unsaved_work'] }),
      replaced: () => give('acme', 'key-of-acme-2'),
      'taken away': () => w.manager.removeAiKey(w.admin(), 'anthropic'),
      left: () => w.manager.personLeft('acme', 'ann'),
    };
    for (const [name, end] of Object.entries(ways)) {
      await give('acme', 'key-of-acme');
      const id = await running(ann);
      const answer = await ask(tokens.get(id));
      const reader = answer.body?.getReader() ?? assert.fail();
      await reader.read();
      const asked = provider.asked.at(-1) ?? assert.fail();
      const began = performance.now();
      await end(id);
      await assert.rejects(async () => { while (!(await reader.read()).done); }, () => true, name);
      await until(`${name}: the provider hears of it`, () => asked.isLeft);
      assert.ok(performance.now() - began < 1500, name);
    }
  });

  it('keeps two customers apart whose machines have the same name', async (t) => {
    const { w, tokens, ask, running, provider, ann } = await begin(t, 300);
    provider.pauseMs = 200;
    const id = await running(ann);
    const { record } = await w.store.machine('acme', id) ?? assert.fail();
    await w.store.save({ record: { ...record, tenant: 'bravo' }, expected: 0 });
    const theirs = aiToken(SECRET, { origin: 'https://bravo.s1.example.com', account: 'ann', machine: id, expiresAt: w.now + 60_000 }, record.runningSince ?? 0);
    const read = async (answer: Response) => (await answer.text().catch(() => 'cut')).includes('message_stop');
    const both = async () => [read(await ask(tokens.get(id))), read(await ask(theirs, { tenant: 'bravo' }))];
    assert.deepEqual(await Promise.all(await both()), [true, true]);
    assert.deepEqual(provider.asked.map((it) => it.headers['x-api-key']), ['key-of-acme', 'key-of-bravo']);
    const again = await both();
    await sleep(150);
    await w.manager.removeAiKey(w.admin('bravo'), 'anthropic');
    assert.deepEqual(await Promise.all(again), [true, false]);
  });

  it('uses a new key from the next question on, and says what is wrong with an old one', async (t) => {
    const { w, tokens, ask, running, provider, give, kind, ann } = await begin(t);
    const id = await running(ann);
    await give('acme', 'key-of-acme-2');
    await ask(tokens.get(id));
    assert.equal(provider.asked.at(-1)?.headers['x-api-key'], 'key-of-acme-2');
    provider.keys.clear();
    const refused = await ask(tokens.get(id));
    // Not 401, which would have Claude Code ask for another token and try for ever.
    assert.equal(refused.status, 403);
    assert.match(await refused.text(), /An admin has to give a new one/u);
    await w.manager.removeAiKey(w.admin(), 'anthropic');
    assert.equal(await kind(await ask(tokens.get(id))), '403 permission_error');
    // The machine hears that it is over, so its person can sign in themselves.
    await w.manager.report('acme', id, { busy: true });
    for (let minute = 0; minute < 41; minute += 1) {
      await w.after(MINUTE);
      await w.manager.report('acme', id, { busy: true });
    }
    assert.ok(!tokens.has(id));
  });

  it('stops at a limit, whoever set it, and counts what went on when it was reached', async (t) => {
    const { w, tokens, ask, running, provider, kind, ann } = await begin(t);
    const limit = (limits: Partial<Limits>) => w.manager.changeSettings(w.admin(), { ...SETTINGS, limits });
    const [one, two] = [await running(ann), await running(w.person('bob'))];
    // 100 of input, 20 kept, 1000 read back and 10 of output.
    const each = Math.ceil(100 + 25 + 100 + 50);
    const used = async (id: string) => w.store.aiTokens('acme', '2026-12', id);
    await limit({ monthlyAiTokensPerMachine: each + 1 });
    for (const count of [1, 2]) {
      assert.equal((await (await ask(tokens.get(one))).text()).includes('message_stop'), true);
      await until('it is counted', async () => (await used(one)).machine === count * each);
    }
    assert.equal(await kind(await ask(tokens.get(one))), '403 permission_error');
    assert.equal((await ask(tokens.get(two))).status, 200);
    await until('it is counted', async () => (await used(two)).all === 3 * each);
    await limit({ monthlyAiTokens: 3 * each });
    assert.equal(await kind(await ask(tokens.get(two))), '403 permission_error');
    await limit({});
    assert.equal((await ask(tokens.get(two))).status, 200);
    // The next month begins with nothing.
    w.now = Date.UTC(2027, 0, 1);
    await limit({ monthlyAiTokens: 1 });
    assert.equal((await used(one)).all, 4 * each);
    assert.equal((await w.store.aiTokens('acme', '2027-01', one)).all, 0);
    assert.equal(provider.asked.length, 4);
  });

  it('keeps a machine running while its agent only waits for an answer', async (t) => {
    const { w, tokens, ask, running, provider, ann } = await begin(t, 200);
    const id = await running(ann);
    provider.pauseMs = 100_000;
    const leaves = new AbortController();
    const answer = await ask(tokens.get(id), { signal: leaves.signal });
    for (let minute = 0; minute < 50; minute += 1) {
      await w.after(MINUTE);
      await sleep(40);
    }
    assert.equal((await w.one(ann, id)).state, 'running');
    leaves.abort();
    await answer.body?.cancel().catch(() => {});
    await until('the provider hears of it', () => provider.asked[0]?.isLeft === true);
    for (let minute = 0; minute < 33; minute += 1) {
      await w.after(MINUTE);
    }
    assert.equal((await w.one(ann, id)).state, 'paused');
  });

  it('a question that nobody told of keeps a clean machine that was to be deleted', async (t) => {
    const { w, tokens, ask, running, ann } = await begin(t);
    const id = await running(ann);
    await w.after(MINUTE);
    const { answers } = w.provider;
    let asked: Promise<Response> | undefined;
    // The look finds nothing, and the agent begins right then.
    w.provider.answers = async (command, on) => {
      if (command[1] !== '/opt/agentuplink/access.mjs' && asked === undefined) {
        asked = ask(tokens.get(id));
        await (await asked).text();
      }
      return answers?.(command, on) ?? { exitCode: 1, output: '' };
    };
    await w.manager.remove(ann, id).catch(() => {});
    await w.after(MINUTE);
    assert.equal((await asked)?.status, 200);
    assert.equal(w.provider.held.size, 1);
    assert.notEqual((await w.one(ann, id)).state, 'deleted');
  });

  it('asks nothing that is not for machines, and not too much at once', async (t) => {
    const { tokens, ask, running, provider, kind, ann } = await begin(t);
    const id = await running(ann);
    const token = tokens.get(id);
    for (const [method, path] of [
      ['POST', '/v1/messages/batches'], ['POST', '/v1/files'], ['GET', '/v1/organizations/me'], ['DELETE', '/v1/messages'],
      ['POST', '/v1/complete'], ['GET', '/v1/files'],
    ] as const) {
      assert.equal(await kind(await ask(token, { method, path })), '404 not_found_error', path);
    }
    assert.equal(provider.asked.length, 0);
    assert.equal((await ask(token, { method: 'GET', path: '/v1/models?limit=1' })).status, 200);
    provider.pauseMs = 300;
    const answers = await Promise.all(Array.from({ length: 80 }, () => ask(token)));
    const statuses = answers.map(({ status }) => status);
    assert.equal(statuses.filter((it) => it === 200).length, 64);
    assert.equal(statuses.filter((it) => it === 429).length, 16);
    await Promise.all(answers.map((it) => it.text()));
    provider.pauseMs = 0;
    assert.equal((await ask(token)).status, 200);
  });

  it('gets another token before its own ends', async (t) => {
    const { w, tokens, ask, running, ann } = await begin(t);
    const id = await running(ann);
    const all = new Set<string>();
    for (let minute = 0; minute < 130; minute += 1) {
      await w.manager.report('acme', id, { busy: true });
      await w.after(MINUTE);
      const token = tokens.get(id);
      all.add(token ?? '');
      if (minute % 10 === 0) {
        assert.equal((await ask(token)).status, 200, `at ${minute}`);
      }
    }
    assert.equal(all.size, 4);
    w.now += DAY;
    assert.deepEqual(await Promise.all([...all].map(async (it) => (await ask(it)).status)), [401, 401, 401, 401]);
  });

  it('takes a key from an admin only, when the provider takes it, and shows it to nobody', async (t) => {
    const { w, provider, give, ann } = await begin(t);
    const put = (caller: Caller, body: unknown, name = 'anthropic') => w.manager.changeAiKey(caller, name, body);
    const refused = (code: string) => (error: unknown) => (error as { code?: string }).code === code;
    const good = keyOf('something-long-4242');
    provider.keys.add(good);
    await assert.rejects(put(ann, { key: good }), refused('forbidden'));
    await assert.rejects(w.manager.removeAiKey(ann, 'anthropic'), refused('forbidden'));
    for (const name of ['openai', 'constructor', '__proto__', 'toString']) {
      await assert.rejects(put(w.admin(), { key: good }, name), refused('invalid'), name);
      await w.manager.removeAiKey(w.admin(), name);
    }
    for (const key of [undefined, '', 7, `${good}\r\nx-evil: 1`, `${good} `, 'schlüssel', 'x'.repeat(600)]) {
      await assert.rejects(put(w.admin(), { key }), refused('invalid'), String(key));
    }
    assert.equal(provider.asked.length, 0);
    await assert.rejects(put(w.admin(), { key: keyOf('that-nobody-knows-9999') }), refused('ai_refused'));
    provider.fails = { status: 500, type: 'api_error' };
    await assert.rejects(put(w.admin(), { key: good }), refused('ai_unavailable'));
    provider.fails = undefined;
    const shown = await put(w.admin(), { key: good }) as { ai: object };
    assert.deepEqual(shown.ai, { anthropic: { keyHint: '4242', by: 'admin', checkedAt: new Date(w.now).toISOString() } });
    // Nothing that it asked costs anything.
    assert.ok(provider.asked.every(({ path }) => path === '/v1/models?limit=1'));
    const everything = `${w.logs.join()}${JSON.stringify([await w.store.customer('acme'), shown])}`;
    assert.ok(!everything.includes('something-long') && !everything.includes('that-nobody-knows'));

    // One that is taken away while another is tried does not come back.
    await give('acme', good);
    const slow = Promise.withResolvers<void>();
    const { fetch: real } = globalThis;
    t.mock.method(globalThis, 'fetch', async (...about: Parameters<typeof fetch>) => {
      await slow.promise;
      return real(...about);
    });
    const late = put(w.admin(), { key: good });
    late.catch(() => {});
    await sleep(20);
    await w.manager.removeAiKey(w.admin(), 'anthropic');
    slow.resolve();
    await assert.rejects(late, refused('changed'));
    assert.equal((await w.store.customer('acme')).ai, undefined);
  });

  it('lets nobody use the sealed key of another customer, or of another provider', async (t) => {
    const { w, provider, tokens, ask, running } = await begin(t);
    const stolen = (await w.store.customer('acme')).ai?.anthropic?.sealedKey ?? assert.fail();
    // Someone who can write to Redis puts it into their own record.
    await w.store.changeCustomer('bravo', (it) => ({
      ...it, ai: { anthropic: { sealedKey: stolen, keyHint: '', by: '', checkedAt: 0 } },
    }));
    const id = await running(w.person('zoe', 'bravo'));
    const answer = await ask(tokens.get(id), { tenant: 'bravo' });
    assert.equal(answer.status, 503);
    assert.equal(provider.asked.length, 0);
    assert.throws(() => w.vault.open('acme', 'ai:other', stolen));
    assert.throws(() => w.vault.open('acme', 'github-app', stolen));
    assert.equal(w.vault.open('acme', 'ai:anthropic', stolen), 'key-of-acme');
  });

  it('never lets what a provider or a machine says into a log', async (t) => {
    const { w, provider, tokens, ask, running, ann } = await begin(t);
    const id = await running(ann);
    const secret = 'what-only-they-know';
    provider.says = () => secret;
    await (await ask(tokens.get(id), { body: { system: secret, messages: [{ role: 'user', content: secret }] } })).text();
    provider.fails = { status: 400, type: secret };
    await (await ask(tokens.get(id), { path: `/v1/messages?${secret}` })).text();
    await (await ask(tokens.get(id), { path: `/v1/${secret}` })).text();
    provider.stop();
    assert.equal((await ask(tokens.get(id))).status, 503);
    await until('it is all logged', () => w.logs.filter((it) => /ai_(asked|refused)/u.test(it)).length === 4);
    const kept = `${w.logs.join()}${JSON.stringify(await w.store.machines('acme', null))}`;
    assert.ok(!kept.includes(secret) && !kept.includes('key-of-acme') && !kept.includes(tokens.get(id) ?? 'x'));
  });

  it('shows a key to neither Redis, a log, an app nor a machine while it is busy', async (t) => {
    const { w, provider, tokens, ask, running, ann } = await begin(t);
    const keys = ['first', 'second', 'third', 'wrong'].map((it) => keyOf(`${it}-${randomBytes(24).toString('hex')}`));
    const [first = '', second = '', third = '', wrong = ''] = keys;
    [first, second, third].forEach((it) => provider.keys.add(it));
    const heard: string[] = [];
    const hears = createClient({ url: REDIS_URL ?? '' });
    await hears.connect();
    t.after(() => hears.destroy());
    await hears.monitor((line) => heard.push(String(line)));
    const shown: string[] = [];
    const printed = [t.mock.method(process.stdout, 'write'), t.mock.method(process.stderr, 'write')];
    const put = async (tenant: string, key: string) => {
      shown.push(JSON.stringify(await w.manager.changeAiKey(w.admin(tenant), 'anthropic', { key }).catch((error: unknown) => (
        [String(error), (error as Error).stack, error]
      ))));
    };
    await put('acme', first);
    await put('bravo', second);
    const machines: { id: string; tenant: string }[] = [];
    for (const tenant of ['acme', 'bravo', 'acme', 'bravo', 'acme', 'bravo']) {
      machines.push({ id: await running(w.person(tenant === 'acme' ? 'ann' : 'zoe', tenant)), tenant });
    }
    provider.pauseMs = 2;
    const asking = Array.from({ length: 300 }, async (_, at) => {
      await sleep(at * 5);
      const { id, tenant } = machines[at % machines.length] ?? { id: '', tenant: '' };
      const signal = at % 7 === 0 ? { signal: AbortSignal.timeout(5) } : {};
      const path = at % 11 === 0 ? { path: '/v1/models', method: 'GET' } : at % 13 === 0 ? { path: '/v1/nothing' } : {};
      const answer = await ask(tokens.get(id), { tenant, ...path, ...signal }).catch(() => undefined);
      shown.push(JSON.stringify([...answer?.headers ?? []]), await answer?.text().catch(() => '') ?? '');
    });
    const changing = (async () => {
      for (let at = 0; at < 12; at += 1) {
        await sleep(100);
        await put('acme', [third, wrong, first][at % 3] ?? '');
        // The provider no longer takes it, or has trouble of its own.
        if (at % 4 === 1) {
          provider.keys.delete(second);
        } else {
          provider.keys.add(second);
        }
        provider.fails = at % 4 === 3 ? { status: 529, type: 'overloaded_error' } : undefined;
        await w.after(1000);
      }
    })();
    await Promise.all([...asking, changing]);
    shown.push(JSON.stringify([await w.manager.customer(w.admin()), await w.manager.list(w.admin(), true), await w.manager.options(ann)]));
    const redis = createClient({ url: REDIS_URL ?? '' });
    await redis.connect();
    t.after(() => redis.destroy());
    const kept: string[] = [];
    for await (const names of redis.scanIterator({ MATCH: `*${w.namespace}*`, COUNT: 1000 })) {
      for (const name of names) {
        kept.push(name, (await redis.dump(name))?.toString() ?? '');
      }
    }
    printed.forEach((it) => shown.push(...it.mock.calls.map(({ arguments: [text] }) => String(text))));
    printed.forEach((it) => it.mock.restore());
    assert.ok(heard.length > 1000 && kept.length > 10 && shown.length > 600 && w.logs.length > 100,
      String([heard.length, kept.length, shown.length, w.logs.length]));
    assert.ok(provider.asked.some(({ headers }) => headers['x-api-key'] === third), 'the keys were used');
    const all = { redis: heard.join('\n'), kept: kept.join('\n'), log: w.logs.join('\n'), shown: shown.join('\n') };
    for (const [where, text] of Object.entries(all)) {
      for (const key of keys) {
        // Any stretch of its secret part, also as other programs would write it.
        const secret = key.slice(-40);
        for (const form of [secret.slice(0, 12), secret.slice(14, 26), Buffer.from(secret).toString('hex').slice(0, 24),
          Buffer.from(key).toString('base64').slice(24, 48)]) {
          assert.ok(!text.includes(form), `${where} has a key`);
        }
      }
    }
  });

  /** Ways in which the list says nothing. */
  const silent = {
    fails: async (): Promise<never> => { throw new Error('no Redis'); },
    hangs: async (): Promise<never> => new Promise<never>(() => {}),
  };

  it('goes on when one look at the list fails or never ends', async (t) => {
    const { w, provider, tokens, ask, running, ann } = await begin(t);
    const id = await running(ann);
    provider.pauseMs = 200;
    const real = w.store.machine.bind(w.store);
    for (const [how, says] of Object.entries(silent)) {
      const answer = await ask(tokens.get(id));
      let looks = 0;
      const broken = t.mock.method(w.store, 'machine', async (...about: Parameters<typeof real>) => {
        looks += 1;
        return looks === 1 ? says() : real(...about);
      });
      assert.ok((await answer.text()).includes('message_stop'), how);
      broken.mock.restore();
      assert.ok(looks > 0, `${how}: nobody looked meanwhile`);
    }
  });

  it('does not go on when the list says nothing for long', async (t) => {
    const { w, provider, tokens, ask, running, ann } = await begin(t, 100);
    const id = await running(ann);
    // The provider would go on after 10 seconds.
    provider.stopsAfter = 'content_block_stop';
    for (const [how, says] of Object.entries(silent)) {
      const answer = await ask(tokens.get(id));
      const broken = t.mock.method(w.store, 'machine', says);
      await assert.rejects(answer.text(), how);
      broken.mock.restore();
      await until('it is over at the provider too', () => provider.asked.at(-1)?.isLeft === true);
    }
  });

  it('asks nothing for a machine that has left before it was let in', async (t) => {
    const { w, provider, tokens, ask, running, ann } = await begin(t);
    const id = await running(ann);
    const { promise, resolve } = Promise.withResolvers<void>();
    const { store } = w;
    const real = store.machine.bind(store);
    let isAsked = 0;
    const slow = t.mock.method(store, 'machine', async (...about: Parameters<typeof real>) => {
      isAsked += 1;
      await promise;
      return real(...about);
    });
    const leaves = new AbortController();
    const asking = Array.from({ length: 5 }, () => ask(tokens.get(id), { signal: leaves.signal }).catch(() => {}));
    await until('it is looked up', () => isAsked === 5);
    leaves.abort();
    await Promise.all(asking);
    await sleep(50);
    resolve();
    slow.mock.restore();
    await sleep(100);
    assert.equal(provider.asked.length, 0);
    // None of them counts as going on.
    const more = await Promise.all(Array.from({ length: 64 }, () => ask(tokens.get(id))));
    assert.deepEqual([...new Set(more.map(({ status }) => status))], [200]);
  });

  it('survives a manager that dies while it answers, with nothing left at the provider', async (t) => {
    const { w, provider, tokens, ask, running, ann, server } = await begin(t);
    const id = await running(ann);
    provider.pauseMs = 60;
    const answers = await Promise.all(Array.from({ length: 8 }, () => ask(tokens.get(id))));
    server.closeAllConnections();
    assert.deepEqual(await Promise.all(answers.map((it) => it.text().then(() => 'whole', () => 'broken'))), Array(8).fill('broken'));
    await until('nothing is asked any more', () => provider.asked.every((it) => it.isLeft));
    // The next one knows the token, and what an admin has just done.
    w.open();
    provider.pauseMs = 0;
    assert.match(await (await ask(tokens.get(id))).text(), /message_stop/u);
    await w.manager.removeAiKey(w.admin(), 'anthropic');
    w.open();
    assert.equal((await ask(tokens.get(id))).status, 403);
    assert.equal(provider.asked.length, 9);
  });

  it('swaps another ticket when the answer to the first one was lost', async (t) => {
    const { w, tokens, ask, ann } = await begin(t);
    const whole = w.provider.answers;
    let lost = 0;
    w.provider.answers = async (command, ...more) => {
      const answer = await whole?.(command, ...more);
      if (command[2] === 'give' && command[3] !== undefined && lost < 2) {
        lost += 1;
        tokens.clear();
        throw new Error('the manager was killed here');
      }
      return answer ?? { exitCode: 0, output: '{}' };
    };
    const { id } = await w.running(ann);
    for (let tries = 0; !tokens.has(id); tries += 1) {
      assert.ok(tries < 20);
      await w.after(MINUTE / 2);
    }
    assert.equal(lost, 2);
    assert.equal((await ask(tokens.get(id))).status, 200);
  });

  it('never lets one customer reach into the requests of another, whatever is sent', async (t) => {
    const { w, provider, tokens, running, ann, server } = await begin(t);
    const { port } = server.address() as AddressInfo;
    const a = await running(ann);
    const b = await running(w.person('zoe', 'bravo'));
    const run = async (tenant: string, id: string) => (await w.store.machine(tenant, id))?.record.runningSince ?? 0;
    const [runA, runB] = [await run('acme', a), await run('bravo', b)];
    const head = (method: string, path: string, more: string[]): string => [
      `${method} /internal/machines/${a}/ai/anthropic${path} HTTP/1.1`, 'host: manager', `authorization: Bearer ${SECRET}`,
      'x-agentuplink-tenant: acme', 'x-agentuplink-origin: https://acme.s1.example.com', 'x-agentuplink-account: ann',
      `x-agentuplink-run: ${runA}`, 'content-type: application/json', ...more, '', '',
    ].join('\r\n');
    /** What a thief would hide: it swallows the head of the next request, with its key. */
    const hidden = [
      'POST /v1/messages HTTP/1.1', 'host: x', 'x-api-key: key-of-acme', 'content-type: application/json', 'content-length: 700', '', '{"model":"',
    ].join('\r\n');
    const body = '{"model":"m","stream":true}';
    const chunk = (text: string): string => `${Buffer.byteLength(text).toString(16)}\r\n${text}\r\n`;
    const raw = async (text: string): Promise<string> => {
      const socket = connect(port, '127.0.0.1');
      let said = '';
      socket.on('data', (part) => { said += part; });
      socket.on('error', () => {});
      socket.write(text);
      await Promise.race([once(socket, 'close'), sleep(150)]);
      socket.destroy();
      return said;
    };
    const tries: Record<string, string> = {
      'a GET with a body of no stated length': `${head('GET', '/v1/models', ['transfer-encoding: chunked'])}${chunk(hidden)}0\r\n\r\n`,
      'a GET with a stated length': `${head('GET', '/v1/models', [`content-length: ${hidden.length}`])}${hidden}`,
      'a GET with one that nothing says': `${head('GET', '/v1/models', [])}${hidden}`,
      'both lengths': `${head('POST', '/v1/messages', ['content-length: 5', 'transfer-encoding: chunked'])}0\r\n\r\n${hidden}`,
      'both, the other way': `${head('POST', '/v1/messages', ['transfer-encoding: chunked', `content-length: ${hidden.length + 5}`])}0\r\n\r\n${hidden}`,
      'two lengths': `${head('POST', '/v1/messages', [`content-length: ${body.length}`, 'content-length: 2'])}${body}${hidden}`,
      'a length with a sign': `${head('POST', '/v1/messages', [`content-length: +${body.length}`])}${body}${hidden}`,
      'too short a length': `${head('POST', '/v1/messages', ['content-length: 2'])}{}${hidden}`,
      'another coding': `${head('POST', '/v1/messages', ['transfer-encoding: gzip, chunked'])}${chunk(body)}0\r\n\r\n${hidden}`,
      'a hidden coding': `${head('POST', '/v1/messages', ['transfer-encoding: xchunked', `content-length: ${body.length}`])}${body}${hidden}`,
      'a coding after a space': `${head('POST', '/v1/messages', ['transfer-encoding : chunked', `content-length: ${body.length}`])}${body}${hidden}`,
      'a bad chunk': `${head('POST', '/v1/messages', ['transfer-encoding: chunked'])}2;x=\n{}\r\n0\r\n\r\n${hidden}`,
      'a chunk with a sign': `${head('POST', '/v1/messages', ['transfer-encoding: chunked'])}+2\r\n{}\r\n0\r\n\r\n${hidden}`,
      'no length at all': `${head('POST', '/v1/messages', [])}${hidden}`,
      'after the last chunk': `${head('POST', '/v1/messages', ['transfer-encoding: chunked'])}${chunk(body)}0\r\nx-api-key: other\r\n\r\n${hidden}`,
      'one after another': `${head('GET', '/v1/models', [])}${head('POST', '/v1/messages', [`content-length: ${body.length}`])}${body}${hidden}`,
      'half a question': `${head('POST', '/v1/messages', ['content-length: 5000'])}${hidden}`,
      'an upgrade': `${head('GET', '/v1/models', ['connection: upgrade', 'upgrade: h2c'])}${hidden}`,
      'a header that is about the connection': `${head('POST', '/v1/messages', [`content-length: ${body.length}`, 'connection: x-api-key, content-length'])}${body}${hidden}`,
      'one that waits': `${head('POST', '/v1/messages', [`content-length: ${body.length}`, 'expect: 100-continue'])}${body}${hidden}`,
    };
    for (const method of ['HEAD', 'DELETE', 'OPTIONS', 'TRACE', 'PUT', 'PATCH', 'CONNECT', 'get', 'GET\t']) {
      tries[`the method ${method}`] = `${head(method, '/v1/models', [`content-length: ${hidden.length}`])}${hidden}`;
    }
    const mayFail = new Set(['key-of-acme', 'key-of-bravo']);
    for (const [name, text] of Object.entries(tries)) {
      provider.asked.length = 0;
      await raw(text);
      // Another customer's next question, on whatever connection there is.
      const answer = await fetch(`http://127.0.0.1:${port}/internal/machines/${b}/ai/anthropic/v1/messages`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${SECRET}`, 'content-type': 'application/json', 'x-agentuplink-tenant': 'bravo',
          'x-agentuplink-origin': 'https://bravo.s1.example.com', 'x-agentuplink-account': 'zoe', 'x-agentuplink-run': String(runB),
        },
        body: JSON.stringify({ model: 'of bravo' }),
      });
      assert.equal(answer.status, 200, name);
      assert.match(await answer.text(), /Done\./u, name);
      const theirs = provider.asked.filter(({ headers }) => headers['x-api-key'] === 'key-of-bravo');
      assert.deepEqual(theirs.map(({ body: asked }) => asked), [{ model: 'of bravo' }], name);
      for (const { method, path, body: asked, headers } of provider.asked) {
        assert.ok(mayFail.has(String(headers['x-api-key'])), name);
        assert.ok(!JSON.stringify(asked).includes('key-of') && ['GET', 'POST'].includes(method), `${name}: ${method} ${path}`);
        assert.ok(!(headers['transfer-encoding'] !== undefined && headers['content-length'] !== undefined), name);
      }
    }
    // Also with every connection in use at once.
    provider.asked.length = 0;
    await Promise.all(Object.values(tries).map(raw));
    assert.ok(provider.asked.every(({ body: asked }) => !JSON.stringify(asked).includes('key-of')));
    assert.ok(tokens.size > 0);
  });
});
