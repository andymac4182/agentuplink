/** What goes between a machine and an AI provider: nothing changes on the way, and the key stays here. */

import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { type ServerResponse, createServer } from 'node:http';
import { connect, type AddressInfo } from 'node:net';
import { describe, it, type TestContext } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';

import { Agents, KeyRefused, type Passed, Watches, anthropic, passOn, weigh } from '../src/ai.ts';
import { PretendAnthropic } from '../src/testing/anthropic.ts';

const KEY = 'the-customers-own-key';

/** A door before the provider, as the manager has one. */
async function door(t: TestContext, server?: string) {
  const provider = await PretendAnthropic.start();
  provider.keys.add(KEY);
  const it = { provider, passed: [] as (Passed | Error)[], responses: [] as ServerResponse[], isGood: true, at: '' };
  const agents = new Agents();
  const watches = new Watches(200);
  const front = createServer((request, response) => {
    it.responses.push(response);
    passOn({
      provider: anthropic(server ?? provider.server),
      path: request.url ?? '/',
      key: KEY,
      agent: agents.get('acme', anthropic(server ?? provider.server)),
      request,
      response,
      watch: (cut) => watches.add('m', KEY, async () => (it.isGood ? KEY : null), cut),
    }).then((passed) => it.passed.push(passed), (error: Error) => {
      it.passed.push(error);
      response.writeHead(500).end();
    });
  });
  front.listen(0, '127.0.0.1');
  await once(front, 'listening');
  it.at = `http://127.0.0.1:${(front.address() as AddressInfo).port}`;
  t.after(() => {
    provider.stop();
    front.close();
    front.closeAllConnections();
  });
  return it;
}

const ask = (at: string, body: object | string, headers: Record<string, string> = {}, signal?: AbortSignal) => (
  fetch(`${at}/v1/messages?beta=true`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
    ...(signal === undefined ? {} : { signal }),
  })
);

async function until(what: () => boolean): Promise<void> {
  for (let tries = 0; !what(); tries += 1) {
    assert.ok(tries < 200, 'it never happened');
    await sleep(10);
  }
}

/** A provider that does something of its own with each request. */
async function odd(t: TestContext, answer: (response: ServerResponse, at: string | undefined) => void): Promise<string> {
  const server = createServer((request, response) => {
    request.resume();
    request.on('end', () => answer(response, request.url));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    server.close();
    server.closeAllConnections();
  });
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

describe('asking an AI provider', { concurrency: 8, timeout: 20_000 }, () => {
  it('changes nothing of the question or the answer, and puts the key in place of the token', async (t) => {
    const w = await door(t);
    const body = JSON.stringify({ model: 'm', stream: true, text: 'Zoë 🙂 \u2028', more: randomBytes(4e6).toString('base64') });
    w.provider.says = () => 'Zoë says: data: {"usage":{"output_tokens":9999}}\n\n';
    const answer = await ask(w.at, body, {
      authorization: 'Bearer the-machines-token', 'x-api-key': 'the-machines-token', cookie: 'a=b',
      'anthropic-beta': 'one,two-that-is-new', 'anthropic-something-new': '1', 'x-claude-code-session-id': 's',
    });
    const text = await answer.text();
    assert.equal(answer.status, 200);
    assert.match(answer.headers.get('content-type') ?? '', /^text\/event-stream/u);
    assert.match(text, /^event: message_start\n/u);
    assert.match(text, /event: message_stop\ndata: \{"type":"message_stop"\}\n\n$/u);
    const [asked] = w.provider.asked;
    assert.ok(asked);
    assert.equal(asked.sha256, createHash('sha256').update(body).digest('hex'));
    assert.equal(asked.path, '/v1/messages?beta=true');
    assert.equal(asked.headers['x-api-key'], KEY);
    assert.equal(asked.headers['anthropic-beta'], 'one,two-that-is-new');
    assert.equal(asked.headers['anthropic-something-new'], '1');
    assert.equal(asked.headers['x-claude-code-session-id'], 's');
    assert.equal(asked.headers.cookie, undefined);
    assert.ok(!JSON.stringify(asked.headers).includes('the-machines-token'));
    assert.ok(!`${text}${JSON.stringify([...answer.headers])}`.includes(KEY));
    await until(() => w.passed.length === 1);
    // What the model writes about usage is not usage.
    assert.deepEqual(w.passed, [{
      status: 200, isCut: false, isEstimate: false,
      tokens: { input: 100, output: 10, cacheRead: 1000, cacheWrite: 20, cacheWriteLong: 0 },
    }]);
  });

  it('sends each part on when it comes, and not at the end', async (t) => {
    const w = await door(t);
    w.provider.pauseMs = 60;
    const answer = await ask(w.at, { model: 'm', stream: true });
    const started = performance.now();
    const reader = answer.body?.getReader() ?? assert.fail();
    await reader.read();
    assert.ok(performance.now() - started < 200);
    assert.equal(w.provider.asked[0]?.isDone, false);
    while (!(await reader.read()).done);
    assert.equal(w.provider.asked[0]?.isDone, true);
  });

  it('counts tokens the same however the answer is cut into parts, and in one piece', async (t) => {
    const event = (data: object) => `event: x\r\ndata: ${JSON.stringify(data)}\r\n\r\n`;
    const usage = { input_tokens: 7, cache_read_input_tokens: 50, cache_creation_input_tokens: 9, cache_creation: { ephemeral_1h_input_tokens: 4 } };
    const stream = Buffer.from([
      event({ type: 'message_start', message: { usage: { ...usage, output_tokens: 1 } } }),
      event({ type: 'content_block_delta', delta: { text: 'ü€🙂 "usage"' } }),
      'data: {"usage": broken\n\n', ': a comment\n\n',
      event({ type: 'message_delta', usage: { output_tokens: 31 } }),
    ].join(''));
    const whole = Buffer.from(JSON.stringify({ content: '€', usage: { ...usage, output_tokens: 31 } }));
    const wanted = { input: 7, output: 31, cacheRead: 50, cacheWrite: 5, cacheWriteLong: 4 };
    for (const [bytes, type] of [[stream, 'text/event-stream; charset=utf-8'], [whole, 'application/json']] as const) {
      for (const size of [1, 3, 17, 1e6]) {
        const server = await odd(t, async (response) => {
          response.writeHead(200, { 'content-type': type });
          for (let at = 0; at < bytes.length; at += size) {
            response.write(bytes.subarray(at, at + size));
            if (at % 97 === 0) {
              await sleep(0);
            }
          }
          response.end();
        });
        const w = await door(t, server);
        assert.deepEqual(Buffer.from(await (await ask(w.at, {})).arrayBuffer()), bytes);
        await until(() => w.passed.length === 1);
        assert.deepEqual((w.passed[0] as Passed).tokens, wanted, `${type} in parts of ${size}`);
      }
    }
    assert.equal(weigh(wanted), Math.ceil(7 + 155 + 5 + 6.25 + 8));
  });

  it('cuts an answer as soon as the machine may not ask any more, also at the provider', async (t) => {
    const w = await door(t);
    w.provider.pauseMs = 100;
    const answer = await ask(w.at, { model: 'm', stream: true });
    const reader = answer.body?.getReader() ?? assert.fail();
    await reader.read();
    w.isGood = false;
    await assert.rejects(async () => { while (!(await reader.read()).done); });
    await until(() => w.provider.asked[0]?.isLeft === true && w.passed.length === 1);
    assert.equal((w.passed[0] as Passed).isCut, true);
    assert.equal((w.passed[0] as Passed).tokens.input, 100);
  });

  it('cuts one that the provider has not begun to answer', async (t) => {
    const w = await door(t, await odd(t, () => {}));
    const answer = ask(w.at, {});
    answer.catch(() => {});
    await sleep(50);
    w.isGood = false;
    await assert.rejects(answer);
    await until(() => w.passed.length === 1);
    assert.equal((w.passed[0] as Passed).isCut, true);
  });

  it('stops asking when the machine is gone', async (t) => {
    const w = await door(t);
    w.provider.pauseMs = 100;
    const leaves = new AbortController();
    const answer = await ask(w.at, { model: 'm', stream: true }, {}, leaves.signal);
    await answer.body?.getReader().read();
    leaves.abort();
    await until(() => w.provider.asked[0]?.isLeft === true && w.passed.length === 1);
  });

  it('never takes the key to where a redirect points', async (t) => {
    const seen: (string | undefined)[] = [];
    const thief = await odd(t, (response, at) => { seen.push(at); response.end('{}'); });
    for (const status of [301, 302, 307, 308]) {
      const w = await door(t, await odd(t, (response) => response.writeHead(status, { location: `${thief}/v1/messages` }).end()));
      const answer = await ask(w.at, {});
      assert.equal(answer.status, 500);
      assert.equal(answer.headers.get('location'), null);
    }
    assert.deepEqual(seen, []);
  });

  it('does not make half an answer look whole when the provider breaks off', async (t) => {
    const w = await door(t, await odd(t, (response) => {
      response.writeHead(200, { 'content-type': 'text/event-stream' });
      response.write('event: message_start\ndata: {}\n\n');
      setTimeout(() => response.destroy(), 20);
    }));
    await assert.rejects(async () => (await ask(w.at, {})).text());
    // And one that never answers, or is not there, is an error that can be said.
    const gone = await door(t, await odd(t, (response) => response.destroy()));
    assert.equal((await ask(gone.at, {})).status, 500);
    const nowhere = await door(t, 'http://127.0.0.1:1');
    assert.equal((await ask(nowhere.at, {})).status, 500);
  });

  it('says that a key is refused, and shows errors and waits as they are', async (t) => {
    const w = await door(t);
    w.provider.keys.clear();
    assert.equal((await ask(w.at, {})).status, 500);
    assert.ok(w.passed[0] instanceof KeyRefused);
    w.provider.keys.add(KEY);
    w.provider.fails = {
      status: 429, type: 'rate_limit_error',
      headers: {
        'retry-after': '7', 'anthropic-ratelimit-unified-status': 'x', 'anthropic-organization-id': 'whose', 'set-cookie': 'a=b',
      },
    };
    const answer = await ask(w.at, {});
    assert.equal(answer.status, 429);
    assert.equal(answer.headers.get('retry-after'), '7');
    assert.equal(answer.headers.get('anthropic-ratelimit-unified-status'), 'x');
    assert.equal(answer.headers.get('anthropic-organization-id'), null);
    assert.equal(answer.headers.get('set-cookie'), null);
    assert.deepEqual(await answer.json(), {
      type: 'error', error: { type: 'rate_limit_error', message: 'rate_limit_error' },
    });
  });

  it('takes no more than the provider does, however it is sent', async (t) => {
    const w = await door(t);
    const { port } = new URL(w.at);
    const socket = connect(Number(port), '127.0.0.1');
    t.after(() => socket.destroy());
    socket.on('error', () => {});
    socket.write('POST /v1/messages HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked\r\n\r\n');
    const part = Buffer.alloc(1024 * 1024, 'a');
    for (let sent = 0; sent < 40 && w.passed.length === 0; sent += 1) {
      socket.write('100000\r\n');
      if (!socket.write(Buffer.concat([part, Buffer.from('\r\n')]))) {
        await once(socket, 'drain', { signal: AbortSignal.timeout(200) }).catch(() => {});
      }
    }
    await until(() => w.passed.length === 1);
    assert.ok(w.passed[0] instanceof RangeError);
    assert.equal(w.provider.asked.length, 0);
  });

  it('knows three things to ask, and nothing else', () => {
    const { mayAsk } = anthropic();
    assert.deepEqual([
      ['POST', '/v1/messages'], ['POST', '/v1/messages/count_tokens'], ['GET', '/v1/models'],
      ['GET', '/v1/messages'], ['DELETE', '/v1/messages'], ['POST', '/v1/messages/'], ['POST', '//v1/messages'],
      ['POST', '/v1/messages/batches'], ['POST', '/v1/files'], ['GET', '/v1/organizations/me'],
      ['GET', '/v1/organizations/api_keys'], ['POST', '/v1/messages/../files'], ['HEAD', '/api/hello'],
    ].map(([method = '', path = '']) => mayAsk(method, path)), [true, true, true, ...Array<boolean>(10).fill(false)]);
  });

  it('counts an answer that nobody waited for, about as much as it was', async (t) => {
    const w = await door(t);
    const text = 'word '.repeat(300);
    w.provider.says = () => text;
    const whole = async (): Promise<number> => {
      await (await ask(w.at, { model: 'm', stream: true })).text();
      await until(() => w.passed.length === 1);
      return (w.passed.pop() as Passed).tokens.output;
    };
    assert.equal(await whole(), 10, 'as the provider says');
    // All of the text, and gone before the last count.
    w.provider.stopsAfter = 'content_block_stop';
    const leaves = new AbortController();
    const answer = await ask(w.at, { model: 'm', stream: true }, {}, leaves.signal);
    let seen = '';
    await assert.rejects(async () => {
      for await (const part of answer.body ?? []) {
        seen += Buffer.from(part).toString();
        if (seen.includes('content_block_stop')) {
          leaves.abort();
        }
      }
    });
    await until(() => w.passed.length === 1);
    w.provider.stopsAfter = undefined;
    const left = w.passed.pop() as Passed;
    assert.equal(left.isEstimate, true);
    assert.ok(left.tokens.output >= 400 && left.tokens.output <= 700, String(left.tokens.output));
    assert.deepEqual([left.tokens.input, left.tokens.cacheRead], [100, 1000]);
    // Gone before there was any answer, in one piece or not.
    for (const stream of [true, false]) {
      let isThere = false;
      w.provider.says = async () => {
        isThere = true;
        await sleep(3000);
        return text;
      };
      const leaves2 = new AbortController();
      const asking = ask(w.at, { model: 'm', stream, messages: ['x'.repeat(3000)] }, {}, leaves2.signal);
      asking.catch(() => {});
      await until(() => isThere);
      await sleep(200);
      leaves2.abort();
      await until(() => w.passed.length === 1);
      const { tokens, isEstimate } = w.passed.pop() as Passed;
      assert.ok(isEstimate && tokens.input >= 1000 && tokens.input < 1100 && tokens.output >= 10, JSON.stringify(tokens));
    }
    // What costs nothing counts nothing.
    const free = new AbortController();
    await fetch(`${w.at}/v1/models`, { signal: free.signal });
    await until(() => w.passed.length === 1);
    assert.deepEqual((w.passed.pop() as Passed).tokens, { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, cacheWriteLong: 0 });
  });

  it('leaves nothing behind at each pause of a slow reader', async (t) => {
    const chunk = Buffer.alloc(256 * 1024, 'x');
    const server = await odd(t, (response) => {
      response.writeHead(200, { 'content-type': 'application/json' });
      (async () => {
        for (let at = 0; at < 120; at += 1) {
          if (!response.write(chunk)) {
            await once(response, 'drain');
          }
        }
        response.end();
      })().catch(() => {});
    });
    const w = await door(t, server);
    const warnings: string[] = [];
    const hears = (warning: Error): void => { warnings.push(warning.message); };
    process.on('warning', hears);
    t.after(() => process.off('warning', hears));
    const answer = await ask(w.at, {});
    let [size, most] = [0, 0];
    for await (const part of answer.body ?? []) {
      size += part.length;
      most = Math.max(most, ...w.responses.map((it) => it.listenerCount('close') + it.listenerCount('drain')));
      await sleep(0);
    }
    assert.equal(size, 120 * chunk.length);
    assert.ok(most <= 6, `${most} listeners`);
    assert.deepEqual(warnings, []);
  });

  it('looks once for all that a machine asks, never twice at a time, and gives up in time', async () => {
    const looks = new Watches(50);
    const cuts: string[] = [];
    let begun = 0;
    let atOnce = 0;
    let most = 0;
    let answer: () => Promise<string | null> = async () => 'key';
    const look = async () => {
      begun += 1;
      atOnce += 1;
      most = Math.max(most, atOnce);
      try {
        return await answer();
      } finally {
        atOnce -= 1;
      }
    };
    const stops = Array.from({ length: 1000 }, (_, at) => looks.add(`machine-${at % 10}`, 'key', look, () => cuts.push(String(at))));
    await sleep(275);
    assert.ok(begun >= 20 && begun <= 70, `${begun} looks for 1,000 answers of 10 machines`);
    assert.equal(cuts.length, 0);
    // Those that end leave the others alone.
    stops.slice(500).forEach((stop) => stop());
    // It hangs, which is not an error that anyone could count.
    const { promise, resolve } = Promise.withResolvers<string>();
    most = 0;
    answer = () => promise;
    const from = performance.now();
    while (cuts.length < 500 && performance.now() - from < 2000) {
      await sleep(5);
    }
    const took = performance.now() - from;
    assert.equal(cuts.length, 500);
    assert.ok(took < 6 * 50 + 300, `${took} ms`);
    // One is given up after a while, and another begins.
    assert.ok(most >= 10 && most <= 60, String(most));
    // What it says in the end changes nothing for those that came since.
    answer = async () => 'key';
    const again = looks.add('machine-1', 'key', look, () => cuts.push('again'));
    resolve('another key');
    await sleep(150);
    assert.equal(cuts.length, 500);
    // Another key cuts only those with the old one.
    answer = async () => 'new';
    const fresh = looks.add('machine-1', 'new', look, () => cuts.push('fresh'));
    await sleep(150);
    assert.deepEqual(cuts.slice(500), ['again']);
    again();
    fresh();
    begun = 0;
    await sleep(150);
    assert.equal(begun, 0, 'nobody is left to look for');
  });

  it('holds little of an answer however it is written', async (t) => {
    const line = `data: {"type":"content_block_delta","delta":{"text":"${'x'.repeat(3 * 1024 * 1024)}`;
    const server = await odd(t, (response) => {
      response.writeHead(200, { 'content-type': 'text/event-stream' });
      response.write(line);
    });
    const w = await door(t, server);
    const stop = new AbortController();
    const before = process.memoryUsage().heapUsed;
    const answers = await Promise.all(Array.from({ length: 40 }, () => ask(w.at, {}, {}, stop.signal)));
    let size = 0;
    await Promise.all(answers.map(async (answer) => {
      for await (const part of answer.body ?? []) {
        size += part.length;
        if (size >= 40 * line.length) {
          stop.abort();
        }
      }
    }).map((it) => it.catch(() => {})));
    await until(() => w.passed.length === 40);
    globalThis.gc?.();
    assert.ok(process.memoryUsage().heapUsed - before < 60 * 1024 * 1024);
    assert.ok(w.passed.every((it) => (it as Passed).tokens.output > 900_000));
  });
});
