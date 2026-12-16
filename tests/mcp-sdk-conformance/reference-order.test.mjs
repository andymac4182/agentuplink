import assert from 'node:assert/strict';
import test from 'node:test';
import { orderReferenceFetch } from './reference-order.mjs';

const endpoint = 'https://fixture.invalid/mcp';
const headers = { 'mcp-session-id': 'synthetic' };
const get = { method: 'GET', headers };
const post = {
  method: 'POST',
  headers,
  body: JSON.stringify({ method: 'tools/call', params: { name: 'test_elicitation' } }),
};

function fixture(waitMs) {
  const head = Promise.withResolvers();
  const sent = [];
  const fetch = orderReferenceFetch((url, init) => {
    if (init.method === 'GET') return head.promise;
    sent.push(init);
    return Promise.resolve(new Response());
  }, endpoint, waitMs);
  const response = fetch(endpoint, get);
  return { head, sent, fetch, response };
}

test('only a dependent tool in the same reference session waits for the GET head', async () => {
  const { head, sent, fetch, response } = fixture();
  const call = fetch(endpoint, post);
  const other = { ...post, headers: { 'mcp-session-id': 'other' } };
  const ping = { ...post, body: '{"method":"ping"}' };
  await fetch(endpoint, other);
  await fetch(endpoint, ping);
  await fetch(endpoint + '/other', post);
  assert.deepEqual(sent, [other, ping, post]);
  const stream = new Response(new ReadableStream(), { headers: { 'content-type': 'text/event-stream; charset=utf-8' } });
  head.resolve(stream);
  assert.equal(await response, stream);
  await call;
  assert.equal(sent.length, 4);
  assert.equal(sent.at(-1), post);
  assert.equal(stream.bodyUsed, false);
  await stream.body.cancel();
});

test('failed, cancelled and hung GETs never cause a retry or dispatch', async () => {
  for (const failure of ['refused', 'cancelled', 'timeout']) {
    const { head, sent, fetch, response } = fixture(30);
    const controller = new AbortController();
    const call = fetch(endpoint, { ...post, signal: controller.signal });
    if (failure === 'cancelled') {
      controller.abort();
      head.resolve(new Response(null, { headers: { 'content-type': 'text/event-stream' } }));
    } else if (failure === 'refused') {
      head.resolve(new Response(null, { status: 405 }));
    }
    await assert.rejects(call, failure === 'cancelled' ? { name: 'AbortError' } : /reference SSE GET/);
    head.resolve(new Response());
    await response;
    assert.equal(sent.length, 0);
  }
});

test('no GET is invented for a client that did not open one', async () => {
  const sent = [];
  const fetch = orderReferenceFetch((url, init) => sent.push(init), endpoint);
  await fetch(endpoint, post);
  assert.deepEqual(sent, [post]);
});
