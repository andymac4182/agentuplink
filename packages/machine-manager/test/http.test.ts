import assert from 'node:assert/strict';
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';
import { type TestContext, describe, it } from 'node:test';

import { serve } from '../src/index.ts';
import { REDIS_URL, SETTINGS, World } from './support.ts';

const SECRET = 'a-secret-of-the-relay-in-this-test';

interface Reply {
  status: number;
  body: Record<string, unknown>;
}

async function start(t: TestContext, ready = (): boolean => true) {
  const world = await World.start();
  const server = serve({ manager: world.manager, secret: SECRET, ready }).listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    server.closeAllConnections();
    server.close();
    await world.stop();
  });
  const { port } = server.address() as AddressInfo;
  const ask = async (method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<Reply> => {
    const response = await fetch(`http://127.0.0.1:${port}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${SECRET}`, 'x-agentuplink-tenant': 'acme', 'x-agentuplink-account': 'ann',
        'x-agentuplink-origin': 'https://acme.s1.example.com', ...headers,
      },
      ...(body === undefined ? {} : { body: typeof body === 'string' ? body : JSON.stringify(body) }),
    });
    const text = await response.text();
    return { status: response.status, body: text === '' ? {} : JSON.parse(text) as Record<string, unknown> };
  };
  return { world, ask };
}

const wanted = { requestId: 'one', size: 'standard', repository: 'github.com/example/app' };

describe('the calls', { skip: REDIS_URL === undefined && 'TEST_REDIS_URL is not set' }, () => {
  it('take a machine from its start to its end', async (t) => {
    const { world, ask } = await start(t);
    const offered = await ask('GET', '/v1/machine-options');
    assert.equal(offered.body['available'], true);
    const made = await ask('POST', '/v1/machines', wanted);
    assert.equal(made.status, 202);
    const id = String(made.body['id']);
    await world.manager.tick();
    const { body: list } = await ask('GET', '/v1/machines');
    const waiting = ask('GET', `/v1/machines/changes?after=${String(list['cursor'])}`);
    assert.equal((await ask('POST', `/v1/machines/${id}/pause`)).status, 202);
    assert.equal((await waiting).status, 200);
    await world.manager.tick();
    assert.equal((await ask('POST', `/v1/machines/${id}/resume`)).body['state'], 'resuming');
    await world.manager.tick();
    assert.equal((await ask('POST', `/v1/machines/${id}/extend`)).status, 200);
    const refused = await ask('DELETE', `/v1/machines/${id}`);
    assert.deepEqual([refused.status, refused.body['error'], refused.body['unsaved']], [409, 'unsaved_work', null]);
    assert.equal((await ask('POST', `/internal/machines/${id}/report`, { busy: false })).status, 204);
    world.provider.answer = () => ({ exitCode: 0, output: '{"unsaved":0}' });
    assert.equal((await ask('DELETE', `/v1/machines/${id}`)).status, 202);
    await world.manager.tick();
    assert.equal(world.provider.held.size, 0);
  });

  it('answer nobody but the relay', async (t) => {
    const { ask } = await start(t);
    for (const authorization of ['', 'Bearer ', `Bearer ${SECRET}x`, SECRET]) {
      assert.equal((await ask('GET', '/v1/machines', undefined, { authorization })).status, 401);
    }
    assert.equal((await ask('GET', '/healthz', undefined, { authorization: '' })).status, 200);
  });

  it('let only an admin change what the team may do', async (t) => {
    const { ask } = await start(t);
    const admin = { 'x-agentuplink-admin': '1' };
    assert.equal((await ask('PUT', '/v1/machine-settings', SETTINGS)).status, 403);
    assert.equal((await ask('GET', '/v1/machine-settings')).status, 403);
    assert.equal((await ask('GET', '/v1/machines?everyone=1')).status, 403);
    assert.equal((await ask('GET', '/v1/machines?everyone=1', undefined, admin)).status, 200);
    assert.equal((await ask('PUT', '/v1/machine-settings', { ...SETTINGS, idleMinutes: 60 }, admin)).status, 200);
    assert.equal((await ask('PUT', '/v1/machine-settings', { ...SETTINGS, typo: 1 }, admin)).status, 400);
    assert.equal((await ask('PUT', '/v1/machine-provider', { driver: 'fake', key: 'bad' }, admin)).body['error'], 'provider_refused');
    assert.equal((await ask('DELETE', '/v1/machine-provider', undefined, admin)).status, 204);
    assert.equal((await ask('GET', '/v1/machine-options')).body['available'], false);
  });

  it('refuse what they cannot read', async (t) => {
    const { ask } = await start(t);
    assert.equal((await ask('POST', '/v1/machines', '{')).status, 400);
    assert.equal((await ask('POST', '/v1/machines', '[]')).status, 400);
    assert.equal((await ask('POST', '/v1/machines', { ...wanted, prompt: 'x'.repeat(300_000) })).status, 400);
    assert.equal((await ask('GET', '/v1/machines/changes?after=-1')).status, 400);
    assert.equal((await ask('GET', '/v1/machines', undefined, { 'x-agentuplink-tenant': 'a:b' })).status, 400);
    for (const origin of ['', 'acme.example.com', 'http://acme.example.com', 'https://acme.example.com/x']) {
      assert.equal((await ask('GET', '/v1/machines', undefined, { 'x-agentuplink-origin': origin })).status, 400);
    }
    assert.equal((await ask('GET', '/v1/other')).status, 404);
    assert.equal((await ask('PATCH', '/v1/machines')).status, 405);
  });

  it('say so when Redis cannot be asked', async (t) => {
    const { ask } = await start(t, () => false);
    assert.equal((await ask('GET', '/healthz')).status, 503);
  });
});
