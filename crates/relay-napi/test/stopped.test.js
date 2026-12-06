'use strict'
// The host can see the relay stop, whoever stopped it, and nothing is routed
// into a relay that has stopped.

const assert = require('node:assert')
const { test } = require('node:test')
const { startHost, connect, sleep, until } = require('./support/host')

const UPGRADE = 'Host: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n'

async function assertRefused(host) {
  for (const head of ['GET /small HTTP/1.1\r\nHost: test\r\n\r\n', `GET /ws-echo HTTP/1.1\r\n${UPGRADE}`]) {
    const client = connect(host.port)
    client.socket.write(head)
    const response = await client.response(2000)
    assert.strictEqual(response.status, 503, head.split('\r\n')[0])
    assert.strictEqual(response.headers['retry-after'], '1')
    assert.strictEqual(JSON.parse(response.body.toString()).code, 'RELAY_STOPPED')
    client.socket.destroy()
  }
}

function watch(relay) {
  const seen = { stop: null }
  relay.stopped.then((stop) => (seen.stop = stop))
  return seen
}

test('a relay that stops itself is seen, refuses traffic, and fails shutdown() with the reason', async () => {
  const host = await startHost()
  const seen = watch(host.relay)
  await sleep(50)
  assert.strictEqual(seen.stop, null, 'not stopped while running')
  assert.strictEqual(host.relay.stopped, host.relay.stopped, 'one promise')

  host.bench.stopItself('membership task failed')
  await until(() => seen.stop, Boolean, 2000)
  assert.deepStrictEqual({ ...seen.stop }, { reason: 'failed', error: 'membership task failed' })
  await assertRefused(host)
  await assert.rejects(host.relay.shutdown(), /stopped itself: membership task failed/)
  await assert.rejects(host.relay.shutdown(), /stopped itself: membership task failed/)
  await host.close()
})

test('a relay its host shuts down is seen, refuses traffic, and shutdown() may be repeated', async () => {
  const host = await startHost()
  const seen = watch(host.relay)
  await host.relay.shutdown()
  await until(() => seen.stop, Boolean, 2000)
  assert.deepStrictEqual({ ...seen.stop }, { reason: 'shutdown' })
  await assertRefused(host)
  await host.relay.shutdown()
  // Asked after the fact, the answer is the same.
  assert.deepStrictEqual({ ...(await host.relay.stopped) }, { reason: 'shutdown' })
  await host.close()
})
