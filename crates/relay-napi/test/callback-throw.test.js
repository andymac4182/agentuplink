'use strict'
// An exception inside the wrapper's own delivery callbacks (the response or
// the socket throwing on a write) ends that one exchange and is reported as
// a process warning: it does not escape as an uncaught exception, and it
// does not leave the relay's side waiting for an acknowledgement.

const assert = require('node:assert')
const { test } = require('node:test')
const { startHost, connect, until } = require('./support/host')

const UPGRADE = 'Host: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n'

async function watching(run) {
  const warnings = []
  const uncaught = []
  const onWarning = (warning) => warnings.push(warning)
  const onUncaught = (error) => uncaught.push(error)
  process.on('warning', onWarning)
  process.on('uncaughtException', onUncaught)
  try {
    await run()
    // Warnings are emitted on a later tick.
    await until(() => warnings.length, (count) => count > 0, 2000)
  } finally {
    process.off('warning', onWarning)
    process.off('uncaughtException', onUncaught)
  }
  assert.deepStrictEqual(uncaught.map(String), [], 'nothing escaped as an uncaught exception')
  const ours = warnings.filter((warning) => warning.code === 'RELAY_DELIVERY_THREW')
  assert.strictEqual(ours.length, 1, 'one warning')
  assert.match(ours[0].message, /synthetic/)
  assert.strictEqual(ours[0].name, 'RelayDeliveryWarning')
}

async function released(host) {
  const calls = await until(() => host.calls, (calls) => calls.started > 0 && calls.settled === calls.started, 3000)
  assert.strictEqual(calls.settled, calls.started, 'the handler settled')
  const counters = await until(() => host.counters(), (now) => now.liveRequests === 0 && now.liveStreamParts === 0, 3000)
  assert.strictEqual(counters.liveRequests, 0, 'the request is released')
  assert.strictEqual(counters.liveStreamParts, 0, 'the stream is released')
}

test('a response that throws when a body chunk is written', async () => {
  const host = await startHost({}, {
    request(req, res, forward) {
      const write = res.write.bind(res)
      let writes = 0
      // The stand-in's first chunk comes 50 ms after its head, so every
      // write is one of a pushed chunk.
      res.write = (...args) => {
        if (++writes === 1) throw new Error('synthetic write failure')
        return write(...args)
      }
      forward()
    },
  })
  try {
    await watching(async () => {
      const client = connect(host.port)
      client.socket.write('GET /drip HTTP/1.1\r\nHost: test\r\n\r\n')
      await released(host)
      assert.strictEqual(await until(() => client.closed, Boolean, 3000), true, 'the response was destroyed')
    })
  } finally {
    await host.close()
  }
})

test('a socket that throws when the relay\'s bytes are written', async () => {
  const host = await startHost({}, {
    upgrade(req, socket, head, forward) {
      socket.write = () => {
        throw new Error('synthetic write failure')
      }
      forward()
    },
  })
  try {
    await watching(async () => {
      const client = connect(host.port)
      client.socket.write(`GET /ws-echo HTTP/1.1\r\n${UPGRADE}`)
      await released(host)
      assert.strictEqual(await until(() => client.closed, Boolean, 3000), true, 'the socket was destroyed')
    })
  } finally {
    await host.close()
  }
})
