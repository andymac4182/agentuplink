'use strict'
// The response body is pushed to the host a bounded number of chunks ahead of
// the consumer: a consumer that does not read stops the relay producing.

const assert = require('node:assert')
const { test, after } = require('node:test')
const { startHost, connect, sleep, until } = require('./support/host')

let host
const ready = startHost().then((started) => (host = started))
after(() => host.close())

const MIB = 1024 * 1024

test('a consumer that stops reading a download stops the relay producing it', async () => {
  await ready
  const before = host.counters().produced
  const client = connect(host.port)
  client.socket.pause()
  client.socket.write(`GET /source?bytes=${512 * MIB} HTTP/1.1\r\nHost: test\r\n\r\n`)
  // Produced bytes settle: the same figure twice, half a second apart.
  let last = -1
  const produced = await until(
    async () => {
      const previous = last
      await sleep(500)
      last = host.counters().produced - before
      return { last, previous }
    },
    ({ last, previous }) => last > 0 && last === previous,
    10000,
  )
  assert.strictEqual(produced.last, produced.previous, 'the relay kept producing')
  // The addon's own share is the first frame and two delivered chunks of up
  // to 256 KiB; the rest is Node's and the kernel's socket buffers.
  assert.ok(produced.last < 16 * MIB, `the relay produced ${produced.last} bytes for a consumer that read none`)
  // The consumer leaving releases the request.
  client.socket.destroy()
  const live = await until(() => host.counters().liveRequests, (count) => count === 0)
  assert.strictEqual(live, 0)
  assert.strictEqual(host.calls.settled, host.calls.started)
})
