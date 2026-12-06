'use strict'
// A peer that goes away while a write is waiting for it must not leave the
// handler waiting forever: the handler settles and the addon lets go of the
// request or stream.

const assert = require('node:assert')
const { test, after } = require('node:test')
const { startHost, connect, until, sleep } = require('./support/host')

const hosts = []
after(() => Promise.all(hosts.map((host) => host.close())))

/** Each case has its own host, so its counts are its own. */
async function fresh() {
  const host = await startHost()
  hosts.push(host)
  return host
}

const GIB = 1024 * 1024 * 1024
const FRAME = Buffer.alloc(64 + 64 * 1024, 0x5a)

/** Wait until what the bench routes produced stops growing: the writer is stalled. */
async function stalled(read) {
  let last = -1
  for (let tries = 0; tries < 50; tries += 1) {
    const now = read()
    if (now === last && now > 0) return now
    last = now
    await sleep(200)
  }
  throw new Error('the writer never stalled')
}

async function released(host) {
  assert.strictEqual(host.calls.started, 1)
  assert.strictEqual(await until(() => host.calls.settled, (settled) => settled === 1, 5000), 1, 'the handler settled')
  const counters = await until(() => host.counters(), (now) => now.liveStreamParts === 0 && now.liveRequests === 0, 3000)
  assert.deepStrictEqual({ liveStreamParts: counters.liveStreamParts, liveRequests: counters.liveRequests }, { liveStreamParts: 0, liveRequests: 0 }, 'the addon released it')
}

function wsFrame(payload) {
  const header = Buffer.alloc(14)
  header[0] = 0x82
  header[1] = 0x80 | 127
  header.writeBigUInt64BE(BigInt(payload.length), 2)
  return Buffer.concat([header, payload])
}

const UPGRADE = 'Host: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n'

test('a consumer destroyed while a plain response waits for it', async () => {
  const host = await fresh()
  const before = host.counters().produced
  const client = connect(host.port)
  client.socket.pause()
  client.socket.write(`GET /source?bytes=${4 * GIB} HTTP/1.1\r\nHost: test\r\n\r\n`)
  await stalled(() => host.counters().produced - before)
  assert.strictEqual(host.counters().liveRequests, 1)
  client.socket.destroy()
  await released(host)
})

// A paused socket is not read, so its peer leaving is only seen once the
// relay takes what is queued and reading resumes: the routes here read
// nothing for two seconds, then everything.
test('a consumer destroyed while its upload waits for the relay', async () => {
  const host = await fresh()
  const client = connect(host.port)
  client.socket.write(`POST /slow HTTP/1.1\r\nHost: test\r\nContent-Length: ${4 * GIB}\r\n\r\n`)
  let written = 0
  const chunk = Buffer.alloc(64 * 1024, 0x61)
  const pump = () => {
    while (!client.socket.destroyed && client.socket.write(chunk, () => (written += chunk.length))) {
      /* until the socket pushes back */
    }
  }
  client.socket.on('drain', pump)
  pump()
  await stalled(() => written)
  assert.strictEqual(host.counters().liveRequests, 1)
  client.socket.destroy()
  await released(host)
})

test('a device destroyed while the relay\'s frames wait for it', async () => {
  const host = await fresh()
  const before = host.counters().produced
  const client = connect(host.port)
  client.socket.write(`GET /ws-source?bytes=${4 * GIB} HTTP/1.1\r\n${UPGRADE}`)
  await client.response()
  client.socket.pause()
  await stalled(() => host.counters().produced - before)
  assert.strictEqual(host.counters().liveStreamParts, 2)
  client.socket.destroy()
  await released(host)
})

test('a device destroyed while its frames wait for the relay', async () => {
  const host = await fresh()
  const client = connect(host.port)
  // The route reads nothing for two seconds, then reads to the end.
  client.socket.write(`GET /ws-slow HTTP/1.1\r\n${UPGRADE}`)
  await client.response()
  let written = 0
  const frame = wsFrame(FRAME)
  const pump = () => {
    while (!client.socket.destroyed && client.socket.write(frame, () => (written += frame.length))) {
      /* until the socket pushes back */
    }
  }
  client.socket.on('drain', pump)
  pump()
  await stalled(() => written)
  assert.strictEqual(host.counters().liveStreamParts, 2)
  client.socket.destroy()
  await released(host)
})
