'use strict'
// Benchmark of the addon boundary: Node's HTTP objects <-> index.js <-> the
// addon <-> the relay's HTTP stack.  See README.md beside this file.
//
// The server (this process) is a plain `http.Server` that hands requests and
// upgrades to `EmbeddedRelay`, exactly as a host does.  The load generator is
// a child process, so it does not share the server's event loop.  Node
// built-ins only.

const http = require('node:http')
const net = require('node:net')
const path = require('node:path')
const { fork } = require('node:child_process')

const FRAME_BYTES = 64 + 64 * 1024 // tunnel_protocol::MAX_FRAME_LEN
const MIB = 1024 * 1024

function option(name, fallback) {
  const index = process.argv.indexOf(`--${name}`)
  return index === -1 ? fallback : process.argv[index + 1]
}

// ---------------------------------------------------------------- server

async function server() {
  const binary = process.env.RELAY_NAPI_BINARY
  if (!binary) throw new Error('set RELAY_NAPI_BINARY to an addon built with --features bench')
  const native = require(path.resolve(binary))
  if (!native.startBenchRelay) throw new Error(`${binary} was built without --features bench`)
  const { EmbeddedRelay } = require('..')
  const relay = new EmbeddedRelay(native.startBenchRelay())

  // `/node/...` never reaches the addon: the same work done by Node alone,
  // as the floor the other numbers stand on.
  const listener = http.createServer((req, res) => {
    if (req.url === '/node/small') return res.end('ok')
    relay.handleRequest(req, res).catch(() => res.destroy())
  })
  listener.on('upgrade', (req, socket, head) => {
    if (req.url === '/node/echo') {
      // Bytes straight back: the client reads its own masked frames.
      socket.write('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n')
      socket.on('error', () => {})
      socket.pipe(socket)
      return
    }
    relay.handleUpgrade(req, socket, head)
  })
  await new Promise((resolve) => listener.listen(0, '127.0.0.1', resolve))

  const child = fork(__filename, ['--client', ...process.argv.slice(2)], {
    env: { ...process.env, BENCH_PORT: String(listener.address().port) },
  })
  child.on('message', (message) => {
    if (message.type === 'sample') {
      const cpu = process.cpuUsage()
      const [produced, consumed] = native.benchCounters()
      child.send({
        id: message.id,
        cpuMs: (cpu.user + cpu.system) / 1000,
        rss: process.memoryUsage().rss,
        produced,
        consumed,
      })
    }
  })
  const code = await new Promise((resolve) => child.on('exit', resolve))
  await relay.shutdown()
  // The stalled streams of the backpressure check are still open here.
  process.exit(code)
}

// ---------------------------------------------------------------- client

const PORT = Number(process.env.BENCH_PORT)
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

let nextSample = 0
const pendingSamples = new Map()
function sample() {
  return new Promise((resolve) => {
    const id = nextSample++
    pendingSamples.set(id, resolve)
    process.send({ type: 'sample', id })
  })
}

// What a consumer's API call carries: a bearer token and a browser's usual
// headers.  Synthetic values.
const HEADERS = {
  authorization: `Bearer ${'synthetic-token.'.repeat(48)}`,
  accept: 'application/json',
  'accept-encoding': 'gzip, deflate, br',
  'accept-language': 'en-GB,en;q=0.9',
  'cache-control': 'no-cache',
  origin: 'https://app.example.test',
  referer: 'https://app.example.test/devices',
  'user-agent': 'relay-napi-bench/1 (synthetic)',
  'x-request-id': '00000000-0000-4000-8000-000000000000',
  'x-forwarded-for': '192.0.2.1',
  'x-forwarded-proto': 'https',
}

function httpRequest(agent, method, target, write) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: PORT, method, path: target, agent, headers: HEADERS }, (res) => {
      let bytes = 0
      res.on('data', (chunk) => (bytes += chunk.length))
      res.on('end', () => resolve({ status: res.statusCode, bytes }))
      res.on('error', reject)
    })
    req.on('error', reject)
    if (write) write(req)
    else req.end()
  })
}

async function writeBody(req, total) {
  const chunk = Buffer.alloc(64 * 1024, 0x5a)
  for (let left = total; left > 0; left -= chunk.length) {
    const piece = left < chunk.length ? chunk.subarray(0, left) : chunk
    if (!req.write(piece)) await new Promise((resolve) => req.once('drain', resolve))
  }
  req.end()
}

/** A WebSocket client over a raw socket: no library, and a zero mask so the
 *  load generator does not spend its time XOR-ing. */
class RawSocket {
  static async open(target) {
    const socket = net.connect({ host: '127.0.0.1', port: PORT, noDelay: true })
    await new Promise((resolve, reject) => socket.once('connect', resolve).once('error', reject))
    socket.write(
      `GET ${target} HTTP/1.1\r\nHost: bench\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n` +
        'Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n',
    )
    const raw = new RawSocket(socket)
    await raw.handshake
    return raw
  }

  constructor(socket) {
    this.socket = socket
    this.frames = 0
    this.payloadBytes = 0
    this.closed = false
    this.onFrame = null
    this.capture = null // set to [] to keep payload bytes
    this.head = Buffer.alloc(0)
    this.header = Buffer.alloc(14)
    this.headerHave = 0
    this.payloadLeft = 0
    this.inPayload = false
    this.handshake = new Promise((resolve, reject) => {
      this.upgraded = resolve
      this.refused = reject
    })
    this.done = new Promise((resolve) => socket.once('close', resolve))
    socket.on('error', () => {})
    socket.on('data', (chunk) => this.receive(chunk))
    socket.once('close', () => {
      this.closed = true
      this.refused(new Error('closed before the upgrade'))
      if (this.onFrame) this.onFrame()
    })
  }

  receive(chunk) {
    if (this.head) {
      this.head = Buffer.concat([this.head, chunk])
      const end = this.head.indexOf('\r\n\r\n')
      if (end === -1) return
      if (!this.head.subarray(0, 12).toString('latin1').endsWith('101')) {
        this.refused(new Error(`not upgraded: ${this.head.subarray(0, 12)}`))
        return
      }
      chunk = this.head.subarray(end + 4)
      this.head = null
      this.upgraded()
    }
    let at = 0
    while (at < chunk.length) {
      if (this.inPayload) {
        const take = Math.min(this.payloadLeft, chunk.length - at)
        if (this.capture) this.capture.push(chunk.subarray(at, at + take))
        at += take
        this.payloadLeft -= take
        this.payloadBytes += take
        if (this.payloadLeft === 0) this.frameDone()
        continue
      }
      this.header[this.headerHave++] = chunk[at++]
      if (this.headerHave < 2) continue
      const short = this.header[1] & 0x7f
      const masked = this.header[1] & 0x80 ? 4 : 0
      const need = (short === 126 ? 4 : short === 127 ? 10 : 2) + masked
      if (this.headerHave < need) continue
      this.payloadLeft = short === 126 ? this.header.readUInt16BE(2) : short === 127 ? Number(this.header.readBigUInt64BE(2)) : short
      this.inPayload = true
      if (this.payloadLeft === 0) this.frameDone()
    }
  }

  frameDone() {
    this.inPayload = false
    this.headerHave = 0
    const opcode = this.header[0] & 0x0f
    if (opcode !== 0x2) return
    this.frames += 1
    if (this.onFrame) this.onFrame()
  }

  /** One binary frame; resolves `false` when the socket's buffer is full. */
  send(payload) {
    const length = payload.length
    let header
    if (length < 126) {
      header = Buffer.alloc(6)
      header[1] = 0x80 | length
    } else if (length < 65536) {
      header = Buffer.alloc(8)
      header[1] = 0x80 | 126
      header.writeUInt16BE(length, 2)
    } else {
      header = Buffer.alloc(14)
      header[1] = 0x80 | 127
      header.writeBigUInt64BE(BigInt(length), 2)
    }
    header[0] = 0x82
    this.socket.cork()
    this.socket.write(header)
    const more = this.socket.write(payload)
    this.socket.uncork()
    return more
  }

  nextFrame() {
    return new Promise((resolve) => {
      this.onFrame = () => {
        this.onFrame = null
        resolve()
      }
    })
  }

  close() {
    this.socket.destroy()
    return this.done
  }
}

// Each scenario returns { value, unit, better } for one run.

async function httpSmall({ seconds, connections, target = '/small' }) {
  const agent = new http.Agent({ keepAlive: true, maxSockets: connections })
  let count = 0
  const until = Date.now() + seconds * 1000
  const started = process.hrtime.bigint()
  await Promise.all(
    Array.from({ length: connections }, async () => {
      while (Date.now() < until) {
        const { status } = await httpRequest(agent, 'GET', target)
        if (status !== 200) throw new Error(`status ${status}`)
        count += 1
      }
    }),
  )
  const elapsed = Number(process.hrtime.bigint() - started) / 1e9
  agent.destroy()
  return { value: count / elapsed, unit: 'req/s', work: count / 1000, per: 'k req' }
}

async function httpUpload({ bytes }) {
  const started = process.hrtime.bigint()
  const { status } = await httpRequest(undefined, 'POST', '/sink', (req) => writeBody(req, bytes))
  if (status !== 200) throw new Error(`status ${status}`)
  const elapsed = Number(process.hrtime.bigint() - started) / 1e9
  return { value: bytes / MIB / elapsed, unit: 'MiB/s', work: bytes / MIB / 1024, per: 'GiB' }
}

async function httpDownload({ bytes }) {
  const started = process.hrtime.bigint()
  const result = await httpRequest(undefined, 'GET', `/source?bytes=${bytes}`)
  if (result.bytes !== bytes) throw new Error(`received ${result.bytes}`)
  const elapsed = Number(process.hrtime.bigint() - started) / 1e9
  return { value: bytes / MIB / elapsed, unit: 'MiB/s', work: bytes / MIB / 1024, per: 'GiB' }
}

async function httpEcho({ bytes }) {
  const started = process.hrtime.bigint()
  const result = await httpRequest(undefined, 'POST', '/echo', (req) => writeBody(req, bytes))
  if (result.bytes !== bytes) throw new Error(`received ${result.bytes}`)
  const elapsed = Number(process.hrtime.bigint() - started) / 1e9
  return { value: bytes / MIB / elapsed, unit: 'MiB/s each way', work: bytes / MIB / 1024, per: 'GiB' }
}

/** Full tunnel frames echoed, `window` in flight. */
async function wsEcho({ bytes, frame = FRAME_BYTES, window = 16, sockets = 1, target = '/ws-echo' }) {
  const payload = Buffer.alloc(frame, 0x5a)
  const total = Math.ceil(bytes / sockets / frame)
  const started = process.hrtime.bigint()
  await Promise.all(
    Array.from({ length: sockets }, async () => {
      const socket = await RawSocket.open(target)
      let sent = 0
      await new Promise((resolve, reject) => {
        const pump = () => {
          if (socket.closed) return reject(new Error('closed early'))
          if (socket.frames === total) return resolve()
          while (sent < total && sent - socket.frames < window) {
            socket.send(payload)
            sent += 1
          }
        }
        socket.onFrame = pump
        pump()
      })
      await socket.close()
    }),
  )
  const elapsed = Number(process.hrtime.bigint() - started) / 1e9
  const moved = total * sockets * frame
  return { value: moved / MIB / elapsed, unit: 'MiB/s each way', work: moved / MIB / 1024, per: 'GiB' }
}

async function wsUpload({ bytes }) {
  const payload = Buffer.alloc(FRAME_BYTES, 0x5a)
  const total = Math.ceil(bytes / FRAME_BYTES)
  const before = (await sample()).consumed
  const socket = await RawSocket.open('/ws-sink')
  const started = process.hrtime.bigint()
  for (let sent = 0; sent < total; sent += 1) {
    if (!socket.send(payload)) await new Promise((resolve) => socket.socket.once('drain', resolve))
  }
  // Done when the relay's side has taken every frame.
  while ((await sample()).consumed - before < total * FRAME_BYTES) await sleep(2)
  const elapsed = Number(process.hrtime.bigint() - started) / 1e9
  await socket.close()
  return { value: (total * FRAME_BYTES) / MIB / elapsed, unit: 'MiB/s', work: (total * FRAME_BYTES) / MIB / 1024, per: 'GiB' }
}

async function wsDownload({ bytes }) {
  const socket = await RawSocket.open(`/ws-source?bytes=${bytes}`)
  const started = process.hrtime.bigint()
  while (socket.payloadBytes < bytes && !socket.closed) await socket.nextFrame()
  if (socket.payloadBytes !== bytes) throw new Error(`received ${socket.payloadBytes}`)
  const elapsed = Number(process.hrtime.bigint() - started) / 1e9
  await socket.close()
  return { value: bytes / MIB / elapsed, unit: 'MiB/s', work: bytes / MIB / 1024, per: 'GiB' }
}

/** Small frames, one at a time: the latency a control message or a small
 *  data frame sees. */
async function wsRoundTrip({ trips, frame = 64, target = '/ws-echo' }) {
  const payload = Buffer.alloc(frame, 0x5a)
  const socket = await RawSocket.open(target)
  const micros = []
  for (let trip = 0; trip < trips; trip += 1) {
    const started = process.hrtime.bigint()
    const echoed = socket.nextFrame()
    socket.send(payload)
    await echoed
    if (socket.closed) throw new Error('closed early')
    micros.push(Number(process.hrtime.bigint() - started) / 1000)
  }
  await socket.close()
  micros.sort((a, b) => a - b)
  return {
    value: micros[Math.floor(micros.length / 2)],
    unit: 'us median',
    lowerIsBetter: true,
    extra: { p99: micros[Math.floor(micros.length * 0.99)] },
    work: trips / 1000,
    per: 'k trips',
  }
}

/** Small frames on many sockets at once: per-message cost under load. */
async function wsSmallMany({ seconds, sockets, frame = 64, target = '/ws-echo' }) {
  const payload = Buffer.alloc(frame, 0x5a)
  const until = Date.now() + seconds * 1000
  let count = 0
  const started = process.hrtime.bigint()
  await Promise.all(
    Array.from({ length: sockets }, async () => {
      const socket = await RawSocket.open(target)
      while (Date.now() < until) {
        const echoed = socket.nextFrame()
        socket.send(payload)
        await echoed
        if (socket.closed) throw new Error('closed early')
        count += 1
      }
      await socket.close()
    }),
  )
  const elapsed = Number(process.hrtime.bigint() - started) / 1e9
  return { value: count / elapsed, unit: 'msg/s', work: count / 1000, per: 'k msg' }
}

// ---------------------------------------------------------- integrity

// The bytes that come back are the bytes that went in, at every frame-length
// encoding and across chunk boundaries, in order.
async function checkIntegrity() {
  const { randomBytes } = require('node:crypto')
  const small = await httpRequest(undefined, 'GET', '/small')
  if (small.status !== 200 || small.bytes !== 2) throw new Error('small GET')

  const body = randomBytes(3 * MIB + 17)
  const echoed = await new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: PORT, method: 'POST', path: '/echo' }, (res) => {
      const chunks = []
      res.on('data', (chunk) => chunks.push(chunk))
      res.on('end', () => resolve(Buffer.concat(chunks)))
      res.on('error', reject)
    })
    req.on('error', reject)
    req.end(body)
  })
  if (!echoed.equals(body)) throw new Error('http echo returned different bytes')

  const socket = await RawSocket.open('/ws-echo')
  socket.capture = []
  const frames = [1, 125, 126, 4096, 65535, 65536, FRAME_BYTES, 7, FRAME_BYTES, FRAME_BYTES, 300].map((size) => randomBytes(size))
  for (const frame of frames) socket.send(frame)
  while (socket.frames < frames.length && !socket.closed) await socket.nextFrame()
  if (!Buffer.concat(socket.capture).equals(Buffer.concat(frames))) throw new Error('ws echo returned different bytes')
  await socket.close()
  console.log('integrity: http and ws echoes returned the bytes sent')
}

// ------------------------------------------------------- backpressure

// A stalled reader must stall the writer on the far side.  Each check lets a
// writer run against a reader that never reads, waits, and requires that what
// was written stopped growing and stayed under BOUND, and that the server's
// memory did not grow by more than BOUND either.  BOUND is far above what the
// queues hold (kernel socket buffers dominate) and far below the 4 GiB on
// offer, so a missing bound cannot pass.
const OFFER = 4 * 1024 * MIB
const BOUND = 64 * MIB

async function settled(read) {
  // Until two samples 500 ms apart agree, for at most 10 s.
  let last = await read()
  for (let tries = 0; tries < 20; tries += 1) {
    await sleep(500)
    const next = await read()
    if (next === last) return next
    last = next
  }
  return Infinity
}

async function checkBackpressure() {
  const results = []
  const record = async (name, rssBefore, moved) => {
    const grown = (await sample()).rss - rssBefore
    const ok = moved <= BOUND && grown <= BOUND
    results.push({ name, ok, movedMiB: +(moved / MIB).toFixed(1), rssGrowthMiB: +(grown / MIB).toFixed(1) })
  }

  // 1. Plain response: the relay produces, the consumer does not read.
  {
    const before = await sample()
    const socket = net.connect({ host: '127.0.0.1', port: PORT })
    socket.write(`GET /source?bytes=${OFFER} HTTP/1.1\r\nHost: bench\r\n\r\n`)
    socket.pause()
    const produced = await settled(async () => (await sample()).produced - before.produced)
    await record('plain response, consumer not reading', before.rss, produced)
    socket.destroy()
  }
  // 2. Upgraded stream: the relay produces frames, the device does not read.
  {
    const before = await sample()
    const socket = await RawSocket.open(`/ws-source?bytes=${OFFER}`)
    socket.socket.pause()
    const produced = await settled(async () => (await sample()).produced - before.produced)
    await record('upgraded stream, peer not reading', before.rss, produced)
    await socket.close()
  }
  // 3. Plain request: the consumer uploads, the relay does not read.
  {
    const before = await sample()
    let written = 0
    const req = http.request({ host: '127.0.0.1', port: PORT, method: 'POST', path: '/stall' })
    req.on('error', () => {})
    const chunk = Buffer.alloc(64 * 1024, 0x5a)
    const pump = () => {
      while (written < OFFER && req.write(chunk, () => (written += chunk.length))) {
        /* until the socket pushes back */
      }
    }
    req.on('drain', pump)
    pump()
    const accepted = await settled(async () => written)
    await record('plain request, relay not reading', before.rss, accepted)
    req.destroy()
  }
  // 4. Upgraded stream: the device sends frames, the relay does not read.
  {
    const before = await sample()
    const socket = await RawSocket.open('/ws-stall')
    const payload = Buffer.alloc(FRAME_BYTES, 0x5a)
    let offered = 0
    const pump = () => {
      while (offered < OFFER) {
        offered += FRAME_BYTES
        if (!socket.send(payload)) break
      }
    }
    socket.socket.on('drain', pump)
    pump()
    // What left this process: offered minus what its socket still holds.
    const accepted = await settled(async () => offered - socket.socket.writableLength)
    await record('upgraded stream, relay not reading', before.rss, accepted)
    await socket.close()
  }
  return results
}

// ------------------------------------------------------------ runner

const median = (values) => {
  const sorted = [...values].sort((a, b) => a - b)
  return sorted.length % 2 ? sorted[(sorted.length - 1) / 2] : (sorted[sorted.length / 2 - 1] + sorted[sorted.length / 2]) / 2
}

async function client() {
  process.on('message', (message) => {
    const resolve = pendingSamples.get(message.id)
    pendingSamples.delete(message.id)
    if (resolve) resolve(message)
  })
  const runs = Number(option('runs', 5))
  const bytes = Number(option('mb', 256)) * MIB
  const seconds = Number(option('seconds', 3))
  const only = option('only', '')
  const scenarios = [
    ['http small GET, 16 connections', () => httpSmall({ seconds, connections: 16 })],
    ['http upload', () => httpUpload({ bytes })],
    ['http download', () => httpDownload({ bytes })],
    ['http echo', () => httpEcho({ bytes })],
    ['ws echo, 64 KiB frames, 1 socket', () => wsEcho({ bytes })],
    ['ws echo, 64 KiB frames, 8 sockets', () => wsEcho({ bytes: bytes * 2, sockets: 8 })],
    ['ws echo, 4 KiB frames, 1 socket', () => wsEcho({ bytes: bytes / 4, frame: 4096, window: 64 })],
    ['ws upload, 64 KiB frames', () => wsUpload({ bytes })],
    ['ws download, 64 KiB frames', () => wsDownload({ bytes })],
    ['ws round trip, 64 B frame', () => wsRoundTrip({ trips: 5000 })],
    ['ws small frames, 32 sockets', () => wsSmallMany({ seconds, sockets: 32 })],
    ['floor: http small GET, Node only', () => httpSmall({ seconds, connections: 16, target: '/node/small' })],
    ['floor: byte echo 64 KiB frames, Node only', () => wsEcho({ bytes, target: '/node/echo' })],
    ['floor: byte echo round trip, Node only', () => wsRoundTrip({ trips: 5000, target: '/node/echo' })],
    ['floor: byte echo small frames, 32 sockets, Node only', () => wsSmallMany({ seconds, sockets: 32, target: '/node/echo' })],
  ].filter(([name]) => name.includes(only))

  const report = []
  await checkIntegrity()
  if (only !== 'backpressure') {
    const progress = process.argv.includes('--progress') ? (text) => console.error(text) : () => {}
    for (const [name, run] of scenarios) {
      progress(`warm-up: ${name}`)
      await run() // discarded
    }
    // Interleave the runs so drift on a busy machine spreads over scenarios.
    const values = new Map(scenarios.map(([name]) => [name, []]))
    for (let round = 0; round < runs; round += 1) {
      for (const [name, run] of scenarios) {
        progress(`round ${round + 1}: ${name}`)
        const before = await sample()
        const result = await run()
        const after = await sample()
        result.cpuPerWork = (after.cpuMs - before.cpuMs) / result.work
        values.get(name).push(result)
      }
    }
    for (const [name, results] of values) {
      if (!results.length) continue
      const numbers = results.map((result) => result.value)
      const line = {
        scenario: name,
        unit: results[0].unit,
        median: +median(numbers).toFixed(1),
        min: +Math.min(...numbers).toFixed(1),
        max: +Math.max(...numbers).toFixed(1),
        serverCpu: `${median(results.map((result) => result.cpuPerWork)).toFixed(0)} ms/${results[0].per}`,
        cpuMin: +Math.min(...results.map((result) => result.cpuPerWork)).toFixed(0),
        cpuMax: +Math.max(...results.map((result) => result.cpuPerWork)).toFixed(0),
      }
      if (results[0].extra) line.p99 = +median(results.map((result) => result.extra.p99)).toFixed(1)
      report.push(line)
    }
    console.table(report)
    console.log(JSON.stringify({ runs, mb: bytes / MIB, seconds, report }))
  }
  if (!only || only === 'backpressure') {
    const checks = await checkBackpressure()
    console.table(checks)
    if (checks.some((check) => !check.ok)) {
      console.error('BACKPRESSURE CHECK FAILED')
      process.exit(1)
    }
    console.log('backpressure: every stalled reader stalled its writer')
  }
  process.exit(0)
}

;(process.argv.includes('--client') ? client() : server()).catch((error) => {
  console.error(error)
  process.exit(1)
})
