'use strict'
// The relay is told the HTTP version the host's server received a plain
// request in.  Its routes read it: the `acp-http-v1` profile admits HTTP/2
// consumers only, so a wrapper that built every request as HTTP/1.1 made
// ACP unreachable through `handleRequest`.  A request of Node's `http2`
// compatibility API is carried as HTTP/2, without its pseudo-headers.

const assert = require('node:assert')
const http2 = require('node:http2')
const { test, after } = require('node:test')
const { addon, startHost, connect, until } = require('./support/host')

let host
let server
let session
let relay
const ready = (async () => {
  host = await startHost()
  // A cleartext HTTP/2 server (h2c, prior knowledge): what a host behind a
  // load balancer that speaks HTTP/2 to its backends runs.
  relay = new addon.EmbeddedRelay(addon.native.startBenchRelay())
  server = http2.createServer((req, res) => relay.handleRequest(req, res))
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  session = http2.connect(`http://127.0.0.1:${server.address().port}`)
  session.on('error', () => {})
})()

after(async () => {
  session.destroy()
  await new Promise((resolve) => server.close(resolve))
  await relay.shutdown().catch(() => {})
  await host.close()
})

/** One HTTP/2 exchange: the response's status, headers and body. */
function exchange(headers, body) {
  return new Promise((resolve, reject) => {
    const stream = session.request(headers)
    const chunks = []
    let head
    stream.on('response', (received) => (head = received))
    stream.on('data', (chunk) => chunks.push(chunk))
    stream.on('end', () => resolve({ status: head[':status'], headers: head, body: Buffer.concat(chunks) }))
    stream.on('error', reject)
    stream.setTimeout(5000, () => stream.destroy(new Error('no HTTP/2 response in 5 s')))
    stream.end(body)
  })
}

test('a request the host received over HTTP/2 reaches the relay as HTTP/2', async () => {
  await ready
  const response = await exchange({ ':method': 'GET', ':path': '/version' })
  assert.strictEqual(response.status, 200, response.body.toString())
  assert.strictEqual(response.body.toString(), 'HTTP/2.0')
})

test('a request the host received over HTTP/1.1 still reaches the relay as HTTP/1.1', async () => {
  await ready
  const client = connect(host.port)
  client.socket.write('GET /version HTTP/1.1\r\nHost: test\r\n\r\n')
  const response = await client.response()
  assert.strictEqual(response.status, 200)
  assert.strictEqual(response.body.toString(), 'HTTP/1.1')
  client.socket.destroy()
})

test('HTTP/2 pseudo-headers are not passed as headers, and :authority is the host', async () => {
  await ready
  const names = await exchange({ ':method': 'GET', ':path': '/headers', 'x-kept': 'yes' })
  assert.strictEqual(names.status, 200, names.body.toString())
  assert.deepStrictEqual(JSON.parse(names.body.toString()).sort(), ['host', 'x-kept'])
  const authority = await exchange({ ':method': 'GET', ':path': '/host' })
  assert.strictEqual(authority.body.toString(), `127.0.0.1:${server.address().port}`)
})

test('a body is carried both ways over HTTP/2', async () => {
  await ready
  const sent = Buffer.alloc(300 * 1024, 0x61)
  const response = await exchange({ ':method': 'POST', ':path': '/echo' }, sent)
  assert.strictEqual(response.status, 200)
  assert.ok(response.body.equals(sent), `echoed ${response.body.length} of ${sent.length} bytes`)
})

test('an answer the addon gives itself is delivered over HTTP/2 without its connection header', async () => {
  await ready
  const headers = { ':method': 'GET', ':path': '/small' }
  for (let index = 0; index < 100; index += 1) headers[`x-h${index}`] = 'v'
  const response = await exchange(headers)
  assert.strictEqual(response.status, 431, response.body.toString())
  assert.strictEqual(JSON.parse(response.body.toString()).code, 'BAD_REQUEST')
  assert.strictEqual(response.headers.connection, undefined)
})

test('the relay response of an HTTP/2 request keeps its end-to-end headers', async () => {
  await ready
  const response = await exchange({ ':method': 'GET', ':path': '/hop' })
  assert.strictEqual(response.status, 200)
  assert.strictEqual(response.body.toString(), 'hop')
  assert.strictEqual(response.headers['x-kept'], 'yes')
  for (const name of ['connection', 'keep-alive', 'upgrade', 'te', 'proxy-connection']) {
    assert.strictEqual(response.headers[name], undefined, `${name} crossed`)
  }
})

test('an HTTP/2 consumer that leaves mid-response releases the relay\'s side', async () => {
  await ready
  const live = () => addon.native.benchCounters()[3]
  assert.strictEqual(await until(live, (count) => count === 0), 0, 'requests still held before the test')
  const stream = session.request({ ':method': 'GET', ':path': '/drip' })
  stream.on('error', () => {})
  await new Promise((resolve, reject) => {
    stream.once('data', resolve)
    stream.once('close', () => reject(new Error('the stream closed before any body arrived')))
  })
  assert.strictEqual(live(), 1)
  // The consumer resets its stream; the endless response must not go on.
  stream.close(http2.constants.NGHTTP2_CANCEL)
  assert.strictEqual(await until(live, (count) => count === 0), 0, 'the relay\'s side of the request is still held')
})
