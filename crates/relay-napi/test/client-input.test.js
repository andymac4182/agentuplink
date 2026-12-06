'use strict'
// No client input makes a handler reject or throw.  The host calls the
// handlers as the documented one-line snippet does, with nothing catching
// their result, so a rejection here is an unhandled rejection: Node's default
// is to end the process.

const assert = require('node:assert')
const { test, after } = require('node:test')
const { startHost, connect, sleep } = require('./support/host')

const rejections = []
process.on('unhandledRejection', (reason) => rejections.push(reason))

let host
// The most lenient parser a host can configure: what Node then lets through
// is what the handlers must survive.
const ready = startHost({ insecureHTTPParser: true, maxHeaderSize: 8 * 1024 * 1024 }).then((started) => (host = started))
after(() => host.close())

async function exchange(head) {
  await ready
  const client = connect(host.port)
  client.socket.write(head)
  const response = await client.response()
  client.socket.destroy()
  // Give a rejection time to surface.
  await sleep(50)
  assert.deepStrictEqual(rejections.map(String), [], 'no handler rejected')
  assert.strictEqual(host.calls.settled, host.calls.started, 'every handler settled')
  return response
}

const raw = (text) => Buffer.from(text, 'latin1')

test('a well-formed request is answered by the relay', async () => {
  const response = await exchange(raw('GET /small HTTP/1.1\r\nHost: test\r\n\r\n'))
  assert.strictEqual(response.status, 200)
})

for (const [name, target] of [
  ['a byte above 0x7f', '/tunnel/\xff'],
  ['a DEL', '/tunnel/\x7f'],
  ['a control byte', '/tunnel/\x01'],
  ['a backslash and braces', '/tunnel/\\{}|^`"<>'],
  ['a fragment', '/tunnel/a#b'],
  ['an absolute form with a bad host', 'http://[::bad/tunnel'],
  ['only a query', '?x=1'],
]) {
  test(`a request target with ${name} is answered, 400 if the relay cannot represent it`, async () => {
    const response = await exchange(raw(`GET ${target} HTTP/1.1\r\nHost: test\r\n\r\n`))
    assert.ok([400, 404].includes(response.status), `status ${response.status}`)
  })
}

test('a header value the relay cannot represent is answered 400', async () => {
  const response = await exchange(raw('GET /small HTTP/1.1\r\nHost: test\r\nX-Bad: a\x01b\r\n\r\n'))
  assert.strictEqual(response.status, 400)
})

test('a header name the relay cannot represent is answered 400', async () => {
  const response = await exchange(raw('GET /small HTTP/1.1\r\nHost: test\r\nX"Bad: 1\r\n\r\n'))
  assert.strictEqual(response.status, 400)
})

test('far more headers than the relay accepts are answered 431', async () => {
  let head = 'GET /small HTTP/1.1\r\nHost: test\r\n'
  for (let index = 0; index < 40000; index += 1) head += `x-${index}: 1\r\n`
  const response = await exchange(raw(head + '\r\n'))
  assert.strictEqual(response.status, 431)
})

test('an unknown method is answered', async () => {
  const response = await exchange(raw('QUERY /small HTTP/1.1\r\nHost: test\r\n\r\n'))
  assert.ok(response.status >= 400 && response.status < 500, `status ${response.status}`)
})

for (const [name, head] of [
  ['a target the relay cannot parse', 'GET /ws-echo\xff\x01 HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n'],
  ['a header value the relay cannot represent', 'GET /ws-echo HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Bad: a\x01b\r\n\r\n'],
  ['no WebSocket key', 'GET /ws-echo HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n'],
]) {
  test(`an upgrade with ${name} is refused by the relay and the socket is closed`, async () => {
    const response = await exchange(raw(head))
    assert.ok(response.status >= 400 && response.status < 500, `status ${response.status}`)
  })
}
