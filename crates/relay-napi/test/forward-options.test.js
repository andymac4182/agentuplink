'use strict'
// The third argument of `handleRequest` and the fourth of `handleUpgrade`
// change the headers the relay is given: the documented way to replace the
// caller's credentials with the consumer token.  `req` itself is not
// changed, and edits to `req.headers` are (as documented) not seen.

const assert = require('node:assert')
const { test, after } = require('node:test')
const { startHost, connect } = require('./support/host')

// Synthetic values; the stand-in echoes what its side received.
const CALLER = 'Bearer synthetic-caller-credential'
const MINTED = 'Bearer synthetic-minted-token'
const OPTIONS = { headers: { authorization: MINTED }, removeHeaders: ['Cookie', 'x-demo-user'] }

let seen = null
let thrown = null
let options = OPTIONS
let host
const ready = startHost(
  {},
  {
    request(req, res, forward) {
      seen = { raw: [...req.rawHeaders], parsed: { ...req.headers } }
      try {
        forward(options)
      } catch (error) {
        thrown = error
        res.writeHead(500).end()
      }
    },
    upgrade(req, socket, head, forward) {
      try {
        forward(head, options)
      } catch (error) {
        thrown = error
        socket.destroy()
      }
    },
  },
).then((started) => (host = started))
after(() => host.close())

const REQUEST_HEADERS =
  'Host: test\r\n' +
  `AUTHORIZATION: ${CALLER}\r\n` +
  'cookie: session=synthetic\r\nCookie: other=synthetic\r\n' +
  'X-Demo-User: alice\r\nX-Kept: yes\r\n'

/** The stand-in's `name: value` lines as `[name, value]` pairs. */
function pairs(body) {
  return body
    .toString()
    .split('\n')
    .filter(Boolean)
    .map((line) => {
      const colon = line.indexOf(': ')
      return [line.slice(0, colon), line.slice(colon + 2)]
    })
}

test('handleRequest: headers set replace the caller\'s, in any case, and removed ones are gone', async () => {
  await ready
  options = OPTIONS
  const client = connect(host.port)
  client.socket.write(`GET /header-pairs HTTP/1.1\r\n${REQUEST_HEADERS}\r\n`)
  const response = await client.response()
  assert.strictEqual(response.status, 200)
  assert.deepStrictEqual(pairs(response.body), [
    ['host', 'test'],
    ['x-kept', 'yes'],
    ['authorization', MINTED],
  ])
  // The request object is the host's and is left as it was received.
  assert.ok(seen.raw.includes(CALLER))
  assert.strictEqual(seen.parsed.authorization, CALLER)
  client.socket.destroy()
})

test('handleRequest: without options the headers are passed as received', async () => {
  await ready
  options = undefined
  const client = connect(host.port)
  client.socket.write(`GET /header-pairs HTTP/1.1\r\n${REQUEST_HEADERS}\r\n`)
  const response = await client.response()
  const received = pairs(response.body)
  assert.ok(received.some(([name, value]) => name === 'authorization' && value === CALLER))
  assert.strictEqual(received.filter(([name]) => name === 'cookie').length, 2)
  client.socket.destroy()
})

test('handleRequest: an array sets a header once per value', async () => {
  await ready
  options = { headers: { 'X-Multi': ['one', 'two'] } }
  const client = connect(host.port)
  client.socket.write('GET /header-pairs HTTP/1.1\r\nHost: test\r\nx-multi: zero\r\n\r\n')
  const response = await client.response()
  assert.deepStrictEqual(
    pairs(response.body).filter(([name]) => name === 'x-multi'),
    [
      ['x-multi', 'one'],
      ['x-multi', 'two'],
    ],
  )
  client.socket.destroy()
})

test('handleUpgrade: the changes are made in the request head the relay is given', async () => {
  await ready
  options = OPTIONS
  const client = connect(host.port)
  // Not an upgrade route of the stand-in: it answers the one request, which
  // shows the head its side read.
  client.socket.write(
    `GET /header-pairs HTTP/1.1\r\n${REQUEST_HEADERS}Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n`,
  )
  const response = await client.response()
  assert.strictEqual(response.status, 200)
  const received = pairs(response.body)
  assert.deepStrictEqual(
    received.filter(([name]) => ['authorization', 'cookie', 'x-demo-user', 'x-kept'].includes(name)),
    [
      ['x-kept', 'yes'],
      ['authorization', MINTED],
    ],
  )
  // An upgrade's head is otherwise passed as received.
  assert.ok(received.some(([name]) => name === 'upgrade'))
  client.socket.destroy()
})

test('options that are not valid throw INVALID_OPTIONS before anything is forwarded, without the value', async () => {
  await ready
  const secret = 'Bearer synthetic-secret\r\nx-injected: 1'
  const refused = [
    [null, /options must be an object/],
    [[], /options must be an object/],
    [{ header: {} }, /unknown key/],
    [{ removeHeaders: 'cookie' }, /options\.removeHeaders must be an array/],
    [{ removeHeaders: ['bad name'] }, /options\.removeHeaders must name header fields/],
    [{ headers: [] }, /options\.headers must be an object/],
    [{ headers: { ':authority': 'x' } }, /options\.headers must name header fields/],
    [{ headers: { authorization: 7 } }, /options\.headers\.authorization must be a string/],
    [{ headers: { authorization: secret } }, /options\.headers\.authorization must be a string.*without line breaks/],
  ]
  for (const [bad, message] of refused) {
    for (const head of ['', 'Connection: Upgrade\r\nUpgrade: websocket\r\n']) {
      options = bad
      thrown = null
      const before = host.calls.started
      const client = connect(host.port)
      client.socket.write(`GET /header-pairs HTTP/1.1\r\nHost: test\r\n${head}\r\n`)
      if (head === '') assert.strictEqual((await client.response()).status, 500)
      else await new Promise((resolve) => client.socket.once('close', resolve))
      assert.ok(thrown instanceof TypeError, `${JSON.stringify(bad)} did not throw synchronously`)
      assert.strictEqual(thrown.code, 'INVALID_OPTIONS')
      assert.match(thrown.message, message)
      assert.doesNotMatch(thrown.message, /synthetic-secret|x-injected/)
      assert.strictEqual(host.calls.started, before, 'a handler promise was started')
      client.socket.destroy()
    }
  }
})
