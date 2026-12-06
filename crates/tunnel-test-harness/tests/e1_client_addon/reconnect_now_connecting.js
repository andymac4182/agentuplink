'use strict'
// `reconnectNow()` while a connect attempt is in flight does nothing, and
// is not remembered: it does not cut the *next* wait short.  The relay
// accepts and never answers, so every attempt runs to its 10 s handshake
// deadline.  The first wait of an unattended host is spread over the whole
// first delay, so it says nothing either way; it is cut, and the calls
// under test are made during the second attempt, whose following wait is at
// least half the profile's 60 s.

const { assert, options, sleep, until, run } = require('./scenario')
const { startClient } = require('@agentuplink/client-napi')

run(async () => {
  const seen = []
  const client = startClient(options(), (event) => seen.push(event))
  const count = (type) => seen.filter((event) => event.type === type).length
  await sleep(300)
  assert.strictEqual(JSON.parse(client.status()).state, 'connecting')
  await until('the first attempt reached its deadline', () => count('backoff') === 1, 20000)
  assert.strictEqual(seen.find((event) => event.type === 'backoff').code, 'DEADLINE_EXCEEDED')
  client.reconnectNow()
  await until('the second attempt started', () => count('reconnecting') === 1, 2000)
  await sleep(300)
  assert.strictEqual(JSON.parse(client.status()).state, 'connecting')
  client.reconnectNow()
  client.reconnectNow()
  await until('the second attempt reached its deadline', () => count('backoff') === 2, 20000)
  const wait = seen.filter((event) => event.type === 'backoff')[1]
  assert.ok(wait.delayMs >= 30000, `the second wait is ${wait.delayMs} ms`)
  await sleep(1500)
  assert.strictEqual(count('reconnecting'), 1, 'the calls made while connecting did not cut this wait')
  assert.strictEqual(JSON.parse(client.status()).state, 'backoff')
  await client.stop()
  await client.wait()
})
