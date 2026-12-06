'use strict'
// `reconnectNow()` while a connect attempt is in flight does nothing, and
// is not remembered: it does not cut the *next* wait short.  The relay
// accepts and never answers, so the first attempt runs to its 10 s
// handshake deadline; the profile then waits 60 s.

const { assert, options, sleep, until, run } = require('./scenario')
const { startClient } = require('@agentuplink/client-napi')

run(async () => {
  const seen = []
  const client = startClient(options(), (event) => seen.push(event))
  await sleep(300)
  assert.strictEqual(JSON.parse(client.status()).state, 'connecting')
  client.reconnectNow()
  client.reconnectNow()
  await until('the attempt reached its deadline', () => seen.some((event) => event.type === 'backoff'), 20000)
  assert.strictEqual(seen.find((event) => event.type === 'backoff').code, 'DEADLINE_EXCEEDED')
  await sleep(1000)
  assert.ok(!seen.some((event) => event.type === 'reconnecting'), 'the earlier calls did not cut this wait')
  await client.stop()
  await client.wait()
})
