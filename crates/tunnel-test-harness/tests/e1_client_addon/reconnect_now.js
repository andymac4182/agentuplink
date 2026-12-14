'use strict'
// `reconnectNow()` cuts the wait to reconnect short (review round 2, item
// 7): the timer behind that wait does not advance while a laptop sleeps, so
// a host calls this when the system resumes or the network returns.  The
// untrusted relay certificate makes every attempt back off for 30–60 s,
// including the first. A refused TCP connection can retry immediately.

const { assert, options, sleep, until, run } = require('./scenario')
const { startClient } = require('@agentuplink/client-napi')

run(async () => {
  const seen = []
  const count = (type) => seen.filter((event) => event.type === type).length
  const client = startClient(options(), (event) => {
    seen.push({ at: Date.now(), ...event })
    // A host may react immediately, in the callback that reports the wait.
    if (event.type === 'backoff' && count('backoff') === 1) client.reconnectNow()
  })
  const first = await until('the first backoff', () => seen.find((event) => event.type === 'backoff'))
  assert.strictEqual(first.code, 'RELAY_UNTRUSTED')
  assert.ok(first.delayMs >= 30000, `first backoff waits ${first.delayMs} ms`)
  await until('the first retry started', () => count('reconnecting') === 1, 2000)

  for (const attempt of [2, 3]) {
    await until(`backoff ${attempt}`, () => count('backoff') === attempt, 5000)
    const wait = seen.filter((event) => event.type === 'backoff')[attempt - 1]
    assert.ok(wait.delayMs >= 30000, `backoff ${attempt} waits ${wait.delayMs} ms`)
    await sleep(300)
    assert.strictEqual(count('reconnecting'), attempt - 1, 'still waiting')
    const called = Date.now()
    assert.strictEqual(client.reconnectNow(), undefined)
    await until(`retry ${attempt} started`, () => count('reconnecting') === attempt, 2000)
    const started = seen.filter((event) => event.type === 'reconnecting')[attempt - 1]
    assert.ok(started.at - called < 1000, `retry ${attempt} began ${started.at - called} ms after the call`)
  }
  // The attempt fails again and the client waits again, in full.
  await until('backoff 4', () => count('backoff') === 4, 5000)
  // Calls that find no wait to cut do not queue up: one call, one retry.
  await sleep(300)
  assert.strictEqual(count('reconnecting'), 3)
  assert.strictEqual(JSON.parse(client.status()).state, 'backoff')

  await client.stop()
  await client.wait()
  assert.strictEqual(seen[seen.length - 1].type, 'stopped')
})
