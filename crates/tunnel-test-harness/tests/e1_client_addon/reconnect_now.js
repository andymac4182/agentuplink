'use strict'
// `reconnectNow()` cuts the wait to reconnect short (review round 2, item
// 7): the timer behind that wait does not advance while a laptop sleeps, so
// a host calls this when the system resumes or the network returns.  The
// relay refuses every connection and the profile waits 60 s between
// attempts; without the call nothing would happen for a minute.

const { assert, options, sleep, until, run } = require('./scenario')
const { startClient } = require('@agentuplink/client-napi')

run(async () => {
  const seen = []
  const client = startClient(options(), (event) => seen.push({ at: Date.now(), ...event }))
  const count = (type) => seen.filter((event) => event.type === type).length
  // An unattended host's first retry is spread over the whole first delay
  // (it may be milliseconds); from the second on, a wait is at least half
  // the profile's 60 s.  So the first wait is cut or left to end, whichever
  // comes first, and the measured cuts are the waits after it.
  await until('the first backoff', () => count('backoff') === 1)
  client.reconnectNow()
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
