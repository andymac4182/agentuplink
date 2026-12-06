'use strict'
// A condition that can be transient or caused by the network must never end
// an unattended device (review round 2, items 2, 3 and 9).  The stand-in
// relay of this run produces one such condition on every attempt; the
// client must keep retrying it, saying which it is in every `backoff`
// event's `code`, and `stop()` must still end it in order.
//
// EXPECT_CODE is the code every event must carry.  EXPECT_DELAY is `max`
// when the retry is unlikely to clear soon and so waits at the policy's
// maximum from the first attempt, or `hint:<ms>` when the relay's
// `Retry-After` is a floor on the wait.

const { assert, options, profileWithDelays, until, run } = require('./scenario')
const { startClient } = require('@agentuplink/client-napi')

const INITIAL_MS = 100
const MAX_MS = 800

run(async () => {
  const code = process.env.EXPECT_CODE
  const delay = process.env.EXPECT_DELAY || ''
  const seen = []
  const client = startClient(
    options({ profileToml: profileWithDelays(INITIAL_MS, MAX_MS) }),
    (event) => seen.push(event),
  )
  let ended = null
  client.wait().then(
    () => (ended = { ok: true }),
    (error) => (ended = { ok: false, code: error.code, message: error.message }),
  )
  const backoffs = () => seen.filter((event) => event.type === 'backoff')
  const wanted = delay.startsWith('hint:') ? 1 : 3
  await until(`${wanted} retries`, () => ended || backoffs().length >= wanted, 30000)
  assert.strictEqual(ended, null, `the client ended instead of retrying: ${JSON.stringify(ended)}`)
  console.log(JSON.stringify(backoffs().slice(0, wanted)))
  for (const event of backoffs().slice(0, wanted)) {
    assert.strictEqual(event.code, code, JSON.stringify(event))
    if (delay === 'max') {
      // Equal jitter over the maximum, from the first attempt on.
      assert.ok(event.delayMs >= MAX_MS / 2 && event.delayMs <= MAX_MS, `delay ${event.delayMs}`)
    } else if (delay.startsWith('hint:')) {
      assert.ok(event.delayMs >= Number(delay.slice(5)), `delay ${event.delayMs}`)
    }
  }
  for (const event of seen.filter((event) => event.type === 'disconnected').slice(0, wanted)) {
    assert.strictEqual(event.code, code, JSON.stringify(event))
  }
  assert.strictEqual(JSON.parse(client.status()).last_error_code, code)
  // No relay text and no credential in what the host is shown.
  for (const event of backoffs()) {
    assert.ok(event.message.length <= 256 && !event.message.includes('PRIVATE KEY'), event.message)
  }
  client.stop()
  await client.wait()
  assert.strictEqual(seen[seen.length - 1].type, 'stopped')
})
