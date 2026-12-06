'use strict'
// The final `stopped` event is always delivered, and delivered before
// `wait()` settles, however slow the host's callback is (review round 2,
// item 6).  The relay refuses and the profile retries every 100 ms or so,
// so events are produced several times faster than this callback -- which
// holds the JavaScript thread for 100 ms each -- takes them: the native
// queues are full, and events are being dropped, when `stop()` is called.
//
// `stop()` is called from inside the callback: while the queue to
// JavaScript is never empty Node keeps running callbacks and no timer of
// this script would get a turn.

const { assert, options, profileWithDelays, run } = require('./scenario')
const { startClient, EVENT_QUEUE_CAPACITY } = require('@agentuplink/client-napi')

run(async () => {
  const seen = []
  let settled = false
  let droppedAtStop = null
  let stopping
  const stopCalled = new Promise((resolve) => {
    stopping = resolve
  })
  const client = startClient(options({ profileToml: profileWithDelays(100, 100) }), (event) => {
    assert.ok(!settled, `an event arrived after wait() settled: ${event.type}`)
    seen.push(event)
    const until_ms = Date.now() + 100
    while (Date.now() < until_ms) {
      // A slow host callback.
    }
    if (droppedAtStop === null) {
      const dropped = JSON.parse(client.status()).events_dropped
      if (dropped >= 16) {
        droppedAtStop = dropped
        client.stop()
        stopping()
      }
    }
  })
  await stopCalled
  await client.wait()
  settled = true
  const last = seen[seen.length - 1]
  assert.strictEqual(last.type, 'stopped', `the last event delivered was ${last.type}`)
  assert.strictEqual(seen.filter((event) => event.type === 'stopped').length, 1)
  const dropped = JSON.parse(client.status()).events_dropped
  assert.ok(dropped >= droppedAtStop && droppedAtStop >= 16)
  console.log(JSON.stringify({ delivered: seen.length, dropped, droppedAtStop, capacity: EVENT_QUEUE_CAPACITY }))
  // Nothing arrives afterwards.
  await new Promise((resolve) => setTimeout(resolve, 300))
  assert.strictEqual(seen[seen.length - 1], last)
})
