'use strict'
// The JavaScript thread is blocked while the supervisor keeps producing
// events (the relay refuses, the reconnect delay is 100 ms).  Native memory
// must hold a bounded number of them, the supervisor must not wait, the
// drops must be counted, and the newest events -- the last state -- must be
// the ones kept.

const { assert, options, sleep, until, run } = require('./scenario')
const { startClient, EVENT_QUEUE_CAPACITY } = require('@agentuplink/client-napi')

run(async () => {
  assert.ok(Number.isInteger(EVENT_QUEUE_CAPACITY) && EVENT_QUEUE_CAPACITY > 0, 'a fixed bound')
  const seen = []
  const client = startClient(options(), (event) => seen.push(event))
  await until('the first event', () => seen.length >= 1)
  const before = seen.length

  const until_ms = Date.now() + Number(process.env.BLOCK_MS)
  while (Date.now() < until_ms) {
    // Busy: no event can be delivered.
  }
  // One turn of the event loop delivers what was queued.
  await sleep(200)
  const delivered = seen.length - before
  const attempts = Math.max(...seen.map((event) => event.attempt || 0))
  // Three events an attempt: disconnected, backoff, reconnecting.
  const produced = attempts * 3 - before
  console.log(JSON.stringify({ before, delivered, attempts, produced, capacity: EVENT_QUEUE_CAPACITY }))
  assert.ok(
    produced > 2 * EVENT_QUEUE_CAPACITY,
    `the supervisor did not wait for JavaScript: ${produced} events produced while it was blocked`,
  )
  // Bounded: what was held is at most the capacity; the rest of `delivered`
  // is what the supervisor produced during the 200 ms above (about 8).
  assert.ok(
    delivered <= EVENT_QUEUE_CAPACITY + 24,
    `${delivered} events were held for a blocked thread; the bound is ${EVENT_QUEUE_CAPACITY}`,
  )
  const dropped = JSON.parse(client.status()).events_dropped
  assert.ok(dropped >= produced - delivered - 24, `drops are counted: ${dropped}`)
  assert.ok(dropped <= produced, `no more drops than events: ${dropped}`)

  client.stop()
  await client.wait()
  const last = seen[seen.length - 1]
  assert.strictEqual(last.type, 'stopped', 'the final state event arrives')
  // The events just before the stop are the newest ones, in order.
  const tail = seen.slice(-8, -1).map((event) => event.attempt)
  assert.ok(tail.every((attempt) => attempt >= attempts - 3), `the newest events were kept: ${tail}`)
  // Dropping never reorders: attempts only go up.
  const order = seen.slice(0, -1).map((event) => event.attempt)
  assert.ok(order.every((attempt, index) => index === 0 || attempt >= order[index - 1]), 'in order')
  assert.strictEqual(JSON.parse(client.status()).events_dropped, dropped, 'nothing more was dropped')
})
