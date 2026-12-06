'use strict'
// Run with --expose-gc.  The host keeps no reference to the client; garbage
// collection must not stop it.  Only `stop()` (or the process ending) does.

const { assert, options, sleep, until, run } = require('./scenario')
const { startClient } = require('@agentuplink/client-napi')

run(async () => {
  assert.strictEqual(typeof global.gc, 'function', 'run with --expose-gc')
  const seen = []
  // The returned client is dropped here.
  ;(() => {
    startClient(options(), (event) => seen.push(event))
  })()
  await until('the first attempt to fail', () => seen.some((event) => event.type === 'backoff'))
  for (let round = 0; round < 10; round += 1) {
    global.gc()
    await sleep(50)
  }
  const before = seen.length
  await sleep(1500)
  assert.ok(!seen.some((event) => event.type === 'stopped'), 'nothing asked the client to stop')
  assert.ok(
    seen.length >= before + 6,
    `the client kept retrying after the collection: ${before} events then ${seen.length}`,
  )
})
