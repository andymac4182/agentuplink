'use strict'
// A `Client` is single-use (review round 2, item 4): once it has ended it
// stays ended, and the host starts another with `startClient`.  Nothing of
// the first -- its stop, its events, its status -- leaks into the second.

const { assert, options, until, run } = require('./scenario')
const { startClient } = require('@agentuplink/client-napi')

run(async () => {
  const first = []
  const one = startClient(options(), (event) => first.push(event))
  await until('the first client backs off', () => first.some((event) => event.type === 'backoff'))
  await one.stop()
  await one.wait()
  const settled = first.length
  assert.strictEqual(first[settled - 1].type, 'stopped')
  const last = JSON.parse(one.status())
  assert.strictEqual(last.state, 'stopping', 'the ended client keeps its last snapshot')

  const second = []
  const two = startClient(options(), (event) => second.push(event))
  assert.notStrictEqual(two, one)
  await until('the second client backs off', () => second.some((event) => event.type === 'backoff'))
  assert.ok(!second.some((event) => event.type === 'stopped'), 'the first stop did not reach it')
  assert.strictEqual(JSON.parse(two.status()).state, 'backoff')
  // The first client is over: stopping it again does nothing to the second.
  await one.stop()
  await one.abort()
  one.reconnectNow()
  assert.strictEqual(first.length, settled, 'no event from an ended client')
  assert.strictEqual(JSON.parse(one.status()).state, 'stopping')
  assert.strictEqual(JSON.parse(two.status()).state, 'backoff')
  await two.stop()
  await two.wait()
  assert.strictEqual(second[second.length - 1].type, 'stopped')
})
