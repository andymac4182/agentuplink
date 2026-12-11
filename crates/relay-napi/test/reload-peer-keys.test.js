'use strict'
// `reloadPeerKeys()` is the embedded relay's peer-key staging trigger: what
// `tunnel-relay serve` does on SIGHUP.  The staging itself is the relay
// library's (`ConfiguredPeerRekey::stage`, tested in tunnel-relay's
// `m7_readiness`); the stand-in gives the same answers, so this checks what
// the wrapper hands the host: the staged key's public facts, or a rejection
// with the reason.

const assert = require('node:assert')
const { test, after } = require('node:test')
const { startHost } = require('./support/host')

let host
const ready = startHost().then((started) => (host = started))
after(() => host.close())

test('with no successor configured nothing is staged and the reason is given', async () => {
  await ready
  await assert.rejects(
    host.relay.reloadPeerKeys(),
    /peer rekey refused: no cluster\.peer_tls_next_\* identity is configured, nothing staged/,
  )
})

test('a staged successor resolves with its public facts only', async () => {
  await ready
  host.bench.configureSuccessor()
  const staged = await host.relay.reloadPeerKeys()
  assert.deepStrictEqual(Object.keys(staged).sort(), ['convergenceHoldSeconds', 'spkiSha256'])
  assert.match(staged.spkiSha256, /^[0-9a-f]{64}$/)
  assert.strictEqual(staged.convergenceHoldSeconds, 30)
})

test('reloadPeerKeys() rejects once the relay has been shut down', async () => {
  const stopped = await startHost()
  try {
    stopped.bench.configureSuccessor()
    await stopped.relay.shutdown()
    await assert.rejects(stopped.relay.reloadPeerKeys(), /the relay is stopping or has stopped/)
  } finally {
    await stopped.close()
  }
})
