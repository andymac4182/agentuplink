'use strict'
// What a running relay says about itself, so a host writes neither a second
// time: where it is mounted, the one path family outside that prefix that is
// its own, and whether it is ready.  The values are the relay library's
// (`EmbeddedIngress::path_prefix`, `protected_resource_metadata_path`,
// `RunningRelay::readiness`, tested in tunnel-relay); the stand-in gives the
// same answers, so this checks what the wrapper hands the host.

const assert = require('node:assert')
const { test } = require('node:test')
const { startHost } = require('./support/host')

test('pathPrefix and wellKnownPath are read-only properties of the running relay', async () => {
  const host = await startHost({}, { benchArguments: [undefined, '/tunnel'] })
  try {
    assert.strictEqual(host.relay.pathPrefix, '/tunnel')
    assert.strictEqual(host.relay.wellKnownPath, '/.well-known/oauth-protected-resource/tunnel')
    assert.throws(() => {
      'use strict'
      host.relay.pathPrefix = '/other'
    }, TypeError)
    assert.strictEqual(host.relay.pathPrefix, '/tunnel')
  } finally {
    await host.close()
  }
})

test('a relay mounted at the root has an empty prefix', async () => {
  const host = await startHost()
  try {
    assert.strictEqual(host.relay.pathPrefix, '')
    assert.strictEqual(host.relay.wellKnownPath, '/.well-known/oauth-protected-resource')
  } finally {
    await host.close()
  }
})

test('ready() resolves with the relay\'s readiness, and false once it is stopping', async () => {
  const host = await startHost()
  try {
    const first = host.relay.ready()
    assert.ok(first instanceof Promise)
    assert.strictEqual(await first, true)
    host.bench.setReady(false)
    assert.strictEqual(await host.relay.ready(), false)
    host.bench.setReady(true)
    assert.strictEqual(await host.relay.ready(), true)
    await host.relay.shutdown()
    assert.strictEqual(await host.relay.ready(), false)
  } finally {
    await host.close()
  }
})
