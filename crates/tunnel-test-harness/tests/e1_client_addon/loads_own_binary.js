'use strict'
// The harness sets CLIENT_NAPI_BINARY and CLIENT_NAPI_DIR to paths that do
// not exist.  The package must not read them: it loads `client-napi.node`
// beside its own `index.js`.

const { assert, run } = require('./scenario')

run(async () => {
  assert.ok(process.env.CLIENT_NAPI_BINARY, 'the planted variable is set')
  const client = require('@agentuplink/client-napi')
  assert.strictEqual(typeof client.startClient, 'function')
})
