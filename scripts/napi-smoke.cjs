#!/usr/bin/env node
'use strict'
// Check an installed @agentuplink addon package the way an application meets
// it.  Run in a project the tarballs were installed into:
//
//   cd <project> && node <repo>/scripts/napi-smoke.cjs <version> relay-napi|client-napi ...
//
// For each package named: it is required by name from the project; its
// exports are exactly the documented ones; it reports <version>; the library
// the process mapped is the package's own prebuild for this platform and no
// other; and a call that needs the native code is answered by it.  Prints
// one `napi smoke ok` line per package, which the caller should require.
// Used by .github/workflows/napi.yml; Node built-ins only. On Node 20 set
// NAPI_SMOKE_KEY_CHECK_NODE to a Node 24.6+ executable for the ML-DSA check.

const assert = require('node:assert')
const fs = require('node:fs')
const { createRequire } = require('node:module')
const path = require('node:path')
const { pathToFileURL } = require('node:url')
const { checkGeneratedKey } = require('./napi-test-support/check-generated-key.cjs')

// Resolve from the project in the working directory, not from this file.
const project = createRequire(path.join(process.cwd(), 'napi-smoke.cjs'))

const EXPORTS = {
  'relay-napi': ['EmbeddedRelay', 'initLogging', 'version'],
  'client-napi': ['EVENT_QUEUE_CAPACITY', 'createDeviceCsr', 'startClient', 'version'],
}

const canonical = (file) => {
  const real = fs.realpathSync.native(file)
  return process.platform === 'win32' ? real.toLowerCase() : real
}

async function native(name, loaded) {
  if (name === 'relay-napi') {
    // The configuration is read by the native relay: a file that is not
    // there is its rejection, not a JavaScript one.
    const missing = path.join(process.cwd(), 'no-such-relay.toml')
    await assert.rejects(loaded.EmbeddedRelay.start(missing), (error) => error instanceof Error && error.message.length > 0)
  } else {
    assert.ok(Number.isInteger(loaded.EVENT_QUEUE_CAPACITY) && loaded.EVENT_QUEUE_CAPACITY > 0)
    const csr = loaded.createDeviceCsr('11111111-1111-4111-8111-111111111111')
    assert.strictEqual(typeof csr.privateKeyPem, 'string')
    assert.strictEqual(typeof csr.csrPem, 'string')
    // Failure output must not include the generated key or CSR.
    assert.ok(csr.privateKeyPem.includes('BEGIN PRIVATE KEY'), 'expected a PEM key')
    assert.ok(csr.csrPem.includes('BEGIN CERTIFICATE REQUEST'), 'expected a PEM CSR')
    checkGeneratedKey(csr.privateKeyPem)
    // Options that pass the JavaScript checks and are refused by the native
    // client: the profile is not a profile.
    const text = { profileToml: 'not = [a profile', certificatePem: 'x', privateKeyPem: 'x', serverCaPem: 'x' }
    assert.throws(() => loaded.startClient(text), (error) => error.code === 'INVALID_CONFIG' && /TOML/.test(error.message))
    // A client built without MASQUE fails during config validation. A
    // packaged client reaches the deliberately invalid PEM and stops there.
    for (const transport of ['masque', 'masque-h2', 'auto']) {
      const profileToml = `device_id = "fixture-one"
relay_url = "wss://relay.example.test/v1/tunnel/control"
client_cert = "client.pem"
private_key = "client-key.pem"
server_ca = "ca.pem"
[exports.echo]
type = "echo"
device_canary = "fixture-one"
[connection]
transport = "${transport}"
`
      assert.throws(
        () => loaded.startClient({ ...text, profileToml }),
        (error) => error.code === 'CREDENTIAL_ERROR',
      )
    }
  }
}

async function main() {
  const [version, ...names] = process.argv.slice(2)
  if (!version || names.length === 0 || names.some((name) => !Object.hasOwn(EXPORTS, name))) {
    process.stderr.write('usage: node napi-smoke.cjs <version> relay-napi|client-napi ...\n')
    process.exit(2)
  }
  const target = `${process.platform}-${process.arch}`
  for (const name of names) {
    const loaded = project(`@agentuplink/${name}`)
    assert.deepStrictEqual(Object.keys(loaded).sort(), EXPORTS[name])
    assert.strictEqual(loaded.version, version)

    // Node discovers named ESM exports statically. Compare them with the
    // actual CommonJS package installed for this platform and Node version.
    const entry = project.resolve(`@agentuplink/${name}`)
    const esm = await import(pathToFileURL(entry).href)
    for (const key of EXPORTS[name]) {
      assert.ok(Object.hasOwn(esm, key), `missing named ESM export ${key}`)
      assert.strictEqual(esm[key], loaded[key])
    }
    const directory = path.dirname(entry)
    assert.ok(fs.statSync(path.join(directory, 'index.d.ts')).isFile())
    assert.strictEqual(JSON.parse(fs.readFileSync(path.join(directory, 'package.json'), 'utf8')).version, version)
    // A published package has no library beside index.js: only prebuilds.
    assert.ok(!fs.existsSync(path.join(directory, `${name}.node`)), 'no library beside index.js')
    const library = path.join(directory, 'prebuilds', target, `${name}.node`)
    const mapped = process.report
      .getReport()
      .sharedObjects.filter((file) => path.basename(file).toLowerCase() === `${name}.node`)
      .map(canonical)
    assert.deepStrictEqual(mapped, [canonical(library)])

    await native(name, loaded)
    process.stdout.write(`napi smoke ok ${name} ${version} ${target} node ${process.version}\n`)
  }
}

main().catch((error) => {
  process.stderr.write(`${error.stack}\n`)
  process.exit(1)
})
