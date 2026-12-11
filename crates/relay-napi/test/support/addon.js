'use strict'
// Test-only: assembles the package the way an installation has it and loads
// that.  It is not listed in package.json `files`, so it does not ship.
//
// The shipped `index.js` loads only a library inside its own package, first
// `relay-napi.node` beside itself.  A test has a `cargo build` output
// somewhere else, so this copies `index.js` and `package.json` into a
// temporary `node_modules/@agentuplink/relay-napi` and puts the library
// named by RELAY_NAPI_TEST_BINARY beside them.  Only this file reads that
// variable.

const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')

const PACKAGE = path.join(__dirname, '..', '..')

/** Assemble the package around `binary` in a new temporary directory. */
function install(binary) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-napi-test-'))
  const directory = path.join(root, 'node_modules', '@agentuplink', 'relay-napi')
  fs.mkdirSync(directory, { recursive: true })
  for (const file of ['index.js', 'package.json']) fs.copyFileSync(path.join(PACKAGE, file), path.join(directory, file))
  fs.copyFileSync(path.resolve(binary), path.join(directory, 'relay-napi.node'))
  process.once('exit', () => fs.rmSync(root, { recursive: true, force: true }))
  return directory
}

/**
 * The assembled package and its native module.  `native.startBenchRelay`
 * exists only in a library built with `--features bench`.
 */
function load() {
  const binary = process.env.RELAY_NAPI_TEST_BINARY
  if (!binary) throw new Error('set RELAY_NAPI_TEST_BINARY to a relay-napi library built with --features bench')
  const directory = install(binary)
  const native = require(path.join(directory, 'relay-napi.node'))
  if (!native.startBenchRelay) throw new Error(`${binary} was built without --features bench`)
  return { directory, native, ...require(directory) }
}

module.exports = { install, load }
