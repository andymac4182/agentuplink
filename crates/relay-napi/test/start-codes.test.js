'use strict'
// `EmbeddedRelay.start` rejects with a stable `code`, so a host decides
// whether to retry without reading the message.  Two rejections are made by
// the real start (a file that cannot be read, a document that is refused).
// The others need a cluster to produce, so for those the native start is
// replaced by the stand-in's, which rejects as the start does: with the
// relay library's own typed error values, coded by the function `startRelay`
// uses (`StartCode::of`).  `EmbeddedRelay.start` itself is what is called.

const assert = require('node:assert')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { test } = require('node:test')
const { addon } = require('./support/host')

const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-napi-start-'))
process.once('exit', () => fs.rmSync(scratch, { recursive: true, force: true }))

/**
 * The rejection of `EmbeddedRelay.start` when the native start fails as
 * `kind` (the test library loaded by the wrapper is this same object).
 */
async function rejectionOf(kind) {
  const real = addon.native.startRelay
  addon.native.startRelay = () => addon.native.benchStartFailure(kind)
  try {
    return await rejection('unused.toml')
  } finally {
    addon.native.startRelay = real
  }
}

/** The rejection of `start` on `configPath`. */
async function rejection(configPath) {
  try {
    await addon.EmbeddedRelay.start(configPath)
  } catch (error) {
    return error
  }
  throw new Error('start resolved')
}

test('a configuration file that cannot be read is CONFIG_ERROR', async () => {
  const error = await rejection(path.join(scratch, 'absent.toml'))
  assert.ok(error instanceof Error)
  assert.strictEqual(error.code, 'CONFIG_ERROR')
  assert.match(error.message, /^CONFIG_ERROR: relay configuration .*absent\.toml: /)
})

test('a document the relay refuses is CONFIG_ERROR', async () => {
  const file = path.join(scratch, 'refused.toml')
  fs.writeFileSync(file, 'not_a_relay_key = 1\n')
  const error = await rejection(file)
  assert.strictEqual(error.code, 'CONFIG_ERROR')
  assert.match(error.message, /^CONFIG_ERROR: /)
})

test('the relay\'s membership-bootstrap refusal is MEMBERSHIP_NOT_READY', async () => {
  const error = await rejectionOf('membership')
  assert.ok(error instanceof Error)
  assert.strictEqual(error.code, 'MEMBERSHIP_NOT_READY')
  // The reason is the relay's diagnostic, unchanged, after the code.
  assert.match(error.message, /^MEMBERSHIP_NOT_READY: cluster membership bootstrap did not reach ready: readiness=starting /)
})

test('a Redis catalog connection failure is CATALOG_UNAVAILABLE', async () => {
  assert.strictEqual((await rejectionOf('catalog')).code, 'CATALOG_UNAVAILABLE')
})

test('any other startup failure is START_FAILED', async () => {
  const error = await rejectionOf('other')
  assert.strictEqual(error.code, 'START_FAILED')
  assert.match(error.message, /^START_FAILED: /)
})

test('a rejection that carries no code of the start\'s is START_FAILED, whatever its text', async () => {
  const real = addon.native.startRelay
  try {
    for (const message of ['NOT_A_CODE: something', 'no separator']) {
      addon.native.startRelay = () => Promise.reject(new Error(message))
      assert.strictEqual((await rejection('unused.toml')).code, 'START_FAILED')
    }
  } finally {
    addon.native.startRelay = real
  }
})
