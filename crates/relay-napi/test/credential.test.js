'use strict'

const assert = require('node:assert/strict')
const { randomUUID } = require('node:crypto')
const { test } = require('node:test')
const { EmbeddedRelay } = require('./support/addon').load()

// The real certificate, owner and atomic catalog transition are exercised
// against Redis in the installed-package gate. These check the JS boundary.
function input() {
  return {
    tenantId: randomUUID(), ownerUserId: randomUUID(), deviceId: randomUUID(),
    previousCredentialId: randomUUID(), credentialId: randomUUID(), certificatePem: 'synthetic public certificate',
    overlapUntil: new Date(Date.now() + 60000).toISOString(),
  }
}

test('the trusted writer supplies a public identifier and copies only public inputs', async () => {
  const update = input()
  const relay = new EmbeddedRelay({
    addDeviceCredential(value) {
      assert.deepEqual(value, update)
      return { credentialId: value.credentialId }
    },
  })
  const first = await relay.addDeviceCredential({ ...update, privateKeyPem: 'ignored', configPath: 'ignored' })
  assert.match(first.credentialId, /^[0-9a-f-]{36}$/)
  const second = await relay.addDeviceCredential({ ...update, credentialId: first.credentialId })
  assert.deepEqual(second, first)
})

test('invalid inputs are refused without dispatch or disclosure', async () => {
  let calls = 0
  const relay = new EmbeddedRelay({ addDeviceCredential() { ++calls } })
  for (const change of [{ deviceId: 'canary' }, { certificatePem: 'canary PRIVATE KEY' },
    { credentialId: undefined }, { certificatePem: 'a'.repeat(256 * 1024 + 1) }, { credentialId: null }, { overlapUntil: 123 }]) {
    await assert.rejects(relay.addDeviceCredential({ ...input(), ...change }), error => {
      assert.equal(error.code, 'INVALID_CREDENTIAL')
      assert.doesNotMatch(error.message, /canary/)
      return true
    })
  }
  assert.equal(calls, 0)
})

test('typed refusals and unknown write outcomes preserve the ID without replay', async () => {
  for (const message of ['RELAY_STOPPED', 'CREDENTIAL_BUSY', 'CREDENTIAL_CONFLICT',
    'CREDENTIAL_UNAVAILABLE', 'INVALID_CREDENTIAL', 'CREDENTIAL_OUTCOME_UNKNOWN', 'private canary']) {
    let calls = 0
    const relay = new EmbeddedRelay({ async addDeviceCredential() { ++calls; throw new Error(message) } })
    const credentialId = randomUUID()
    await assert.rejects(relay.addDeviceCredential({ ...input(), credentialId }), error => {
      assert.equal(error.code, message === 'private canary' ? 'CREDENTIAL_OUTCOME_UNKNOWN' : message)
      assert.equal(error.credentialId, credentialId)
      assert.doesNotMatch(error.message, /canary/)
      return true
    })
    assert.equal(calls, 1)
  }
})

test('reconciliation uses the recorded identity and never treats a failed read as a refusal', async () => {
  const update = { ...input(), credentialId: randomUUID() }
  const { previousCredentialId, overlapUntil, ...lookup } = update
  let reads = 0
  const relay = new EmbeddedRelay({
    isDeviceCredentialActive(value) {
      assert.deepEqual(value, lookup)
      if (++reads === 1) return true
      if (reads === 2) return false
      throw new Error('private canary')
    },
  })
  await assert.rejects(relay.isDeviceCredentialActive({ ...input(), credentialId: undefined }), { code: 'INVALID_CREDENTIAL' })
  assert.equal(await relay.isDeviceCredentialActive(update), true)
  assert.equal(await relay.isDeviceCredentialActive(lookup), false)
  await assert.rejects(relay.isDeviceCredentialActive(lookup), error => {
    assert.equal(error.code, 'CREDENTIAL_UNAVAILABLE')
    assert.doesNotMatch(error.message, /canary/)
    return true
  })
  assert.equal(reads, 3)
})
