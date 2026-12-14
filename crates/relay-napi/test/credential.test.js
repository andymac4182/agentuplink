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
      assert.equal(EmbeddedRelay.isDeviceCredentialError(error), true)
      assert.equal(error.code, 'INVALID_CREDENTIAL')
      assert.equal('credentialId' in error, false)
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
      assert.equal(EmbeddedRelay.isDeviceCredentialError(error), true)
      assert.equal(error.code, message === 'private canary' ? 'CREDENTIAL_OUTCOME_UNKNOWN' : message)
      assert.equal(error.credentialId, credentialId)
      assert.doesNotMatch(error.message, /canary/)
      return true
    })
    assert.equal(calls, 1)
  }
})

test('lookup keeps the saved ID only after dispatch and never leaks a backend error', async () => {
  const update = input()
  let calls = 0
  const relay = new EmbeddedRelay({
    isDeviceCredentialActive(value) {
      ++calls
      assert.equal(value.credentialId, update.credentialId)
      throw new Error('private canary')
    },
  })

  await assert.rejects(relay.isDeviceCredentialActive(update), error => {
    assert.equal(error.code, 'CREDENTIAL_UNAVAILABLE')
    assert.equal(error.credentialId, update.credentialId)
    assert.doesNotMatch(error.message, /canary/)
    return true
  })
  assert.equal(calls, 1)

  await assert.rejects(relay.isDeviceCredentialActive({ ...update, credentialId: undefined }), error => {
    assert.equal(error.code, 'INVALID_CREDENTIAL')
    assert.equal('credentialId' in error, false)
    assert.doesNotMatch(error.message, /canary/)
    return true
  })
  assert.equal(calls, 1)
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

test('narrowing a credential failure requires a known code and an ID for uncertain writes', () => {
  const uncertain = Object.assign(new Error(), { code: 'CREDENTIAL_OUTCOME_UNKNOWN' })
  assert.equal(EmbeddedRelay.isDeviceCredentialError(null), false)
  assert.equal(EmbeddedRelay.isDeviceCredentialError(new Error()), false)
  assert.equal(EmbeddedRelay.isDeviceCredentialError(uncertain), false)
  uncertain.credentialId = randomUUID()
  assert.equal(EmbeddedRelay.isDeviceCredentialError(uncertain), true)
})

test('shutdown closes admission synchronously and joins uncertain writes', async () => {
  const update = input()
  let fail
  let calls = 0
  const relay = new EmbeddedRelay({
    shutdown() {},
    addDeviceCredential() {
      ++calls
      return new Promise((resolve, reject) => { fail = reject })
    },
    isDeviceCredentialActive() { ++calls },
  })
  const write = assert.rejects(relay.addDeviceCredential(update), {
    code: 'CREDENTIAL_OUTCOME_UNKNOWN', credentialId: update.credentialId,
  })
  let stopped = false
  const stop = relay.shutdown().then(() => { stopped = true })
  const refusal = { code: 'RELAY_STOPPED', credentialId: update.credentialId }
  await assert.rejects(relay.addDeviceCredential(update), refusal)
  await assert.rejects(relay.isDeviceCredentialActive(update), refusal)
  assert.equal(stopped, false)
  fail(new Error('CREDENTIAL_OUTCOME_UNKNOWN'))
  await Promise.all([write, stop])
  await relay.shutdown()
  assert.equal(calls, 1)
})

test('credential reads and writes share a bounded admission limit and recover capacity', async () => {
  const pending = []
  const relay = new EmbeddedRelay({
    isDeviceCredentialActive() { return new Promise(resolve => pending.push(resolve)) },
    addDeviceCredential(value) { return { credentialId: value.credentialId } },
  })
  const reads = Array.from({ length: 4 }, () => relay.isDeviceCredentialActive(input()))
  const update = input()
  await assert.rejects(relay.addDeviceCredential(update), {
    code: 'CREDENTIAL_BUSY', credentialId: update.credentialId,
  })
  assert.equal(pending.length, 4)
  for (const resolve of pending) resolve(true)
  assert.deepEqual(await Promise.all(reads), [true, true, true, true])
  assert.deepEqual(await relay.addDeviceCredential(update), { credentialId: update.credentialId })
})
