'use strict'

const assert = require('node:assert/strict')
const { generateKeyPairSync } = require('node:crypto')
const { test } = require('node:test')
const { checkGeneratedKey } = require('./napi-test-support/check-generated-key.cjs')

function pem(type, options) {
  const { privateKey } = generateKeyPairSync(type, options)
  return privateKey.export({ format: 'pem', type: 'pkcs8' })
}

test('the smoke verifier signs and verifies with ML-DSA-65', () => {
  checkGeneratedKey(pem('ml-dsa-65'), process.execPath)
})

test('the smoke verifier rejects other keys and malformed input without echoing it', () => {
  for (const key of [pem('ec', { namedCurve: 'prime256v1' }), pem('ml-dsa-44'), 'malformed input']) {
    assert.throws(() => checkGeneratedKey(key, process.execPath), {
      message: 'ML-DSA-65 key check failed. Use Node 24.6+ for NAPI_SMOKE_KEY_CHECK_NODE.',
    })
  }
})

test('an unavailable verifier cannot silently skip the check', () => {
  assert.throws(() => checkGeneratedKey('unread input', 'napi-missing-verifier'), /key check failed/)
})
