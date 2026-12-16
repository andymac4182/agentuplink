'use strict'

// Only this independent check runs in a second process. Node 20's OpenSSL
// cannot decode ML-DSA keys, even when the native addon can generate them.
// Pass the disposable smoke-test key over a pipe, never in argv or a file.
const { spawnSync } = require('node:child_process')
const crypto = require('node:crypto')
const fs = require('node:fs')

function checkGeneratedKey(pem, node = process.env.NAPI_SMOKE_KEY_CHECK_NODE || process.execPath) {
  const result = spawnSync(node, [__filename], {
    input: pem,
    encoding: 'utf8',
    stdio: ['pipe', 'pipe', 'ignore'],
    timeout: 10000,
  })
  if (result.status !== 0 || result.stdout !== 'ml-dsa-65') {
    throw new Error('ML-DSA-65 key check failed. Use Node 24.6+ for NAPI_SMOKE_KEY_CHECK_NODE.')
  }
}

if (require.main === module) {
  try {
    const key = crypto.createPrivateKey(fs.readFileSync(0))
    if (key.asymmetricKeyType !== 'ml-dsa-65') throw new Error()
    const message = crypto.randomBytes(32)
    const signature = crypto.sign(null, message, key)
    if (!crypto.verify(null, message, crypto.createPublicKey(key), signature)) throw new Error()
    process.stdout.write(key.asymmetricKeyType)
  } catch {
    process.exitCode = 1
  }
}

module.exports = { checkGeneratedKey }
