'use strict'

// Installed sample, with synthetic application login and an operator control
// channel available only to this test process. No HTTP enrollment route.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const { randomUUID } = require('node:crypto')
const { main } = require(process.argv[2])
const users = JSON.parse(process.env.DEMO_USERS)
delete process.env.DEMO_USERS

const shortLived = principal => ({
  ...principal,
  // The short-lived synthetic path exercises relay enforcement while keeping
  // the ordinary sample login and its 60-second token untouched.
  hostExpiresAt: Date.now() / 1_000 + 3,
})

async function login(request) {
  const id = request.headers['x-demo-user']
  if (id && Object.hasOwn(users, id)) return users[id]
  // The SDK requests a fresh login independently for GET and upgrade.
  if (/^Bearer sample-short-login-[12]$/.test(request.headers.authorization)) return shortLived(users.alice)
  if (/^Bearer sample-login-[12]$/.test(request.headers.authorization)) return users.alice
  return null
}

async function rotate(relay, trigger) {
  const { update, spki, untrusted } = JSON.parse(fs.readFileSync(trigger, 'utf8'))
  await assert.rejects(relay.addDeviceCredential({ ...update, certificatePem: untrusted }),
    { code: 'INVALID_CREDENTIAL' })
  await assert.rejects(relay.addDeviceCredential({ ...update, ownerUserId: randomUUID() }),
    { code: 'CREDENTIAL_CONFLICT' })
  assert.equal(await relay.isDeviceCredentialActive(update), false)
  const receipt = await relay.addDeviceCredential(update)
  assert.equal(await relay.isDeviceCredentialActive(update), true)
  assert.equal(await relay.isDeviceCredentialActive({ ...update, tenantId: randomUUID() }), false)
  assert.equal(receipt.credentialId, update.credentialId)
  assert.equal(receipt.spkiSha256, spki)
  assert.equal(Date.parse(receipt.overlapUntil), Date.parse(update.overlapUntil))
  assert.ok(Date.parse(receipt.expiresAt) > Date.parse(receipt.overlapUntil))
  await assert.rejects(relay.addDeviceCredential(update), { code: 'CREDENTIAL_CONFLICT' })
  console.log('e1-credential-accepted')
}

function onReady(relay) {
  const trigger = process.argv[3]
  if (!trigger) return
  const poll = setInterval(() => {
    if (!fs.existsSync(trigger)) return
    clearInterval(poll)
    rotate(relay, trigger).catch(error => {
      console.log('e1-credential-refused', error.code)
    })
  }, 50)
  poll.unref()
}

main({ login, onReady }).catch(error => {
  console.error('sample host startup failed', error.code)
  process.exit(1)
})
