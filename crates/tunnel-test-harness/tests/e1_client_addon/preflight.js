'use strict'

const fs = require('node:fs')
const { assert, options, run } = require('./scenario')
const { createDeviceCsr, startClient } = require('@agentuplink/client-napi')

function candidate(name) {
  return options({
    certificatePem: fs.readFileSync(`${name}-cert.pem`, 'utf8'),
    privateKeyPem: fs.readFileSync(`${name}-key.pem`, 'utf8'),
  })
}

run(async () => {
  // Use the real addon and generated ML-DSA credentials. The profile's
  // credential paths do not exist. A failed check leaves this client usable.
  const marker = 'synthetic-invalid-credential'
  const current = options()
  const client = startClient(current)
  try {
    const other = '11111111-1111-4111-8111-111111111111'
    const wrongKey = createDeviceCsr(other).privateKeyPem
    const differentProfile = current.profileToml.replace(/^device_id = ".*"$/m, `device_id = "${other}"`)
    assert.notEqual(differentProfile, current.profileToml)
    // The device's in-memory PEM is valid. Neither entry point may let
    // profile text opt the Node host into loading a second file identity.
    for (const profileToml of [
      `gateway_credential_file = "/unused/${marker}"\n${current.profileToml}`,
      `${current.profileToml}\n[viewer_mtls]\nclient_certificate = "viewer.pem"\nclient_key = "${marker}"\n`,
    ]) {
      const replacement = { ...current, profileToml }
      assert.throws(() => startClient(replacement), (error) =>
        error.code === 'INVALID_CONFIG' && /in-memory Node client/.test(error.message) && !error.message.includes(marker))
      assert.throws(() => client.preflightCredentials(replacement), { code: 'INVALID_CONFIG' })
    }
    for (const [patch, expected] of [
      [{ reconnect: 'no' }, 'INVALID_CONFIG'],
      [{ privateKeyPem: wrongKey }, 'CERTIFICATE_KEY_MISMATCH'],
      [{ profileToml: differentProfile }, 'CERTIFICATE_INVALID'],
      [{ certificatePem: marker }, 'CERTIFICATE_INVALID'],
      [{ serverCaPem: marker }, 'SERVER_CA_INVALID'],
    ]) {
      assert.throws(() => client.preflightCredentials({ ...current, ...patch }), (error) =>
        error.code === expected && !error.message.includes(marker) && !error.message.includes('PRIVATE KEY'))
    }
    for (const [name, code] of [
      ['expired', 'CERTIFICATE_EXPIRED'],
      ['future', 'CERTIFICATE_NOT_YET_VALID'],
      ['wrong-role', 'CERTIFICATE_INVALID'],
    ]) {
      const replacement = candidate(name)
      assert.throws(() => client.preflightCredentials(replacement), { code })
    }
    // The only profile permitting this classical exit node is CloudFront.
    // These profiles are checked locally and never connected.
    const direct = current.profileToml.replace('device_auth = "key-proof"', 'device_auth = "mtls"')
    const viewer = direct.replace(/^relay_url = ".*"$/m, 'relay_url = "wss://fixture.cloudfront.net/v1/tunnel/control"')
    const edge = candidate('edge')
    const publicCa = fs.readFileSync('edge-ca.pem', 'utf8')
    assert.strictEqual(client.preflightCredentials({ ...current, profileToml: direct }), undefined)
    assert.strictEqual(client.preflightCredentials({ ...current, serverCaPem: publicCa }), undefined)
    assert.strictEqual(client.preflightCredentials({ ...edge, profileToml: viewer, serverCaPem: publicCa }), undefined)
    for (const profileToml of [current.profileToml, direct, viewer.replace('cloudfront.net', 'example.test')]) {
      assert.throws(() => client.preflightCredentials({ ...edge, profileToml }), { code: 'CERTIFICATE_INVALID' })
    }
    assert.throws(() => client.preflightCredentials({ ...current, profileToml: direct, serverCaPem: publicCa }),
      { code: 'SERVER_CA_INVALID' })
    // The effective validity interval includes the rest of the supplied chain.
    const withExpiredChain = current.certificatePem + '\n' + candidate('expired').certificatePem
    assert.throws(() => client.preflightCredentials({ ...current, certificatePem: withExpiredChain }),
      { code: 'CERTIFICATE_EXPIRED' })
    assert.strictEqual(client.preflightCredentials(candidate('next')), undefined)
    assert.strictEqual(client.preflightCredentials(current), undefined)
  } finally {
    await client.stop()
  }
})
