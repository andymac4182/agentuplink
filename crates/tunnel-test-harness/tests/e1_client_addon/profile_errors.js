'use strict'
// A rejected profile is host-controlled input and can contain private paths
// or secrets.  The native parser must publish only its stable INVALID_CONFIG
// code, a safe TOML category/location, and no source value or key.

const { assert, options, run } = require('./scenario')
const { startClient } = require('@agentuplink/client-napi')

run(async () => {
  const marker = 'PROFILE_SECRET_CANARY_84'
  const base = options().profileToml
  const deviceLine = base.split('\n').find((line) => line.startsWith('device_id = '))
  assert.ok(deviceLine, 'fixture profile has a device_id line')

  const refused = (label, profile) => {
    let error = null
    try {
      startClient(options({ profileToml: profile }))
    } catch (thrown) {
      error = thrown
    }
    assert.ok(error, `${label}: accepted`)
    assert.ok(error instanceof Error, `${label}: not an Error`)
    assert.strictEqual(error.code, 'INVALID_CONFIG', `${label}: ${error.code}: ${error.message}`)
    assert.ok(error.message.startsWith('invalid TOML configuration:'), `${label}: ${error.message}`)
    assert.ok(error.message.includes('line ') && error.message.includes('column '), `${label}: ${error.message}`)
    assert.ok(!error.message.includes(marker), `${label}: source input leaked: ${error.message}`)
    assert.ok(!error.message.includes('|'), `${label}: source-line rendering leaked: ${error.message}`)
    assert.ok(!error.message.includes('\n'), `${label}: multiline diagnostic: ${error.message}`)
  }

  // The parser would otherwise quote the marker from this unterminated value.
  refused(
    'unterminated value',
    base.replace(deviceLine, `device_id = "${marker}`),
  )
  // Unknown-field diagnostics quote their offending key; keys are untrusted too.
  refused('unknown key', `${base}\n${marker} = "synthetic"`)
  // Invalid-type diagnostics may quote the invalid string value.
  refused('invalid type', `limits = "${marker}"\n${base}`)

  // A syntactically valid but semantically invalid profile has no source
  // location, but still carries the same stable code and no profile value.
  let semantic = null
  try {
    startClient(
      options({
        profileToml: base.replace(
          deviceLine,
          `device_id = "${marker}/invalid"`,
        ),
      }),
    )
  } catch (thrown) {
    semantic = thrown
  }
  assert.ok(semantic, 'semantic invalid profile: accepted')
  assert.strictEqual(semantic.code, 'INVALID_CONFIG')
  assert.ok(!semantic.message.includes(marker), `semantic source input leaked: ${semantic.message}`)
  assert.ok(!semantic.message.includes('\n'), `semantic diagnostic is multiline: ${semantic.message}`)
})
