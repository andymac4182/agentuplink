'use strict'
// Options are validated before anything native runs (review round 2, item
// 8): a wrong type, a missing field, an out-of-range value or a key the
// package does not know is a `ClientError` with code `INVALID_CONFIG` whose
// message names the key -- and never quotes the value of a credential.

const { assert, options, run } = require('./scenario')
const { startClient } = require('@agentuplink/client-napi')

run(async () => {
  const refused = (label, given, callback = () => {}) => {
    let thrown = null
    try {
      const client = startClient(given, callback)
      client.abort()
    } catch (error) {
      thrown = error
    }
    assert.ok(thrown, `${label}: accepted`)
    assert.ok(thrown instanceof Error, `${label}: not an Error`)
    assert.strictEqual(thrown.code, 'INVALID_CONFIG', `${label}: ${thrown.code}: ${thrown.message}`)
    return thrown.message
  }
  const without = (key) => {
    const given = options()
    delete given[key]
    return given
  }
  const SECRET = 'SECRET-CANARY-0123456789'

  for (const key of ['profileToml', 'certificatePem', 'privateKeyPem', 'serverCaPem']) {
    assert.ok(refused(`${key} missing`, without(key)).includes(key))
    assert.ok(refused(`${key} undefined`, options({ [key]: undefined })).includes(key))
    assert.ok(refused(`${key} null`, options({ [key]: null })).includes(key))
    assert.ok(refused(`${key} empty`, options({ [key]: '' })).includes(key))
    for (const wrong of [7, true, {}, [SECRET], Buffer.from(SECRET), Symbol('x'), () => SECRET]) {
      const message = refused(`${key} ${typeof wrong}`, options({ [key]: wrong }))
      assert.ok(message.includes(key), message)
      assert.ok(!message.includes(SECRET), `the value is not quoted: ${message}`)
    }
  }
  // A string that is not a credential reaches the native check, which
  // answers with its own code and never quotes it either.
  for (const wrong of ['yes', 1, 0, null, {}]) {
    assert.ok(refused(`reconnect ${JSON.stringify(wrong)}`, options({ reconnect: wrong })).includes('reconnect'))
  }
  // A typo is refused, not ignored; the key is named, its value is not.
  for (const typo of ['reconect', 'Reconnect', 'profile_toml', 'privateKey', '__proto__x']) {
    const message = refused(`unknown ${typo}`, options({ [typo]: SECRET }))
    assert.ok(message.includes(typo), message)
    assert.ok(!message.includes(SECRET), message)
  }
  for (const [label, given] of [
    ['no options', undefined],
    ['null', null],
    ['a string', 'profile.toml'],
    ['an array', [options()]],
    ['a function', () => options()],
  ]) {
    assert.ok(refused(label, given).includes('options'))
  }
  // The callback is optional, and otherwise a function.
  for (const wrong of ['log', 7, {}, null]) {
    assert.ok(refused(`onEvent ${JSON.stringify(wrong)}`, options(), wrong).includes('onEvent'))
  }
  // An oversized option is refused by size, before it is copied anywhere.
  assert.ok(refused('huge profile', options({ profileToml: 'x'.repeat(1024 * 1024 + 1) })).includes('profileToml'))

  // What is valid still starts: every documented spelling of `reconnect`,
  // with and without a callback, and an object with inherited keys.
  for (const given of [options(), options({ reconnect: true }), options({ reconnect: false }), options({ reconnect: undefined })]) {
    const client = startClient(given)
    await client.abort()
  }
  const inherited = Object.assign(Object.create({ reconect: true }), options())
  await startClient(inherited, () => {}).abort()
})
