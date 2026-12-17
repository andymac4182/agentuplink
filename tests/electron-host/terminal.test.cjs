'use strict'

// Hold the receipt back deterministically. A fast local IPC channel can hide
// the loss of a final message when process.exit follows postMessage.
const assert = require('node:assert/strict')
const { EventEmitter } = require('node:events')
const fs = require('node:fs')
const { createRequire } = require('node:module')
const path = require('node:path')
const test = require('node:test')
const vm = require('node:vm')

function runWorker(script, startClient) {
  const filename = path.resolve(__dirname, script)
  const localRequire = createRequire(filename)
  const port = new EventEmitter()
  const messages = []
  const exits = []
  const timers = new Set()
  port.postMessage = (message) => messages.push(structuredClone(message))
  vm.runInNewContext(fs.readFileSync(filename, 'utf8'), {
    __filename: filename,
    process: Object.assign(new EventEmitter(), {
      parentPort: port, versions: {}, exit: (code) => exits.push(code),
    }),
    require: (name) => name === '@agentuplink/client-napi' ? { startClient } : localRequire(name),
    setTimeout(callback, ms) {
      const timer = { callback, ms }
      timers.add(timer)
      return timer
    },
    clearTimeout: (timer) => timers.delete(timer),
  }, { filename })
  return {
    send: (type) => port.emit('message', { data: { type } }),
    messages, exits, timers,
  }
}

for (const [script, startError, waitError] of [
  ['utility.js', 2, 3],
  ['../../examples/electron-app/tunnel-worker.js', 1, 1],
]) {
  test(`${script} reports a stop before start exactly once and waits for receipt`, () => {
    const { send, messages, exits, timers } = runWorker(script, assert.fail)
    send('terminal-received') // An early receipt cannot authorize a later exit.
    send('status')
    assert.deepEqual(messages.at(-1), { type: 'status', status: null })
    send('stop')
    send('stop')
    send('start')
    assert.deepEqual(messages.slice(-2), [{ type: 'status', status: null }, { type: 'ended', ok: true }])
    assert.deepEqual(exits, [])
    send('terminal-received')
    assert.deepEqual(exits, [0])
    assert.equal(timers.size, 0)
  })

  test(`${script} missing receipt has a bounded, unsuccessful exit`, () => {
    const { send, exits, timers } = runWorker(script, assert.fail)
    send('stop')
    assert.deepEqual(exits, [])
    assert.equal(timers.size, 1)
    const [deadline] = timers
    assert.ok(deadline.ms > 0 && deadline.ms < 2000)
    deadline.callback()
    assert.equal(exits.length, 1)
    assert.notEqual(exits[0], 0)
  })

  for (const [outcome, expected] of [['success', 0], ['start failure', startError], ['wait failure', waitError]]) {
    test(`${script} preserves the exit code after ${outcome}`, async () => {
      const error = Object.assign(new Error('synthetic failure'), { code: 'INVALID_CONFIG' })
      const { send, messages, exits, timers } = runWorker(script, () => {
        if (outcome === 'start failure') throw error
        return { wait: async () => { if (outcome === 'wait failure') throw error } }
      })
      send('start')
      await new Promise(setImmediate)
      const message = messages.at(-1)
      if (outcome === 'start failure') {
        assert.equal(message.type, 'failed')
      } else {
        assert.equal(message.type, 'ended')
        assert.equal(message.ok, expected === 0)
      }
      assert.deepEqual(exits, [])
      send('terminal-received')
      assert.deepEqual(exits, [expected])
      assert.equal(timers.size, 0)
    })
  }
}
