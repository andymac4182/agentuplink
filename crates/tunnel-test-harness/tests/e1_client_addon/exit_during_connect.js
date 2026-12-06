'use strict'
// `process.exit()` while the client is in a connect attempt ends the
// process promptly (review round 2, item 10): nothing native -- a blocked
// name lookup, a socket in its TCP or TLS handshake, the runtime's threads
// -- holds the exit.  Each case runs in a child process with a bounded
// time; the three targets are a listener that accepts and never answers
// (the TLS handshake hangs), an address that answers nothing (TEST-NET-1:
// the TCP connect hangs) and a name that does not resolve.

const { spawn } = require('node:child_process')
const path = require('node:path')
const { assert, run } = require('./scenario')

const BOUND_MS = 5000

const exitTime = (target) =>
  new Promise((resolve, reject) => {
    const started = Date.now()
    const child = spawn(process.execPath, [path.join(__dirname, 'exit_during_connect_child.js')], {
      env: { ...process.env, DIAL: target },
      stdio: ['ignore', 'pipe', 'inherit'],
    })
    let out = ''
    child.stdout.on('data', (chunk) => (out += chunk))
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      reject(new Error(`${target || 'the silent listener'}: still running ${BOUND_MS} ms after process.exit(); output: ${out}`))
    }, BOUND_MS + 2000)
    child.on('exit', (code, signal) => {
      clearTimeout(timer)
      const exiting = /exiting at (\d+)/.exec(out)
      resolve({ target, code, signal, out, total: Date.now() - started, afterExit: exiting ? Date.now() - Number(exiting[1]) : null })
    })
  })

run(async () => {
  for (const target of ['', '192.0.2.1:9', 'no-such-host.invalid:443']) {
    const result = await exitTime(target)
    console.log(JSON.stringify(result))
    assert.strictEqual(result.signal, null, JSON.stringify(result))
    assert.strictEqual(result.code, 0, JSON.stringify(result))
    assert.ok(result.afterExit !== null, 'the child reached process.exit()')
    assert.ok(result.afterExit < BOUND_MS, `exited ${result.afterExit} ms after process.exit()`)
  }
})
