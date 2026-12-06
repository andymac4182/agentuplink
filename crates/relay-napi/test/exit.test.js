'use strict'
// After shutdown() has resolved and the server is closed, nothing of the
// addon keeps the Node event loop alive: the process exits by itself.  The
// fixture never calls process.exit().

const assert = require('node:assert')
const { spawn } = require('node:child_process')
const path = require('node:path')
const { test } = require('node:test')

function run(mode, limit = 10000) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [path.join(__dirname, 'fixtures', 'exits.js'), mode], { stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (chunk) => (stdout += chunk))
    child.stderr.on('data', (chunk) => (stderr += chunk))
    const timer = setTimeout(() => child.kill('SIGKILL'), limit)
    child.on('exit', (code, signal) => {
      clearTimeout(timer)
      resolve({ code, signal, stdout, stderr })
    })
  })
}

for (const mode of ['shutdown', 'stopped', 'used']) {
  test(`a host that shut its relay down exits by itself (${mode})`, async () => {
    const result = await run(mode)
    assert.match(result.stdout, /"event":"idle"/, `the host reached idle: ${result.stderr}`)
    if (mode !== 'shutdown') assert.match(result.stdout, /"stopped":"shutdown"/)
    assert.strictEqual(result.signal, null, 'the process had to be killed: something kept the event loop alive')
    assert.strictEqual(result.code, 0)
  })
}

// The documented other side: a relay that was never shut down, with
// somebody waiting on `relay.stopped`, is still running and is waited for.
test('a relay never shut down keeps a host that waits on relay.stopped alive', async () => {
  const result = await run('never', 2500)
  assert.strictEqual(result.signal, 'SIGKILL', `the host exited by itself: ${result.stdout}${result.stderr}`)
})
