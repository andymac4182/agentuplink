'use strict';

const assert = require('node:assert/strict');
const {once} = require('node:events');
const net = require('node:net');
const path = require('node:path');
const readline = require('node:readline');
const {spawn} = require('node:child_process');
const test = require('node:test');

const SCRIPT = path.join(__dirname, 'http-load-origin.cjs');

async function freePort() {
  const server = net.createServer();
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  const port = typeof address === 'object' && address !== null ? address.port : null;
  await new Promise(resolve => server.close(resolve));
  assert.ok(port);
  return port;
}

function start(port) {
  const child = spawn(process.execPath, [SCRIPT, String(port), 'a', '0', '4', '0'], {
    cwd: path.join(__dirname, '..'),
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  child.stdout.setEncoding('utf8');
  child.stderr.resume();
  const lines = readline.createInterface({input: child.stdout})[Symbol.asyncIterator]();
  return {child, lines};
}

async function close(child) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  child.kill();
  await once(child, 'close');
}

test('snapshot and finish are exact bounded receipt commands', async () => {
  const {child, lines} = start(await freePort());
  try {
    assert.deepEqual(await lines.next(), {value: 'ready', done: false});
    child.stdin.write('snapshot\n');
    assert.deepEqual(JSON.parse((await lines.next()).value),
      {invalid: 0, aborted: 0, rejected: 0, phases: {}});
    child.stdin.end('finish\n');
    assert.deepEqual(JSON.parse((await lines.next()).value),
      {invalid: 0, aborted: 0, rejected: 0, phases: {}});
    assert.equal((await once(child, 'close'))[0], 0);
  } finally {
    await close(child);
  }
});

test('an invalid receipt command closes the origin instead of leaving it listening', async () => {
  const {child, lines} = start(await freePort());
  try {
    assert.deepEqual(await lines.next(), {value: 'ready', done: false});
    const closed = once(child, 'close');
    child.stdin.end('unexpected\n');
    assert.equal((await closed)[0], 2);
  } finally {
    await close(child);
  }
});
