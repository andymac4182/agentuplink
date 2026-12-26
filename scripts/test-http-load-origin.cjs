'use strict';

const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const {once} = require('node:events');
const path = require('node:path');
const { spawn } = require('node:child_process');
const test = require('node:test');

const SCRIPT = path.join(__dirname, 'http-load-origin.cjs');
const {localPayload} = require('./http-load-origin.cjs');

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      const port = typeof address === 'object' && address !== null ? address.port : null;
      server.close((error) => {
        if (error) {
          reject(error);
        } else if (port === null) {
          reject(new Error('no loopback port'));
        } else {
          resolve(port);
        }
      });
    });
  });
}

function request(port, options, body) {
  return new Promise((resolve, reject) => {
    const headers = { connection: 'close', ...(options.headers || {}) };
    const requestOptions = {
      host: '127.0.0.1',
      port,
      method: options.method || 'GET',
      path: options.path,
      headers,
      agent: false,
    };
    const client = http.request(requestOptions, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.once('end', () => resolve({
        statusCode: response.statusCode,
        headers: response.headers,
        body: Buffer.concat(chunks),
      }));
    });
    client.once('error', reject);
    if (body !== undefined) {
      client.end(body);
    } else {
      client.end();
    }
  });
}

function abortedUpload(port) {
  return new Promise((resolve, reject) => {
    // Half-close after one byte of a declared four-byte body. Wait for
    // the origin to close its half before requesting the final counters.
    const socket = net.createConnection({host:'127.0.0.1', port});
    socket.once('error', reject);
    socket.once('close', () => resolve());
    socket.setTimeout(3000, () => socket.destroy(new Error('origin did not close the partial POST')));
    socket.resume();
    socket.once('connect', () => {
      socket.end('POST /load/2/10?upload=4&download=5 HTTP/1.1\r\n' +
        'Host: 127.0.0.1\r\nConnection: close\r\nContent-Length: 4\r\n\r\nx');
    });
  });
}

function malformedClient(port) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({host:'127.0.0.1', port});
    let settled = false;
    const finish = () => {
      if (!settled) {
        settled = true;
        resolve();
      }
    };
    socket.once('close', finish);
    socket.once('error', finish);
    socket.setTimeout(3000, () => {
      if (!settled) {
        settled = true;
        socket.destroy();
        reject(new Error('origin did not close malformed request'));
      }
    });
    socket.once('connect', () => socket.end('not-http-request\r\n\r\n'));
  });
}

function startCli(t, port, label, uploadBytes, downloadBytes, delayMs, flags = []) {
  const child = spawn(process.execPath, [SCRIPT, String(port), label, String(uploadBytes), String(downloadBytes), String(delayMs), ...flags], {
    cwd: path.join(__dirname, '..'),
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const closed = new Promise((resolve) => child.once('close', resolve));
  // An assertion or startup failure must not leave an origin waiting on
  // stdin and keep the entire test worker alive.
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill();
    await closed;
  });
  let stdout = '';
  let stderr = '';
  let readyResolve;
  let readyReject;
  const ready = new Promise((resolve, reject) => {
    readyResolve = resolve;
    readyReject = reject;
  });
  let lineBuffer = '';
  child.stdout.setEncoding('utf8');
  child.stderr.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    stdout += chunk;
    lineBuffer += chunk;
    let newline;
    while ((newline = lineBuffer.indexOf('\n')) !== -1) {
      const line = lineBuffer.slice(0, newline);
      lineBuffer = lineBuffer.slice(newline + 1);
      if (line === 'ready') {
        readyResolve();
      }
    }
  });
  child.stderr.on('data', (chunk) => {
    stderr += chunk;
  });
  child.once('error', readyReject);
  closed.then(() => readyReject(new Error('origin exited before readiness')));
  const timeout = setTimeout(() => readyReject(new Error('origin did not become ready')), 10000);
  timeout.unref();
  return ready.finally(() => clearTimeout(timeout))
    .then(() => ({ child, getOutput: () => ({ stdout, stderr }) }));
}

function stopCli(running, input = 'finish\n') {
  running.child.stdin.end(input);
  return new Promise((resolve, reject) => {
    running.child.once('error', reject);
    running.child.once('close', (code, signal) => {
      const output = running.getOutput();
      const lines = output.stdout.trim().split('\n');
      let summary;
      try {
        summary = JSON.parse(lines.at(-1));
      } catch (error) {
        reject(new Error(`invalid origin output: ${String(error)}\n${output.stdout}`));
        return;
      }
      resolve({ code, signal, summary, ...output });
    });
  });
}

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (typeof address !== 'object' || address === null) {
        reject(new Error('origin did not expose a port'));
      } else {
        resolve(address.port);
      }
    });
  });
}

function interruptResponse(origin, port, phase, beforeHead) {
  return new Promise((resolve, reject) => {
    const client = http.request({
      host:'127.0.0.1', port, method:'POST', agent:false,
      path:`/load/${phase}/0?upload=4&download=4194304`,
      headers:{connection:'close', 'content-length':'4'},
    });
    let closing = false;
    client.once('error', error => { if (!closing) reject(error); });
    client.once('close', () => closing ? resolve() : reject(Error('unexpected close')));
    client.once('response', response => {
      if (beforeHead) reject(Error('unexpected response'));
      closing = true;
      response.destroy();
    });
    client.end(Buffer.alloc(4, 0x78));
    if (beforeHead) {
      // Wait for the receipt, then close during the configured delay.
      function check() {
        if (client.destroyed) return;
        if (!origin.summary().phases[phase]?.received) return setImmediate(check);
        closing = true;
        client.destroy();
      }
      setImmediate(check);
    }
  });
}

test('CLI reports early exit without waiting for the readiness deadline', async (t) => {
  await assert.rejects(startCli(t, 0, 'a', 0, 4, 0), /origin exited before readiness/);
});

test('CLI status and fixed GET profile are exact and aggregate only', async (t) => {
  const port = await freePort();
  const running = await startCli(t, port, 'a', 0, 4, 0, ['--path-timing']);

  const status = await request(port, { path: '/status?detail=1' });
  assert.equal(status.statusCode, 200);
  assert.equal(status.body.toString('ascii'), '{"status": "ok", "client": "local-demo-a", "path": "/status", "detail": 1}\n');
  const measured = await request(port, { path: '/load/0/1?upload=0&download=4' });
  assert.equal(measured.statusCode, 200);
  assert.deepEqual(measured.body, Buffer.concat([Buffer.from('a:0:1\n', 'ascii'), Buffer.alloc(4, 0x7a)]));
  const duplicate = await request(port, { path: '/load/0/1?upload=0&download=4' });
  assert.equal(duplicate.statusCode, 200);
  const forbidden = await request(port, {
    path: '/load/0/2?upload=0&download=4',
    headers: { authorization: 'Bearer fixture-header-marker' },
  });
  assert.equal(forbidden.statusCode, 400);
  const wrongPath = await request(port, { path: '/load/100/0?upload=0&download=4' });
  assert.equal(wrongPath.statusCode, 400);

  const stopped = await stopCli(running);
  assert.equal(stopped.code, 0);
  assert.equal(stopped.signal, null);
  assert.equal(stopped.summary.invalid, 2);
  assert.equal(stopped.summary.aborted, 0);
  assert.equal(stopped.summary.rejected, 2);
  assert.deepEqual(stopped.summary.phases['0'], { received: 2, unique: 1, duplicates: 1, connections: 2 });
  assert.deepEqual(stopped.summary.responseCounters, {
    clientErrors: 0,
    droppedConnections: 0,
    phases: {'0': [2, 2, 0, 0]},
  });
  assert.doesNotMatch(stopped.stdout, /fixture-header-marker/);
  assert.equal(stopped.stderr, '');
});

test('SDK probes use a fixed virtual host and cannot create CLI load receipts', async (t) => {
  const port = await freePort();
  const running = await startCli(t, port, 'a', 0, 4, 0);
  for (const label of ['fleet-0','fleet-1','fleet-2','fleet-3']) {
    const r = await request(port, {path:'/status?detail=1',headers:{host:label+'.invalid'}});
    assert.equal(r.statusCode, 200);
    assert.equal(JSON.parse(r.body).client, label);
  }
  for (const host of ['fleet-idle.invalid','fleet-0.invalid','fleet-99.invalid']) {
    const r = await request(port, {path:'/load/0/1?upload=0&download=4',headers:{host}});
    assert.equal(r.statusCode, 400);
  }
  const {summary} = await stopCli(running);
  assert.equal(summary.rejected, 3);
  assert.deepEqual(summary.phases, {});
});

test('a repeated upload block fails before a receipt even with the correct length', async t => {
  const port = await freePort();
  const size = 1048576;
  const running = await startCli(t, port, 'a', size, 256, 0);
  const body = localPayload(size, 0x78);
  assert.ok(!body.subarray(65536, 131072).equals(body.subarray(131072, 196608)));
  body.copyWithin(131072, 65536, 131072);
  const invalid = await request(port, {
    method:'POST', path:'/load/2/7?upload=1048576&download=256', headers:{'content-length':String(size)},
  }, body);
  assert.equal(invalid.statusCode, 400);
  const stopped = await stopCli(running);
  assert.equal(stopped.code, 0);
  assert.equal(stopped.summary.rejected, 1);
  assert.deepEqual(stopped.summary.phases, {});
});

test('CLI fixed POST profile verifies bounded upload and rejects wrong fill', async (t) => {
  const port = await freePort();
  const running = await startCli(t, port, 'b', 4, 5, 0);
  const valid = await request(port, {
    method: 'POST',
    path: '/load/2/7?upload=4&download=5',
    headers: { 'content-length': '4' },
  }, Buffer.alloc(4, 0x78));
  assert.equal(valid.statusCode, 200);
  assert.deepEqual(valid.body, Buffer.concat([Buffer.from('b:2:7\n', 'ascii'), Buffer.alloc(5, 0x7a)]));
  const chunked = await request(port, {
    method: 'POST',
    path: '/load/2/9?upload=4&download=5',
    headers: { 'transfer-encoding': 'chunked' },
  }, Buffer.alloc(4, 0x78));
  assert.equal(chunked.statusCode, 200);
  assert.deepEqual(chunked.body, Buffer.concat([Buffer.from('b:2:9\n', 'ascii'), Buffer.alloc(5, 0x7a)]));
  const wrongFill = await request(port, {
    method: 'POST',
    path: '/load/2/8?upload=4&download=5',
    headers: { 'content-length': '4' },
  }, Buffer.alloc(4, 0x79));
  assert.equal(wrongFill.statusCode, 400);
  await abortedUpload(port);
  const stopped = await stopCli(running);
  assert.equal(stopped.code, 0);
  assert.equal(stopped.summary.invalid, 2);
  assert.equal(stopped.summary.aborted, 1);
  assert.equal(stopped.summary.rejected, 1);
  assert.deepEqual(stopped.summary.phases['2'], { received: 2, unique: 2, duplicates: 0, connections: 2 });
});

test('shared factory supports guest probes, four profiles, and an eight-request cap', async () => {
  const { createOrigin } = require('./http-load-origin.cjs');
  const origin = createOrigin({ label: 'a', delayMs: 25 });
  const port = await listen(origin.server);
  const status = await request(port, { path: '/' });
  assert.equal(status.statusCode, 200);
  assert.equal(status.body.toString('ascii'), '{"status": "ok", "client": "aws-demo"}\n');
  const head = await request(port, { method: 'HEAD', path: '/status' });
  assert.equal(head.statusCode, 200);
  assert.equal(head.body.length, 0);
  const sharedProfiles = [[0, 256], [65536, 65536], [1048576, 256], [0, 4194304]];
  for (const [[uploadBytes, downloadBytes], index] of sharedProfiles.map((profile, index) => [profile, index])) {
    const profile = await request(port, {
      method: uploadBytes === 0 ? 'GET' : 'POST',
      path: `/load/3/${index}?upload=${uploadBytes}&download=${downloadBytes}`,
      headers: uploadBytes === 0 ? {} : { 'content-length': String(uploadBytes) },
    }, uploadBytes === 0 ? undefined : Buffer.alloc(uploadBytes, 0x78));
    assert.equal(profile.statusCode, 200);
    const marker = Buffer.from(`a:3:${index}\n`, 'ascii');
    assert.equal(profile.body.length, marker.length + downloadBytes);
    assert.ok(profile.body.subarray(0, marker.length).equals(marker));
    assert.ok(profile.body.subarray(marker.length).equals(Buffer.alloc(downloadBytes, 0x7a)));
    assert.equal(origin.summary().phases['3'].received, index + 1);
  }
  const profilePath = '/load/4/9?upload=0&download=256';
  const results = await Promise.all(Array.from({ length: 9 }, () => request(port, { path: profilePath })));
  assert.equal(results.filter((result) => result.statusCode === 200).length, 8);
  assert.equal(results.filter((result) => result.statusCode === 429).length, 1);
  const successful = results.find((result) => result.statusCode === 200);
  assert.ok(successful);
  assert.deepEqual(successful.body, Buffer.concat([Buffer.from('a:4:9\n', 'ascii'), Buffer.alloc(256, 0x7a)]));
  const wrongProfile = await request(port, { path: '/load/4/10?upload=1&download=1' });
  assert.equal(wrongProfile.statusCode, 400);
  const summary = await origin.server.shutdown();
  assert.equal(origin.server.listening, false);
  assert.equal(summary.invalid, 1);
  assert.equal(summary.aborted, 0);
  assert.equal(summary.rejected, 2);
  assert.equal(summary.responseCounters, undefined);
  assert.equal(summary.phases['3'].received, 4);
  assert.equal(summary.phases['4'].received, 8);
  assert.equal(summary.phases['4'].unique, 0);
  assert.equal(summary.phases['4'].duplicates, 0);
});

test('origin connection limit can drop a socket before any HTTP receipt', {timeout:10000}, async () => {
  const { createOrigin } = require('./http-load-origin.cjs');
  const origin = createOrigin({label:'a', uploadBytes:0, downloadBytes:256, delayMs:0, pathTiming:true});
  const port = await listen(origin.server);
  origin.server.maxConnections = 1;
  const first = once(origin.server, 'connection');
  const open = net.createConnection({host:'127.0.0.1', port});
  let extra;
  try {
    await first;
    const drop = once(origin.server, 'drop');
    extra = net.createConnection({host:'127.0.0.1', port});
    extra.on('error', () => {}); // The refused connection can receive a reset.
    await drop;
    assert.equal(origin.summary().responseCounters.droppedConnections, 1);
    assert.deepEqual(origin.summary().phases, {});
  } finally {
    extra?.destroy();
    open.destroy();
    await origin.server.shutdown();
  }
});

test('path timing response counters classify finished and peer-closed responses', {timeout:10000}, async () => {
  const { createOrigin } = require('./http-load-origin.cjs');
  const origin = createOrigin({
    label: 'a', uploadBytes: 4, downloadBytes: 4194304, delayMs: 150, pathTiming: true,
  });
  const port = await listen(origin.server);
  try {
    const normal = await request(port, {
      method: 'POST',
      path: '/load/0/0?upload=4&download=4194304',
      headers: {'content-length': '4'},
    }, Buffer.alloc(4, 0x78));
    assert.equal(normal.statusCode, 200);
    // Interrupting the later responses can also produce a clientError
    // after the local client closes. Isolate the malformed request first.
    assert.equal(origin.summary().responseCounters.clientErrors, 0);
    await malformedClient(port);
    assert.equal(origin.summary().responseCounters.clientErrors, 1);
    await interruptResponse(origin, port, 1, true);
    await interruptResponse(origin, port, 2, false);
  } finally {
    const summary = await origin.server.shutdown();
    assert.ok(summary.responseCounters.clientErrors >= 1);
    assert.equal(summary.responseCounters.droppedConnections, 0);
    assert.deepEqual(summary.responseCounters.phases, {
      '0': [1, 1, 0, 0],
      '1': [0, 0, 1, 0],
      '2': [1, 0, 0, 1],
    });
    for (const counts of Object.values(summary.responseCounters.phases)) {
      assert.equal(counts.length, 4);
      assert.ok(counts.every((value) => Number.isSafeInteger(value) && value >= 0 && value <= 1000000));
    }
  }
});

test('all-profile CLI accepts only the four exact sizes and keeps duplicate receipts', async (t) => {
  const port = await freePort();
  const running = await startCli(t, port, 'a', 0, 0, 0, ['--all', '--path-timing']);
  const profiles = [[0, 256], [65536, 65536], [1048576, 256], [0, 4194304]];
  for (const [index, [uploadBytes, downloadBytes]] of profiles.entries()) {
    const response = await request(port, {
      method: uploadBytes === 0 ? 'GET' : 'POST',
      path: `/load/${index}/0?upload=${uploadBytes}&download=${downloadBytes}`,
      headers: uploadBytes === 0 ? {} : {'content-length': String(uploadBytes)},
    }, uploadBytes === 0 ? undefined : localPayload(uploadBytes, 0x78));
    assert.equal(response.statusCode, 200);
    const prefix = Buffer.from(`a:${index}:0\n`);
    assert.deepEqual(response.body.subarray(0, prefix.length), prefix);
    assert.ok(response.body.subarray(prefix.length).equals(localPayload(downloadBytes, 0x7a)));
  }
  const warm = await request(port, {path: '/load/50/0?upload=0&download=256'});
  assert.equal(warm.statusCode, 200);
  const duplicate = await request(port, {path: '/load/0/0?upload=0&download=256'});
  assert.equal(duplicate.statusCode, 200);
  for (const [phase, size] of [[0, 257], [3, 256], [51, 256], [4, 256]]) {
    const invalid = await request(port, {path: `/load/${phase}/4?upload=0&download=${size}`});
    assert.equal(invalid.statusCode, 400);
  }
  const stopped = await stopCli(running);
  assert.equal(stopped.code, 0);
  assert.equal(stopped.summary.invalid, 4);
  assert.equal(stopped.summary.rejected, 4);
  assert.deepEqual(stopped.summary.phases['0'], {received: 2, unique: 1, duplicates: 1, connections: 2});
  assert.deepEqual(Object.keys(stopped.summary.phases), ['0', '1', '2', '3', '50']);
  assert.deepEqual(stopped.summary.responseCounters.phases, {
    '0': [2, 2, 0, 0],
    '1': [1, 1, 0, 0],
    '2': [1, 1, 0, 0],
    '3': [1, 1, 0, 0],
    '50': [1, 1, 0, 0],
  });
});

test('CLI EOF performs bounded cleanup and prints one aggregate line', async (t) => {
  const port = await freePort();
  const running = await startCli(t, port, 'a', 0, 0, 0);
  const stopped = await stopCli(running, '');
  assert.equal(stopped.code, 0);
  assert.equal(stopped.signal, null);
  assert.equal(stopped.stdout.split('\n').filter(Boolean).length, 2);
  assert.equal(stopped.stderr, '');
});

test('compared bodies repeat exactly, differ per call and shrink about threefold', () => {
  const zlib = require('node:zlib');
  const {bodySource, EVENTS} = require('./http-load-origin.cjs');
  // As the tunnel does it: level 1 with a small table, 16 KiB at a time, 8 bytes per record.
  const ratio = (kind, size) => {
    const source = bodySource(kind, size, true);
    let sent = 0;
    for (let index = 0; index < 20; ++index) {
      const body = source(0, index);
      assert.equal(body.length, size);
      for (let at = 0; at < size; at += 16384) {
        sent += 8 + zlib.zstdCompressSync(body.subarray(at, at + 16384),
          {params:{[zlib.constants.ZSTD_c_compressionLevel]:1, [zlib.constants.ZSTD_c_hashLog]:12,
            [zlib.constants.ZSTD_c_minMatch]:7}}).length;
      }
    }
    return 20 * size / sent;
  };
  for (const size of [65536, 1048576]) assert.ok(Math.abs(ratio('json', size) - 2.87) < 0.1);
  assert.ok(ratio('random', 65536) < 1);
  const requests = bodySource('json', 65536, false), replies = bodySource('json', 65536, true);
  const seen = new Set();
  for (let index = 0; index < 1000; ++index) {
    seen.add(requests(0, index).toString('latin1', 0, 64)).add(replies(0, index).toString('latin1', 0, 64));
  }
  assert.equal(seen.size, 2000);
  assert.doesNotThrow(() => JSON.parse(requests(0, 5).toString().split('\n')[0]));
  const events = bodySource('events', EVENTS.bytes * EVENTS.count, true)(0, 3).toString();
  assert.ok(events.match(/data: \{[^\n]*\}\n\n/g).every(event => event.length === EVENTS.bytes));
  assert.equal(events.match(/\n\n/g).length, EVENTS.count);
});

test('CLI takes one body kind, and events need timings', async t => {
  const port = await freePort();
  const running = await startCli(t, port, 'a', 0, 8000, 0, ['--events', '--path-timing']);
  const response = await request(port, {path:'/load/0/7?upload=0&download=8000'});
  assert.equal(response.headers['content-type'], 'text/event-stream');
  assert.equal(response.headers['content-length'], undefined);
  assert.equal(response.body.length, 'a:0:7\n'.length + 8000);
  assert.equal((await stopCli(running)).code, 0);
  await assert.rejects(startCli(t, port, 'a', 0, 8000, 0, ['--events']));
  await assert.rejects(startCli(t, port, 'a', 65536, 65536, 0, ['--json', '--random']));
});
