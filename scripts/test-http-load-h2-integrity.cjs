'use strict';

// Exercise the real HTTP/2 decoder and the caller's incremental body check.
// No relay, tunnel or Redis. Only the relay metrics are stubbed.
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const {once} = require('node:events');
const fs = require('node:fs');
const http2 = require('node:http2');
const os = require('node:os');
const path = require('node:path');
const {test} = require('node:test');
const metrics = require('./http-load-metrics.cjs');
const {runStep} = require('./http-load.cjs');

const {localPayload} = require('./http-load-origin.cjs');
const body = localPayload(4 * 1024 * 1024, 0x7a);

function certificate(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentuplink-h2-integrity-'));
  t.after(() => fs.rmSync(dir, {recursive:true, force:true}));
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'ML-DSA-65', '-noenc', '-days', '1',
    '-keyout', 'key.pem', '-out', 'cert.pem', '-subj', '/CN=localhost',
    '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost',
  ], {cwd:dir, stdio:'ignore', timeout:10000});
  return {key:fs.readFileSync(path.join(dir, 'key.pem')), cert:fs.readFileSync(path.join(dir, 'cert.pem'))};
}

function writeParts(stream, parts) {
  let next = 0;
  function write() {
    if (stream.destroyed || stream.closed) return;
    if (next === parts.length) return stream.end();
    if (stream.write(parts[next++])) setImmediate(write);
    else stream.once('drain', write);
  }
  write();
}

function reply(stream, headers, fault) {
  stream.on('error', () => {}); // A mismatched byte makes the caller cancel the stream.
  const [, phase, index] = /^\/load\/(\d+)\/(\d+)\?upload=0&download=4194304$/.exec(headers[':path']);
  const prefix = Buffer.from(`a:${phase}:${index}\n`);
  if (fault === 'short') {
    // No Content-Length, so the peer can observe a clean but premature END_STREAM.
    stream.respond({':status':200});
    return stream.end(Buffer.concat([prefix, body.subarray(0, 65536)]));
  }
  const responseHeaders = {':status':200};
  if (fault !== 'reset') responseHeaders['content-length'] = String(prefix.length + body.length);
  stream.respond(responseHeaders);
  if (fault === 'reset') {
    // Keep a partial body queued when issuing RST_STREAM. A tiny write can be
    // observed as clean EOF by Node 24; Content-Length would turn the same
    // partial response into a protocol error instead of a cancellation.
    stream.write(Buffer.concat([prefix, body.subarray(0, 65536)]));
    stream.close(http2.constants.NGHTTP2_CANCEL);
    return;
  }
  if (fault === 'duplicate') {
    // A repeated interior block preserves both total length and receipt.
    return writeParts(stream, [prefix, body.subarray(0, 131072), body.subarray(65536, 131072),
      body.subarray(196608)]);
  }
  if (typeof fault === 'number') {
    return writeParts(stream, [prefix, body.subarray(0, fault), Buffer.from([body[fault] ^ 1]), body.subarray(fault + 1)]);
  }
  // Split inside the receipt and cross its boundary with a different number
  // of body bytes on each stream, including one split at the very last byte.
  const split = [1, 17, 65536, body.length - 1][Number(index)];
  writeParts(stream, [prefix.subarray(0, 1), Buffer.concat([prefix.subarray(1), body.subarray(0, split)]),
    body.subarray(split)]);
}

test('hybrid HTTP/2 distinguishes a wrong body byte from a clean short body and a reset',
  {timeout:60000}, async t => {
    const tls = certificate(t);
    const server = http2.createSecureServer({...tls, minVersion:'TLSv1.3', maxVersion:'TLSv1.3',
      ecdhCurve:'X25519MLKEM768', allowHTTP1:false});
    const sockets = new Set();
    server.on('connection', socket => {
      sockets.add(socket);
      socket.once('close', () => sockets.delete(socket));
    });
    t.after(() => {
      for (const socket of sockets) socket.destroy();
      if (server.listening) return new Promise(resolve => server.close(resolve));
    });
    let fault;
    server.on('stream', (stream, headers) => reply(stream, headers, fault));
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const {port} = server.address();
    let at = Date.now();
    t.mock.method(metrics, 'sample', async () => ({at:++at}));
    t.mock.method(metrics, 'summarize', () => ({
      sampled:{ready:{min:1}, deviceSessions:{min:2}},
    }));
    const run = (concurrency = 1) => runStep({
      target:'local', selector:'a', service:'11111111-1111-4111-8111-111111111111',
      id:'22222222-2222-4222-8222-222222222222', bearer:'synthetic-only',
      ca:tls.cert.toString(), port, metricsPort:port, phase:0, profile:'download',
      connection:'h2', concurrency, warmup:0, requests:concurrency, seconds:0, rate:0, h2WindowKiB:64,
    });

    const valid = await run(4);
    assert.equal(valid.ok, 4);
    assert.equal(valid.connections, 1);
    assert.deepEqual(valid.failures, []);
    for (fault of [0, body.length / 2, body.length - 1]) {
      const result = await run();
      assert.equal(result.ok, 0);
      assert.deepEqual(result.errors, {INVALID_BODY:1});
      assert.deepEqual(result.bodyMismatches, {minOffset:fault, maxOffset:fault, unconfirmed:0});
    }
    fault = 'duplicate';
    const duplicate = await run();
    assert.deepEqual(duplicate.errors, {INVALID_BODY:1});
    const offset = 131072 + body.subarray(131072, 196608).findIndex((byte, i) => byte !== body[65536 + i]);
    assert.ok(offset >= 131072 && offset < 131076);
    assert.deepEqual(duplicate.bodyMismatches, {minOffset:offset, maxOffset:offset, unconfirmed:0});
    fault = 'short';
    assert.deepEqual((await run()).errors, {SHORT_BODY:1});
    fault = 'reset';
    const reset = await run();
    assert.equal(reset.ok, 0);
    // Depending on the order of 'aborted' and 'error', the stream can report
    // interruption before Node delivers the specific HTTP/2 cancellation.
    assert.equal((reset.errors.INCOMPLETE || 0) + (reset.errors.H2_CANCEL || 0), 1);
  });
