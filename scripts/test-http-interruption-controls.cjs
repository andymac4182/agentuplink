// SWITCHYARD-11A. One wave per case, 32 calls in total. Run only the Node
// caller and origin. A local TCP reset has no relay status or execution proof.
'use strict';
const assert = require('node:assert/strict');
const {randomUUID} = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const {once} = require('node:events');
const {test} = require('node:test');
const {runStep} = require('./http-load.cjs');
const {createOrigin} = require('./http-load-origin.cjs');
const metrics = require('./http-load-metrics.cjs');

// Wait for every connection decision before completing any upload. Otherwise
// a fast response can free a slot before the last caller reaches the server.
function holdUploads(server, width) {
  const pending = new Map();
  const admitted = [];
  let decisions = 0;
  function decided() {
    if (++decisions === width) {
      for (const path of admitted) pending.get(path)();
    }
  }
  server.on('drop', decided);
  server.on('request', req => {
    admitted.push(req.url);
    decided();
  });
  return (client, path) => {
    const end = client.end.bind(client);
    client.end = body => {
      pending.set(path, () => end(body));
      client.flushHeaders();
      return client;
    };
  };
}

async function control(t, {width = 1, cap, mode}) {
  const download = mode === 'pause';
  const origin = createOrigin({
    label:'a', uploadBytes:download ? 0 : 65536, downloadBytes:download ? 4194304 : 65536,
    delayMs:0, close:true, pathTiming:true,
  });
  const {server} = origin;
  assert.equal(server.maxConnections, 256);
  if (cap !== undefined) server.maxConnections = cap;
  const hold = width > 1 && holdUploads(server, width);
  let drains = 0, aliveBeforeDeadline = false;
  if (mode === 'deadline') t.mock.timers.enable({apis:['setTimeout']});
  server.on('request', (_, res) => {
    res.on('drain', () => ++drains);
    if (mode === 'truncate' || mode === 'corrupt') {
      // Keep the declared length and receipt intact. Change only the last
      // write, after the origin has checked the complete upload.
      const end = res.end.bind(res);
      res.end = body => {
        if (mode === 'truncate') return end(body.subarray(0, -1));
        const changed = Buffer.from(body);
        changed[changed.length - 1] ^= 1;
        return end(changed);
      };
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { if (server.listening) return server.shutdown(); });
  const {port} = server.address();
  // As in test-http-load.cjs, replace the relay hop and its metrics only.
  // Pass no caller identity, authorization or routing headers to the origin.
  t.mock.method(metrics, 'sample', async () => ({}));
  t.mock.method(metrics, 'summarize', () => ({sampled:{ready:{min:1}, deviceSessions:{min:2}}}));
  let resets = 0, heads = 0;
  t.mock.method(https, 'request', ({method, path, headers}) => {
    const client = http.request({
      host:'127.0.0.1', port, method, path, agent:false, signal:t.signal,
      headers:download ? {} : {'content-length':headers['content-length']},
    });
    client.on('error', err => { if (err.code === 'ECONNRESET') ++resets; });
    client.on('response', res => {
      ++heads;
      if (mode === 'deadline') {
        // Advance only the caller's timer before it can consume the body.
        t.mock.timers.tick(29999);
        aliveBeforeDeadline = !client.destroyed;
        t.mock.timers.tick(1);
      }
      if (download) {
        res.pause();
        setImmediate(() => res.resume());
      }
    });
    if (hold) hold(client, path);
    return client;
  });
  const step = await runStep({
    target:'local', selector:'a', id:randomUUID(), service:randomUUID(), bearer:'synthetic-only',
    port, metricsPort:port, ca:'-----BEGIN CERTIFICATE-----', connection:'fresh',
    profile:download ? 'download' : 'medium', phase:0, pathTiming:true,
    concurrency:width, requests:width, warmup:0, seconds:0, rate:0,
  });
  const {phases, responseCounters, invalid, rejected, aborted} = await server.shutdown();
  const {received, unique, duplicates, connections} = phases[0];
  const [queued, finished, beforeHead, afterHead] = responseCounters.phases[0];
  const drops = responseCounters.droppedConnections;
  const {attempted, peakInFlight, ok, failed, unknownPosts, errors} = step;
  t.diagnostic(JSON.stringify({attempted, peakInFlight, ok, failed, errors, unknownPosts,
    resets, heads, drops, received, unique, duplicates, queued, finished, beforeHead, afterHead, drains}));
  assert.deepEqual([attempted, peakInFlight, ok + failed], [width, width, width]);
  assert.equal(unknownPosts, download ? 0 : failed);
  assert.deepEqual([invalid, rejected, aborted, duplicates, beforeHead, afterHead], [0, 0, 0, 0, 0, 0]);
  const accepted = Math.min(width, server.maxConnections);
  assert.deepEqual([received, unique, connections, queued, finished], Array(5).fill(accepted));
  assert.equal(drops, width - accepted);
  assert.equal(resets, drops);
  assert.equal(heads, accepted);
  if (mode === 'deadline') assert.ok(aliveBeforeDeadline);
  if (download) assert.ok(drains > 0, 'the service must resume after backpressure');
  return {ok, failed, errors};
}

// Optional real hop. The parent provisions a single private fixture and feeds
// the generated identity through stdin. No transport or metrics are mocked.
async function relaySmoke() {
  let raw = '';
  for await (const chunk of process.stdin) {
    raw += chunk;
    if (raw.length > 65536) throw Error('configuration');
  }
  const {id, service, bearer, ca, port, metricsPort, originPort} = JSON.parse(raw);
  const request = https.request;
  let observed;
  https.request = function (options) {
    const client = request(options);
    const counts = observed;
    client.on('response', res => {
      if (res.statusCode === 200) { ++counts.okHeads; return; }
      let text = '';
      res.on('data', chunk => { if (text.length < 8192) text += chunk.toString(); });
      res.on('end', () => {
        let error;
        try { error = JSON.parse(text).error; } catch {}
        const execution = ['unknown','dispatched','not_dispatched'].includes(error?.execution)
          ? error.execution : 'unclassified';
        const code = error?.code === 'HTTP_STREAM_INTERRUPTED' ? error.code : 'other';
        const key = [res.statusCode, code, execution].join('/');
        counts.errors[key] = (counts.errors[key] || 0) + 1;
      });
    });
    return client;
  };
  try {
    for (const [phase, name, width] of [[0,'limited',8], [1,'normal',8], [2,'renewal-witness',1]]) {
      const {server} = createOrigin({label:'a', uploadBytes:65536, downloadBytes:65536,
        delayMs:1900, close:true, pathTiming:true});
      if (phase === 0) server.maxConnections = 4;
      // An intentional post-receipt close exposes the grant counters that
      // the owner and exit log only for failed exchanges.
      if (phase === 2) server.once('request', (req,res) => {
        req.once('end', () => setTimeout(() => res.destroy(), 1500));
      });
      observed = {okHeads:0, errors:{}};
      server.listen(originPort, '127.0.0.1');
      await once(server, 'listening');
      let step, origin;
      try {
        step = await runStep({target:'local', selector:'a', id, service, bearer, ca, port,
          metricsPort, connection:'fresh', profile:'medium', phase, pathTiming:true,
          concurrency:width, requests:width, warmup:0, seconds:0, rate:0});
      } finally {
        origin = await server.shutdown();
      }
      const {attempted, peakInFlight, ok, failed, errors, failures, unknownPosts, elapsedMs} = step;
      console.log(JSON.stringify({name, cap:server.maxConnections, attempted, peakInFlight, ok,
        failed, errors, failures, unknownPosts, elapsedMs, observed, origin}));
    }
  } finally {
    https.request = request;
  }
}

if (require.main === module && process.argv[2] === '--relay-smoke') {
  relaySmoke().catch(() => { console.error('Relay smoke failed'); process.exitCode = 1; });
} else for (const [name, plan, error, failed] of [
  ['four callers fit four origin connections', {width:4, cap:4}, null, 0],
  ['four of eight connections reset before a receipt', {width:8, cap:4}, 'CONNECTION_RESET', 4],
  ['eight callers fit the default cap', {width:8}, null, 0],
  ['eight callers with no connection cap', {width:8, cap:Infinity}, null, 0],
  ['caller deadline after origin finish', {mode:'deadline'}, 'TIMEOUT', 1],
  ['200 with a truncated body', {mode:'truncate'}, 'INCOMPLETE', 1],
  ['200 with a wrong final byte', {mode:'corrupt'}, 'INVALID_BODY', 1],
  ['paused reader drains the complete response', {mode:'pause'}, null, 0],
]) {
  test(name, {timeout:5000}, async t => {
    const result = await control(t, plan);
    assert.deepEqual(result, {ok:(plan.width ?? 1) - failed, failed, errors:error ? {[error]:failed} : {}});
  });
}
