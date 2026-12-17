// One bounded, closed-loop HTTP load step. Invoked by http-load.py with the
// ephemeral relay identity and workload on stdin. No raw responses in reports.
'use strict';
const https = require('node:https');
const http2 = require('node:http2');
const { performance, createHistogram, monitorEventLoopDelay } = require('node:perf_hooks');
const { setTimeout: delay } = require('node:timers/promises');

const profiles = new Map([
  ['small', [0, 256]], ['medium', [65536, 65536]],
  ['upload', [1048576, 256]], ['download', [0, 4194304]],
]);
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
const liveRate = 8;
const localRate = 10000;
const maxLocalCalls = 1000000;
const maxIntervals = 700;
const maxMetricSamples = 700;
const limit = (n, min, max) => Number.isSafeInteger(n) && min <= n && n <= max;

function validate(c) {
  const local = c.target === 'local';
  const selectors = { local: ['group', 'a', 'b'], aws: ['group'], laptop: ['l'] };
  if (!Object.hasOwn(selectors, c.target) || !selectors[c.target].includes(c.selector) ||
      !profiles.has(c.profile) || !['reuse', 'fresh', 'h2'].includes(c.connection) ||
      (c.h2WindowKiB != null && (c.connection !== 'h2' ||
        (c.h2WindowKiB !== 0 && !limit(c.h2WindowKiB, 64, 8192)))) ||
      typeof c.id !== 'string' || typeof c.service !== 'string' || typeof c.bearer !== 'string' ||
      !uuid.test(c.id) || !uuid.test(c.service) || !/^[A-Za-z0-9._-]{1,8192}$/.test(c.bearer) ||
      !limit(c.phase, 0, 47) || !limit(c.concurrency, 1, local ? 128 : 4) ||
      !limit(c.warmup, 0, local ? 256 : 4) || !limit(c.seconds, 0, local ? 600 : 360) ||
      (local ? !limit(c.rate, 0, localRate) : !limit(c.rate, 1, liveRate)) ||
      !limit(c.requests, 0, local ? maxLocalCalls : 256) || Boolean(c.requests) === Boolean(c.seconds) ||
      (c.requests && c.requests < c.concurrency)) throw Error('invalid plan');
  const [uploadBytes, downloadBytes] = profiles.get(c.profile);
  if (local) {
    if (!limit(c.port, 1024, 65535) || !limit(c.metricsPort, 1024, 65535) ||
        typeof c.ca !== 'string' || !c.ca.startsWith('-----BEGIN CERTIFICATE-----')) throw Error('local setup');
  } else if (c.ca || c.port || c.metricsPort ||
      (c.seconds && (c.profile !== 'small' || c.connection === 'fresh')) ||
      c.requests + c.warmup > 256 ||
      (uploadBytes + downloadBytes) * (c.requests + c.warmup) > 128 * 1024 * 1024) {
    throw Error('demo limits');
  }
  return {uploadBytes, downloadBytes};
}

// Preserve refusal vs uncertain execution. Only a closed vocabulary can
// reach the reporter, even if an upstream emits arbitrary error text.
const refusalCodes = new Set(['ROTATION_FREEZE', 'CONNECTION_LIMIT', 'RESOURCE_EXHAUSTED',
  'OWNER_NOT_READY', 'DEVICE_OFFLINE', 'AUTHORIZATION_UNAVAILABLE', 'FORBIDDEN', 'DEVICE_REJECTED']);
function executionDetail(status, raw) {
  let error;
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      error = parsed.error && typeof parsed.error === 'object' && !Array.isArray(parsed.error)
        ? parsed.error : parsed;
    }
  } catch { /* The upstream can return plain text. */ }
  // A refusal is authoritative even when the HTTP status is 403. Inspect the
  // structured execution before applying the generic authentication class.
  if (error?.execution === 'not_dispatched') {
    return {
      code: refusalCodes.has(error.code) ? error.code : 'NOT_DISPATCHED',
      execution: 'not_dispatched',
    };
  }
  if (status === 401 || status === 403) return {code:'AUTH'};
  if (status === 429) return {code:'HTTP_429'};
  if (error?.execution === 'unknown' && error.code === 'HTTP_STREAM_INTERRUPTED') {
    return {code:'HTTP_STREAM_INTERRUPTED', execution:'unknown'};
  }
  if (status >= 500 && status < 600) return {code:'HTTP_5XX_UNKNOWN'};
  if (status >= 400 && status < 500) return {code:'HTTP_4XX'};
  return {code:'UNEXPECTED_STATUS'};
}
function classify(status, raw) { return executionDetail(status, raw).code; }
function transportError(error, stream) {
  if (error?.code === 'EADDRNOTAVAIL' || error?.code === 'EADDRINUSE') return 'LOCAL_PORT';
  if (error?.code === 'ERR_HTTP2_STREAM_ERROR') {
    switch (stream?.rstCode) {
      case http2.constants.NGHTTP2_ENHANCE_YOUR_CALM: return 'H2_CALM';
      case http2.constants.NGHTTP2_REFUSED_STREAM: return 'H2_REFUSED';
      case http2.constants.NGHTTP2_INTERNAL_ERROR: return 'H2_INTERNAL';
      case http2.constants.NGHTTP2_CANCEL: return 'H2_CANCEL';
      default: return 'H2_RESET';
    }
  }
  if (error?.code === 'ERR_HTTP2_GOAWAY_SESSION') return 'H2_GOAWAY';
  if (error?.code === 'ERR_HTTP2_SESSION_ERROR') return 'H2_SESSION';
  if (error?.code === 'ERR_HTTP2_STREAM_CANCEL') return 'H2_CANCEL';
  if (error?.code === 'ECONNRESET') return 'CONNECTION_RESET';
  return 'CONNECTION';
}
const round = n => Math.round(n * 1000) / 1000;
const record = (h, ms) => h.record(Math.max(1, Math.round(ms * 1000)));
function stats(h) {
  const q = p => h.count ? h.percentile(p) / 1000 : null;
  return {p50:q(50), p95:q(95), p99:q(99), max:h.count ? h.max / 1000 : null};
}

function requester(c, sizes) {
  const { uploadBytes, downloadBytes } = sizes;
  const local = c.target === 'local';
  const allowed = c.selector === 'group' ? ['a', 'b'] : [c.selector];
  const upload = Buffer.alloc(uploadBytes, 0x78);
  const expected = Buffer.alloc(downloadBytes, 0x7a);
  const agent = c.connection === 'reuse' && new https.Agent({
    keepAlive:true, maxSockets:c.concurrency, maxFreeSockets:c.concurrency, maxTotalSockets:c.concurrency,
  });
  const sessions = new Set();
  let session;
  const host = local ? '127.0.0.1' : 'demo.agentuplink.dev', port = local ? c.port : 8443;
  const tls = {
    ...(local ? {ca: c.ca, servername:''} : {}),
    minVersion:'TLSv1.3', maxVersion:'TLSv1.3', ecdhCurve:'X25519MLKEM768',
    rejectUnauthorized:true,
  };
  const method = uploadBytes ? 'POST' : 'GET';
  const headers = {
    authorization: 'Bearer ' + c.bearer,
    [c.selector === 'group' ? 'x-exit-node-group-id' : 'x-exit-node-id']: c.id,
    'x-service-id':c.service, accept:'application/octet-stream',
    ...(uploadBytes ? {'content-length':uploadBytes, 'content-type':'application/octet-stream'} : {}),
  };
  // No redirect, fallback or automatic replay. Validate incrementally so a
  // 4 MiB download does not cost 4 MiB of buffering per concurrent request.
  const send = (phase, index) => new Promise(resolve => {
    const path = '/load/' + phase + '/' + index + '?upload=' + uploadBytes + '&download=' + downloadBytes;
    const suffix = ':' + phase + ':' + index + '\n';
    const prefix = Buffer.alloc(suffix.length + 1);
    let read = 0, ttfb, last, gap = 0, handshake, connected = false, done = false;
    const started = performance.now();
    let req, reusedH2 = false;
    const timer = setTimeout(() => finish('TIMEOUT'), 30000);
    function finish(error, exit, execution) {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (error && req && !req.destroyed) req.destroy();
      resolve({error, exit, elapsed:performance.now() - started, ttfb, gap, handshake,
        reused:reusedH2 || req?.reusedSocket, connected, execution});
    }
    function established() {
      handshake = performance.now() - started;
      connected = true;
    }
    function receive(res, status) {
      connected = true;
      last = performance.now();
      ttfb = last - started;
      let message = '';
      res.on('error', () => finish('INCOMPLETE'));
      res.on('aborted', () => finish('INCOMPLETE'));
      res.on('data', chunk => {
        if (done) return;
        const now = performance.now();
        gap = Math.max(gap, now - last);
        last = now;
        if (status !== 200) {
          if (read + chunk.length > 8192) return finish('OVERSIZE_ERROR');
          read += chunk.length;
          message += chunk.toString('utf8');
          return;
        }
        const n = Math.min(chunk.length, Math.max(0, prefix.length - read));
        if (n) chunk.copy(prefix, read, 0, n);
        const start = Math.max(0, read - prefix.length);
        if (read + chunk.length > prefix.length + expected.length ||
            !expected.subarray(start, start + chunk.length - n).equals(chunk.subarray(n))) {
          return finish('INVALID_BODY');
        }
        read += chunk.length;
      });
      res.on('end', () => {
        if (res.complete === false || res.rstCode) return finish('INCOMPLETE');
        if (status !== 200) {
          const detail = executionDetail(status, message);
          return finish(detail.code, undefined, detail.execution);
        }
        if (read !== prefix.length + expected.length || prefix.toString('latin1', 1) !== suffix) {
          return finish('INVALID_BODY');
        }
        const label = String.fromCharCode(prefix[0]);
        if (!allowed.includes(label)) return finish('WRONG_EXIT');
        finish(null, label);
      });
    }
    if (c.connection === 'h2') {
      // Only a new stream may open a replacement after a graceful GOAWAY.
      // A refused, interrupted or partially received stream is never resent.
      if (!session || session.closed || session.destroyed) {
        // Only adjust the caller's receive credit. Tunnel and origin limits
        // are unchanged, and the response is still checked incrementally.
        const settings = {enablePush:false};
        if (c.h2WindowKiB) settings.initialWindowSize = c.h2WindowKiB * 1024;
        const fresh = http2.connect('https://' + host + ':' + port,
          {...tls, settings, ALPNProtocols:['h2']});
        sessions.add(fresh);
        fresh.once('connect', () => {
          if (fresh.alpnProtocol !== 'h2' || fresh.closed || fresh.destroyed) return fresh.destroy();
          if (c.h2WindowKiB) {
            fresh.setLocalWindowSize(Math.min(16 * 1024 ** 2, settings.initialWindowSize * c.concurrency));
          }
          established();
        });
        fresh.on('error', () => fresh.destroy());
        fresh.once('close', () => sessions.delete(fresh));
        session = fresh;
      } else reusedH2 = true;
      try {
        req = session.request({':method':method, ':path':path, ...headers,
          [http2.sensitiveHeaders]:['authorization']}, {endStream:false});
      } catch (error) { return finish(transportError(error)); }
      req.on('response', h => receive(req, h[':status']));
      req.on('close', () => finish('INCOMPLETE'));
    } else {
      req = https.request({...tls, host, port, agent, method, path, headers});
      req.on('socket', socket => {
        if (socket.connecting) socket.once('secureConnect', established);
        else connected = true;
      });
      req.on('response', res => receive(res, res.statusCode));
    }
    req.on('error', e => finish(transportError(e, req)));
    if (c.connection !== 'h2' || uploadBytes <= 65536 || uploadBytes * c.concurrency <= 4 * 1024 ** 2) {
      req.end(uploadBytes ? upload : undefined);
      return;
    }
    // HTTP/2 shares a session budget across all workers. Enqueuing a whole
    // MiB per stream can exhaust it before the server sends any responses.
    // Keep single-write uploads for small batches on long network paths.
    // Respect writable backpressure without copying the shared payload.
    let offset = 0;
    function writeMore() {
      if (req.destroyed || req.closed) return;
      if (done) return req.destroy();
      while (offset + 65536 < uploadBytes) {
        const chunk = upload.subarray(offset, offset + 65536);
        offset += chunk.length;
        if (!req.write(chunk)) {
          req.once('drain', writeMore);
          return;
        }
      }
      req.end(upload.subarray(offset));
    }
    writeMore();
  });
  return {send, close() {
    if (agent) agent.destroy();
    for (const s of sessions) s.destroy();
  }};
}

async function runStep(c) {
  const sizes = validate(c);
  const local = c.target === 'local';
  const metrics = local ? require('./http-load-metrics.cjs') : null;
  const {send, close} = requester(c, sizes);
  const zeroExits = () => ({a:0, b:0, l:0});
  const samples = [], errors = {}, exits = zeroExits(), warmupExits = zeroExits(), intervals = [];
  const latency = createHistogram(), first = createHistogram(), tls = createHistogram();
  const transfer = createHistogram(), readGap = createHistogram();
  const window = createHistogram();
  const rollWindow = () => {
    if (intervals.length) intervals.at(-1).p95Ms = stats(window).p95;
    window.reset();
  };
  const byExit = {a:createHistogram(), b:createHistogram(), l:createHistogram()};
  const eventLoop = monitorEventLoopDelay({resolution:10});
  let active = true, next = 0, ok = 0, connections = 0, reused = 0;
  let unknownPosts = 0, polling, inFlight = 0, peakInFlight = 0, consecutive = 0;
  const failures = new Set();
  let nextStart, intervalOverflow = false;
  const sample = async () => {
    try {
      const value = await metrics.sample(c.metricsPort);
      // Keep the first observation and a bounded tail. Counter deltas remain
      // useful without retaining one object per polling tick indefinitely.
      if (samples.length < maxMetricSamples) samples.push(value);
      else samples[maxMetricSamples - 1] = value;
    }
    catch (err) {
      failures.add('METRICS_UNAVAILABLE');
      if (err.code === 'LOCAL_PORT') { failures.add('LOCAL_PORT'); active = false; }
    }
  };
  // Timers have millisecond granularity on the supported hosts. At high local
  // rates, consume a bounded number of due sub-ms slots per timer turn rather
  // than rounding each slot up to 1 ms. If the loop stalls, discard overdue
  // slots so a pause never becomes an unbounded catch-up burst.
  const period = c.rate ? 1000 / c.rate : 0;
  const maxBurst = c.rate ? Math.min(32, Math.max(1, Math.ceil(c.rate / 1000))) : 1;
  async function pace(deadline = Infinity) {
    if (!c.rate) return true;
    if (nextStart === undefined) nextStart = performance.now();
    while (active) {
      const now = performance.now();
      if (now >= deadline) return false;
      if (now - nextStart >= period * maxBurst) nextStart = now;
      if (nextStart <= now) {
        const slot = nextStart;
        if (slot >= deadline) return false;
        nextStart += period;
        return true;
      }
      const wait = Math.min(nextStart - now, deadline - now);
      if (wait <= 0) return false;
      await delay(wait);
    }
    return false;
  }
  const intervalFor = second => {
    let bucket = intervals.at(-1);
    if (!bucket || (!intervalOverflow && bucket.second !== second)) {
      if (!intervalOverflow) rollWindow();
      if (intervals.length < maxIntervals) {
        bucket = {second, ok:0, failed:0, p95Ms:null, exits:zeroExits()};
        intervals.push(bucket);
      } else {
        // Count runs can outlive the timed-run bound when responses are slow.
        // Coalesce only this exceptional tail so JSON and heap use stay fixed;
        // all counts still reconcile with attempted/failed/ok.
        intervalOverflow = true;
        bucket = intervals.at(-1);
      }
    }
    return bucket;
  };
  const uncertainPost = result => {
    if (sizes.uploadBytes && result.error && result.execution !== 'not_dispatched') ++unknownPosts;
  };
  try {
    // A separate receipt phase excludes warm-up from the estimates.
    let warmed = 0;
    await Promise.all(Array.from({length:Math.min(c.warmup, c.concurrency)}, async () => {
      while (active && warmed < c.warmup) {
        const index = warmed++;
        if (!await pace()) break;
        if (!active) break;
        const warm = await send(c.phase + 50, index);
        if (warm.error) {
          failures.add('WARMUP'); failures.add(warm.error); active = false;
          if (sizes.uploadBytes && warm.execution !== 'not_dispatched') failures.add('WARMUP_POST_UNKNOWN');
        } else if (warm.exit) {
          ++warmupExits[warm.exit];
        }
      }
    }));
    if (metrics) await sample();
    nextStart = undefined;
    const started = performance.now();
    const ceiling = c.requests || (local ? maxLocalCalls : c.rate * c.seconds);
    const cpu = process.cpuUsage();
    let lastCompletion = started;
    const deadline = started + (c.seconds || 660) * 1000;
    const sampler = metrics && setInterval(() => {
      if (!polling) polling = sample().finally(() => { polling = null; });
    }, 1000);
    eventLoop.enable();
    async function worker() {
      while (active && next < ceiling && performance.now() < deadline) {
        if (c.rate) {
          if (!await pace(deadline) || !active || next >= ceiling) break;
        }
        const index = next++;
        ++inFlight;
        peakInFlight = Math.max(peakInFlight, inFlight);
        const result = await send(c.phase, index);
        --inFlight;
        const now = performance.now();
        lastCompletion = now;
        const second = Math.floor((now - started) / 1000);
        const bucket = intervalFor(second);
        if (result.connected && result.reused) ++reused;
        if (result.handshake !== undefined) { ++connections; record(tls, result.handshake); }
        if (result.error) {
          uncertainPost(result);
          ++bucket.failed;
          errors[result.error] = (errors[result.error] || 0) + 1;
          if (!local || ++consecutive >= 24 || ['LOCAL_PORT','AUTH','WRONG_EXIT','INVALID_BODY','HTTP_4XX','OVERSIZE_ERROR','UNEXPECTED_STATUS'].includes(result.error)) active = false;
        } else {
          consecutive = 0;
          ++ok; ++bucket.ok; ++exits[result.exit]; ++bucket.exits[result.exit];
          record(latency, result.elapsed); record(byExit[result.exit], result.elapsed);
          record(first, result.ttfb); record(window, result.elapsed);
          record(transfer, result.elapsed - result.ttfb); record(readGap, result.gap);
        }
      }
    }
    try {
      await Promise.all(Array.from({length:c.concurrency}, () => worker()));
      if (active && !local && c.seconds && next === ceiling && performance.now() < deadline) {
        await delay(Math.ceil(deadline - performance.now()));
      }
    }
    finally { if (sampler) clearInterval(sampler); }
    const elapsedMs = Math.max(0.001, (c.seconds ? performance.now() : lastCompletion) - started);
    const spent = process.cpuUsage(cpu);
    rollWindow();
    eventLoop.disable();
    if (polling) await polling;
    if (metrics) {
      if (samples.length && Date.now() <= samples.at(-1).at) await delay(2);
      await sample();
    }
    let summary;
    if (metrics && samples.length >= 2) {
      try {
        summary = metrics.summarize(samples);
        if (summary.sampled.ready.min !== 1 || summary.sampled.deviceSessions.min !== 2) failures.add('EXIT_NOT_READY');
      } catch { failures.add('METRICS_INVALID'); }
    }
    // The fixed-size receipt ledger bounds the number of local requests.
    // Draining outstanding calls must never turn a truncated run into a pass.
    if (!active || c.requests && next !== c.requests ||
        c.seconds && (elapsedMs < c.seconds * 1000 || local && next === ceiling)) {
      failures.add('INCOMPLETE_RUN');
    }
    if (ok !== next || !ok) failures.add('REQUEST_ERRORS');
    if (local && c.selector === 'group' && ok >= 2 && (!exits.a || !exits.b)) failures.add('MISSING_EXIT');
    const seconds = elapsedMs / 1000;
    const exitRps = Object.fromEntries(Object.entries(exits).map(([key, count]) => [key, round(count / seconds)]));
    return {
      profile:c.profile, phase:c.phase, ...sizes, concurrency:c.concurrency, peakInFlight,
      elapsedMs:round(elapsedMs), attempted:next, ok, failed:next-ok, errors,
      rps:round(ok / seconds), bytesPerSecond:round(ok * (sizes.uploadBytes + sizes.downloadBytes) / seconds),
      latencyMs:stats(latency), ttfbMs:stats(first), tlsConnectMs:stats(tls), connections, reused, exits,
      exitRps, warmupExits, unknownPosts,
      bodyMs:stats(transfer), maxBodyGapMs:stats(readGap),
      exitLatencyMs:Object.fromEntries(Object.entries(byExit).map(([key,h]) => [key,stats(h)])),
      eventLoopP99Ms:eventLoop.count ? round(eventLoop.percentile(99) / 1e6) : null,
      generatorCpuMs:round((spent.user + spent.system) / 1000),
      generatorPeakRssKiB:process.resourceUsage().maxRSS,
      intervals,
      ...(summary ? {metrics:summary} : {}), failures:[...failures],
    };
  } finally {
    active = false;
    eventLoop.disable();
    close();
  }
}

module.exports = {validate, classify, stats, runStep};
if (require.main === module) {
  (async () => {
    let raw = '';
    for await (const chunk of process.stdin) {
      raw += chunk;
      if (raw.length > 65536) throw Error('configuration');
    }
    const step = await runStep(JSON.parse(raw));
    process.stdout.write(JSON.stringify(step) + '\n');
  })().catch(() => {
    console.error('Load step setup, warm-up or metrics failed. Check the fixture and hybrid TLS.');
    process.exitCode = 2;
  });
}
