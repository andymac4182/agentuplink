// One bounded, closed-loop HTTP load step. Invoked by http-load.py with the
// ephemeral relay identity and workload on stdin. No raw responses in reports.
'use strict';
const https = require('node:https');
const http2 = require('node:http2');
const os = require('node:os');
const {Worker, isMainThread, parentPort} = require('node:worker_threads');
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
const maxGeneratorWorkers = 8;
const pathTimingFields = ['toOriginMs', 'uploadMs', 'originMs', 'toHeadersMs', 'receiveMs', 'totalMs'];
const pathTimingEtag = /^"((?:0|[1-9][0-9]{0,19})):((?:0|[1-9][0-9]{0,19})):((?:0|[1-9][0-9]{0,19}))"$/;
// Histogram records are microseconds (see record()), so this is a fixed 60 s
// ceiling expressed in that unit. The caller request deadline is 30 s.
const pathTimingHistogramHighest = 60_000_000;
const pathTimingMaxDurationNs = BigInt(pathTimingHistogramHighest) * 1000n;
const limit = (n, min, max) => Number.isSafeInteger(n) && min <= n && n <= max;

function validate(c) {
  const local = c.target === 'local';
  const generatorWorkers = c.generatorWorkers === undefined ? 1 : c.generatorWorkers;
  const selectors = { local: ['group', 'a', 'b'], aws: ['group'], laptop: ['l'] };
  if (!Object.hasOwn(selectors, c.target) || !selectors[c.target].includes(c.selector) ||
      !profiles.has(c.profile) || !['reuse', 'fresh', 'h2'].includes(c.connection) ||
      (c.h2WindowKiB != null && (c.connection !== 'h2' ||
        (c.h2WindowKiB !== 0 && !limit(c.h2WindowKiB, 64, 8192)))) ||
      typeof c.id !== 'string' || typeof c.service !== 'string' || typeof c.bearer !== 'string' ||
      !uuid.test(c.id) || !uuid.test(c.service) || !/^[A-Za-z0-9._-]{1,8192}$/.test(c.bearer) ||
      (c.pathTiming !== undefined && typeof c.pathTiming !== 'boolean') ||
      (c.pathTiming === true && !local) ||
      !limit(c.phase, 0, 47) || !limit(c.concurrency, 1, local ? 128 : 4) ||
      !limit(generatorWorkers, 1, maxGeneratorWorkers) || generatorWorkers > c.concurrency ||
      !limit(c.warmup, 0, local ? 256 : 4) || !limit(c.seconds, 0, local ? 600 : 360) ||
      (local ? !limit(c.rate, 0, localRate) : !limit(c.rate, 1, liveRate)) ||
      !limit(c.requests, 0, local ? maxLocalCalls : 256) || Boolean(c.requests) === Boolean(c.seconds) ||
      (c.requests && c.requests < c.concurrency)) throw Error('invalid plan');
  if (generatorWorkers > 1 && !(local && c.connection === 'h2' && c.seconds > 0)) {
    throw Error('parallel mode is local timed HTTP/2 only');
  }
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

// Node's normalized response headers can discard repeated ETags. Check
// the raw field list for both HTTP versions before accepting a sample.
function timingHeader(fields) {
  if (!Array.isArray(fields) || fields.length % 2) return null;
  let value;
  for (let i = 0; i < fields.length; i += 2) {
    if (typeof fields[i] !== 'string') return null;
    if (fields[i].toLowerCase() !== 'etag') continue;
    if (value !== undefined || typeof fields[i + 1] !== 'string') return null;
    value = fields[i + 1];
  }
  return value;
}

// The synthetic origin sends one strong, quoted ETag containing the three
// monotonic timestamps needed to split a successful local request. Keep this
// parser deliberately narrower than HTTP's general entity-tag grammar: a
// forwarded, weak, duplicated or decorated header must not become timing data.
function parsePathTiming(value, startedNs, headersNs) {
  if (typeof value !== 'string') return null;
  const match = pathTimingEtag.exec(value);
  if (!match) return null;
  let entryNs, bodyNs, readyNs;
  try {
    [entryNs, bodyNs, readyNs] = match.slice(1).map(BigInt);
  } catch {
    return null;
  }
  if (entryNs < 0n || bodyNs < 0n || readyNs < 0n ||
      entryNs > bodyNs || bodyNs > readyNs) return null;
  if (startedNs !== undefined || headersNs !== undefined) {
    if (typeof startedNs !== 'bigint' || typeof headersNs !== 'bigint' ||
        startedNs < 0n || headersNs < startedNs || entryNs < startedNs || readyNs > headersNs) {
      return null;
    }
  }
  return {entryNs, bodyNs, readyNs};
}

function pathTimingHistogram() {
  return createHistogram({highest:pathTimingHistogramHighest, figures:3});
}

function newPathTimingAggregate() {
  return {
    count:0,
    sums:Object.fromEntries(pathTimingFields.map(field => [field, 0n])),
    histograms:Object.fromEntries(pathTimingFields.map(field => [field, pathTimingHistogram()])),
  };
}

function pathTimingDurations(timing, startedNs, headersNs, validatedNs) {
  if (!timing || typeof startedNs !== 'bigint' || typeof headersNs !== 'bigint' ||
      typeof validatedNs !== 'bigint' || validatedNs < headersNs) return null;
  const durations = {
    toOriginMs: timing.entryNs - startedNs,
    uploadMs: timing.bodyNs - timing.entryNs,
    originMs: timing.readyNs - timing.bodyNs,
    toHeadersMs: headersNs - timing.readyNs,
    receiveMs: validatedNs - headersNs,
    totalMs: validatedNs - startedNs,
  };
  if (Object.values(durations).some(value => value < 0n || value > pathTimingMaxDurationNs)) {
    return null;
  }
  return durations;
}

function addPathTiming(aggregate, durations) {
  if (!aggregate || !durations || aggregate.count >= maxLocalCalls) throw Error('invalid path timing');
  for (const field of pathTimingFields) {
    const value = durations[field];
    if (typeof value !== 'bigint' || value < 0n || value > pathTimingMaxDurationNs) {
      throw Error('invalid path timing');
    }
    aggregate.sums[field] += value;
    record(aggregate.histograms[field], Number(value) / 1e6);
  }
  ++aggregate.count;
}

function pathTimingStats(aggregate) {
  if (!aggregate || !Number.isSafeInteger(aggregate.count) || aggregate.count < 0 ||
      aggregate.count > maxLocalCalls) throw Error('invalid path timing aggregate');
  const output = {count:aggregate.count};
  for (const field of pathTimingFields) {
    const histogram = aggregate.histograms?.[field];
    const sum = aggregate.sums?.[field];
    if (!histogram || histogram.count !== aggregate.count || typeof sum !== 'bigint' || sum < 0n) {
      throw Error('invalid path timing aggregate');
    }
    const values = stats(histogram);
    const percentile = value => value === null ? null : round(value);
    output[field] = {
      mean:aggregate.count ? round(Number(sum) / 1e6 / aggregate.count) : null,
      p50:percentile(values.p50), p95:percentile(values.p95),
      p99:percentile(values.p99), max:percentile(values.max),
    };
  }
  return output;
}

function pathTimingWire(aggregate) {
  if (!aggregate) return undefined;
  return {count:aggregate.count, sums:aggregate.sums, histograms:aggregate.histograms};
}

function mergePathTiming(target, source, expectedCount) {
  if (!source || !Number.isSafeInteger(source.count) || source.count < 0 ||
      source.count !== expectedCount || !source.sums || !source.histograms) {
    throw Error('invalid worker path timing');
  }
  const expected = target.count + source.count;
  if (expected > maxLocalCalls) throw Error('invalid worker path timing');
  for (const field of pathTimingFields) {
    const sum = source.sums[field];
    const histogram = source.histograms[field];
    if (typeof sum !== 'bigint' || sum < 0n || sum > pathTimingMaxDurationNs * BigInt(source.count) ||
        !histogram || histogram.count !== source.count || histogram.exceeds ||
        target.histograms[field].count !== target.count) {
      throw Error('invalid worker path timing');
    }
  }
  for (const field of pathTimingFields) {
    const sum = source.sums[field];
    const histogram = source.histograms[field];
    target.sums[field] += sum;
    addHistogram(target.histograms[field], histogram);
  }
  target.count = expected;
}

function requester(c, sizes) {
  const { uploadBytes, downloadBytes } = sizes;
  const local = c.target === 'local';
  const pathTimingEnabled = local && c.pathTiming === true;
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
    let originTiming, headersNs;
    const started = performance.now();
    const startedNs = pathTimingEnabled ? process.hrtime.bigint() : undefined;
    let req, reusedH2 = false;
    const timer = setTimeout(() => finish('TIMEOUT'), 30000);
    function finish(error, exit, execution) {
      if (done) return;
      let measuredTiming;
      if (!error && pathTimingEnabled) {
        measuredTiming = pathTimingDurations(originTiming, startedNs, headersNs, process.hrtime.bigint());
        if (!measuredTiming) {
          error = 'INVALID_BODY';
          exit = undefined;
          execution = undefined;
        }
      }
      done = true;
      clearTimeout(timer);
      if (error && req && !req.destroyed) req.destroy();
      const result = {error, exit, elapsed:performance.now() - started, ttfb, gap, handshake,
        reused:reusedH2 || req?.reusedSocket, connected, execution};
      if (measuredTiming) result.pathTiming = measuredTiming;
      resolve(result);
    }
    function established() {
      handshake = performance.now() - started;
      connected = true;
    }
    function receive(res, status, responseHeaders) {
      const receivedNs = status === 200 && pathTimingEnabled ? process.hrtime.bigint() : undefined;
      connected = true;
      last = performance.now();
      ttfb = last - started;
      let message = '';
      let invalidPathTiming = false;
      if (status === 200 && pathTimingEnabled) {
        headersNs = receivedNs;
        originTiming = parsePathTiming(timingHeader(responseHeaders), startedNs, headersNs);
        invalidPathTiming = !originTiming;
      }
      res.on('error', () => finish('INCOMPLETE'));
      res.on('aborted', () => finish('INCOMPLETE'));
      if (invalidPathTiming) return finish('INVALID_BODY');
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
      req.on('response', (h, _flags, raw) => receive(req, h[':status'], raw));
      req.on('close', () => finish('INCOMPLETE'));
    } else {
      req = https.request({...tls, host, port, agent, method, path, headers});
      req.on('socket', socket => {
        if (socket.connecting) socket.once('secureConnect', established);
        else connected = true;
      });
      req.on('response', res => receive(res, res.statusCode, res.rawHeaders));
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

async function runSingleStep(c) {
  const sizes = validate(c);
  const local = c.target === 'local';
  const metrics = local ? require('./http-load-metrics.cjs') : null;
  const {send, close} = requester(c, sizes);
  const zeroExits = () => ({a:0, b:0, l:0});
  const samples = [], errors = {}, exits = zeroExits(), warmupExits = zeroExits(), intervals = [];
  const latency = createHistogram(), first = createHistogram(), tls = createHistogram();
  const transfer = createHistogram(), readGap = createHistogram();
  const window = createHistogram();
  const pathTimingAggregate = c.pathTiming ? newPathTimingAggregate() : null;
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
          if (pathTimingAggregate) addPathTiming(pathTimingAggregate, result.pathTiming);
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
      elapsedMs, attempted:next, ok, failed:next-ok, errors,
      rps:round(ok / seconds), bytesPerSecond:round(ok * (sizes.uploadBytes + sizes.downloadBytes) / seconds),
      latencyMs:stats(latency), ttfbMs:stats(first), tlsConnectMs:stats(tls), connections, reused, exits,
      exitRps, warmupExits, unknownPosts,
      bodyMs:stats(transfer), maxBodyGapMs:stats(readGap),
      exitLatencyMs:Object.fromEntries(Object.entries(byExit).map(([key,h]) => [key,stats(h)])),
      eventLoopP99Ms:eventLoop.count ? round(eventLoop.percentile(99) / 1e6) : null,
      generatorCpuMs:round((spent.user + spent.system) / 1000),
      generatorPeakRssKiB:process.resourceUsage().maxRSS,
      intervals,
      ...(pathTimingAggregate ? {pathTiming:pathTimingStats(pathTimingAggregate)} : {}),
      ...(summary ? {metrics:summary} : {}), failures:[...failures],
    };
  } finally {
    active = false;
    eventLoop.disable();
    close();
  }
}

const PARALLEL_ACTIVE = 0;
const PARALLEL_NEXT = 1;
const PARALLEL_WARMUP = 2;
const PARALLEL_IN_FLIGHT = 3;
const PARALLEL_PEAK = 4;
const PARALLEL_STOP_REASON = 5;
// The first six 32-bit counters precede one aligned nanosecond timestamp.
const PARALLEL_CLOCK_OFFSET = 6 * Int32Array.BYTES_PER_ELEMENT;
const PARALLEL_SHARED_BYTES = PARALLEL_CLOCK_OFFSET + BigInt64Array.BYTES_PER_ELEMENT;
const parallelFatalErrors = new Set([
  'LOCAL_PORT', 'AUTH', 'WRONG_EXIT', 'INVALID_BODY', 'HTTP_4XX', 'OVERSIZE_ERROR',
  'UNEXPECTED_STATUS',
]);

function parallelZeroExits() { return {a:0, b:0, l:0}; }

// The receiver only reads completed histograms from worker messages.
// Use Node's native addition so percentile weights follow receipt counts.
// Store fewer significant digits for the bounded one-second summaries.
function intervalHistogram() {
  return createHistogram({highest: 1_000_000_000, figures: 2});
}
function parallelHistograms(pathTiming = false) {
  const histograms = {
    latency:createHistogram(), first:createHistogram(), tls:createHistogram(),
    transfer:createHistogram(), readGap:createHistogram(),
    byExit:{a:createHistogram(), b:createHistogram(), l:createHistogram()},
  };
  if (pathTiming) histograms.pathTiming = newPathTimingAggregate();
  return histograms;
}

function addHistogram(target, source) {
  if (!source || !Number.isSafeInteger(source.count) || source.count < 0 ||
      target.count + source.count > maxLocalCalls || source.exceeds) {
    throw Error('invalid parallel histogram');
  }
  const expected = target.count + source.count;
  if (source.count) target.add(source);
  if (target.count !== expected || target.exceeds) throw Error('incomplete histogram merge');
}

function claimParallelIndex(state, slot, limitValue) {
  let current = Atomics.load(state, slot);
  while (current < limitValue) {
    if (Atomics.compareExchange(state, slot, current, current + 1) === current) return current;
    current = Atomics.load(state, slot);
  }
  return null;
}

function updateParallelPeak(state, current) {
  let previous = Atomics.load(state, PARALLEL_PEAK);
  while (current > previous) {
    const observed = Atomics.compareExchange(state, PARALLEL_PEAK, previous, current);
    if (observed === previous) return;
    previous = observed;
  }
}

function stopParallel(state) {
  Atomics.compareExchange(state, PARALLEL_STOP_REASON, 0, 1);
  Atomics.store(state, PARALLEL_ACTIVE, 0);
}

function sharedClock(state) {
  return new BigInt64Array(state.buffer, PARALLEL_CLOCK_OFFSET, 1);
}

// Claim only due start times. A slow request, a GC pause or a rotation must
// not accumulate a backlog of starts to be replayed at line rate.
function parallelPacer(state, rate, deadline) {
  const clock = sharedClock(state);
  const period = rate ? (1_000_000_000n + BigInt(rate) - 1n) / BigInt(rate) : 0n;
  const maxLag = period * BigInt(Math.max(1, Math.ceil(rate / 1000)));
  return async () => {
    while (Atomics.load(state, PARALLEL_ACTIVE)) {
      const next = Atomics.load(clock, 0);
      const now = process.hrtime.bigint();
      if (deadline && (now >= deadline || next >= deadline)) return false;
      if (now < next) {
        await delay(Math.min(25, Math.max(1, Number((next - now) / 1_000_000n))));
        continue;
      }
      if (!period) return true;
      const slot = now - next >= maxLag ? now : next;
      if (Atomics.compareExchange(clock, 0, next, slot + period) === next) return true;
    }
    return false;
  };
}

function postWorkerInterval(workerId, phase, bucket) {
  parentPort.postMessage({
    type:'interval', workerId, phase, second:bucket.second, ok:bucket.ok, failed:bucket.failed,
    exits:bucket.exits, histogram:bucket.histogram,
  });
}

function emptyParallelWorkerResult(workerId, phase, pathTiming = false) {
  const histograms = parallelHistograms(pathTiming);
  return {
    type:'done', workerId, phase, attempted:0, ok:0, failed:0, errors:{}, exits:parallelZeroExits(),
    warmupExits:parallelZeroExits(), unknownPosts:0, connections:0, reused:0,
    lastCompletionNs:0n, intervalsSent:0, eventLoopP99Ms:null, histograms,
    ...(pathTiming ? {pathTiming:pathTimingWire(histograms.pathTiming)} : {}), failures:[],
  };
}

async function performWorkerWarmup(workerId, c, sizes, state, request) {
  const warmupExits = parallelZeroExits();
  const failures = [];
  const pace = parallelPacer(state, c.rate);
  while (Atomics.load(state, PARALLEL_ACTIVE)) {
    const index = claimParallelIndex(state, PARALLEL_WARMUP, c.warmup);
    if (index === null || !await pace()) break;
    let warm;
    try {
      warm = await request.send(c.phase + 50, index);
    } catch {
      warm = {error:'CONNECTION'};
    }
    if (warm.error) {
      failures.push('WARMUP', warm.error);
      if (sizes.uploadBytes && warm.execution !== 'not_dispatched') failures.push('WARMUP_POST_UNKNOWN');
      stopParallel(state);
      break;
    }
    if (warm.exit) ++warmupExits[warm.exit];
  }
  parentPort.postMessage({type:'warmupDone', workerId, phase:c.phase, warmupExits, failures:[...new Set(failures)]});
}

function mergeParallelError(errors, code, amount = 1) {
  if (!Number.isSafeInteger(amount) || amount < 0 || amount > maxLocalCalls) throw Error('parallel error count');
  errors[code] = (errors[code] || 0) + amount;
}

async function performWorkerMeasurement(workerId, c, sizes, state, request, command) {
  const histograms = parallelHistograms(c.pathTiming === true);
  const exits = parallelZeroExits();
  const errors = {};
  const failures = new Set();
  let bucket;
  const eventLoop = monitorEventLoopDelay({resolution:10});
  const workerConcurrency = command.workerConcurrency;
  const startNs = command.startNs;
  const deadlineNs = command.deadlineNs;
  const ceiling = command.ceiling;
  const local = c.target === 'local';
  let attempted = 0, ok = 0, unknownPosts = 0, connections = 0, reused = 0;
  let lastCompletionNs = 0n, consecutive = 0, intervalsSent = 0;
  function flushInterval() {
    if (!bucket) return;
    postWorkerInterval(workerId, c.phase, bucket);
    ++intervalsSent;
  }
  const recordCompletion = (result, finishedNs) => {
    // Each worker records completions synchronously against a monotonic
    // clock. There can only be one unfinished interval in that worker.
    lastCompletionNs = finishedNs;
    const second = Math.min(maxIntervals - 1, Number((finishedNs - startNs) / 1_000_000_000n));
    if (bucket?.second !== second) {
      flushInterval();
      bucket = {second, ok:0, failed:0, exits:parallelZeroExits(), histogram:intervalHistogram()};
    }
    if (result.error) {
      ++bucket.failed;
      mergeParallelError(errors, result.error);
      if (sizes.uploadBytes && result.execution !== 'not_dispatched') ++unknownPosts;
    } else {
      if (c.pathTiming) addPathTiming(histograms.pathTiming, result.pathTiming);
      ++bucket.ok;
      ++bucket.exits[result.exit];
      ++ok;
      ++exits[result.exit];
      record(histograms.latency, result.elapsed);
      record(histograms.byExit[result.exit], result.elapsed);
      record(histograms.first, result.ttfb);
      record(bucket.histogram, result.elapsed);
      record(histograms.transfer, result.elapsed - result.ttfb);
      record(histograms.readGap, result.gap);
    }
    if (result.connected && result.reused) ++reused;
    if (result.handshake !== undefined) {
      ++connections;
      record(histograms.tls, result.handshake);
    }
  };

  const pace = parallelPacer(state, c.rate, deadlineNs);
  while (process.hrtime.bigint() < startNs) {
    await delay(Math.max(1, Number((startNs - process.hrtime.bigint()) / 1_000_000n)));
  }
  eventLoop.enable();
  async function loop() {
    while (Atomics.load(state, PARALLEL_ACTIVE)) {
      if (process.hrtime.bigint() >= deadlineNs) break;
      if (c.rate && !await pace()) break;
      const index = claimParallelIndex(state, PARALLEL_NEXT, ceiling);
      if (index === null) break;
      if (!Atomics.load(state, PARALLEL_ACTIVE) || process.hrtime.bigint() >= deadlineNs) break;
      const inFlight = Atomics.add(state, PARALLEL_IN_FLIGHT, 1) + 1;
      updateParallelPeak(state, inFlight);
      let result;
      try {
        result = await request.send(c.phase, index);
      } catch {
        result = {error:'CONNECTION'};
      } finally {
        Atomics.sub(state, PARALLEL_IN_FLIGHT, 1);
      }
      const finishedNs = process.hrtime.bigint();
      ++attempted;
      recordCompletion(result, finishedNs);
      if (result.error) {
        if (!local || ++consecutive >= 24 || parallelFatalErrors.has(result.error)) {
          failures.add(result.error);
          stopParallel(state);
        }
      } else {
        consecutive = 0;
      }
    }
  }

  try {
    await Promise.all(Array.from({length:workerConcurrency}, () => loop()));
  } catch {
    failures.add('WORKER_FAILURE');
    stopParallel(state);
  }
  eventLoop.disable();
  flushInterval();
  return {
    type:'done', workerId, phase:c.phase, attempted, ok, failed:attempted - ok, errors, exits,
    warmupExits:parallelZeroExits(), unknownPosts, connections, reused, lastCompletionNs,
    intervalsSent, eventLoopP99Ms:eventLoop.count ? round(eventLoop.percentile(99) / 1e6) : null,
    histograms, ...(c.pathTiming ? {pathTiming:pathTimingWire(histograms.pathTiming)} : {}),
    failures:[...failures],
  };
}

function receiveWorkerMessage() {
  return new Promise((resolve, reject) => {
    const onMessage = value => { cleanup(); resolve(value); };
    const onError = error => { cleanup(); reject(error); };
    const cleanup = () => {
      parentPort.off('message', onMessage);
      parentPort.off('messageerror', onError);
    };
    parentPort.once('message', onMessage);
    parentPort.once('messageerror', onError);
  });
}

async function workerThreadMain() {
  const config = await receiveWorkerMessage();
  if (!config || config.type !== 'config' || !Number.isSafeInteger(config.workerId) ||
      !config.c || !config.sizes || !(config.sharedBuffer instanceof SharedArrayBuffer)) throw Error('worker config');
  const state = new Int32Array(config.sharedBuffer);
  const request = requester(config.c, config.sizes);
  try {
    parentPort.postMessage({type:'ready', workerId:config.workerId});
    const warmup = await receiveWorkerMessage();
    if (!warmup || warmup.type !== 'warmup') throw Error('worker warmup');
    await performWorkerWarmup(config.workerId, config.c, config.sizes, state, request);
    const command = await receiveWorkerMessage();
    if (!command || command.type !== 'measure') throw Error('worker measure');
    if (command.abort) {
      parentPort.postMessage(emptyParallelWorkerResult(config.workerId, config.c.phase, config.c.pathTiming === true));
      return;
    }
    const result = await performWorkerMeasurement(config.workerId, config.c, config.sizes, state, request, command);
    parentPort.postMessage(result);
  } finally {
    request.close();
  }
}

async function runParallelStep(c, sizes, callerOnly) {
  const metrics = callerOnly ? null : require('./http-load-metrics.cjs');
  const local = c.target === 'local';
  const workerCount = c.generatorWorkers;
  const state = new Int32Array(new SharedArrayBuffer(PARALLEL_SHARED_BYTES));
  Atomics.store(state, PARALLEL_ACTIVE, 1);
  const workers = [];
  const warmupExits = parallelZeroExits();
  const aggregate = {
    attempted:0, ok:0, unknownPosts:0, connections:0, reused:0, exits:parallelZeroExits(),
    errors:{}, failures:new Set(), histograms:parallelHistograms(), intervals:new Map(),
    lastIntervalByWorker:new Map(), intervalMessagesByWorker:new Map(), completedWorkers:0,
    lastCompletionNs:0n, eventLoopP99Ms:null,
  };
  if (c.pathTiming) aggregate.pathTiming = newPathTimingAggregate();
  const workerConcurrency = Array.from({length:workerCount}, (_, id) =>
    Math.floor(c.concurrency / workerCount) + (id < c.concurrency % workerCount ? 1 : 0));
  let phaseType = null, phaseCount = 0, phaseResolve, phaseReject, phaseTimer;
  let fatal = false;
  let stopping = false;
  const finishPhase = () => {
    if (phaseCount !== workerCount || !phaseResolve) return;
    clearTimeout(phaseTimer);
    const resolve = phaseResolve;
    phaseType = phaseResolve = phaseReject = null;
    resolve();
  };
  const failPhase = error => {
    if (!phaseReject) return;
    clearTimeout(phaseTimer);
    const reject = phaseReject;
    phaseType = phaseResolve = phaseReject = null;
    reject(error);
  };
  const waitPhase = type => new Promise((resolve, reject) => {
    phaseType = type; phaseCount = 0; phaseResolve = resolve; phaseReject = reject;
    phaseTimer = setTimeout(() => {
      phaseType = phaseResolve = phaseReject = null;
      reject(Error('parallel worker timeout'));
    }, 750_000);
  });
  const mergeInterval = message => {
    if (!Number.isSafeInteger(message.workerId) || message.workerId < 0 || message.workerId >= workerCount ||
        message.phase !== c.phase || !Number.isSafeInteger(message.second) ||
        message.second < 0 || message.second >= maxIntervals || !message.exits ||
        !Number.isSafeInteger(message.ok) || !Number.isSafeInteger(message.failed)) throw Error('parallel interval');
    const previous = aggregate.lastIntervalByWorker.get(message.workerId);
    if (previous !== undefined && message.second <= previous) throw Error('parallel interval order');
    aggregate.lastIntervalByWorker.set(message.workerId, message.second);
    const expected = parallelZeroExits();
    for (const key of Object.keys(expected)) {
      if (!Number.isSafeInteger(message.exits[key]) || message.exits[key] < 0) throw Error('parallel interval exits');
      expected[key] = message.exits[key];
    }
    if (expected.a + expected.b + expected.l !== message.ok) throw Error('parallel interval count');
    if (message.ok + message.failed > maxLocalCalls) throw Error('parallel interval bound');
    if (!message.histogram || message.histogram.count !== message.ok) throw Error('parallel interval histogram');
    aggregate.intervalMessagesByWorker.set(message.workerId,
      (aggregate.intervalMessagesByWorker.get(message.workerId) || 0) + 1);
    let bucket = aggregate.intervals.get(message.second);
    if (!bucket) {
      bucket = {second:message.second, ok:0, failed:0, exits:parallelZeroExits(), histogram:intervalHistogram()};
      aggregate.intervals.set(message.second, bucket);
    }
    bucket.ok += message.ok;
    bucket.failed += message.failed;
    for (const key of Object.keys(expected)) bucket.exits[key] += expected[key];
    addHistogram(bucket.histogram, message.histogram);
  };
  const handleMessage = (workerId, message) => {
    if (!message || message.workerId !== workerId) return failPhase(Error('parallel worker identity'));
    try {
      if (message.type === 'interval') return mergeInterval(message);
      if (message.type === 'fatal') {
        fatal = true;
        stopParallel(state);
        return failPhase(Error('parallel worker failure'));
      }
      if (message.type !== phaseType) return failPhase(Error('parallel worker phase'));
      ++phaseCount;
      if (message.type === 'warmupDone') {
        for (const key of Object.keys(warmupExits)) warmupExits[key] += message.warmupExits[key] || 0;
        for (const failure of message.failures || []) aggregate.failures.add(failure);
      } else if (message.type === 'done') {
        if (!Number.isSafeInteger(message.attempted) || message.attempted < 0 ||
            !Number.isSafeInteger(message.ok) || message.ok < 0 || message.ok > message.attempted ||
            message.failed !== message.attempted - message.ok ||
            !Number.isSafeInteger(message.intervalsSent) || message.intervalsSent < 0 ||
            (aggregate.intervalMessagesByWorker.get(workerId) || 0) !== message.intervalsSent) {
          throw Error('parallel worker accounting');
        }
        const exitCount = Object.values(message.exits || {}).reduce((sum, value) => sum + value, 0);
        const errorCount = Object.values(message.errors || {}).reduce((sum, value) => sum + value, 0);
        if (exitCount !== message.ok || errorCount !== message.failed ||
            message.unknownPosts > message.failed || !Number.isSafeInteger(message.unknownPosts) ||
            message.unknownPosts < 0) throw Error('parallel worker receipts');
        for (const key of ['latency','first','transfer','readGap']) {
          if (!message.histograms?.[key] || message.histograms[key].count !== message.ok) {
            throw Error('parallel worker histogram');
          }
        }
        for (const key of Object.keys(aggregate.histograms.byExit)) {
          if (!message.histograms?.byExit?.[key] ||
              message.histograms.byExit[key].count !== message.exits[key]) {
            throw Error('parallel worker exit histogram');
          }
        }
        if (c.pathTiming) mergePathTiming(aggregate.pathTiming, message.pathTiming, message.ok);
        ++aggregate.completedWorkers;
        aggregate.attempted += message.attempted;
        aggregate.ok += message.ok;
        aggregate.unknownPosts += message.unknownPosts;
        aggregate.connections += message.connections;
        aggregate.reused += message.reused;
        aggregate.lastCompletionNs = message.lastCompletionNs > aggregate.lastCompletionNs
          ? message.lastCompletionNs : aggregate.lastCompletionNs;
        for (const key of Object.keys(aggregate.exits)) aggregate.exits[key] += message.exits[key];
        for (const [key, amount] of Object.entries(message.errors)) mergeParallelError(aggregate.errors, key, amount);
        for (const failure of message.failures || []) aggregate.failures.add(failure);
        for (const key of ['latency','first','tls','transfer','readGap']) {
          addHistogram(aggregate.histograms[key], message.histograms[key]);
        }
        if (message.eventLoopP99Ms !== null &&
            (!Number.isFinite(message.eventLoopP99Ms) || message.eventLoopP99Ms < 0)) {
          throw Error('parallel worker event loop');
        }
        if (message.eventLoopP99Ms !== null) {
          // A busy worker can stall even when the other workers are idle.
          aggregate.eventLoopP99Ms = aggregate.eventLoopP99Ms === null
            ? message.eventLoopP99Ms : Math.max(aggregate.eventLoopP99Ms, message.eventLoopP99Ms);
        }
        for (const key of Object.keys(aggregate.histograms.byExit)) {
          addHistogram(aggregate.histograms.byExit[key], message.histograms.byExit[key]);
        }
      }
      finishPhase();
    } catch {
      fatal = true;
      stopParallel(state);
      failPhase(Error('parallel worker result'));
    }
  };
  workers.push(...Array.from({length:workerCount}, (_, workerId) => {
    // Do not inherit node:test's runner flags when a unit test exercises the
    // parallel path; the worker is this script's private protocol endpoint.
    const worker = new Worker(__filename, {
      execArgv:process.execArgv.filter(argument => !argument.startsWith('--test')),
    });
    worker.on('message', message => handleMessage(workerId, message));
    worker.on('error', () => {
      fatal = true;
      stopParallel(state);
      failPhase(Error('parallel worker failure'));
    });
    worker.on('exit', code => {
      if (code !== 0 && !fatal && !stopping) {
        fatal = true;
        stopParallel(state);
        failPhase(Error('parallel worker exit'));
      }
    });
    const workerConfig = {...c, generatorWorkers:1, concurrency:workerConcurrency[workerId]};
    worker.postMessage({type:'config', workerId, c:workerConfig, sizes, sharedBuffer:state.buffer});
    return worker;
  }));

  let polling, sampler;
  const samples = [];
  const sample = async () => {
    if (!metrics) return;
    try {
      const value = await metrics.sample(c.metricsPort);
      if (samples.length < maxMetricSamples) samples.push(value);
      else samples[maxMetricSamples - 1] = value;
    } catch (error) {
      aggregate.failures.add('METRICS_UNAVAILABLE');
      if (error.code === 'LOCAL_PORT') {
        aggregate.failures.add('LOCAL_PORT');
        stopParallel(state);
      }
    }
  };
  let summary;
  let startNs = 0n, deadlineNs = 0n;
  let cpu;
  try {
    await waitPhase('ready');
    const warmupDone = waitPhase('warmupDone');
    for (const worker of workers) worker.postMessage({type:'warmup'});
    await warmupDone;
    if (aggregate.failures.has('WARMUP')) {
      stopParallel(state);
    } else {
      await sample();
      startNs = process.hrtime.bigint() + 100_000_000n;
      deadlineNs = startNs + BigInt(c.seconds) * 1_000_000_000n;
      Atomics.store(sharedClock(state), 0, startNs);
      cpu = process.cpuUsage();
      // The shared allocator is the one receipt ceiling for all workers. A
      // paced plan may have more nominal slots than the local safety cap, but
      // it must never claim beyond that cap.
      const ceiling = c.rate ? Math.min(maxLocalCalls, c.rate * c.seconds) : maxLocalCalls;
      if (metrics) sampler = setInterval(() => {
        if (!polling) polling = sample().finally(() => { polling = null; });
      }, 1000);
      const done = waitPhase('done');
      for (const worker of workers) worker.postMessage({
        type:'measure', startNs, deadlineNs, ceiling, workerConcurrency:workerConcurrency[workers.indexOf(worker)], abort:false,
      });
      await done;
      clearInterval(sampler);
      sampler = undefined;
      if (polling) await polling;
      if (samples.length && Date.now() <= samples.at(-1).at) await delay(2);
      await sample();
      if (samples.length >= 2) {
        try {
          summary = metrics.summarize(samples);
          if (summary.sampled.ready.min !== 1 || summary.sampled.deviceSessions.min !== 2) {
            aggregate.failures.add('EXIT_NOT_READY');
          }
        } catch { aggregate.failures.add('METRICS_INVALID'); }
      }
    }
    if (aggregate.failures.has('WARMUP')) {
      const done = waitPhase('done');
      for (const worker of workers) worker.postMessage({type:'measure', abort:true});
      await done;
    }
  } catch {
    fatal = true;
    stopParallel(state);
    aggregate.failures.add('WORKER_FAILURE');
    if (phaseReject) failPhase(Error('parallel worker failure'));
  } finally {
    stopping = true;
    Atomics.store(state, PARALLEL_ACTIVE, 0);
    if (sampler) clearInterval(sampler);
    await Promise.all(workers.map(worker => worker.terminate().catch(() => undefined)));
  }

  const spent = cpu ? process.cpuUsage(cpu) : {user:0, system:0};
  const claimed = Atomics.load(state, PARALLEL_NEXT);
  const exhausted = claimed === maxLocalCalls && (!c.rate || c.rate * c.seconds > maxLocalCalls);
  let endNs = aggregate.lastCompletionNs;
  if (!startNs || Atomics.load(state, PARALLEL_STOP_REASON) || exhausted) {
    // A stopped run ends with the final in-flight response. Padding it to the
    // planned deadline invents idle seconds and understates the observed rate.
    aggregate.failures.add('INCOMPLETE_RUN');
    if (!endNs) endNs = process.hrtime.bigint();
  } else if (endNs < deadlineNs) {
    // A successful paced run can finish its last slot before the deadline.
    // Charge the entire plan in that case, plus any actual drain otherwise.
    endNs = deadlineNs;
  }
  const elapsedMs = Math.max(0.001, startNs ? Number(endNs - startNs) / 1e6 : 0);
  const intervalOk = [...aggregate.intervals.values()].reduce((sum, bucket) => sum + bucket.ok, 0);
  const intervalFailed = [...aggregate.intervals.values()].reduce((sum, bucket) => sum + bucket.failed, 0);
  if (aggregate.completedWorkers !== workerCount || intervalOk !== aggregate.ok ||
      intervalFailed !== aggregate.attempted - aggregate.ok) aggregate.failures.add('WORKER_FAILURE');
  if (aggregate.ok !== aggregate.attempted || !aggregate.ok) aggregate.failures.add('REQUEST_ERRORS');
  if (local && c.selector === 'group' && aggregate.ok >= 2 && (!aggregate.exits.a || !aggregate.exits.b)) {
    aggregate.failures.add('MISSING_EXIT');
  }
  const intervals = [...aggregate.intervals.values()].sort((a, b) => a.second - b.second).map(bucket => ({
    second:bucket.second, ok:bucket.ok, failed:bucket.failed, exits:bucket.exits, p95Ms:stats(bucket.histogram).p95,
  }));
  const seconds = elapsedMs / 1000;
  const exitRps = Object.fromEntries(Object.entries(aggregate.exits).map(([key, count]) => [key, round(count / seconds)]));
  const result = {
    profile:c.profile, phase:c.phase, ...sizes, concurrency:c.concurrency, generatorWorkers:workerCount,
    peakInFlight:Atomics.load(state, PARALLEL_PEAK), elapsedMs,
    attempted:aggregate.attempted, ok:aggregate.ok, failed:aggregate.attempted - aggregate.ok,
    errors:aggregate.errors, rps:round(aggregate.ok / seconds),
    bytesPerSecond:round(aggregate.ok * (sizes.uploadBytes + sizes.downloadBytes) / seconds),
    latencyMs:stats(aggregate.histograms.latency), ttfbMs:stats(aggregate.histograms.first),
    tlsConnectMs:stats(aggregate.histograms.tls), connections:aggregate.connections, reused:aggregate.reused,
    exits:aggregate.exits, exitRps, warmupExits, unknownPosts:aggregate.unknownPosts,
    bodyMs:stats(aggregate.histograms.transfer), maxBodyGapMs:stats(aggregate.histograms.readGap),
    exitLatencyMs:Object.fromEntries(Object.entries(aggregate.histograms.byExit).map(([key, h]) => [key,stats(h)])),
    eventLoopP99Ms:aggregate.eventLoopP99Ms,
    generatorCpuMs:round((spent.user + spent.system) / 1000),
    generatorPeakRssKiB:process.resourceUsage().maxRSS, intervals,
    ...(aggregate.pathTiming ? {pathTiming:pathTimingStats(aggregate.pathTiming)} : {}),
    ...(summary ? {metrics:summary} : {}), failures:[...aggregate.failures],
  };
  return result;
}

// Two whole-host readings bracket the step, including warm-up. Record only
// aggregate utilization so contention is visible without listing processes.
function hostTicks() {
  const cpus = os.cpus();
  let idle = 0, busy = 0;
  for (const {times} of cpus) {
    idle += times.idle;
    busy += times.user + times.nice + times.sys + times.irq;
  }
  return {cores:cpus.length, idle, busy};
}

async function timedStep(c, callerOnly) {
  const sizes = validate(c);
  const before = c.target === 'local' ? hostTicks() : null;
  const step = (c.generatorWorkers ?? 1) > 1 ? await runParallelStep(c, sizes, callerOnly) : await runSingleStep(c);
  if (before) {
    const after = hostTicks();
    const busy = after.busy - before.busy;
    const idle = after.idle - before.idle;
    if (before.cores === after.cores && busy >= 0 && idle >= 0 && busy + idle > 0) {
      step.hostBusyPercent = round(100 * busy / (busy + idle));
    }
  }
  return step;
}

function runStep(c) {
  return timedStep(c, false);
}

// A separate entry point just for the caller_capacity example. This is
// never a field of a normal load plan. Return totals, never exit rates.
async function callerControl(c) {
  if (c.target !== 'local' || c.connection !== 'h2' || c.selector !== 'a' || c.port !== c.metricsPort ||
      !['upload', 'download'].includes(c.profile) || c.phase !== 0 || c.warmup !== 64 ||
      c.concurrency !== 12 || c.rate !== 2950 || c.h2WindowKiB !== 5120 || c.pathTiming ||
      ![3, 6].includes(c.generatorWorkers) || ![2, 16].includes(c.seconds)) throw Error('invalid control');
  const s = await timedStep(c, true);
  if (s.failures.length || s.failed || s.unknownPosts || !s.ok || s.ok !== s.attempted ||
      s.exits.a !== s.ok || s.warmupExits.a !== c.warmup || s.peakInFlight > c.concurrency ||
      s.elapsedMs < c.seconds * 1000 || s.metrics) throw Error('incomplete control');
  return {count:s.ok, elapsedMs:s.elapsedMs, p95Ms:s.latencyMs.p95,
    callerCpuMs:s.generatorCpuMs, hostBusyPercent:s.hostBusyPercent};
}

module.exports = {validate, classify, stats, parsePathTiming, pathTimingStats, runStep};
if (!isMainThread) {
  // The parent sends all configuration over this private message channel. In
  // particular, credentials are never placed in workerData, argv or env.
  workerThreadMain().catch(() => {
    parentPort.postMessage({type:'fatal'});
  });
} else if (require.main === module) {
  (async () => {
    let raw = '';
    for await (const chunk of process.stdin) {
      raw += chunk;
      if (raw.length > 65536) throw Error('configuration');
    }
    const plan = JSON.parse(raw);
    const step = process.argv[2] === '--caller-control' ? await callerControl(plan) : await runStep(plan);
    process.stdout.write(JSON.stringify(step) + '\n');
  })().catch(() => {
    console.error('Load step setup, warm-up or metrics failed. Check the fixture and hybrid TLS.');
    process.exitCode = 2;
  });
}
