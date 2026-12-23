// Synthetic loopback origin for the real exit-node HTTP adapter. No caller
// data is reflected. The shared demo accepts only four fixed payload pairs.
'use strict';
const http = require('node:http');
const {setTimeout: delay} = require('node:timers/promises');

const FLEET = ['0:256', '65536:65536', '1048576:256', '0:4194304'];
const SHARED = new Set(FLEET);
const NAMES = {a:'aws-demo', b:'aws-demo-replica', l:'local-demo'};
const MAX_COUNTER = 1_000_000;
const SENSITIVE = new Set(['authorization', 'proxy-authorization', 'cookie', 'set-cookie',
  'x-authorization', 'x-service-id', 'x-destination-host', 'x-destination-scheme']);
const TRAFFIC = /^\/load\/(0|[1-9]\d?)\/(0|[1-9]\d{0,5})\?upload=(0|[1-9]\d{0,6})&download=(0|[1-9]\d{0,6})$/;
const inRange = (n, max) => Number.isSafeInteger(n) && n >= 0 && n <= max;

// Use the same bytes for a single profile and a slice of the fleet fixture.
// Keep the small probe compatible. Beyond it each complete word depends on
// its position so that replacing a block with an earlier copy fails validation.
function localPayload(size, fill) {
  const body = Buffer.alloc(size, fill);
  const seed = fill * 0x01010101;
  for (let offset = 256; offset + 4 <= size; offset += 4) {
    // Multiplication by an odd number gives distinct words modulo 2^32.
    const word = Math.imul(offset >>> 2, 0x9e3779b1) ^ seed;
    body.writeUInt32LE(word >>> 0, offset);
  }
  return body;
}

// A single 4 MiB write can queue the full reply on every busy socket.
// Stop on backpressure and never submit the same slice twice.
function sendBody(res, body) {
  const block = 64 * 1024;
  if (body.length <= block) return res.end(body);
  let offset = 0;
  function next() {
    if (res.destroyed || res.writableEnded) return;
    const part = body.subarray(offset, offset + block);
    offset += part.length;
    if (offset === body.length) return res.end(part);
    if (res.write(part)) setImmediate(next);
    else res.once('drain', next);
  }
  next();
}

function validFraming(headers, size) {
  // Hyper can stream the request to the configured service without a length.
  if (headers['transfer-encoding'] !== undefined) {
    return size > 0 && headers['transfer-encoding'] === 'chunked' && headers['content-length'] === undefined;
  }
  return (headers['content-length'] ?? '0') === String(size);
}

async function validBody(request, expected) {
  let read = 0;
  try {
    for await (const chunk of request) {
      if (read + chunk.length > expected.length) return 'rejected';
      if (!chunk.equals(expected.subarray(read, read + chunk.length))) return 'rejected';
      read += chunk.length;
    }
  } catch {
    return 'aborted';
  }
  return read === expected.length ? 'accepted' : (request.aborted || !request.complete ? 'aborted' : 'rejected');
}

function createOrigin({label, uploadBytes, downloadBytes, delayMs, close = false, pathTiming = false,
  allProfiles = false}) {
  const shared = !allProfiles && uploadBytes === undefined && downloadBytes === undefined;
  const allPair = allProfiles && ((uploadBytes === undefined && downloadBytes === undefined) ||
    (uploadBytes === 0 && downloadBytes === 0));
  if (typeof close !== 'boolean' || typeof pathTiming !== 'boolean' ||
      typeof allProfiles !== 'boolean' || pathTiming && shared || !Object.hasOwn(NAMES, label) ||
      !inRange(delayMs, 2000) || allProfiles && !allPair ||
      (!shared && !allProfiles && (!inRange(uploadBytes, 1048576) || !inRange(downloadBytes, 8388608)))) {
    throw Error('Invalid synthetic origin');
  }
  const name = shared || label === 'l' ? NAMES[label] : 'local-demo-' + label;
  // One reusable buffer per direction, never one allocation per large transfer.
  const payload = shared ? Buffer.alloc : localPayload;
  const upload = payload(shared || allProfiles ? 1048576 : uploadBytes, 0x78);
  const download = payload(shared || allProfiles ? 4194304 : downloadBytes, 0x7a);
  const phases = {}, receipts = {};
  const responseCounters = pathTiming ? {
    clientErrors: 0,
    droppedConnections: 0,
    phases: {},
  } : undefined;
  const seenSockets = new WeakSet();
  // `invalid` remains the legacy 400 counter; rejected also includes bounded
  // capacity refusals, while aborted is reserved for interrupted request bodies.
  const counters = {aborted:0, rejected:0};
  let invalid = 0, active = 0, stopping = false;
  let drained;

  function increment(name) {
    if (counters[name] < MAX_COUNTER) ++counters[name];
  }

  function incrementInvalid() {
    if (invalid < MAX_COUNTER) ++invalid;
  }

  // One compact array per accepted phase fits the bounded receipt pipe:
  // heads queued, finish, close before headers, close after headers.
  // Only the last three are mutually exclusive. An HTTP finish means
  // Node handed the response to the OS. The caller checks receipt.
  function trackResponse(phase, res) {
    const counts = responseCounters.phases[phase] ??= [0, 0, 0, 0];
    let terminal = false;
    function end(index) {
      if (terminal) return;
      terminal = true;
      if (counts[index] < MAX_COUNTER) ++counts[index];
    }
    // The peer may have gone away while we were reading the upload.
    if (res.destroyed) end(2);
    else {
      res.once('finish', () => end(1));
      res.once('close', () => end(res.headersSent ? 3 : 2));
    }
    return counts;
  }

  function mark(phase, index, socket) {
    const counts = phases[phase] ??= {received:0, unique:0, duplicates:0, connections:0};
    ++counts.received;
    if (shared) return;
    if (!seenSockets.has(socket)) {
      seenSockets.add(socket);
      ++counts.connections;
    }
    // A closed phase/index space bounds the ledger regardless of run time.
    const bits = receipts[phase] ??= new Uint8Array(125000);
    const offset = index >> 3, bit = 1 << (index & 7);
    if (bits[offset] & bit) ++counts.duplicates;
    else { bits[offset] |= bit; ++counts.unique; }
  }

  async function handle(req, res) {
    const pathEntry = pathTiming ? process.hrtime.bigint() : undefined;
    function reject(status = 400) {
      increment('rejected');
      if (status === 400) incrementInvalid();
      res.writeHead(status, {'content-length':0, connection:'close'}).end();
    }
    function abort() {
      increment('aborted');
      incrementInvalid();
      res.destroy();
    }
    if (stopping || Object.keys(req.headers).some(key => SENSITIVE.has(key) || key.startsWith('x-exit-node-'))) {
      return reject();
    }
    res.setHeader('cache-control', 'no-store');
    if (shared || close) res.setHeader('connection', 'close');
    // Only synthetic SDK status probes can use these fixed virtual hosts.
    // An accidental timed dispatch to an idle SDK must never count as an A
    // receipt, even though the two destinations share this loopback port.
    let statusName = name;
    if (!shared && req.headers.host?.startsWith('fleet-')) {
      const witness = /^(fleet-[0-3])\.invalid$/.exec(req.headers.host);
      if (!witness || label !== 'a' || req.url !== '/status?detail=1') return reject();
      statusName = witness[1];
    }
    if (['/', '/status', '/status?detail=1'].includes(req.url)) {
      if (!['HEAD','GET'].includes(req.method) || !validFraming(req.headers, 0)) return reject();
      const detail = req.url === '/status?detail=1' ? ', "path": "/status", "detail": 1' : '';
      const body = '{"status": "ok", "client": "' + statusName + '"' + detail + '}\n';
      res.writeHead(200, {'content-type':'application/json', 'content-length':body.length});
      return res.end(body);
    }
    const match = TRAFFIC.exec(req.url);
    if (!match) return reject();
    const [, phase, index, up, down] = match.map(Number);
    if (allProfiles) {
      // Warm-up uses phase + 50. Reject payload swaps even for other valid sizes.
      if (FLEET[phase >= 50 ? phase - 50 : phase] !== up + ':' + down) return reject();
    } else if (shared ? !SHARED.has(up + ':' + down) : up !== uploadBytes || down !== downloadBytes) return reject();
    if (req.method !== (up ? 'POST' : 'GET') || !validFraming(req.headers, up)) return reject();
    if (active >= (shared ? 8 : 128)) return reject(429);

    ++active;
    res.once('close', () => {
      if (--active === 0) drained?.();
    });
    if (up) {
      const body = await validBody(req, upload.subarray(0,up));
      if (body === 'aborted') return abort();
      if (body !== 'accepted') return reject();
    }
    const pathBody = pathTiming ? process.hrtime.bigint() : undefined;
    mark(phase, index, req.socket);
    const response = responseCounters && trackResponse(phase, res);
    if (delayMs) await delay(delayMs);
    if (res.destroyed) return;
    const prefix = label + ':' + phase + ':' + index + '\n';
    const responseHeaders = {
      'content-type':'application/octet-stream', 'content-length':prefix.length + down,
    };
    if (pathTiming) {
      const pathReady = process.hrtime.bigint();
      responseHeaders.etag = `\"${pathEntry}:${pathBody}:${pathReady}\"`;
    }
    res.writeHead(200, responseHeaders);
    if (response && response[0] < MAX_COUNTER) ++response[0];
    res.write(prefix);
    sendBody(res, download.subarray(0, down));
  }

  const server = http.createServer({maxHeaderSize:8192, headersTimeout:5000, requestTimeout:5000},
    (req, res) => handle(req, res).catch(() => {
      incrementInvalid();
      increment(req.aborted || !req.complete ? 'aborted' : 'rejected');
      res.destroy();
    }));
  server.maxConnections = shared ? 32 : 256;
  server.setTimeout(15000, socket => socket.destroy());
  if (responseCounters) {
    server.on('drop', () => {
      if (responseCounters.droppedConnections < MAX_COUNTER) ++responseCounters.droppedConnections;
    });
  }
  server.on('clientError', (_, socket) => {
    if (responseCounters && responseCounters.clientErrors < MAX_COUNTER) ++responseCounters.clientErrors;
    socket.destroy();
  });
  const summary = () => ({invalid, ...counters, phases, ...(responseCounters ? {responseCounters} : {})});
  server.shutdown = async () => {
    stopping = true;
    const timeout = setTimeout(() => server.closeAllConnections(), 5000);
    try { await new Promise(resolve => server.close(resolve)); }
    finally { clearTimeout(timeout); }
    // The server can close before a reset response emits 'close'. Drain
    // those callbacks before taking the final snapshot. A missing event
    // leaves an incomplete counter for the parent to reject.
    if (responseCounters && active) {
      await new Promise(resolve => {
        const deadline = setTimeout(resolve, 500);
        drained = () => { clearTimeout(deadline); resolve(); };
      });
      drained = undefined;
    }
    return summary();
  };
  return {server, summary};
}

async function main(argv) {
  const [port, label, upload, download, wait, ...flags] = argv;
  const options = new Set();
  for (const flag of flags) {
    if (!['--all', '--close', '--path-timing'].includes(flag) || options.has(flag)) {
      throw Error('Invalid origin arguments');
    }
    options.add(flag);
  }
  if (![port,upload,download,wait].every(n => /^(0|[1-9]\d*)$/.test(n)) ||
      !inRange(+port, 65535) || !+port || !['a','b'].includes(label)) throw Error('Invalid origin arguments');
  const {server, summary} = createOrigin({label, uploadBytes:+upload, downloadBytes:+download,
    delayMs:+wait, allProfiles:options.has('--all'), close:options.has('--close'),
    pathTiming:options.has('--path-timing')});
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(+port, '127.0.0.1', resolve);
  });
  process.stdout.write('ready\n');
  let input = '';
  let stopped = false;
  const writeSummary = () => {
    const text = JSON.stringify(summary());
    if (text.length > 16 * 1024) throw Error('receipt summary too large');
    process.stdout.write(text + '\n');
  };
  const handle = async command => {
    if (command === 'snapshot') {
      writeSummary();
      return false;
    }
    if (command === 'finish') {
      const final = await server.shutdown();
      stopped = true;
      const text = JSON.stringify(final);
      if (text.length > 16 * 1024) throw Error('receipt summary too large');
      process.stdout.write(text + '\n');
      return true;
    }
    throw Error('invalid receipt command');
  };
  try {
    for await (const chunk of process.stdin) {
      input += chunk;
      if (input.length > 64) throw Error('receipt command too long');
      let newline;
      while (!stopped && (newline = input.indexOf('\n')) !== -1) {
        const command = input.slice(0, newline);
        input = input.slice(newline + 1);
        if (await handle(command)) break;
      }
      if (stopped) break;
    }
    if (!stopped) {
      if (input) throw Error('receipt command must end with newline');
      await handle('finish');
    }
  } finally {
    if (!stopped) {
      stopped = true;
      await server.shutdown().catch(() => {});
    }
  }
}

module.exports = {createOrigin, localPayload};
if (require.main === module) {
  main(process.argv.slice(2)).catch(() => {
    console.error('Synthetic loopback origin unavailable.');
    process.exitCode = 2;
  });
}
