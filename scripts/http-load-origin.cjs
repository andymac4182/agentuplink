// Synthetic loopback origin for the real exit-node HTTP adapter. No caller
// data is reflected. The shared demo accepts only four fixed payload pairs.
'use strict';
const http = require('node:http');
const {setTimeout: delay} = require('node:timers/promises');

const SHARED = new Set(['0:256', '65536:65536', '1048576:256', '0:4194304']);
const NAMES = {a:'aws-demo', b:'aws-demo-replica', l:'local-demo'};
const MAX_COUNTER = 1_000_000;
const SENSITIVE = new Set(['authorization', 'proxy-authorization', 'cookie', 'set-cookie',
  'x-authorization', 'x-service-id', 'x-destination-host', 'x-destination-scheme']);
const TRAFFIC = /^\/load\/(0|[1-9]\d?)\/(0|[1-9]\d{0,5})\?upload=(0|[1-9]\d{0,6})&download=(0|[1-9]\d{0,6})$/;
const inRange = (n, max) => Number.isSafeInteger(n) && n >= 0 && n <= max;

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

function createOrigin({label, uploadBytes, downloadBytes, delayMs, close = false, pathTiming = false}) {
  const shared = uploadBytes === undefined && downloadBytes === undefined;
  if (typeof close !== 'boolean' || typeof pathTiming !== 'boolean' ||
      pathTiming && shared || !Object.hasOwn(NAMES, label) || !inRange(delayMs, 2000) ||
      (!shared && (!inRange(uploadBytes, 1048576) || !inRange(downloadBytes, 8388608)))) {
    throw Error('Invalid synthetic origin');
  }
  const name = shared || label === 'l' ? NAMES[label] : 'local-demo-' + label;
  // One reusable buffer per direction, never one allocation per large transfer.
  const upload = Buffer.alloc(shared ? 1048576 : uploadBytes, 0x78);
  const download = Buffer.alloc(shared ? 4194304 : downloadBytes, 0x7a);
  const phases = {}, receipts = {};
  const seenSockets = new WeakSet();
  // `invalid` remains the legacy 400 counter; rejected also includes bounded
  // capacity refusals, while aborted is reserved for interrupted request bodies.
  const counters = {aborted:0, rejected:0};
  let invalid = 0, active = 0, stopping = false;

  function increment(name) {
    if (counters[name] < MAX_COUNTER) ++counters[name];
  }

  function incrementInvalid() {
    if (invalid < MAX_COUNTER) ++invalid;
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
    if (['/', '/status', '/status?detail=1'].includes(req.url)) {
      if (!['HEAD','GET'].includes(req.method) || !validFraming(req.headers, 0)) return reject();
      const detail = req.url === '/status?detail=1' ? ', "path": "/status", "detail": 1' : '';
      const body = '{"status": "ok", "client": "' + name + '"' + detail + '}\n';
      res.writeHead(200, {'content-type':'application/json', 'content-length':body.length});
      return res.end(body);
    }
    const match = TRAFFIC.exec(req.url);
    if (!match) return reject();
    const [, phase, index, up, down] = match.map(Number);
    if (shared ? !SHARED.has(up + ':' + down) : up !== uploadBytes || down !== downloadBytes) return reject();
    if (req.method !== (up ? 'POST' : 'GET') || !validFraming(req.headers, up)) return reject();
    if (active >= (shared ? 8 : 128)) return reject(429);

    ++active;
    res.once('close', () => --active);
    if (up) {
      const body = await validBody(req, upload.subarray(0,up));
      if (body === 'aborted') return abort();
      if (body !== 'accepted') return reject();
    }
    const pathBody = pathTiming ? process.hrtime.bigint() : undefined;
    mark(phase, index, req.socket);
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
    res.write(prefix);
    res.end(download.subarray(0, down));
  }

  const server = http.createServer({maxHeaderSize:8192, headersTimeout:5000, requestTimeout:5000},
    (req, res) => handle(req, res).catch(() => {
      incrementInvalid();
      increment(req.aborted || !req.complete ? 'aborted' : 'rejected');
      res.destroy();
    }));
  server.maxConnections = shared ? 32 : 256;
  server.setTimeout(15000, socket => socket.destroy());
  server.on('clientError', (_, socket) => socket.destroy());
  const summary = () => ({invalid, ...counters, phases});
  server.shutdown = async () => {
    stopping = true;
    const timeout = setTimeout(() => server.closeAllConnections(), 5000);
    try { await new Promise(resolve => server.close(resolve)); }
    finally { clearTimeout(timeout); }
    return summary();
  };
  return {server, summary};
}

async function main(argv) {
  const [port, label, upload, download, wait, ...flags] = argv;
  const options = new Set();
  for (const flag of flags) {
    if (!['--close', '--path-timing'].includes(flag) || options.has(flag)) {
      throw Error('Invalid origin arguments');
    }
    options.add(flag);
  }
  if (![port,upload,download,wait].every(n => /^(0|[1-9]\d*)$/.test(n)) ||
      !inRange(+port, 65535) || !+port || !['a','b'].includes(label)) throw Error('Invalid origin arguments');
  const {server, summary} = createOrigin({label, uploadBytes:+upload, downloadBytes:+download,
    delayMs:+wait, close:options.has('--close'), pathTiming:options.has('--path-timing')});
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

module.exports = {createOrigin};
if (require.main === module) {
  main(process.argv.slice(2)).catch(() => {
    console.error('Synthetic loopback origin unavailable.');
    process.exitCode = 2;
  });
}
