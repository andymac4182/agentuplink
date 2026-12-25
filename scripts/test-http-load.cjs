'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {EventEmitter} = require('node:events');
const {randomUUID} = require('node:crypto');
const https = require('node:https');
const http2 = require('node:http2');
const metrics = require('./http-load-metrics.cjs');
const {validate, sessionsReady, sessionsFailureCode, classify, runStep} = require('./http-load.cjs');

const {localPayload} = require('./http-load-origin.cjs');

function replyParts(corruptEnd = false) {
  const payload = localPayload(4194304, 0x7a);
  if (corruptEnd) payload[payload.length - 1] ^= 1;
  return Array.from({length:64}, (_, i) => payload.subarray(65536 * i, 65536 * (i + 1)));
}

const local = {
  target:'local', selector:'group', service:randomUUID(), id:randomUUID(), bearer:'synthetic-only',
  ca:'-----BEGIN CERTIFICATE-----', port:11223, metricsPort:11224, phase:0,
  profile:'small', connection:'reuse', concurrency:1, warmup:0, requests:2, seconds:0, rate:0,
};
const shared = {...local, target:'aws', port:undefined, metricsPort:undefined, ca:undefined, rate:8};

test('require the expected live count, two steady sockets, and no uncertain owners', () => {
  const plan = {...local, expectedSessions:20000, pathTiming:true, connection:'h2', requests:0, seconds:335};
  const sampled = {ready:{min:1},deviceSessions:{min:20000,max:20000},deviceSockets:{min:40000,max:40156},
    sessionsOwnerWriteUnknown:{max:0}};
  assert.doesNotThrow(() => validate(plan));
  assert.equal(sessionsReady(plan, {sampled}), true);
  assert.equal(sessionsReady(plan, {sampled:{...sampled,deviceSockets:{min:40000,max:40157}}}), true);
  for (const change of [{deviceSessions:{min:19999,max:20000}}, {deviceSessions:{min:20000,max:20001}},
    {deviceSockets:{min:39999,max:40000}}, {deviceSockets:{min:40000,max:60001}},
    {deviceSockets:{min:40000,max:40158}}, {deviceSockets:{min:40002,max:40001}},
    {sessionsOwnerWriteUnknown:{max:1}}, {ready:{min:0}}]) {
    assert.equal(sessionsReady(plan, {sampled:{...sampled,...change}}), false);
  }
  assert.equal(sessionsReady(local, {sampled}), false);
  assert.throws(() => validate({...shared,expectedSessions:20000}));
  for (const expectedSessions of [2,25001,'20000',true,null]) assert.throws(() => validate({...plan,expectedSessions}));
});

test('classifies only an otherwise-valid fleet socket budget failure', () => {
  const plan = {...local, expectedSessions:20000, pathTiming:true, connection:'h2', requests:0, seconds:335};
  const base = {ready:{min:1}, deviceSessions:{min:20000,max:20000},
    deviceSockets:{min:40000,max:40000}, sessionsOwnerWriteUnknown:{max:0}};
  const code = sampled => sessionsFailureCode(plan, {sampled});

  assert.equal(code(base), null);
  assert.equal(code({...base, deviceSockets:{min:40000,max:40157}}), null);
  assert.equal(code({...base, deviceSockets:{min:40000,max:40164}}), 'EXIT_SOCKET_BUDGET');
  assert.equal(code({...base, deviceSockets:{min:39999,max:40000}}), 'EXIT_SOCKET_BUDGET');
  assert.equal(sessionsFailureCode(plan, {sampled:{ready:{min:0}}}), 'EXIT_NOT_READY');
  assert.equal(code({...base, ready:{min:0}, deviceSockets:{min:40000,max:40164}}), 'EXIT_NOT_READY');
  assert.equal(code({...base, sessionsOwnerWriteUnknown:{max:1}, deviceSockets:{min:40000,max:40164}}),
    'EXIT_NOT_READY');
  assert.equal(code({...base, deviceSessions:{min:19999,max:20000}, deviceSockets:{min:40000,max:40164}}),
    'EXIT_NOT_READY');

  const recovery = {...plan, fleetRecovery:true};
  assert.equal(sessionsFailureCode(recovery, {sampled:{...base, deviceSockets:{min:39999,max:40000}}}), null);

  // Reserved slots may temporarily exceed the eight attached replacement
  // sockets. In-use ingress permits retain the attached-socket budget.
  const optional = {...base, deviceSocketSlots:{min:40000,max:40164},
    deviceIngressPermits:{min:40000,max:40157}};
  assert.equal(code(optional), null);
  const deviceIngressHighWater = {min:40000,max:40157};
  assert.equal(code({...optional,deviceIngressHighWater}), null);
  assert.equal(code({...base,deviceIngressHighWater}), 'EXIT_NOT_READY');
  for (const high of [{min:40000,max:40158}, {min:40000,max:40156}, {min:39999,max:40157}]) {
    assert.equal(code({...optional,deviceIngressHighWater:high}), 'EXIT_SOCKET_BUDGET');
  }
  assert.equal(code({...optional, deviceIngressPermits:{min:40000,max:40164}}), 'EXIT_SOCKET_BUDGET');
  assert.equal(code({...base, deviceSocketSlots:{min:40000,max:40164}}), 'EXIT_NOT_READY');
  assert.equal(code({...optional, deviceSocketSlots:{min:39999,max:40000}}), 'EXIT_SOCKET_BUDGET');
});

test('one missing socket is confined to an explicit local fleet recovery burst', () => {
  const plan = {...local, selector:'a', profile:'upload', expectedSessions:20000, pathTiming:true,
    connection:'h2', requests:12, concurrency:12, fleetRecovery:true};
  assert.doesNotThrow(() => validate(plan));
  assert.doesNotThrow(() => validate({...plan,profile:'download'}));
  for (const change of [{fleetRecovery:undefined},{fleetRecovery:'true'},{expectedSessions:undefined},
    {target:'aws'}, {requests:13}, {warmup:1}, {rate:3}, {requests:49,concurrency:49},
    {requests:0,seconds:335}, {profile:'medium'}, {selector:'b'}, {selector:'group'},
    {connection:'reuse'}, {pathTiming:false}, {generatorWorkers:2}]) {
    assert.throws(() => validate({...plan,...change}));
  }
  const sampled = {ready:{min:1},deviceSessions:{min:20000,max:20000},deviceSockets:{min:39999,max:40000},
    sessionsOwnerWriteUnknown:{max:0}};
  assert.equal(sessionsReady(plan,{sampled}),true);
  assert.equal(sessionsReady({...plan,fleetRecovery:undefined},{sampled}),false);
  for (const change of [{deviceSessions:{min:19999,max:20000}}, {deviceSockets:{min:39998,max:40000}},
    {deviceSockets:{min:39999,max:39999}}, {deviceSockets:{min:39999,max:40158}},
    {sessionsOwnerWriteUnknown:{max:1}}, {ready:{min:0}}]) {
    assert.equal(sessionsReady(plan,{sampled:{...sampled,...change}}),false);
  }
});

test('closed plans and upload/download bounds', () => {
  for (const [profile, uploadBytes, downloadBytes] of [
    ['small',0,256],['medium',65536,65536],['upload',1048576,256],['download',0,4194304],
  ]) assert.deepEqual(validate({...local, profile}), {uploadBytes, downloadBytes});
  for (const change of [
    {target:'outside'}, {id:'bad'}, {service:'bad'}, {bearer:undefined}, {bearer:'a\r\nb'},
    {selector:'l'}, {phase:50}, {rate:9}, {seconds:100}, {port:8080}, {ca:'untrusted'},
    {metricsPort:9000}, {connection:'http'}, {requests:256, warmup:1}, {requests:5, concurrency:5},
    {requests:31, profile:'download', warmup:2}, {requests:128, profile:'upload'},
  ]) assert.throws(() => validate({...shared,...change}));
  assert.throws(() => validate({...local, seconds:1}));
  const timed = {...shared, requests:0, seconds:335};
  assert.deepEqual(validate(timed), {uploadBytes:0, downloadBytes:256});
  for (const bad of [{profile:'upload'}, {profile:'download'}, {seconds:361}, {connection:'fresh'}, {rate:0}]) {
    assert.throws(() => validate({...timed,...bad}));
  }
  assert.deepEqual(validate({...local, rate:10000}), {uploadBytes:0, downloadBytes:256});
  assert.throws(() => validate({...local, rate:10001}));
  assert.doesNotThrow(() => validate({...shared, rate:8}));
  for (const h2WindowKiB of [63, -1, 8193, '256']) {
    assert.throws(() => validate({...shared, connection:'h2', h2WindowKiB}));
  }
  assert.throws(() => validate({...shared, h2WindowKiB:5120}));
});

test('parallel generator mode is bounded to timed local HTTP/2 plans', () => {
  const timedH2 = {...local, connection:'h2', concurrency:4, generatorWorkers:4,
    requests:0, seconds:2, rate:100};
  assert.deepEqual(validate(timedH2), {uploadBytes:0, downloadBytes:256});
  assert.deepEqual(validate({...timedH2, generatorWorkers:1}), {uploadBytes:0, downloadBytes:256});
  for (const change of [
    {generatorWorkers:0}, {generatorWorkers:9}, {generatorWorkers:1.5},
    {generatorWorkers:5, concurrency:4}, {generatorWorkers:2, connection:'reuse'},
    {generatorWorkers:2, seconds:0, requests:2},
    {generatorWorkers:2, target:'aws', selector:'group', ca:undefined,
      port:undefined, metricsPort:undefined, rate:8},
  ]) assert.throws(() => validate({...timedH2, ...change}));
  assert.doesNotThrow(() => validate({...timedH2, concurrency:128, generatorWorkers:8}));
  assert.throws(() => validate({...timedH2, concurrency:129, generatorWorkers:8}));
  const high = {...timedH2, httpOpenProfile:'small-256', concurrency:256, generatorWorkers:3};
  assert.doesNotThrow(() => validate(high));
  const distant = {...high, selector:'a', concurrency:512, generatorWorkers:6, callerRttMs:200};
  assert.doesNotThrow(() => validate(distant));
  for (const change of [{callerRttMs:undefined}, {callerRttMs:351}, {callerRttMs:0}, {concurrency:513}, {generatorWorkers:5}]) {
    assert.throws(() => validate({...distant, ...change}));
  }
  assert.doesNotThrow(() => validate({...distant, rate:1050, rampSeconds:1, seconds:2}));
  for (const change of [{rate:0}, {rampSeconds:0}, {rampSeconds:2}, {rampSeconds:'1'}, {generatorWorkers:1}]) {
    assert.throws(() => validate({...distant, rate:1050, rampSeconds:1, seconds:2, ...change}));
  }
  assert.doesNotThrow(() => validate({...distant, runThroughErrors:true}));
  for (const change of [{runThroughErrors:false}, {runThroughErrors:1}, {target:'aws', runThroughErrors:true}]) {
    assert.throws(() => validate({...distant, runThroughErrors:true, ...change}));
  }
  const fixed = {...distant, callerRttMs:undefined, callerPort:26319};
  assert.doesNotThrow(() => validate(fixed));
  for (const change of [{callerPort:undefined}, {callerPort:80}, {callerPort:'26319'}, {callerRttMs:200}, {concurrency:513}]) {
    assert.throws(() => validate({...fixed, ...change}));
  }
  const group = {...high, concurrency:512, generatorWorkers:6};
  assert.doesNotThrow(() => validate(group));
  for (const change of [{selector:'a'}, {selector:'b'}, {generatorWorkers:5}, {concurrency:513}]) {
    assert.throws(() => validate({...group, ...change}));
  }
  assert.doesNotThrow(() => validate({...timedH2, rate:10000, seconds:100}));
  assert.throws(() => validate({...timedH2, rate:10000, seconds:101}));
  for (const change of [{concurrency:257}, {generatorWorkers:2}, {httpOpenProfile:true},
    {concurrency:1, generatorWorkers:1, target:'aws', selector:'group', port:undefined,
      metricsPort:undefined, ca:undefined, rate:1}]) assert.throws(() => validate({...high, ...change}));
});

test('caller h2 receive windows are bounded per stream and connection', async t => {
  const observed = [];
  fixture(t, () => assert.fail('unexpected HTTP/1 request'));
  t.mock.method(http2, 'connect', (url, options) => {
    const record = [options.settings.initialWindowSize];
    observed.push(record);
    const connection = new EventEmitter();
    connection.alpnProtocol = 'h2';
    connection.setLocalWindowSize = value => record.push(value);
    connection.destroy = () => { connection.destroyed = true; };
    queueMicrotask(() => connection.emit('connect'));
    connection.request = (headers, options) => {
      assert.equal(options.endStream, true);
      const req = new EventEmitter();
      const index = headers[':path'].split('?')[0].split('/').at(-1);
      req.end = () => queueMicrotask(() => {
        req.emit('response', {':status':200});
        req.emit('data', Buffer.from('a:0:' + index + '\n'));
        req.emit('data', Buffer.alloc(256,0x7a));
        req.emit('end');
      });
      return req;
    };
    return connection;
  });
  for (const h2WindowKiB of [0, 64, 5120]) {
    const step = await runStep({...local, selector:'a', connection:'h2',
      h2WindowKiB, requests:4, concurrency:4});
    assert.equal(step.ok, 4);
    assert.deepEqual(step.failures, []);
  }
  assert.deepEqual(observed, [[undefined], [65536, 262144], [5242880, 16777216]]);
});

test('large h2 uploads wait for drain between bounded writes without replaying the body', async t => {
  fixture(t, () => assert.fail('unexpected HTTP/1 request'));
  const calls = [];
  t.mock.method(http2, 'connect', () => {
    const connection = new EventEmitter();
    connection.alpnProtocol = 'h2';
    connection.destroy = () => { connection.destroyed = true; };
    queueMicrotask(() => connection.emit('connect'));
    connection.request = headers => {
      let waiting = false;
      const chunks = [];
      const id = headers[':path'].split('?')[0].split('/').at(-1);
      calls.push(chunks);
      assert.equal(headers['content-length'], 1048576);
      const req = new EventEmitter();
      req.write = chunk => {
        assert.equal(waiting, false);
        waiting = true;
        chunks.push(chunk);
        queueMicrotask(() => { waiting = false; req.emit('drain'); });
        return false;
      };
      req.end = final => {
        assert.equal(waiting, false);
        chunks.push(final);
        req.emit('response', {':status':200});
        req.emit('data', Buffer.from('b:0:' + id + '\n'));
        req.emit('data', Buffer.alloc(256,0x7a));
        req.emit('end');
      };
      return req;
    };
    return connection;
  });
  for (const concurrency of [4, 16]) {
    calls.length = 0;
    const result = await runStep({...local, connection:'h2', selector:'b', profile:'upload',
      requests:concurrency, concurrency});
    assert.equal(calls.length, concurrency);
    assert.equal(result.ok, concurrency);
    for (const chunks of calls) {
      assert.equal(chunks.length, concurrency === 4 ? 1 : 16);
      assert.ok(chunks.every(chunk => chunk.length === (concurrency === 4 ? 1048576 : 65536)));
      assert.ok(Buffer.concat(chunks).equals(localPayload(1048576,0x78)));
    }
  }
});

test('preserves unknown execution, explicit refusals and authentication errors without text', () => {
  for (const [status, detail, code] of [
    [403, {}, 'AUTH'], [503,{code:'CONNECTION_LIMIT',execution:'not_dispatched'},'CONNECTION_LIMIT'],
    [429,{code:'STREAM_LIMIT',execution:'not_dispatched'},'STREAM_LIMIT'],
    [429,{error:{code:'ADMISSION_LIMIT',execution:'not_dispatched'}},'ADMISSION_LIMIT'],
    [429,{code:'STREAM_LIMIT',execution:'unknown'},'HTTP_429'],
    [503,{code:'ADMISSION_LIMIT'},'HTTP_5XX_UNKNOWN'],
    [403,{code:'FORBIDDEN',execution:'not_dispatched'},'FORBIDDEN'],
    [403,{error:{code:'PEER_UNAVAILABLE',execution:'not_dispatched'}},'NOT_DISPATCHED'],
    [502,{code:'HTTP_STREAM_INTERRUPTED', execution:'unknown'},'HTTP_STREAM_INTERRUPTED'],
    [502,{code:'HTTP_STREAM_INTERRUPTED', execution:'dispatched'},'HTTP_INTERRUPTED_AFTER_DISPATCH'],
    [504,{code:'HTTP_DEADLINE_EXCEEDED',execution:'dispatched'},'HTTP_DEADLINE_EXCEEDED'],
    [503,{code:'REVERSE_CHANNEL_UNAVAILABLE',execution:'unknown'},'REVERSE_CHANNEL_UNAVAILABLE'],
    [503,{code:'REVERSE_CHANNEL_INTERRUPTED',execution:'unknown'},'REVERSE_CHANNEL_INTERRUPTED'],
    [502,{code:'sensitive message',execution:'dispatched'},'HTTP_5XX_UNKNOWN'],
    [503,{code:'ROTATION_FREEZE',execution:'unknown'},'HTTP_5XX_UNKNOWN'],
    [503,{code:'opaque',execution:'not_dispatched'},'NOT_DISPATCHED'],
    [429,{},'HTTP_429'], [307,{},'UNEXPECTED_STATUS'],
  ]) assert.equal(classify(status, JSON.stringify(detail)), code);
  assert.equal(classify(503, 'opaque response'), 'HTTP_5XX_UNKNOWN');
});

// Supply synthetic, possibly fragmented events. No network and no signer.
function fixture(t, respond) {
  const calls = [];
  t.mock.method(metrics,'sample',async () => ({}));
  t.mock.method(metrics,'summarize',()=>({sampled:{ready:{min:1},deviceSessions:{min:2}}}));
  t.mock.method(https,'request',options => {
    const req = new EventEmitter();
    req.destroy = () => { req.destroyed = true; };
    req.end = body => {
      calls.push({options, body});
      queueMicrotask(() => {
        const res = new EventEmitter();
        res.statusCode = 200;
        res.complete = true;
        respond(req, res, options, calls.length);
      });
    };
    return req;
  });
  return calls;
}

function data(req, res, parts) {
  req.emit('response',res);
  for (const part of parts) res.emit('data',Buffer.from(part));
  res.emit('end');
}

test('verifies split receipts, every response byte and both group members, excluding warm-up', async t => {
  const readings = [0, 8];
  t.mock.method(require('node:os'), 'cpus', () => {
    const delta = readings.shift();
    return [{times:{idle:10 + delta, user:50 + 2 * delta, nice:0, sys:delta, irq:0}}];
  });
  const calls = fixture(t,(req,res,opt,n) => {
    const phase = n === 1 ? '50' : '0';
    const index = n === 1 ? '0' : String(n-2);
    data(req,res,[n === 3 ? 'b':'a', ':',phase+':',index,'\nzzz',Buffer.alloc(253,0x7a)]);
  });
  const step = await runStep({...local, warmup:1});
  assert.equal(calls.length,3);
  assert.equal(step.hostBusyPercent, 75);
  assert.equal(calls[0].options.path,'/load/50/0?upload=0&download=256');
  assert.equal(calls[1].options.headers['x-exit-node-group-id'],local.id);
  assert.equal(calls[1].options.headers['x-service-id'],local.service);
  assert.equal(calls[1].options.headers.authorization,'Bearer synthetic-only');
  assert.equal(calls[1].options.host,'127.0.0.1');
  assert.equal(calls[1].options.ecdhCurve,'X25519MLKEM768');
  assert.equal(calls[1].options.rejectUnauthorized,true);
  assert.equal(step.ok,2);
  assert.equal(step.intervals.reduce((n,s)=>n+s.ok,0),2);
  assert.deepEqual(step.exits,{a:1,b:1,l:0});
  assert.deepEqual(step.warmupExits,{a:1,b:0,l:0});
  assert.deepEqual(step.intervals[0].exits,{a:1,b:1,l:0});
  assert.deepEqual(step.failures,[]);
  for (const privateValue of [local.bearer,local.id,local.service,local.ca,'/load/']) {
    assert.ok(!JSON.stringify(step).includes(privateValue));
  }
});

test('1 MiB POST on the shared demo is never replayed after an uncertain outcome', async t => {
  t.mock.method(require('node:os'), 'cpus', () => assert.fail('no host sampling on shared targets'));
  const calls = fixture(t,(req,res) => {
    res.statusCode = 502;
    data(req,res,['sensitive message']);
  });
  const step = await runStep({...shared, profile:'upload'});
  assert.equal(calls.length,1);
  assert.equal(calls[0].options.host,'demo.agentuplink.dev');
  assert.equal(calls[0].options.port,8443);
  assert.equal(calls[0].options.method,'POST');
  assert.ok(calls[0].body.equals(Buffer.alloc(1048576,0x78)));
  assert.deepEqual(step.errors,{HTTP_5XX_UNKNOWN:1});
  assert.equal(step.unknownPosts,1);
  assert.ok(step.failures.includes('INCOMPLETE_RUN'));
  assert.ok(!JSON.stringify(step).includes('sensitive'));
});

test('counts a reset POST as unknown without replaying it', async t => {
  const calls = fixture(t,req => req.emit('error',Object.assign(Error(),{code:'ECONNRESET'})));
  const step = await runStep({...local, profile:'upload', requests:1});
  assert.equal(calls.length,1);
  assert.deepEqual(step.errors,{CONNECTION_RESET:1});
  assert.equal(step.unknownPosts,1);
});

test('does not call a structured not-dispatched POST unknown', async t => {
  const calls = fixture(t,(req,res) => {
    res.statusCode = 403;
    data(req,res,[JSON.stringify({error:{code:'FORBIDDEN',execution:'not_dispatched'}})]);
  });
  const step = await runStep({...local, profile:'upload', requests:1});
  assert.equal(calls.length,1);
  assert.deepEqual(step.errors,{FORBIDDEN:1});
  assert.equal(step.unknownPosts,0);
});

test('validates a fragmented 4 MiB response without retaining response chunks', async t => {
  const calls = fixture(t,(req,res) => {
    const body = replyParts();
    data(req,res,['a',':0:0\n',...body]);
  });
  const step = await runStep({...local, selector:'a', profile:'download', requests:1});
  assert.equal(calls.length,1);
  assert.equal(step.ok,1);
  assert.deepEqual(step.intervals[0].exits,{a:1,b:0,l:0});
  assert.deepEqual(step.warmupExits,{a:0,b:0,l:0});
  assert.equal(step.unknownPosts,0);
  assert.ok(step.exitRps.a > 0);
  assert.ok(Buffer.byteLength(JSON.stringify(step)) < 512 * 1024);
});

test('counts only measured local mismatches and excludes the marker from offsets', async t => {
  const replies = ['a:50:0\nzzx', 'a:0:0\nzzx', 'a:0:0\nzzx'];
  fixture(t,(req,res) => data(req,res,[replies.shift()]));
  const warm = await runStep({...local, warmup:1});
  assert.ok(warm.failures.includes('INVALID_BODY'));
  assert.equal(warm.bodyMismatches, undefined);
  const live = await runStep({...shared, requests:1});
  assert.deepEqual(live.errors, {INVALID_BODY:1});
  assert.equal(live.bodyMismatches, undefined);
  const step = await runStep({...local, requests:1});
  assert.deepEqual(step.bodyMismatches, {minOffset:2, maxOffset:2, unconfirmed:0});
});

test('a failed comparison stays fatal even if a second scan finds no bad byte', async t => {
  fixture(t,(req,res) => data(req,res,['a:0:0\n',Buffer.alloc(256,0x7a)]));
  const original = Buffer.prototype.equals;
  t.mock.method(Buffer.prototype, 'equals', function (other) {
    return this.length === 256 ? false : original.call(this, other);
  });
  const step = await runStep({...local, requests:1});
  assert.equal(step.ok,0);
  assert.deepEqual(step.errors,{INVALID_BODY:1});
  assert.deepEqual(step.bodyMismatches, {minOffset:null, maxOffset:null, unconfirmed:1});
});

test('rejects a final-byte corruption after fragmented 4 MiB response data', async t => {
  const calls = fixture(t,(req,res) => {
    const body = replyParts(true);
    data(req,res,['a',':0:0\n',...body]);
  });
  const step = await runStep({...local, selector:'a', profile:'download', requests:1});
  assert.equal(calls.length,1);
  assert.deepEqual(step.errors,{INVALID_BODY:1});
  assert.equal(step.ok,0);
  assert.deepEqual(step.intervals[0].exits,{a:0,b:0,l:0});
});

for (const [label,parts,expected] of [
  ['wrong label',['b:0:0\n',Buffer.alloc(256,0x7a)],'WRONG_EXIT'],
  ['wrong sequence',['a:0:1\n',Buffer.alloc(256,0x7a)],'INVALID_PREFIX'],
  ['longer sequence across chunks',['a:0',':1','0\n',Buffer.alloc(256,0x7a)],'INVALID_PREFIX'],
  ['truncated marker',['a:0:'],'SHORT_BODY'],
  ['wrong last byte',['a:0:0\n',Buffer.alloc(255,0x7a),'y'],'INVALID_BODY'],
  ['short',['a:0:0\nz'],'SHORT_BODY'],
  ['extra byte',['a:0:0\n',Buffer.alloc(257,0x7a)],'EXTRA_BODY'],
]) test('stops on '+label, async t => {
  const calls = fixture(t,(req,res)=>data(req,res,parts));
  const step = await runStep({...local, selector:'a'});
  assert.deepEqual(step.errors,{[expected]:1});
  assert.equal(step.ok,0);
  assert.equal(step.latencyMs.p95,null);
  assert.equal(calls.length,1);
  assert.equal(calls[0].options.headers['x-exit-node-id'],local.id);
  assert.ok(!('x-exit-node-group-id' in calls[0].options.headers));
});

test('local address failure immediately terminates a ramp and preserves complete measurements', async t => {
  const calls = fixture(t,req=>req.emit('error',Object.assign(Error(),{code:'EADDRNOTAVAIL'})));
  const step = await runStep({...local, requests:100});
  assert.deepEqual(step.errors,{LOCAL_PORT:1});
  assert.equal(calls.length,1);
  assert.ok(step.failures.includes('INCOMPLETE_RUN'));
  assert.ok(step.failures.includes('REQUEST_ERRORS'));
});

test('a failed warm-up cannot appear as a successful empty step', async t => {
  const calls = fixture(t,(req,res)=>data(req,res,['invalid']));
  const step = await runStep({...local, warmup:1});
  assert.deepEqual(step.errors,{});
  assert.equal(step.attempted,0);
  assert.equal(calls.length,1);
  assert.ok(step.failures.includes('WARMUP'));
  assert.ok(step.failures.includes('INCOMPLETE_RUN'));
});

test('a failed POST warm-up is never retried and is separate from measured failures', async t => {
  const calls = fixture(t, req => req.emit('error', Error('synthetic')));
  const step = await runStep({...local, profile:'upload', warmup:1});
  assert.equal(calls.length, 1);
  assert.equal(step.attempted, 0);
  assert.equal(step.unknownPosts, 0);
  assert.ok(step.failures.includes('WARMUP_POST_UNKNOWN'));
});

test('stream reset codes are categorized without treating a reset as a safe retry', async t => {
  const calls = fixture(t, req => {
    req.rstCode = http2.constants.NGHTTP2_ENHANCE_YOUR_CALM;
    req.emit('error', Object.assign(Error('private transport text'), {code:'ERR_HTTP2_STREAM_ERROR'}));
  });
  const step = await runStep({...shared, profile:'upload'});
  assert.equal(calls.length, 1);
  assert.deepEqual(step.errors, {H2_CALM:1});
  assert.equal(step.unknownPosts, 1);
  assert.ok(!JSON.stringify(step).includes('private transport text'));
});

// The real origin over plain loopback HTTP, without the relay in between.
async function throughOrigin(t, profile, change = {}, alter = path => path) {
  const {createOrigin} = require('./http-load-origin.cjs');
  const [uploadBytes, downloadBytes, body] = {json:[65536, 65536, 'json'], random:[65536, 65536, 'random'],
    'json-1m':[1048576, 1048576, 'json'], events:[0, 8000, 'events']}[profile];
  const origin = createOrigin({label:'a', uploadBytes, downloadBytes, delayMs:0, pathTiming:true, body});
  await new Promise(resolve => origin.server.listen(0, '127.0.0.1', resolve));
  t.after(() => origin.server.shutdown());
  t.mock.method(metrics, 'sample', async () => ({}));
  t.mock.method(metrics, 'summarize', () => ({sampled:{ready:{min:1}, deviceSessions:{min:2}}}));
  t.mock.method(https, 'request', ({method, path, headers}) => require('node:http').request({
    host:'127.0.0.1', port:origin.server.address().port, method, path:alter(path), agent:false,
    headers:uploadBytes ? {'content-length':uploadBytes, 'content-type':headers['content-type']} : {},
  }));
  const step = await runStep({...local, selector:'a', profile, pathTiming:true, ...change});
  return {step, origin:origin.summary()};
}

for (const profile of ['json', 'json-1m', 'random']) {
  test(profile + ' bodies are checked byte for byte at both ends', async t => {
    const {step, origin} = await throughOrigin(t, profile, {requests:4, concurrency:2});
    assert.deepEqual([step.ok, step.failed, step.errors], [4, 0, {}]);
    assert.equal(origin.phases[0].unique, 4);
    assert.equal(origin.invalid, 0);
  });
}

test('a body that belongs to another call is refused', async t => {
  // The origin sees call 9 but the caller sent the body of call 0.
  const {step, origin} = await throughOrigin(t, 'json', {requests:1}, path => path.replace('/0/0?', '/0/9?'));
  assert.equal(step.ok, 0);
  assert.equal(origin.rejected, 1);
});

test('each streamed event is timed from the moment it was due', async t => {
  const {step} = await throughOrigin(t, 'events', {requests:2, concurrency:2});
  assert.equal(step.ok, 2);
  assert.equal(step.events, 100);
  assert.ok(step.elapsedMs >= 49 * 20);
  assert.ok(step.eventMs.p50 > 0 && step.eventMs.p50 < 500);
});

test('events need origin timings and one generator, and new bodies stay local', () => {
  const events = {...local, profile:'events', pathTiming:true};
  assert.doesNotThrow(() => validate(events));
  assert.throws(() => validate({...events, pathTiming:undefined}));
  assert.throws(() => validate({...events, connection:'h2', generatorWorkers:2, concurrency:2, requests:0, seconds:1}));
  assert.throws(() => validate({...shared, profile:'json'}));
});
