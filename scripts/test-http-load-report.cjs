'use strict'

const assert = require('node:assert/strict')
const test = require('node:test')

const { render } = require('./http-load-report.cjs')

function step(overrides = {}) {
  return {
    profile: 'small',
    uploadBytes: 128,
    downloadBytes: 2048,
    concurrency: 4,
    elapsedMs: 1000,
    attempted: 20,
    ok: 18,
    failed: 2,
    rps: 18,
    latencyMs: { p50: 12, p95: 42, p99: 75, max: 90 },
    ttfbMs: { p50: 8, p95: 22, p99: 34, max: 40 },
    tlsConnectMs: { p50: 4, p95: 9, p99: 12, max: 15 },
    exitLatencyMs: { a: { p50: 10, p95: 20, p99: 30, max: 40 }, b: { p50: 11, p95: 21, p99: 31, max: 41 }, l: { p50: 9, p95: 19, p99: 29, max: 39 } },
    eventLoopP99Ms: 3,
    peakInFlight: 4,
    exits: { a: 9, b: 7, l: 2 },
    errors: { TIMEOUT: 1, HTTP_5XX_UNKNOWN: 1 },
    connections: 4,
    reused: 16,
    bytesPerSecond: 36_864,
    intervals: [
      { second: 0, ok: 9, failed: 1, p95Ms: 30 },
      { second: 1, ok: 9, failed: 1, p95Ms: 54 },
    ],
    metrics: { sampleCount: 3, sampled: { streams: { max: 4 }, queueBytes: { max: 1024 }, replayBytes: { max: 128 }, actorQueueDepth: { max: 2 }, deviceSessions: { min: 1 }, deviceSockets: { max: 2 }, ready: { min: 1 }, pressurePeak: { consumer: 0 } }, actorBusyFractionLowerBound: 0.25, counters: { consumerCapacityRefusals: 0 } },
    failures: ['REQUEST_ERRORS'],
    ...overrides,
  }
}

function report(overrides = {}) {
  return {
    schema: 1,
    target: 'local',
    selector: 'group',
    connection: 'reuse',
    startedAt: '2026-12-17T02:00:00Z',
    status: 'pass',
    steps: [
      step(),
      step({ profile: 'medium', concurrency: 1 }),
      step({ profile: 'medium', concurrency: 8, attempted: 40, ok: 38, failed: 2, rps: 38, exits: { a: 19, b: 17, l: 2 }, metrics: { sampleCount: 4, sampled: { streams: { max: 8 }, queueBytes: { max: 2048 }, pressurePeak: { consumer: 1 } }, actorBusyFractionLowerBound: 0.4, counters: { consumerCapacityRefusals: 2 }, hiddenToken: 'do-not-show' } }),
    ],
    ...overrides,
  }
}

test('renders an accessible standalone report with scope, charts and step tables', () => {
  const html = render(report())
  assert.match(html, /^<!doctype html>/)
  assert.match(html, /<html lang="en">/)
  assert.match(html, /Offline synthetic benchmark/)
  assert.match(html, /This machine → local relay → synthetic exits/)
  assert.match(html, /Exit-node group/)
  assert.match(html, /Connection reuse/)
  assert.match(html, /Validated success rate/)
  assert.match(html, /Latency percentiles/)
  assert.match(html, /Errors by concurrency/)
  assert.match(html, /Requests by exit/)
  assert.match(html, /Worst recorded one-second intervals/)
  assert.match(html, /Success RPS/)
  assert.match(html, /p95 TTFB/)
  assert.match(html, /Optional local diagnostics/)
  assert.match(html, /prefers-color-scheme:dark/)
  assert.match(html, /prefers-contrast:more/)
})
test('escapes hostile values and omits unallowlisted report data', () => {
  const html = render(report({
    startedAt: '<script>alert(1)</script>',
    token: 'secret-token-value',
    endpoint: '/private/path',
    body: 'response-body-value',
    steps: [step({
      errors: { TIMEOUT: 1, 'EVIL<script>': 7 },
      failures: ['error-rate', '<img src=x onerror=alert(1)>'],
      metrics: { relayCpuPercent: 12, token: 'metric-secret', endpoint: '/not-rendered' },
    })],
  }))
  assert.doesNotMatch(html, /<script>alert\(1\)<\/script>/)
  assert.doesNotMatch(html, /secret-token-value|response-body-value|\/private\/path|metric-secret|\/not-rendered/)
  assert.doesNotMatch(html, /EVIL/)
  assert.match(html, /Other benchmark errors/)
  assert.match(html, /Other recorded failure/)
})

test('derives shared actor costs only for a consistent local interval with successful calls', () => {
  const counters = {actorCommands: 63, actorBusyMicroseconds: 18000}
  const metrics = {durationMs: 1000, actorBusyFractionLowerBound: 0.018, counters}
  const view = (overrides = {}, target = 'local') => render(report({
    target,
    steps: [step({metrics, attempted:18, failed:0, failures:[], errors:{}, ...overrides})],
  }))
  const local = view()
  assert.match(local, /Actor commands per call/)
  assert.match(local, /3\.5 commands/)
  assert.match(local, /1,000 µs/)
  for (const invalid of [
    {ok:0, attempted:0}, {failed:1}, {attempted:19}, {metrics:{}},
    {metrics:{commandsPerCall:90, actorTimePerCall:23}},
    {metrics:{...metrics, durationMs:1}},
    {metrics:{...metrics, actorBusyFractionLowerBound:0.1}},
    {metrics:{...metrics, counters:{...counters, actorCommands:'bad'}}},
  ]) assert.doesNotMatch(view(invalid), /Actor commands per call|Actor time per call/)
  assert.doesNotMatch(view({}, 'laptop'), /Actor commands per call|Actor time per call/)
})

test('keeps only local metric keys and suppresses them for remote targets', () => {
  const local = render(report({
    steps: [step({ metrics: { sampleCount: 2, sampled: { streams: { max: 3 }, queueBytes: { max: 20 } }, counters: { consumerCapacityRefusals: 1 }, secret: 'x' } })],
  }))
  assert.match(local, /Peak relay streams/)
  assert.match(local, /Consumer capacity refusals/)
  assert.doesNotMatch(local, /secret/)

  const aws = render(report({
    target: 'aws',
    steps: [step({ metrics: { relayCpuPercent: 10, relayRssKiB: 20 } })],
  }))
  assert.doesNotMatch(aws, /Optional local diagnostics|Relay CPU|Relay RSS/)
  assert.match(aws, /AWS relay → hosted exits/)
})

test('renders malformed or empty reports safely without NaN or raw JSON', () => {
  const html = render({ schema: 99, target: 'unexpected', steps: [{ profile: 'nope' }], credentials: { token: 'x' } })
  assert.match(html, /Unrecognized/)
  assert.match(html, /No valid benchmark steps were available/)
  assert.doesNotMatch(html, /NaN|Infinity|unexpected|token[^a-z]/)
  assert.match(html, /No valid steps were supplied/)
})

test('shows unavailable numeric measurements instead of inventing values', () => {
  const html = render(report({ steps: [step({ rps: null, latencyMs: {}, ttfbMs: {}, intervals: [] })] }))
  assert.match(html, /Highest success RPS.*Unavailable/)
  assert.match(html, /p50 latency.*Unavailable/)
  assert.match(html, /No numeric values available/)
  assert.doesNotMatch(html, /NaN|Infinity/)
})

test('caller, Redis, tunnel and origin delays stay distinct in local HTTP/2 reports', () => {
  const base = {connection:'h2', callerRttMs:50, redisRttMs:2, tunnelRttMs:100, delayMs:10}
  const html = render(report(base))
  assert.match(html, /50 ms added caller RTT/)
  assert.match(html, /100 ms added tunnel RTT/)
  assert.match(html, /2 ms added Redis RTT/)
  for (const override of [{target:'aws'}, {target:'laptop'}, {redisRttMs:21}, {redisRttMs:0}, {redisRttMs:'2'}]) {
    assert.doesNotMatch(render(report({...base, ...override})), /added Redis RTT/)
  }
  assert.match(html, /10 ms origin delay/)
  for (const override of [{target:'aws'}, {target:'laptop'}, {connection:'reuse'}, {callerRttMs:0},
    {callerRttMs:'50'}, {callerRttMs:351}, {callerRttMs:1.5}]) {
    assert.doesNotMatch(render(report({...base, ...override})), /added caller RTT/)
  }
})

test('exit startup offsets are bounded and only describe local group rotation', () => {
  const base = {requireRotation:true, exitStartGapSeconds:10}
  const label = /10 s wait after A is ready before starting B/
  assert.match(render(report(base)), label)
  for (const override of [{selector:'a'}, {target:'laptop'}, {target:'aws'}, {requireRotation:false},
    {exitStartGapSeconds:31}, {exitStartGapSeconds:0}, {exitStartGapSeconds:'10'}, {exitStartGapSeconds:1.5}]) {
    assert.doesNotMatch(render(report({...base, ...override})), /before starting B/)
  }
})

test('queue overrides are bounded and apply only to the disposable stack', () => {
  assert.match(render(report({relayQueueKiB:256})), /Relay queue · 256 KiB per exit/)
  assert.match(render(report({relayQueueKiB:65536})), /Relay queue · 65,536 KiB per exit/)
  for (const relayQueueKiB of [null, 255, 256.5, 65537, '512']) {
    assert.doesNotMatch(render(report({relayQueueKiB})), /Relay queue ·/)
  }
  assert.doesNotMatch(render(report({target:'aws', relayQueueKiB:256})), /Relay queue ·/)
  assert.match(render(report({exitQueueKiB:256})), /Exit queue · 256 KiB per exit/)
  assert.match(render(report({exitQueueKiB:8192})), /Exit queue · 8,192 KiB per exit/)
  for (const exitQueueKiB of [null, 255, 256.5, 8193, '512']) {
    assert.doesNotMatch(render(report({exitQueueKiB})), /Exit queue ·/)
  }
  assert.doesNotMatch(render(report({target:'laptop', exitQueueKiB:256})), /Exit queue ·/)
})

test('a partial run or invalid step cannot display a passing report', () => {
  const good = step({ attempted:18, ok:18, failed:0, exits:{a:9,b:9,l:0}, errors:{}, failures:[] })
  const full = report({ connection:'h2', h2WindowKiB:5120, requestedSteps:1, steps:[good] })
  assert.match(render(full), /class="pass"/)
  assert.match(render(full), /5,120 KiB\/stream/)
  assert.match(render({...full, generatorWorkers:4}), /4 caller threads sharing total concurrency/)
  assert.doesNotMatch(render({...full, generatorWorkers:9}), /caller threads/)
  assert.match(render({...full, requestedSteps:2}), /class="fail"/)
  assert.match(render({...full, steps:[good, null]}), /class="fail"/)
  assert.match(render({...full, steps:[{...good, attempted:19}]}), /class="fail"/)
})
test('timed local runs show measured memory and CPU peaks separately from averages', () => {
  const relay = {cpuPercent:87, endRssKiB:1024, peakSampledCpuPercent:213.5, peakSampledRssKiB:5120}
  const html = render(report({steps:[step({processes:{relay}, hostBusyPercent:89.5})]}))
  assert.match(html, /Whole host[\s\S]*CPU busy[\s\S]*89\.5%/)
  for (const value of [undefined, -1, 101, '<script>']) {
    assert.doesNotMatch(render(report({steps:[step({hostBusyPercent:value})]})), /Whole host/)
  }
  assert.match(html, /Peak 213\.5% · 5(?:\.0+)? MiB/)
  assert.match(html, /one-second intervals/)
  assert.doesNotMatch(render(report({steps:[step()]})), /Peak 213/)
})
test('profiles distinguish cumulative allocations, CPU time and wall samples with fixed labels', () => {
  const injected = '<script>UNTRUSTED_SYMBOL</script>'
  const renderOne = diagnostics => render(report({steps:[step({diagnostics})]}))
  const allocation = {events:1800, bytes:18432, bytesPerOk:98765,
    categories:{runtime:{count:90,bytes:900},[injected]:{count:1,bytes:1}}}
  const meta = {schema:1,status:'ok',platform:'darwin'}
  const receipt = renderOne({...meta,mode:'alloc-exit',targets:{a:{allocation}}})
  assert.match(receipt, /Exit A allocation traffic per verified request/)
  assert.match(receipt, /1,024/)
  assert.doesNotMatch(receipt, /98,765|UNTRUSTED_SYMBOL/)
  const stacks = {cpu:{categories:{crypto:1212}},wall:{categories:{wait:3456}}}
  const cpu = {...meta,mode:'cpu',targets:{relay:{stacks},a:{stacks}}}
  const mac = renderOne(cpu)
  assert.match(mac, /Wall-clock stack samples/)
  assert.match(mac, /3,456/)
  assert.doesNotMatch(mac, /1,212/)
  const linux = renderOne({...cpu, platform:'linux'})
  assert.match(linux, /User-space CPU samples/)
  assert.match(linux, /1,212/)
  assert.doesNotMatch(linux, /3,456/)
  assert.doesNotMatch(linux, /Inside TLS and cryptography/)
  const groups = {sha256:1015, aesGcm:197, chachaPoly:0, otherDigest:0, postQuantum:0, publicKey:0,
    handshake:0, record:0, tlsLibrary:0, provider:0}
  stacks.cpu.cryptoGroups = groups
  const details = renderOne({...cpu, platform:'linux'})
  assert.match(details, /Inside TLS and cryptography/)
  assert.match(details, /SHA-256[\s\S]*1,015/)
  assert.match(details, /AES, GCM and GHASH[\s\S]*197/)
  assert.doesNotMatch(renderOne(cpu), /Inside TLS and cryptography/)
  const wall = {categories:{crypto:1212}, cryptoGroups:groups, fingerprintSha256:1007}
  const trace = {...cpu, targets:{relay:{stacks:{wall}}, a:{stacks:{wall:{...wall,fingerprintSha256:0}}}}}
  assert.match(renderOne(trace), /Where SHA-256 ran[\s\S]*FrameFingerprint::of[\s\S]*1,007/)
  stacks.cpu.fingerprintSha256 = 1007
  assert.doesNotMatch(renderOne({...cpu, platform:'linux'}), /Where SHA-256 ran/)
  for (const invalid of [1016, -1, 1.2, injected, null]) {
    const copy = {...wall, fingerprintSha256:invalid}
    const target = {stacks:{wall:copy}}
    assert.doesNotMatch(renderOne({...cpu, targets:{relay:target,a:target}}), /Where SHA-256 ran|UNTRUSTED_SYMBOL/)
  }
  for (const bad of [{...groups, sha256:1016},{...groups, record:-1},{...groups,[injected]:0}]) {
    stacks.cpu.cryptoGroups = bad
    assert.doesNotMatch(renderOne({...cpu, platform:'linux'}), /Inside TLS and cryptography|UNTRUSTED_SYMBOL/)
  }
  assert.doesNotMatch(renderOne({...cpu, status:'partial'}), /Wall-clock stack samples/)
})

test('renders all fixed CPU-path roles without copying profiler labels', () => {
  const categories = {wait: 2, crypto: 3, http: 4, io: 5, tunnel: 6, redis: 7, runtime: 8, memory: 9, other: 10}
  const targets = Object.fromEntries(['relay', 'a', 'b', 'redis', 'originA', 'originB', 'caller']
    .map(role => [role, {stacks: {cpu: {categories}}}]))
  const html = render(report({steps: [measuredStep({
    diagnostics: {schema: 1, status: 'ok', mode: 'cpu-path', platform: 'linux',
      targets, symbols: '<script>profiler-secret</script>'},
  })]}))
  for (const label of ['Relay', 'Exit A', 'Exit B', 'Redis', 'Origin A', 'Origin B', 'Caller / generator']) {
    assert.match(html, new RegExp(label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')))
  }
  assert.doesNotMatch(html, /profiler-secret|<script>/)
})

test('shows an isolated spike after five minutes and exposes the rotation evidence', () => {
  const intervals = Array.from({ length: 335 }, (_, second) => ({
    second, ok: 10, failed: 0, p95Ms: second === 300 ? 488.19 : 4.1,
  }))
  const html = render(report({ connection: 'h2', steps: [step({
    intervals, rotations: { a: 1, b: 1 }, originConnections: 3350,
    failures: ['ABOVE_INTERVAL_P95'], metrics: { counters: { rotation: { freezeHoldHeld: 15 } } },
  })] }))
  assert.match(html, /488.19 ms at 300 s/)
  assert.match(html, /HTTP\/2/)
  assert.match(html, /A rotations/)
  assert.match(html, /New origin TCP/)
  assert.match(html, /Requests held during rotation/)
  assert.match(html, /one-second p95 threshold exceeded/)
  assert.match(html, /class="fail"/)
})

test('compares each selected exit with the common-wall-time target', () => {
  const exits = { a: 1000, b: 900, l: 0 }
  const html = render(report({
    minExitRps: 1000,
    steps: [step({
      elapsedMs: 1000,
      attempted: 1900,
      ok: 1900,
      failed: 0,
      rps: 1900,
      exits,
      // A supplied rate cannot override the report's bounded receipt math.
      exitRps: { a: 999999, b: 999999, l: 999999 },
      intervals: [{ second: 0, ok: 1900, failed: 0, p95Ms: 20, exits }],
      errors: {},
      failures: [],
    })],
  }))
  assert.match(html, /Per-exit goodput over the full step/)
  assert.match(html, /Lowest per-exit average<\/dt><dd>900 req\/s/)
  assert.match(html, /1,000 req\/s · Pass/)
  assert.match(html, /900 req\/s · Miss/)
  assert.match(html, /both exits pass independently/)
  assert.match(html, /per-exit target was not met/)
  assert.match(html, /class="fail"/)

  const unavailable = render(report({
    minExitRps: 1000,
    steps: [step({ elapsedMs: 1000, exits: { a: 1000, b: null, l: 0 }, failures: [] })],
  }))
  assert.match(unavailable, /exit receipts were unavailable/)
  assert.match(unavailable, /Unavailable/)
})

test('derives rates for older JSON and keeps one-second exit samples separate', () => {
  const html = render(report({
    plan: [{ rate: 10_000 }],
    steps: [step({
      elapsedMs: 2000,
      attempted: 3000,
      ok: 3000,
      failed: 0,
      rps: 1500,
      exits: { a: 2000, b: 1000, l: 0 },
      // Deliberately omit exitRps and interval.exits as an older report did.
      intervals: [{ second: 0, ok: 1500, failed: 0, p95Ms: 20 }],
      errors: {},
      failures: [],
    })],
  }))
  assert.match(html, /Up to 10,000 starts\/s/)
  assert.match(html, /1,000 req\/s/)
  assert.match(html, /500 req\/s/)
  assert.match(html, /No per-exit target was configured/)
  assert.match(html, /full elapsed time, including drain/)
  assert.doesNotMatch(html, /One-second dips by exit/)
  assert.match(html, /one-second completion samples/)
  assert.match(html, /Exit A/)
  assert.match(html, /Exit B/)
  assert.match(html, /overflow-wrap:anywhere/)
})

test('counts empty seconds in the per-exit diagnostic and excludes partial seconds', () => {
  const html = render(report({
    minExitRps: 1000,
    selector: 'a',
    steps: [step({
      elapsedMs: 3200, ok: 4000, attempted: 4000, failed: 0, failures: [], errors: {},
      exits: { a: 4000, b: 0, l: 0 },
      intervals: [[0, 2000], [2, 1800], [3, 200]].map(([second, n]) => ({
        second, ok: n, failed: 0, p95Ms: 1, exits: { a: n, b: 0, l: 0 },
      })),
    })],
  }))
  assert.match(html, /One-second dips by exit/)
  assert.match(html, /Exit A<\/td><td>3<\/td><td>1<\/td><td>0<\/td><td>1 s<\/td>/)
  assert.match(html, /1,250 req\/s · Pass/)
  assert.doesNotMatch(html, /per-exit target was not met/)
})

test('a long drain only affects average rates, with legacy and fixed-count reports retaining full seconds', () => {
  const base = {
    minExitRps: 1000,
    selector: 'a',
    steps: [step({
      phase: 0, elapsedMs: 3200, ok: 3000, attempted: 3000, failed: 0, errors: {}, failures: [],
      exits: { a: 3000, b: 0, l: 0 },
      intervals: [1450, 1300, 200, 50].map((n, second) => ({
        second, ok: n, failed: 0, p95Ms: 1, exits: { a: n, b: 0, l: 0 },
      })),
    })],
  }
  const timed = { phase: 0, profile: 'small', requests: 0, seconds: 2 }
  const html = render(report({ ...base, plan: [timed] }))
  assert.match(html, /Exit A<\/td><td>2<\/td><td>0<\/td><td>1,300<\/td><td>1 s<\/td>/)
  assert.match(html, /per-exit target was not met/)
  for (const plan of [undefined, [{ ...timed, seconds: 0, requests: 3000 }], [{ ...timed, phase: 1 }]]) {
    assert.match(render(report({ ...base, plan })), /Exit A<\/td><td>3<\/td><td>1<\/td><td>200<\/td><td>2 s<\/td>/)
  }
})

test('surfaces uncertain POSTs and rejects receipt mismatches without echoing input', () => {
  const hostile = '<script>token-leak</script>'
  const html = render(report({
    steps: [step({
      attempted: 20,
      ok: 18,
      failed: 2,
      unknownPosts: 1,
      exits: { a: 9, b: 7, l: 2 },
      intervals: [{
        second: 0,
        ok: 18,
        failed: 2,
        p95Ms: 20,
        exits: { a: 9, b: 7, l: 1 },
      }],
      endpoint: hostile,
      token: hostile,
      failures: ['POSTCHECK_FAILED', 'RECEIPT_RECONCILIATION_FAILED'],
    })],
  }))
  assert.match(html, /Uncertain POSTs/)
  assert.match(html, /post-check failed with an uncertain outcome/)
  assert.match(html, /receipt reconciliation failed/)
  assert.match(html, /origin receipt count did not match/)
  assert.match(html, /Uncertain POST outcomes are conservatively counted as failures/)
  assert.match(html, /Unavailable|Exit A/)
  assert.doesNotMatch(html, /token-leak|<script>/)
})

test('shows bounded local origin evidence, including failed-step receipt diagnostics', () => {
  const html = render(report({
    steps: [step({
      metrics: {},
      originReceipts: { a: 18, b: 17 },
      originConnections: 3,
      originAborted: { a: 2, b: 1 },
      originRejected: { a: 4, b: 5 },
      failures: ['RECEIPT_RECONCILIATION_FAILED'],
    })],
  }))
  assert.match(html, /Optional local diagnostics/)
  assert.match(html, /Synthetic origin evidence/)
  assert.match(html, /Validated receipts · Origin A/)
  assert.match(html, /Aborted bodies · Origin B/)
  assert.match(html, /Rejected requests · Origin A/)
  assert.match(html, />18</)
  assert.match(html, />5</)
  assert.match(html, /receipt reconciliation failed/)
  assert.match(html, /exclude warm-ups/)
})

test('keeps missing or hostile origin diagnostics unavailable and suppresses them remotely', () => {
  const missing = render(report({ steps: [step({ metrics: {} })] }))
  assert.match(missing, /Synthetic origin evidence/)
  assert.match(missing, /Validated receipts · Origin A.*Unavailable/)
  assert.match(missing, /Aborted bodies · Origin B.*Unavailable/)

  const hostile = render(report({ steps: [step({
    metrics: {},
    originReceipts: { a: '<script>origin-secret</script>', b: 1_000_001 },
    originConnections: 1e20,
    originAborted: { a: {}, b: -1 },
    originRejected: { a: 0, b: 'not-a-count' },
  })] }))
  assert.doesNotMatch(hostile, /origin-secret|<script>|1,000,001|100000000000000000000/)
  assert.match(hostile, /Unavailable/)

  const remote = render(report({
    target: 'aws',
    steps: [step({
      originReceipts: { a: 18, b: 17 },
      originConnections: 3,
      originAborted: { a: 2, b: 1 },
      originRejected: { a: 4, b: 5 },
    })],
  }))
  assert.doesNotMatch(remote, /Synthetic origin evidence|Validated receipts · Origin A|Aborted bodies/)
})

function measuredStep(overrides = {}) {
  return step({
    elapsedMs: 1000,
    attempted: 200,
    ok: 200,
    failed: 0,
    rps: 200,
    exits: {a: 100, b: 100, l: 0},
    originReceipts: {a: 100, b: 100},
    originAborted: {a: 0, b: 0},
    originRejected: {a: 0, b: 0},
    errors: {},
    intervals: [],
    failures: [],
    processes: {
      relay: {cpuMs: 400, cpuPercent: 99, sampleElapsedMs: 10_000},
      redis: {cpuMs: 200},
      exitA: {cpuMs: 100},
      exitB: {cpuMs: 100},
      originA: {cpuMs: 50},
      originB: {cpuMs: 50},
    },
    generatorCpuMs: 100,
    ...overrides,
  })
}

test('renders validated path timing with fixed stages, mean shares and all requested distributions', () => {
  const stats = (mean, p50, p95, p99, max) => ({mean, p50, p95, p99, max})
  const html = render(report({
    warmup: 64,
    pathTiming: true,
    steps: [measuredStep({
      pathTiming: {
        count: 200,
        toOriginMs: stats(10, 8, 20, 25, 30),
        uploadMs: stats(20, 18, 30, 35, 40),
        originMs: stats(30, 25, 45, 50, 60),
        toHeadersMs: stats(15, 12, 22, 28, 35),
        receiveMs: stats(25, 20, 40, 48, 55),
        totalMs: stats(100, 90, 150, 180, 220),
      },
    })],
  }))
  assert.match(html, /Validated request path timing/)
  assert.match(html, /Caller start → origin handler begins/)
  assert.match(html, /Origin handler begins → full request body verified/)
  assert.match(html, /Full request body verified → reply ready/)
  assert.match(html, /Reply ready → caller response headers/)
  assert.match(html, /Caller response headers → caller validated/)
  assert.match(html, /Caller start → caller validated \(overall\)/)
  assert.match(html, /10 ms/) // mean for the first leg
  assert.match(html, /10%/) // first-leg contribution share
  assert.match(html, /p50/) // exactly the three named percentile columns are rendered
  assert.match(html, /p95/)
  assert.match(html, /p99/)
  assert.match(html, /220 ms/) // maximum is shown as a maximum, not a percentile
  assert.match(html, /Measured 200 verified requests after warm-up/)
  assert.match(html, /verifies every response byte and receipt/)
  assert.match(html, /No payloads are rendered/)
  assert.doesNotMatch(html, /p90|p75/)
})

test('accounts CPU per validated request and scales shared work once for a two-exit group', () => {
  const html = render(report({
    selector: 'group',
    steps: [measuredStep({
      processes: {
        // cpuMs wins over the conflicting legacy percentage and sample window.
        relay: {cpuMs: 400, cpuPercent: 1, sampleElapsedMs: 1000},
        redis: {cpuMs: 200},
        exitA: {cpuMs: 100},
        exitB: {cpuMs: 100},
        originA: {cpuMs: 50},
        originB: {cpuMs: 50},
      },
      generatorCpuMs: 100,
    })],
  }))
  assert.match(html, /CPU time per validated request/)
  assert.match(html, /Caller \/ generator/)
  assert.match(html, /Relay<\/th><td>2 ms \/ validated request<\/td>/)
  assert.match(html, /Redis<\/th><td>1 ms \/ validated request<\/td>/)
  assert.match(html, /Exit A<\/th><td>1 ms \/ validated request<\/td>/)
  assert.match(html, /Origin A<\/th><td>0\.5 ms \/ validated request<\/td>/)
  assert.match(html, /Estimated CPU cores at 1,000 validated requests\/s per selected exit/)
  // Shared relay CPU is 2 ms/call × 2,000 calls/s = 4 cores, not 2 cores
  // (which would incorrectly treat the group as one selected exit).
  assert.match(html, /Relay<\/th><td>4 cores<\/td>/)
  assert.match(html, /Redis<\/th><td>2 cores<\/td>/)
  assert.match(html, /Exit A<\/th><td>1 core<\/td>/)
  assert.match(html, /Origin A<\/th><td>0\.5 cores<\/td>/)
  assert.match(html, /core figure extrapolates the observed CPU cost/)
})

test('local stages use matching measured heads while Redis counters include warm-up', () => {
  const proxy = {heads:200, stageMicroseconds:{
    identity:80000, selection:250000, grant:120000, admission:30000, open:80000, head:990000,
  }}
  function fixture(target, localProxy, overrides) {
    return render(report({target, warmup:20, steps:[measuredStep({
      metrics:{optional:{localProxy}},
      warmupExits:{a:10,b:10,l:0},
      redisScripts:{calls:2420,microseconds:41800},
      ...overrides,
    })]}))
  }
  const html = fixture('local', proxy)
  assert.match(html, /Mean time inside the owning relay/)
  assert.match(html, /Target and exit selection<\/th><td>1\.25 ms/)
  assert.match(html, /Script calls<\/th><td>11<\/td>/)
  assert.match(html, /Script execution<\/th><td>190 µs/)
  for (const bad of [{...proxy, heads:201}, {...proxy, stageMicroseconds:{...proxy.stageMicroseconds, head:'unsafe-label'}}]) {
    assert.doesNotMatch(fixture('local', bad), /Mean time inside the owning relay|unsafe-label/)
  }
  const cost = /Mean time inside the owning relay|Redis work per call/
  assert.doesNotMatch(fixture('local', proxy, {failed:1, attempted:201}), cost)
  assert.doesNotMatch(fixture('aws', proxy), cost)
  assert.doesNotMatch(fixture('local', proxy, {warmupExits:null}), /Redis work per call/)
})

test('uses bounded legacy CPU-percent fields only when explicit cpuMs is absent', () => {
  const html = render(report({
    selector: 'a',
    steps: [measuredStep({
      exits: {a: 200, b: 0, l: 0},
      originReceipts: {a: 200, b: 0},
      processes: {
        relay: {cpuPercent: 20, sampleElapsedMs: 500},
        exitA: {cpuPercent: 10, sampleElapsedMs: 500},
        originA: {cpuPercent: 5, sampleElapsedMs: 500},
      },
      generatorCpuMs: undefined,
      // The old shape had a caller-style process entry, not generatorCpuMs.
      caller: undefined,
    })],
  }))
  assert.match(html, /Relay<\/th><td>0\.5 ms \/ validated request<\/td>/)
  assert.match(html, /Exit A<\/th><td>0\.25 ms \/ validated request<\/td>/)
  assert.match(html, /Origin A<\/th><td>0\.125 ms \/ validated request<\/td>/)
  assert.match(html, /0\.5 cores<\/td>/)
})

test('omits CPU estimates for failing steps and never treats unavailable counters as zero', () => {
  const html = render(report({
    steps: [step({
      processes: {relay: {cpuMs: 0, cpuPercent: 0, endRssKiB: 1}},
      generatorCpuMs: 0,
    })],
  }))
  assert.doesNotMatch(html, /CPU time per validated request|Estimated CPU cores at 1,000/)

  const incomplete = render(report({
    steps: [measuredStep({
      failed: 1,
      attempted: 201,
      failures: ['REQUEST_ERRORS'],
      processes: {relay: {cpuMs: 500}},
    })],
  }))
  assert.doesNotMatch(incomplete, /CPU time per validated request|Estimated CPU cores at 1,000/)
})

test('rejects hostile or malformed path timing and process counters without echoing them', () => {
  const hostile = '<script>payload-secret</script>'
  const valid = {mean: 1, p50: 1, p95: 1, p99: 1, max: 1}
  const html = render(report({
    endpoint: hostile,
    steps: [measuredStep({
      pathTiming: {
        count: '200',
        toOriginMs: {...valid, label: hostile},
        uploadMs: valid,
        originMs: valid,
        toHeadersMs: valid,
        receiveMs: valid,
        totalMs: valid,
      },
      processes: {
        relay: {cpuMs: hostile, cpuPercent: hostile, sampleElapsedMs: hostile},
        exitA: {cpuMs: -1},
      },
      generatorCpuMs: hostile,
    })],
  }))
  assert.doesNotMatch(html, /Validated request path timing|CPU time per validated request|payload-secret|<script>/)

  const badShape = render(report({
    steps: [measuredStep({
      pathTiming: {
        count: 200,
        toOriginMs: {...valid, p95: 'bad'},
        uploadMs: valid,
        originMs: valid,
        toHeadersMs: valid,
        receiveMs: valid,
        totalMs: valid,
      },
    })],
  }))
  assert.doesNotMatch(badShape, /Validated request path timing/)

  const remote = render(report({
    target: 'aws',
    steps: [measuredStep({pathTiming: {
      count: 200, toOriginMs: valid, uploadMs: valid, originMs: valid,
      toHeadersMs: valid, receiveMs: valid, totalMs: valid,
    }})],
  }))
  assert.doesNotMatch(remote, /Validated request path timing|Unmodified data check/)
})
