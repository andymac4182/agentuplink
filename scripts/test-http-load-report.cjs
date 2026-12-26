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

test('fleet reports require live owners, steady session samples and scheduled rotation proof', () => {
  const status = {ready:19998, connected:19998, not_ready:0, rotatedSinceVerification:19998,
    session_changes:0, recoveries_sum:0, socket_timeouts:0, establishedDeviceSockets:40000,
    leases:{verified:19998, minRemainingMs:5110}}
  const fleet = {connected:20000, registered:25000, idle:19998, initial:status, before:status,
    activeRotationsBefore:{a:1,b:0}, activeRotationsTotal:{a:2,b:1},
    routesBefore:{individual:4,members:2,groupCalls:3},routesAfter:{individual:4,members:2,groupCalls:2},
    after:status, stopMs:43, extra:'opaque', recovery:{keys:220005, elapsedMs:11390}}
  const sampled = {deviceSessions:{min:20000,max:20000}, deviceSockets:{min:40000,max:40006},
    sessionsOwnerWriteUnknown:{max:0}, ready:{min:1}}
  const valid = step({attempted:4,ok:4,failed:0,failures:[],errors:{},exits:{a:4,b:0,l:0},
    metrics:{sampleCount:3,sampled}, phase:0, rotations:{a:1,b:1}, recoveries:{a:0,b:0}})
  const view = (changes = {}, overrides = {}) => render(report({selector:'a', connection:'h2', requireRotation:true,
    fleet:{...fleet, ...changes}, requestedSteps:1, plan:[{phase:0,profile:'small'}], steps:[valid], ...overrides}))
  assert.match(view(), /class="pass">Pass/)
  assert.match(view(), /25,000 registered in one tenant/)
  const leg = {maxPendingChunks:3,maxPendingBytes:1000,fullEvents:0,maxLateMs:2}
  const scope = {delayScope:'active_exits'}
  const pair = {connections:6,toRelay:leg,toExit:leg}
  const delayed = (values = {}) => ({tunnelTransport:'websocket',tunnelRttMs:200,
    tunnelDelay:{chunkBytes:65536,queueChunks:4096,queueBytes:64*1024*1024,profiles:{small:pair}},...values})
  assert.match(view(scope, delayed()), /class="pass">Pass/)
  assert.match(view(scope, delayed()), /200 ms added tunnel RTT on A and B only/)
  assert.match(view(scope, delayed()), /200 ms added round trip on exits A and B only. Idle SDK exits use direct loopback/)
  for (const page of [
    view({}, delayed()), view(scope), view({delayScope:'all'}, delayed()),
    view(scope, delayed({tunnelRttMs:0})), view(scope, delayed({tunnelRttMs:-1})),
    view(scope, delayed({target:'laptop'})), view(scope, delayed({tunnelTransport:'masque'})),
    view(scope, delayed({tunnelDelay:undefined})),
    ...[{all:pair}, {small:{...pair,connections:3}}, {small:pair,medium:pair}, {small:{toRelay:leg}},
      ...[{maxLateMs:-1}, {maxPendingChunks:0}, {maxPendingBytes:0}, {fullEvents:1}, {droppedDatagrams:0}]
        .map(changes => ({small:{...pair,toExit:{...leg,...changes}}}))]
      .map(profiles => view(scope,delayed({tunnelDelay:{...delayed().tunnelDelay,profiles}}))),
  ]) {
    assert.match(page, /class="fail">Fail/)
    assert.doesNotMatch(page, /added round trip on exits A and B only|added tunnel RTT|Simulated tunnel delay/)
  }
  const setup = {registrationPages:1563, provisionMs:31000, registrationRedisScripts:{calls:1566},
    registrationRedisPeakMs:{fsync:178,write:2,command:3}}
  assert.match(view(setup), /1,563 owner pages in 31,000 ms/)
  assert.match(view(setup), /Peak file sync 178 ms/)
  assert.match(view({...setup,registrationPages:1}), /class="fail">Fail/)
  assert.match(view({...setup,registrationRedisScripts:{calls:10}}), /class="fail">Fail/)
  const failure = {failure:'opaque', failureClass:'write_unknown_timeout', registrationFloor:6000}
  assert.match(view(failure), /Registration stopped after at least 6,000 additional exits/)
  assert.match(view(failure), /Write outcome unknown/)
  assert.match(view(failure), /class="fail">Fail/)
  assert.doesNotMatch(view({...failure, failureClass:'opaque'}), /opaque/)
  for (const failureClass of ['write_unknown_connection', 'write_unknown_reply']) {
    assert.match(view({...failure, failureClass}), /Write outcome unknown/)
  }
  const lost = {failure:'session check', failedCountsPhase:'startup', failedCounts:{
    connected:19998, ready:4555, not_ready:15443, startup_count:19998, session_changes:0,
    socket_timeouts:0, recoveries_sum:0, rotated:0, rotatedSinceVerification:0, extra:'opaque'}}
  const startupFailure = view({...setup,...lost}, {steps:[]})
  assert.match(startupFailure, /class="fail">Fail/)
  assert.match(startupFailure, /1,563 owner pages/)
  assert.match(startupFailure, /SDK session check failed at startup\. Worker reported 19,998 connected, 4,555 ready, 15,443 unready/)
  assert.match(startupFailure, /19,998 started, 0 session changes, 0 socket timeouts, 0 recoveries, 0 rotated, 0 rotated since/)
  assert.doesNotMatch(startupFailure, /opaque|Connected exit fleet/)
  const snapshot = view({...lost, failedCountsPhase:'snapshot', failedCounts:{
    ready:17, connected:-1, not_ready:'opaque', recoveries_sum:0.5, rotated:true,
    socket_timeouts:[1], startup_count:2 ** 53, session_changes:{value:1}, extra:'opaque'}})
  assert.match(snapshot, /SDK session check failed during a snapshot\. Worker reported 17 ready<\/p>/)
  assert.doesNotMatch(snapshot, /opaque|Connected exit fleet/)
  for (const invalid of [{failedCountsPhase:'opaque'}, {failure:'opaque'}, {failedCounts:null},
    {failedCounts:{ready:'opaque'}}, {failedCounts:[1]}, {failedCounts:'opaque'}]) {
    assert.doesNotMatch(view({...setup,...lost,...invalid}), /opaque|SDK session check/)
  }
  const ramp = {sampleCount:101,durationMs:100000,peakQueue:80,queueCapacity:128,peakDevicePressure:1,
    uncertainOwners:0,deviceRefusals:0,registrationConflicts:0,peakSessions:20000,peakSockets:40004,
    actorBusyMicroseconds:50000000,extra:'opaque'}
  assert.match(view({ramp}), /peak queue 80 of 128/)
  const watch = {...ramp, peakLeaseAgeMs:29470, peakMaintenanceQueued:13000, peakMaintenanceInFlight:64,
    peakSocketSlots:40164, peakIngressPermits:40157, identityLookupErrors:0, identityTimeouts:0,
    renewErrors:0, unknownOwnerWrites:0, unknownOwnerReadbacks:0, authoritySessionClosures:0,
    dueDispatches:10000, identityRechecks:60000}
  const healthyRamp = view({ramp:watch})
  assert.match(healthyRamp, /class="pass">Pass/)
  assert.match(healthyRamp, /40,164 protocol slots/)
  assert.match(healthyRamp, /40,157 ingress permits/)
  const failedRamp = view({...setup, ...lost, ramp:{...watch, peakSessions:15024,
    peakSocketSlots:30048, peakIngressPermits:30048, peakSockets:30048, authoritySessionClosures:12}}, {steps:[]})
  assert.match(failedRamp, /class="fail">Fail/)
  assert.match(failedRamp, /15,024 sessions/)
  assert.match(failedRamp, /oldest confirmed lease age 29,470/)
  assert.match(failedRamp, /13,000 queued/)
  assert.match(failedRamp, /12 authority closures/)
  assert.doesNotMatch(failedRamp, /opaque/)
  for (const changed of [{peakSocketSlots:60001}, {peakIngressPermits:40158}, {peakSocketSlots:undefined},
    {peakLeaseAgeMs:30000}, {authoritySessionClosures:1}, {identityTimeouts:'opaque'}, {renewErrors:undefined},
    {peakMaintenanceInFlight:65}, {peakMaintenanceQueued:20001}]) {
    const html = view({ramp:{...watch,...changed}})
    assert.match(html, /class="fail">Fail/)
    assert.doesNotMatch(html, /opaque/)
  }
  const rampProcesses = {relay:{peakSampledRssKiB:67890}, idleSdk:{peakSampledRssKiB:98765}}
  assert.match(view({ramp,rampProcesses}), /Peak sampled memory during connection ramp/)
  assert.match(view({ramp}), /actor busy at least 50/)
  assert.doesNotMatch(view({ramp}), /opaque/)
  assert.match(view({ramp,activeRotationsTotal:{a:1,b:1}}), /class="fail">Fail/)
  assert.match(view({ramp}), /SDK routing checks before and after traffic/)
  const cut = {...valid, profile:'upload', tunnelConnectionsA:3, dataInterruptions:1,
    rotations:{a:1,b:0},recoveries:{a:1,b:0},originReceipts:{a:4,b:0},unknownPosts:0,
    originAborted:{a:0,b:0},originRejected:{a:0,b:0},metrics:{sampled:{...sampled,deviceSockets:{min:39999,max:40000}}}}
  const burstPlan = [{phase:0,profile:'upload',concurrency:4,requests:4,rate:0,seconds:0,warmup:0}]
  const recovery = (changes = {}, overrides = {}, setup = {}) => view(
    {ramp,activeRotationsBefore:{a:0,b:0},activeRotationsTotal:{a:1,b:0},...setup},
    {requireRotation:false, interruptAfterKiB:512, plan:burstPlan, steps:[{...cut,...changes}], ...overrides})
  assert.match(recovery(), /class="pass">Pass/)
  for (const changes of [{originReceipts:{a:3,b:0}}, {originReceipts:undefined}, {originAborted:{a:1,b:0}},
    {originRejected:{a:0,b:1}}, {unknownPosts:1}, {recoveries:{a:1,b:1}}, {rotations:{a:2,b:0}},
    {dataInterruptions:0}, {tunnelConnectionsA:4}, {metrics:{sampled:{...sampled,deviceSockets:{min:39998,max:40000}}}}]) {
    assert.match(recovery(changes), /class="fail">Fail/)
  }
  for (const overrides of [{interruptAfterKiB:undefined}, {requireRotation:true}, {selector:'group'},
    {plan:[{...burstPlan[0],requests:5}]}, {plan:[{...burstPlan[0],seconds:335}]}]) {
    assert.match(recovery({},overrides), /class="fail">Fail/)
  }
  for (const setup of [{after:{...status,recoveries_sum:1}}, {before:{...status,establishedDeviceSockets:39999}},
    {ramp:undefined},{activeRotationsTotal:{a:0,b:0}}]) {
    assert.match(recovery({}, {}, setup), /class="fail">Fail/)
  }
  const partial = (registered, members) => {
    const pair = {...status, ready:2, connected:2, rotatedSinceVerification:2, establishedDeviceSockets:8,
      leases:{verified:2, minRemainingMs:6110}}
    const probe = {individual:2, members, groupCalls:members}
    const counters = {...sampled, deviceSessions:{min:4, max:4}, deviceSockets:{min:8, max:8}}
    return view({connected:4, registered, idle:2, initial:pair, before:pair, after:pair, routesBefore:probe,
      routesAfter:probe, ramp:{...ramp, peakSessions:4, peakSockets:8}},
      {steps:[{...valid, metrics:{...valid.metrics, sampled:counters}}]})
  }
  assert.match(partial(4, 0), /members reached through an additional group 0/)
  assert.match(partial(5, 1), /members reached through an additional group 1/)
  assert.match(partial(4, 1), /class="fail">Fail/)
  assert.match(partial(5, 0), /class="fail">Fail/)
  for (const bad of [null,{individual:4,members:1,groupCalls:4},{individual:4,members:2,groupCalls:1}]) {
    assert.match(view({ramp,routesBefore:bad}), /class="fail">Fail/)
  }
  for (const changes of [{peakSockets:40158}, {peakSessions:19999}, {deviceRefusals:1},
    {uncertainOwners:1}, {peakQueue:129}, {sampleCount:1}]) {
    assert.match(view({ramp:{...ramp,...changes}}), /class="fail">Fail/)
  }
  const excess = {...sampled, deviceSockets:{min:40000,max:40158}}
  assert.match(view({}, {steps:[{...valid, metrics:{sampled:excess}}]}), /class="fail">Fail/)
  const observation = view({recoveryProcesses:{worker:{peakSampledRssKiB:1024},redis:{peakSampledRssKiB:1500}},
    recoveryRedisPeakMs:{command:900}})
  assert.match(observation, /Peak sampled memory during recovery observation/)
  assert.match(observation, /Longest recorded Redis command during observation 900 ms/)
  assert.match(view(), /40,000/)
  assert.doesNotMatch(view(), /opaque/)
  const plan = ['small', 'medium', 'upload', 'download'].map((profile, phase) => ({profile, phase}))
  const steps = plan.map(stage => ({...valid, ...stage, rotations:stage.phase ? {a:0,b:0} : valid.rotations}))
  const suite = {plan, steps, requestedSteps:4}
  assert.match(view({}, suite), /class="pass">Pass/)
  const maintenance = {ticks:103, tickMicroseconds:103000, maxTickMicroseconds:5420, dueDispatches:990,
    identityRechecks:70000, oldestLeaseAgeMs:{max:10432}, queued:{max:3456}, inFlight:{max:64}, note:'opaque',
    identityLookupErrors:0, identityTimeouts:0, renewErrors:0,
    unknownOwnerWrites:0, unknownOwnerReadbacks:0, authoritySessionClosures:0}
  const measured = steps.map(s => ({...s, metrics:{...s.metrics, optional:{maintenance}}}))
  const html = view({}, {...suite, steps:measured})
  assert.match(html, /class="pass">Pass/)
  assert.match(html, /Relay maintenance during traffic/)
  const stageChecks = {small:status, medium:status, upload:status}
  const checked = {...suite, steps:measured}
  assert.match(view({...setup,stageChecks}, checked), /After upload/)
  assert.match(view({...setup,stageChecks}, checked), /class="pass">Pass/)
  assert.match(view(setup, checked), /class="fail">Fail/)
  for (const bad of [null, {...status,rotatedSinceVerification:19997}, {...status,session_changes:1},
    {...status,leases:{verified:19997,minRemainingMs:5000}}, {...status,establishedDeviceSockets:40158},
    {...status,establishedSocketScans:[40000,40001]}, {...status,establishedSocketScans:[40001,40001,40001,40000]}]) {
    assert.match(view({...setup,stageChecks:{...stageChecks,medium:bad}}, checked), /class="fail">Fail/)
  }
  assert.match(view({...setup,stageChecks}, {...checked,
    plan:plan.map(stage=>({...stage,seconds:30}))}), /class="fail">Fail/)
  assert.match(html, /70,000/)
  assert.match(html, /5.42 ms/)
  assert.doesNotMatch(html, /opaque/)
  assert.match(view({}, {...suite, steps:measured.with(3, steps[3])}), /class="fail">Fail/)
  maintenance.identityLookupErrors = 4
  maintenance.identityTimeouts = 3
  const loss = view({...setup,stageChecks}, checked)
  assert.match(loss, /class="fail">Fail/)
  assert.match(loss, /Authority events during timed traffic/)
  assert.doesNotMatch(loss, /opaque/)
  maintenance.identityLookupErrors = 0
  maintenance.identityTimeouts = 0
  maintenance.inFlight.max = 65
  assert.match(view({}, {...suite, steps:measured}), /class="fail">Fail/)
  for (const overrides of [{steps:steps.slice(0, 1)}, {steps:steps.toReversed()}, {requestedSteps:1},
    {steps:steps.with(2, {...steps[2], metrics:{}})}, {steps:steps.with(3, {...steps[3], profile:'small'})},
    {steps:steps.with(0, {...steps[0], recoveries:{a:1,b:0}})}, {plan:plan.slice(1)}]) {
    assert.match(view({}, {...suite, ...overrides}), /class="fail">Fail/)
  }
  for (const changes of [{after:{...status,rotatedSinceVerification:19997}}, {before:null},
    {initial:{...status,establishedDeviceSockets:39999}}, {connected:'20000'}, {failure:'opaque'}]) {
    assert.match(view(changes), /class="fail">Fail/)
    assert.doesNotMatch(view(changes), /opaque/)
  }
  const optional = {...valid, metrics:{...valid.metrics, sampled:{...sampled,
    deviceSocketSlots:{min:40000,max:40164}, deviceIngressPermits:{min:40000,max:40157}}}}
  const optionalView = view({}, {steps:[optional]})
  assert.match(optionalView, /class="pass">Pass/)
  assert.match(optionalView, /Peak live or reserved socket slots/)
  const withPeak = (s, min, max) => ({...s, metrics:{...optional.metrics,
    sampled:{...optional.metrics.sampled, deviceIngressPermits:{min:40000,max:40001},
      deviceIngressHighWater:{min,max}}}})
  const peakRamp = {...watch,peakIngressPermits:40000,ingressHighWater:40002}
  const observed = steps.map((s,i) => withPeak(s,40002+i,40003+i))
  const peakView = (r, rows) => view({ramp:r}, {...suite,steps:rows})
  const complete = peakView(peakRamp, observed)
  assert.match(complete, /class="pass">Pass/)
  assert.match(complete, /Highest ingress permits since relay start/)
  assert.match(complete, /40,002 ingress permits since relay start/)
  for (const changed of [{ingressHighWater:40158}, {ingressHighWater:39999}, {ingressHighWater:'opaque'},
    {peakIngressPermits:40003}, {peakSocketSlots:undefined}, {ingressHighWater:40003}]) {
    const html = peakView({...peakRamp,...changed}, observed)
    assert.match(html, /class="fail">Fail/)
    assert.doesNotMatch(html, /opaque/)
  }
  for (const invalid of [steps[2], withPeak(steps[2],40003,40005), withPeak(steps[2],40004,40158)]) {
    assert.match(peakView(peakRamp, observed.with(2,invalid)), /class="fail">Fail/)
  }
  assert.match(peakView(watch, observed), /class="fail">Fail/)
  assert.match(peakView(peakRamp, steps), /class="fail">Fail/)
  for (const sampledChange of [
    {deviceSocketSlots:{min:39999,max:40164}},
    {deviceIngressPermits:{min:40000,max:40164}},
  ]) {
    assert.match(view({}, {steps:[{...optional, metrics:{...optional.metrics,
      sampled:{...optional.metrics.sampled, ...sampledChange}}}]}), /class="fail">Fail/)
  }
  assert.match(view({}, {steps:[{...optional, metrics:{...optional.metrics,
    sampled:{...optional.metrics.sampled, deviceIngressPermits:undefined}}}]}), /class="fail">Fail/)

  const catalog = (registered, elapsedMs = 123) => {
    const additional = registered - 2
    const groups = 1 + Math.floor(additional / 4) + (additional % 4 >= 3 ? 1 : 0)
    return {devices:registered, groups, members:2 * groups, elapsedMs}
  }
  const routeFailure = view({...setup, requireCatalogRoutes:true, failure:'catalog route verification',
    failureClass:'opaque'}, {steps:[]})
  assert.match(routeFailure, /class="fail">Fail/)
  assert.match(routeFailure, /Offline catalog route check failed before the connection ramp/)
  assert.doesNotMatch(routeFailure, /opaque|Connected exit fleet|Offline Redis catalog grants/)
  const oldReport = view()
  assert.match(oldReport, /class="pass">Pass/)
  assert.doesNotMatch(oldReport, /Offline Redis catalog grants|pair memberships/)
  const catalogView = (registered, members, elapsedMs = 123) => {
    const connected = registered === 3 ? 3 : 4
    const idle = connected - 2
    const pair = {...status, ready:idle, connected:idle, rotatedSinceVerification:idle,
      establishedDeviceSockets:2 * connected, leases:{verified:idle, minRemainingMs:6110}}
    const probe = {individual:Math.min(4, idle), members, groupCalls:members}
    const counters = {...sampled, deviceSessions:{min:connected, max:connected},
      deviceSockets:{min:2 * connected, max:2 * connected}}
    return view({connected, registered, idle, initial:pair, before:pair, after:pair,
      routesBefore:probe, routesAfter:probe, ramp:{...ramp, peakSessions:connected, peakSockets:2 * connected},
      requireCatalogRoutes:true, catalogRoutes:catalog(registered, elapsedMs)},
      {steps:[{...valid, metrics:{...valid.metrics, sampled:counters}}]})
  }
  for (const [registered, members, groups, pairs] of [[3,0,1,2], [4,0,1,2], [5,1,2,4]]) {
    const html = catalogView(registered, members)
    assert.match(html, /class="pass">Pass/)
    assert.match(html, new RegExp(`Offline Redis catalog grants · ${registered} exit IDs · ${groups} ${groups === 1 ? 'group' : 'groups'} · ${pairs} pair memberships · elapsed 123 ms`))
  }
  assert.match(catalogView(3, 0, 0), /Offline Redis catalog grants · 3 exit IDs · 1 group · 2 pair memberships · elapsed 0 ms/)
  const largeCatalog = view({requireCatalogRoutes:true, catalogRoutes:catalog(25000, 300000)})
  assert.match(largeCatalog, /class="pass">Pass/)
  assert.match(largeCatalog, /Offline Redis catalog grants · 25,000 exit IDs · 6,250 groups · 12,500 pair memberships · elapsed 300,000 ms/)
  const disabled = view({requireCatalogRoutes:false})
  assert.match(disabled, /class="pass">Pass/)
  assert.doesNotMatch(disabled, /Offline Redis catalog grants|pair memberships/)
  const strayCatalog = view({catalogRoutes:{devices:true}})
  assert.match(strayCatalog, /class="fail">Fail/)
  assert.doesNotMatch(strayCatalog, /Offline Redis catalog grants|pair memberships/)
  const validCatalog = catalog(25000)
  const malformed = [
    {requireCatalogRoutes:true},
    {catalogRoutes:validCatalog},
    {requireCatalogRoutes:false, catalogRoutes:validCatalog},
    {requireCatalogRoutes:true, catalogRoutes:null},
    {requireCatalogRoutes:true, catalogRoutes:{devices:validCatalog.devices, groups:validCatalog.groups,
      members:validCatalog.members}},
    {requireCatalogRoutes:true, catalogRoutes:{...validCatalog, extra:0}},
    {requireCatalogRoutes:true, catalogRoutes:{...validCatalog, devices:24999}},
    {requireCatalogRoutes:true, catalogRoutes:{...validCatalog, groups:6249}},
    {requireCatalogRoutes:true, catalogRoutes:{...validCatalog, members:12498}},
    {requireCatalogRoutes:true, catalogRoutes:{...validCatalog, elapsedMs:-1}},
    {requireCatalogRoutes:true, catalogRoutes:{...validCatalog, elapsedMs:300001}},
    {requireCatalogRoutes:true, catalogRoutes:{...validCatalog, devices:true}},
    {requireCatalogRoutes:true, catalogRoutes:{...validCatalog, groups:false}},
    {requireCatalogRoutes:true, catalogRoutes:{...validCatalog, members:true}},
    {requireCatalogRoutes:true, catalogRoutes:{...validCatalog, elapsedMs:true}},
    {requireCatalogRoutes:1, catalogRoutes:validCatalog},
    {requireCatalogRoutes:'true', catalogRoutes:validCatalog},
  ]
  for (const changes of malformed) {
    const html = view(changes)
    assert.match(html, /class="fail">Fail/)
    assert.doesNotMatch(html, /Offline Redis catalog grants|pair memberships|25,000 exit IDs/)
  }
})

test('renders the fixed socket-budget failure label without exposing its code', () => {
  const html = render(report({steps:[step({failures:['EXIT_SOCKET_BUDGET']})]}))
  assert.match(html, /the fleet socket count was outside its allowed budget/)
  assert.doesNotMatch(html, /EXIT_SOCKET_BUDGET/)
})

test('recovery reports require the observed data cut and one retained replacement', () => {
  const burst = step({
    profile: 'download', attempted: 4, ok: 4, failed: 0, failures: [], errors: {},
    exits: {a: 4, b: 0, l: 0}, tunnelConnectionsA: 3, dataInterruptions: 1,
    rotations: {a: 1, b: 0}, recoveries: {a: 1, b: 0},
  })
  const scenario = (changes = {}) => render(report({
    selector: 'a', connection: 'h2', interruptAfterKiB: 512, steps: [{...burst, ...changes}],
  }))
  assert.match(scenario(), /Recovery test · interrupt exit A after 512 KiB/)
  assert.match(scenario(), /Observed data cuts · 1 · Total connections on A · 3/)
  assert.doesNotMatch(scenario(), /expected one data socket cut|expected exactly one retained recovery/)
  assert.match(scenario({recoveries: {a: 0, b: 0}}), /expected exactly one retained recovery/)
  assert.match(scenario({tunnelConnectionsA: 4}), /expected one data socket cut/)
  assert.doesNotMatch(scenario({dataInterruptions: 'opaque'}), /opaque/)
})

test('recovery reports render only a valid timing prefix with fixed labels', () => {
  const burst = step({
    profile: 'download', attempted: 4, ok: 4, failed: 0, failures: [], errors: {},
    exits: {a: 4, b: 0, l: 0}, tunnelConnectionsA: 3, dataInterruptions: 1,
    rotations: {a: 1, b: 0}, recoveries: {a: 1, b: 0},
    recoveryTimingMs: {
      replacementTcp: 12.5,
      first64KiB: 34.25,
      first1MiB: 567.75,
      ignoredField: '<script>alert(1)</script>',
    },
  })
  const scenario = (changes = {}) => render(report({
    selector: 'a', connection: 'h2', interruptAfterKiB: 512, steps: [{...burst, ...changes}],
  }))
  const html = scenario()
  assert.match(html, /Cut to replacement TCP[\s\S]{0,80}12\.5 ms/)
  assert.match(html, /Cut to 64 KiB[\s\S]{0,80}34\.25 ms/)
  assert.match(html, /Cut to 1 MiB[\s\S]{0,80}567\.75 ms/)
  assert.doesNotMatch(html, /ignoredField|<script>|alert\(1\)/)

  const extended = scenario({recoveryTimingMs: {
    ...burst.recoveryTimingMs, first4MiB:600, first16MiB:700, first32MiB:800, first64MiB:900, first128MiB:950
  }})
  for (const [amount, ms] of [[4,600], [16,700], [32,800], [64,900], [128,950]]) {
    assert(extended.includes('Cut to ' + amount + ' MiB · ' + ms + ' ms'))
  }
  assert.doesNotMatch(extended, /ignoredField|<script>|alert\(1\)/)

  const partial = scenario({ recoveryTimingMs: { replacementTcp: 12.5, first64KiB: 34.25 } })
  assert.match(partial, /Cut to replacement TCP[\s\S]{0,80}12\.5 ms/)
  assert.match(partial, /Cut to 64 KiB[\s\S]{0,80}34\.25 ms/)
  assert.doesNotMatch(partial, /Cut to 1 MiB|567\.75 ms/)
})

test('recovery timing labels are suppressed unless the evidence and prefix are valid', () => {
  const base = {
    profile: 'download', attempted: 4, ok: 4, failed: 0, failures: [], errors: {},
    exits: {a: 4, b: 0, l: 0}, tunnelConnectionsA: 3, dataInterruptions: 1,
    rotations: {a: 1, b: 0}, recoveries: {a: 1, b: 0},
  }
  const view = (timing, changes = {}) => render(report({
    selector: 'a', connection: 'h2', interruptAfterKiB: 512,
    steps: [step({...base, recoveryTimingMs: timing, ...changes})],
  }))
  const labels = /Cut to replacement TCP|Cut to 64 KiB|Cut to 1 MiB/
  for (const timing of [
    undefined,
    {replacementTcp: Infinity, first64KiB: 2, first1MiB: 3},
    {replacementTcp: 86_400_001, first64KiB: 2, first1MiB: 3},
    {replacementTcp: 20, first64KiB: 10, first1MiB: 30},
    {replacementTcp: '10', first64KiB: 20, first1MiB: 30},
    {replacementTcp: 10, first1MiB: 30},
    {replacementTcp: 1, first64KiB: 2, first1MiB: 3, first16MiB: 4},
    {replacementTcp: 1, first64KiB: 2, first1MiB: 3, first4MiB: 2},
  ]) assert.doesNotMatch(view(timing), labels)
  assert.doesNotMatch(view({replacementTcp: 1, first64KiB: 2, first1MiB: 3}, {tunnelConnectionsA: 4}), labels)
  assert.doesNotMatch(view({replacementTcp: 1, first64KiB: 2, first1MiB: 3}, {dataInterruptions: 2}), labels)
  assert.doesNotMatch(render(report({
    recoveryTimingMs: {replacementTcp: 1, first64KiB: 2, first1MiB: 3},
  })), labels)
})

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
test('distinguishes admission pressure from the selected exit stream limit', () => {
  const html = render(report({ steps: [step({ errors: { ADMISSION_LIMIT: 1, STREAM_LIMIT: 1 } })] }))
  assert.match(html, /Admission limit/)
  assert.match(html, /Stream limit/)
  assert.doesNotMatch(html, /Other benchmark errors/)
})

test('renders fixed labels for timing, prefix and response-body validation errors', () => {
  const labels = [
    ['INVALID_TIMING_HEADER', 'Missing or malformed timing header'],
    ['INVALID_TIMING_RANGE', 'Timing outside request bounds'],
    ['INVALID_PREFIX', 'Wrong request marker'],
    ['SHORT_BODY', 'Short response body'],
    ['EXTRA_BODY', 'Excess response bytes'],
    ['INVALID_BODY', 'Invalid body'],
  ]
  const codes = Object.fromEntries(labels.map(([code]) => [code, 1]))
  const html = render(report({ steps: [step({ errors: codes, failures: labels.map(([code]) => code) })] }))
  for (const [, label] of labels) assert.match(html, new RegExp(label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')))
})

test('shows only bounded local offsets from failed payload checks', () => {
  const valid = {minOffset:0, maxOffset:255, unconfirmed:0}
  const sample = (bodyMismatches, target = 'local') => render(report({target, steps:[
    step({downloadBytes:256, errors:{INVALID_BODY:2}, bodyMismatches}),
  ]}))
  assert.match(sample(valid), /First differing payload byte \(zero-based\) · 0 to 255 · unconfirmed comparisons 0/)
  assert.match(sample({...valid, repeatedResponseHeads:2}),
    /First differing payload byte \(zero-based\) · 0 to 255 · unconfirmed comparisons 0 · 2 matching response headers/)
  assert.match(sample({minOffset:null, maxOffset:null, unconfirmed:2}), /none · unconfirmed comparisons 2/)
  assert.match(sample({minOffset:7, maxOffset:7, unconfirmed:1}), /7 · unconfirmed comparisons 1/)
  assert.match(sample({minOffset:7, maxOffset:7, unconfirmed:1, repeatedResponseHeads:1}),
    /7 · unconfirmed comparisons 1 · 1 matching response headers/)
  assert.doesNotMatch(sample(valid, 'aws'), /First differing/)
  assert.doesNotMatch(sample({...valid, repeatedResponseHeads:2}, 'aws'), /First differing|matching response headers/)
  for (const bad of [undefined, {}, {...valid, maxOffset:256}, {...valid, minOffset:-1},
    {...valid, minOffset:3, maxOffset:2}, {...valid, minOffset:'opaque'},
    {...valid, unconfirmed:1}, {...valid, unconfirmed:3}, {...valid, repeatedResponseHeads:0},
    {...valid, repeatedResponseHeads:-1}, {...valid, repeatedResponseHeads:3},
    {...valid, repeatedResponseHeads:1.5}, {...valid, repeatedResponseHeads:'opaque'},
    {...valid, repeatedResponseHeads:undefined},
    {minOffset:null, maxOffset:null, unconfirmed:2, repeatedResponseHeads:1}]) {
    assert.doesNotMatch(sample(bad), /First differing|opaque/)
    assert.match(sample(bad), /Invalid body/)
  }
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

test('renders a bounded local Redis timing probe with zero-filled quiet seconds', () => {
  const stats = (mean) => ({mean, p50:mean, p95:mean, p99:mean, max:mean})
  const plan = [{phase:0, profile:'small', concurrency:4, requests:0, rate:1000, seconds:3}]
  const pathTiming = {
    count:2500, toOriginMs:stats(1), uploadMs:stats(1), originMs:stats(1),
    toHeadersMs:stats(1), receiveMs:stats(1), totalMs:stats(5),
  }
  const probe = {
    startUncertaintyMs:7.5, pingCount:10, timerCount:20,
    intervals:[
      {second:0, pingMs:21, timerLateMs:5},
      {second:1, pingMs:19, timerLateMs:20},
      {second:2, pingMs:30, timerLateMs:25},
    ],
  }
  const timed = step({phase:0, generatorWorkers:1, elapsedMs:3400,
    attempted:2600, ok:2500, failed:100, errors:{TIMEOUT:100}, failures:['REQUEST_ERRORS'],
    intervals:[
      {second:0, ok:900, failed:50, p95Ms:1},
      {second:2, ok:1100, failed:50, p95Ms:1},
      {second:3, ok:500, failed:0, p95Ms:1},
    ], pathTiming, redisProbe:probe})
  const html = render(report({connection:'h2', pathTiming:true, redisProbe:true, generatorWorkers:1,
    warmup:64, plan, requestedSteps:1, steps:[timed]}))
  assert.match(html, /Redis timing probe/)
  assert.match(html, /Completions and observer timing · 4 workers/)
  const section = html.split('<caption>Completions and observer timing · 4 workers')[1].split('</table>')[0]
  assert.match(section, /row">0<\/th><td>900<\/td><td>50<\/td><td>1 ms<\/td><td>21 ms/)
  assert.match(section, /row">1<\/th><td>0<\/td><td>0<\/td><td>Unavailable<\/td><td>19 ms<\/td><td>20 ms/)
  assert.match(section, /row">2<\/th><td>1,100<\/td><td>50<\/td><td>1 ms<\/td><td>30 ms/)
  assert.doesNotMatch(section, /row">3<\/th>/)
  assert.match(html, /PING in that second<\/th><td>19 ms/)
  assert.match(html, /Timer delay in that second<\/th><td>20 ms/)
  assert.match(html, /Start uncertainty<\/th><td>7\.5 ms/)
  assert.match(html, /Peak PING<\/th><td>30 ms/)
  assert.match(html, /Largest timer delay<\/th><td>25 ms/)
  assert.match(html, /Full seconds below 1,000 verified<\/th><td>2/)
  assert.match(html, /Below 1,000 with PING ≥20 ms<\/th><td>1/)
  assert.match(html, /Below 1,000 with timer ≥20 ms late<\/th><td>1/)
  assert.match(html, /Fewest validated calls<\/th><td>1 s \(zero-based\) · 0 valid/)
  assert.match(html, /Observational only/)
  assert.match(html, /process scheduling/)
  assert.match(html, /class="fail">Fail/)
  assert.doesNotMatch(html, /Redis probe was unavailable/)
})

test('rejects malformed, missing, remote and unsupported Redis probes without raw data', () => {
  const stats = {mean:1, p50:1, p95:1, p99:1, max:1}
  const plan = [{phase:0, profile:'small', concurrency:4, requests:0, rate:1000, seconds:2}]
  const pathTiming = {count:100, toOriginMs:stats, uploadMs:stats, originMs:stats,
    toHeadersMs:stats, receiveMs:stats, totalMs:{...stats, mean:5, max:5}}
  const probe = {startUncertaintyMs:1, pingCount:1, timerCount:1,
    intervals:[{second:0, pingMs:1, timerLateMs:1}, {second:1, pingMs:1, timerLateMs:1}]}
  const timed = step({phase:0, generatorWorkers:1, elapsedMs:2100, attempted:100, ok:100, failed:0,
    errors:{}, failures:[], intervals:[{second:0, ok:100, failed:0}], pathTiming, redisProbe:probe})
  const view = (changes = {}, extra = {}) => render(report({connection:'h2', pathTiming:true,
    redisProbe:true, generatorWorkers:1, plan, requestedSteps:1, steps:[{...timed, ...changes}], ...extra}))
  assert.match(view(), /Redis timing probe/)
  assert.match(view({redisProbe:undefined, redisProbeFailure:'ping_timeout'}), /Diagnostic PING timed out/)
  assert.match(view({redisProbeFailure:'alignment'}), /Could not align the observation clocks/)
  const pending = probe.intervals.map(row => ({...row, pingMs:3500, pingLowerBound:true}))
  const partial = view({redisProbe:{...probe, intervals:pending}})
  assert.match(partial, /≥ 3,500/)
  assert.match(partial, /PING still waiting/)
  assert.match(view({}, {observer:null}), /Redis timing probe/)
  assert.match(view({elapsedMs:4200, intervals:[{second:4, ok:100, failed:0}]}), /Redis timing probe/)
  // Only parallel workers repeat the generator count on the step.
  const single = {...timed}
  delete single.generatorWorkers
  assert.match(view({}, {steps:[single]}), /Redis timing probe/)
  assert.doesNotMatch(view({}, {generatorWorkers:2, steps:[single]}), /Redis timing probe/)
  const short = view({elapsedMs:1200, redisProbe:{...probe, intervals:probe.intervals.slice(0,1)}})
  assert.match(short, /Redis timing probe/)
  assert.match(short, /step was incomplete/)
  assert.match(short, /class="fail">Fail/)
  const empty = {mean:null, p50:null, p95:null, p99:null, max:null}
  const none = view({attempted:1, ok:0, failed:1, failures:['REQUEST_ERRORS'],
    intervals:[{second:1, ok:0, failed:1, p95Ms:null}], pathTiming:{
      count:0, toOriginMs:empty, uploadMs:empty, originMs:empty, toHeadersMs:empty,
      receiveMs:empty, totalMs:empty, slowest:null}})
  assert.match(none, /Redis timing probe/)
  assert.match(none, /row">1<\/th><td>0<\/td><td>1<\/td><td>Unavailable/)
  assert.match(none, /class="fail">Fail/)
  const invalid = [
    {redisProbe:undefined},
    {redisProbeFailure:'not-rendered'},
    {redisProbe:{...probe, intervals:[pending[0], probe.intervals[1]]}},
    {redisProbe:{...probe, intervals:[pending[0], {...pending[1], pingMs:1}]}},
    {redisProbe:{...probe, intervals:[probe.intervals[0], {...pending[1], pingLowerBound:'not-rendered'}]}},
    {attempted:101},
    {concurrency:8},
    {intervals:[]},
    {intervals:[{second:0, ok:50, failed:0}, {second:0, ok:50, failed:0}]},
    {intervals:[{second:3, ok:100, failed:0}]},
    {intervals:[{second:0, ok:99, failed:0}]},
    {redisProbe:{...probe, startUncertaintyMs:51}},
    {redisProbe:{...probe, timerCount:32001}},
    {redisProbe:{...probe, extra:'not-rendered'}},
    {redisProbe:{...probe, pingCount:0}},
    {redisProbe:{...probe, intervals:[{...probe.intervals[0], extra:'not-rendered'}, probe.intervals[1]]}},
    {redisProbe:{...probe, intervals:probe.intervals.slice(0, 1)}},
    {redisProbe:{...probe, intervals:[{...probe.intervals[0], pingMs:'not-rendered'}, probe.intervals[1]]}},
    {phase:1},
  ]
  for (const changes of invalid) {
    const html = view(changes)
    assert.match(html, /class="fail">Fail/)
    assert.match(html, /Redis probe was unavailable/)
    assert.doesNotMatch(html, /Redis timing probe|not-rendered/)
  }
  const remote = view({}, {target:'aws'})
  assert.match(remote, /class="fail">Fail/)
  assert.doesNotMatch(remote, /Redis timing probe|not-rendered/)
  for (const extra of [{observer:'cpu-path'}, {testDevicePort:1234}, {testDevicePort:null},
    {interruptAfterKiB:512}, {pathTiming:false}, {connection:'reuse'},
    {generatorWorkers:9}]) {
    const html = view({}, extra)
    assert.match(html, /class="fail">Fail/)
    assert.match(html, /Redis probe was unavailable/)
    assert.doesNotMatch(html, /Redis timing probe/)
  }
})

test('probe highlights errors outside the five quietest seconds and keeps the detail view bounded', () => {
  const stats = {mean:1, p50:1, p95:1, p99:1, max:1}
  const pathTiming = {count:78, toOriginMs:stats, uploadMs:stats, originMs:stats,
    toHeadersMs:stats, receiveMs:stats, totalMs:{...stats, mean:5, max:5}}
  const intervals = Array.from({length:12}, (_, second) => ({second, ok:second+1, failed:second, p95Ms:10}))
  const timed = step({phase:0, generatorWorkers:1, elapsedMs:12100, attempted:144, ok:78, failed:66,
    errors:{TIMEOUT:66}, failures:['REQUEST_ERRORS'], intervals, pathTiming,
    redisProbe:{startUncertaintyMs:4, pingCount:240, timerCount:480,
      intervals:intervals.map(({second}) => ({second, pingMs:second, timerLateMs:1}))}})
  const html = render(report({connection:'h2', pathTiming:true, redisProbe:true, generatorWorkers:1,
    plan:[{phase:0, profile:'small', concurrency:4, requests:0, rate:1000, seconds:12}],
    requestedSteps:1, steps:[timed]}))
  const section = html.split('<caption>Completions and observer timing · 4 workers')[1].split('</table>')[0]
  const seconds = Array.from(section.matchAll(/<th scope="row">(\d+)<\/th>/g), match => Number(match[1]))
  assert.deepEqual(seconds, [0,1,2,3,4,7,8,9,10,11])
})

test('allows a short failed run when its probe covers one full second', () => {
  const stats = {mean:1, p50:1, p95:1, p99:1, max:1}
  const pathTiming = {count:10, toOriginMs:stats, uploadMs:stats, originMs:stats,
    toHeadersMs:stats, receiveMs:stats, totalMs:{...stats, mean:5, max:5}}
  const timed = step({phase:0, generatorWorkers:1, elapsedMs:1200, attempted:13, ok:10, failed:3,
    errors:{TIMEOUT:3}, failures:['REQUEST_ERRORS'], intervals:[{second:0, ok:10, failed:3, p95Ms:1}], pathTiming,
    redisProbe:{startUncertaintyMs:2, pingCount:1, timerCount:1,
      intervals:[{second:0, pingMs:25, timerLateMs:30}]}})
  const html = render(report({connection:'h2', pathTiming:true, redisProbe:true, generatorWorkers:1,
    plan:[{phase:0, profile:'small', concurrency:4, requests:0, rate:1000, seconds:3}],
    requestedSteps:1, steps:[timed]}))
  assert.match(html, /Redis timing probe/)
  assert.match(html, /Full seconds below 1,000 verified<\/th><td>1/)
  assert.match(html, /class="fail">Fail/)
})

test('shows bounded rotation hold windows beside valid Redis timing', () => {
  const stats = (mean) => ({mean, p50:mean, p95:mean, p99:mean, max:mean})
  const pathTiming = {
    count:2500, toOriginMs:stats(1), uploadMs:stats(1), originMs:stats(1),
    toHeadersMs:stats(1), receiveMs:stats(1), totalMs:stats(5),
  }
  const timed = step({phase:0, generatorWorkers:1, elapsedMs:3400,
    attempted:2600, ok:2500, failed:100, errors:{TIMEOUT:100}, failures:['REQUEST_ERRORS'],
    intervals:[
      {second:0, ok:900, failed:50, p95Ms:1},
      {second:2, ok:1100, failed:50, p95Ms:1},
      {second:3, ok:500, failed:0, p95Ms:1},
    ], pathTiming, metrics:{counters:{rotation:{freezeHoldHeld:6, freezeHoldAdmitted:6}}},
    redisProbe:{startUncertaintyMs:7, pingCount:10, timerCount:20,
      intervals:[
        {second:0, pingMs:21, timerLateMs:5},
        {second:1, pingMs:19, timerLateMs:20},
        {second:2, pingMs:30, timerLateMs:25},
      ]},
  })
  timed.metrics.rotationWindows = [
    {fromMs:-50, throughMs:1250, held:3, admitted:1},
    {fromMs:900, throughMs:2300, held:2, admitted:4},
    {fromMs:5000, throughMs:6000, held:1, admitted:1},
  ]
  const html = render(report({connection:'h2', pathTiming:true, redisProbe:true, generatorWorkers:1,
    plan:[{phase:0, profile:'small', concurrency:4, requests:0, rate:1000, seconds:3}],
    requestedSteps:1, steps:[timed]}))
  assert.match(html, /Redis timing probe/)
  const section = html.split('<caption>Rotation hold windows</caption>')[1].split('</table>')[0]
  assert.match(section, /-50 to 1,250 ms/)
  assert.match(section, /<td>3<\/td><td>1<\/td>/)
  assert.match(section, /0 valid\/s/)
  assert.match(section, /21 ms/)
  assert.match(section, /5,000 to 6,000 ms/)
  assert.match(section, /Unavailable/)
  assert.match(html, /earlier poll/)
  assert.match(html, /Ranges can overlap/)
  assert.doesNotMatch(section, /6<\/td>/)
})

test('ignores absent or malformed rotation windows without hiding the probe', () => {
  const stats = (mean) => ({mean, p50:mean, p95:mean, p99:mean, max:mean})
  const pathTiming = {count:100, toOriginMs:stats(1), uploadMs:stats(1), originMs:stats(1),
    toHeadersMs:stats(1), receiveMs:stats(1), totalMs:stats(5)}
  const probe = {startUncertaintyMs:1, pingCount:1, timerCount:1,
    intervals:[{second:0, pingMs:1, timerLateMs:1}, {second:1, pingMs:1, timerLateMs:1}]}
  const base = step({phase:0, generatorWorkers:1, elapsedMs:2100, attempted:100, ok:100, failed:0,
    errors:{}, failures:[], intervals:[{second:0, ok:100, failed:0}], pathTiming, redisProbe:probe,
    metrics:{counters:{rotation:{freezeHoldHeld:3, freezeHoldAdmitted:2}}}})
  const show = (windows, counters = base.metrics.counters) => render(report({connection:'h2', pathTiming:true,
    redisProbe:true, generatorWorkers:1, plan:[{phase:0, profile:'small', concurrency:4, requests:0, rate:1000, seconds:2}],
    requestedSteps:1, steps:[{...base, metrics:{...base.metrics, counters, rotationWindows:windows}}]}))
  assert.match(show([]), /Redis timing probe/)
  assert.doesNotMatch(show([]), /Rotation hold windows/)
  const bad = [
    [{fromMs:0, throughMs:10, held:1, admitted:1, extra:'diagnostic-payload'}],
    [{fromMs:10, throughMs:0, held:1, admitted:1}],
    [{fromMs:10, throughMs:20, held:1, admitted:1}, {fromMs:9, throughMs:21, held:2, admitted:1}],
    [{fromMs:0, throughMs:10, held:0, admitted:0}],
    [{fromMs:-120001, throughMs:10, held:1, admitted:1}],
    [{fromMs:0, throughMs:10, held:'diagnostic-payload', admitted:1}],
    Array.from({length:700}, () => ({fromMs:0, throughMs:1, held:1, admitted:1})),
  ]
  for (const windows of bad) {
    const html = show(windows)
    assert.match(html, /Redis timing probe/)
    assert.doesNotMatch(html, /Rotation hold windows|diagnostic-payload/)
  }
  const mismatch = show([{fromMs:0, throughMs:10, held:1, admitted:1}],
    {rotation:{freezeHoldHeld:2, freezeHoldAdmitted:1}})
  assert.match(mismatch, /Redis timing probe/)
  assert.doesNotMatch(mismatch, /Rotation hold windows/)
  const remote = render(report({target:'aws', redisProbe:true, steps:[{...base,
    metrics:{...base.metrics, rotationWindows:[{fromMs:0, throughMs:10, held:3, admitted:2}]}}]}))
  assert.doesNotMatch(remote, /Rotation hold windows|5,000 to 6,000 ms/)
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

test('opening counts separate requests for reservations from early DATA and ignore invalid data', () => {
  const show = (httpOpenings, overrides = {}) => render(report({
    httpOpenReservations:true, httpWindowKiB:1024, httpWindowLargePool:true,
    relayQueueKiB:65536, exitQueueKiB:131072,
    steps:[step({uploadBytes:0, metrics:{...step().metrics, httpOpenings}})], ...overrides,
  }))
  const counts = {ordinary:1, reserved:18, early_data:17}
  assert.match(show(counts), /Requested opening reservations/)
  assert.match(show(counts, {minEarlyPercent:100}), /too few valid requests/)
  assert.doesNotMatch(show(counts, {minEarlyPercent:50}), /too few valid requests/)
  assert.match(show(counts, {minEarlyPercent:50}), /early DATA on ≥ 50%/)
  const post = {steps:[step({profile:'medium', uploadBytes:65536, responseBytes:65536,
    metrics:{...step().metrics, httpOpenings:counts}})]}
  assert.doesNotMatch(show(counts, post), /HTTP stream openings/)
  assert.match(show(counts, {...post, httpOpenProfile:'small-256'}), /HTTP stream openings/)
  assert.match(show(counts), /Requested 32 MiB HTTP pool/)
  assert.match(show(counts), /First DATA before OPENED<[^>]*>\s*<td[^>]*>17</)
  for (const invalid of [{extra:1}, {reserved:16}, {reserved:20}, {early_data:19}, {ordinary:'1'}]) {
    assert.doesNotMatch(show({...counts, ...invalid}), /HTTP stream openings/)
  }
  assert.doesNotMatch(show(counts, {target:'aws'}), /HTTP stream openings|Requested opening reservations|32 MiB HTTP pool/)
})

test('exit journal waits include rechecks and remain distinct from completions', () => {
  const show = (httpReclamation, overrides = {}) => render(report({
    httpOpenReservations:true, httpWindowKiB:1024, httpWindowLargePool:true,
    httpOpenProfile:'small-256', relayQueueKiB:65536, exitQueueKiB:131072,
    steps:[step({uploadBytes:0, metrics:{...step().metrics, httpReclamation}})], ...overrides,
  }))
  const counts = {released:128, batches:4, waits:117}
  assert.match(show(counts), /Waits at capacity<[^>]*>\s*<td[^>]*>117</)
  for (const invalid of [{extra:1}, {released:129}, {batches:129}, {waits:-1}, {released:'1'}]) {
    assert.doesNotMatch(show({...counts, ...invalid}), /Exit journal capacity/)
  }
  assert.doesNotMatch(show(counts, {target:'aws'}), /Exit journal capacity/)
  assert.doesNotMatch(show(counts, {httpOpenProfile:undefined}), /Exit journal capacity/)
})

test('delay fixture exposes bounded queue pressure for local tunnel legs only', () => {
  const direction = {maxPendingChunks:844, maxPendingBytes:7340032, fullEvents:0, maxLateMs:1.5}
  const show = (overrides = {}, toExit = direction) => render(report({
    tunnelRttMs:200, tunnelDelay:{chunkBytes:65536, queueChunks:4096, queueBytes:67108864,
      profiles:{small:{toExit, toRelay:direction}, ignored:'untrusted'}}, ...overrides,
  }))
  assert.match(show({tunnelTransport:'masque'}), /Exit tunnel · MASQUE over HTTP\/3 and UDP/)
  assert.match(show({tunnelTransport:'masque-h2'}), /Exit tunnel · MASQUE over HTTP\/2 and TCP/)
  assert.match(show({tunnelTransport:'websocket'}), /Exit tunnel · WebSocket over TCP/)
  assert.doesNotMatch(show({tunnelTransport:'bogus'}), /Exit tunnel ·|bogus/)
  assert.doesNotMatch(show({target:'aws',tunnelTransport:'masque'}), /Exit tunnel ·/)
  assert.match(show(), /Peak chunks queued/)
  assert.match(show(), /Exit to relay/)
  assert.match(show(), /844/)
  assert.match(show(), /7 MiB/)
  const connections = (socketStartMs, total = 6) => show({tunnelDelay:{chunkBytes:65536, queueChunks:4096, queueBytes:67108864,
    profiles:{small:{toExit:direction, toRelay:direction, connections:total, socketStartMs}}}})
  const starts = [0, 10, 20, 30, 300000, 303123.456]
  assert.match(connections(starts), /3,123\.46 ms/)
  assert.doesNotMatch(connections(starts, 7), /3,123\.46 ms/)
  assert.doesNotMatch(connections([0, 20, 10, 30, ...starts.slice(4)]), /3,123\.46 ms/)
  assert.doesNotMatch(connections([0, 'untrusted', 20, 30, ...starts.slice(4)]), /3,123\.46 ms|untrusted/)
  assert.doesNotMatch(show(), /untrusted/)
  assert.doesNotMatch(show({target:'aws'}), /Peak chunks queued/)
  assert.doesNotMatch(show({tunnelRttMs:0}), /Peak chunks queued/)
  for (const bad of [{maxPendingChunks:4097}, {maxPendingBytes:67108865}, {fullEvents:-1}, {maxLateMs:'invalid'}]) {
    assert.doesNotMatch(show({}, {...direction, ...bad}), /Peak chunks queued/)
  }
})

test('shows UDP queue and drop counters only for delayed direct QUIC', () => {
  const direction = {maxPendingChunks:5000, maxPendingBytes:500000, fullEvents:0, maxLateMs:2, droppedDatagrams:0}
  function show(droppedDatagrams, tunnelTransport = 'masque') {
    return render(report({
      tunnelRttMs:200, tunnelTransport,
      tunnelDelay:{chunkBytes:65535, queueChunks:65536, queueBytes:67108864,
        profiles:{small:{toExit:direction, toRelay:{...direction, droppedDatagrams}}}},
    }))
  }
  assert.match(show(0), /Peak datagrams queued/)
  assert.match(show(1), /Proxy drops/)
  assert.match(show(1), /Kernel drops and QUIC retransmissions/)
  assert.doesNotMatch(show(0), /Peak chunks queued/)
  for (const value of [-1, null, undefined, 'untrusted', Number.MAX_SAFE_INTEGER + 1]) {
    assert.doesNotMatch(show(value), /Peak datagrams queued|untrusted/)
  }
  assert.doesNotMatch(show(1, 'masque-h2'), /Peak datagrams queued/)
  assert.doesNotMatch(show(1, 'websocket'), /Peak datagrams queued/)
})

test('renders only canonical local requested HTTP window ceilings', () => {
  for (const httpWindowKiB of [128, 512, 1024]) {
    const html = render(report({httpWindowKiB, relayQueueKiB:65536, exitQueueKiB:131072}))
    assert.equal(html.includes('Queue control · 128 KiB relay, 1,024 KiB exits'), httpWindowKiB === 128)
    assert(html.includes(`Requested tunnel ceiling · ${httpWindowKiB.toLocaleString('en-US')} KiB/stream`))
    assert.match(html, /Relay queue · 65,536 KiB per exit/)
    assert.match(html, /Exit queue · 131,072 KiB per exit/)
    assert.doesNotMatch(html, /negotiated/i)
  }
  for (const overrides of [
    {target:'aws', httpWindowKiB:512, relayQueueKiB:65536, exitQueueKiB:131072},
    {httpWindowKiB:513, relayQueueKiB:65536, exitQueueKiB:131072},
    {httpWindowKiB:'512', relayQueueKiB:65536, exitQueueKiB:131072},
    {httpWindowKiB:512, relayQueueKiB:65535, exitQueueKiB:131072},
    {httpWindowKiB:512, relayQueueKiB:65536, exitQueueKiB:8192},
    {httpWindowKiB:512, relayQueueKiB:65536, exitQueueKiB:131072.5},
  ]) {
    assert.doesNotMatch(render(report(overrides)), /Requested tunnel ceiling/)
  }
})

test('renders bounded noncumulative HTTP OPEN window counts beside the requested ceiling', () => {
  const metrics = {
    ...step().metrics,
    httpInitialResponseWindows: {le128:3, '256':4, '512':11, '1024':0},
  }
  const html = render(report({
    httpWindowKiB:512, relayQueueKiB:65536, exitQueueKiB:131072,
    steps:[step({metrics})],
  }))
  assert.match(html, /Initial response credit · requested ceiling 512 KiB/)
  assert.match(html, /Each queued HTTP OPEN counts once in its measured step/)
  assert.match(html, /≤128 KiB/)
  assert.match(html, /256 KiB/)
  assert.match(html, /512 KiB/)
  assert.match(html, /1,024 KiB/)
  assert.match(html, /≤128 KiB<[^>]*>\s*<td[^>]*>3</)
  assert.match(html, /256 KiB<[^>]*>\s*<td[^>]*>4</)
  assert.match(html, /512 KiB<[^>]*>\s*<td[^>]*>11</)
  assert.match(html, /grant less credit than requested/)
  for (const invalid of [
    {le128:'secret', '256':4, '512':11, '1024':0},
    {le128:3, '256':4, '512':11, '1024':1},
    {le128:3, '256':4, '512':11},
  ]) {
    const badMetrics = {...step().metrics, httpInitialResponseWindows:invalid}
    const bad = render(report({httpWindowKiB:512, relayQueueKiB:65536, exitQueueKiB:131072,
      steps:[step({metrics:badMetrics})]}))
    assert.doesNotMatch(bad, /Initial response credit · requested ceiling/)
    assert.doesNotMatch(bad, /secret/)
  }
  assert.doesNotMatch(render(report({httpWindowKiB:undefined, steps:[step({metrics})]})),
    /Initial response credit · requested ceiling/)
})

test('shows only complete, local delayed credit counts and formats bytes separately from rates', () => {
  const credit = {command:1048576, read:2048, sweep:512}
  const page = (values, target = 'local') => render(report({target, steps:[
    step({metrics:{...step().metrics, httpDelayedCreditBytes:values}}),
  ]}))
  const html = page(credit)
  assert.match(html, /Delayed response credit/)
  assert.match(html, /Early retry<[^>]*>\s*<td[^>]*>1 MiB</)
  assert.match(html, /Later read<[^>]*>\s*<td[^>]*>2 KiB</)
  assert.match(html, /Maintenance or activation<[^>]*>\s*<td[^>]*>512 B</)
  for (const target of ['aws', 'laptop']) assert.doesNotMatch(page(credit, target), /Delayed response credit/)
  for (const invalid of [undefined, {read:3}, {...credit, sweep:-1}, {...credit, command:'secret'},
    {...credit, read:0.25}, {...credit, extra:2}]) {
    assert.doesNotMatch(page(invalid), /Delayed response credit|secret/)
  }
})

test('identifies catalog lookup refusals on failed local steps with complete metrics', () => {
  const page = (value, target = 'local', failures = ['REQUEST_ERRORS']) => render(report({
    target, steps:[step({failures, errors:{AUTHORIZATION_UNAVAILABLE:2}, metrics:{
      ...step().metrics, counters:{requestRefusalsByStage:{
        identity_lookup_unavailable:value, identity:17, grant:5, extra:'secret',
      }},
    }})],
  }))
  const html = page(2)
  assert.match(html, /Caller identity lookup unavailable<[^>]*>\s*<td[^>]*>2</)
  assert.match(html, /Check Redis latency/)
  assert.match(html, /class="fail"/)
  assert.doesNotMatch(html, /secret/)
  const diagnostic = /Caller identity lookup unavailable|Check Redis latency|secret/
  for (const invalid of [0, undefined, -1, 2.5, 'secret', Number.MAX_SAFE_INTEGER]) {
    assert.doesNotMatch(page(invalid), diagnostic)
  }
  for (const target of ['aws', 'laptop']) assert.doesNotMatch(page(2, target), diagnostic)
  assert.doesNotMatch(page(2, 'local', ['METRICS_UNAVAILABLE', 'REQUEST_ERRORS']), diagnostic)
})

test('shows refused cancellations only on complete local samples with at least one refusal', () => {
  const causes = {encoding:0, byte_budget:0, writer_full:0, writer_closed:0}
  const page = (values, target = 'local') => render(report({target, steps:[
    step({metrics:{...step().metrics, httpCancelRefusals:values}}),
  ]}))
  const refused = {...causes, writer_full:5}
  const html = page(refused)
  assert.match(html, /Refused HTTP cancellations/)
  assert.match(html, /Control writer full<[^>]*>\s*<td[^>]*>5</)
  for (const target of ['aws', 'laptop']) assert.doesNotMatch(page(refused, target), /Refused HTTP cancellations/)
  for (const other of [undefined, causes, {writer_full:3}, {...refused, encoding:-1},
    {...refused, extra:'secret'}, {...refused, writer_closed:'secret'}]) {
    assert.doesNotMatch(page(other), /Refused HTTP cancellations|secret/)
  }
})

test('shows nonzero HTTP OPEN refusals for every supported local profile', () => {
  const values = {
    authorization_window_expired: 4,
    stream_limit: 3,
    admission_full: 2,
    retention_full: 1,
    other: 0,
  }
  const local = render(report({steps:[
    step({metrics:{...step().metrics, httpOpenRefusals:values}}),
    step({profile:'medium', metrics:{...step().metrics, httpOpenRefusals:values}}),
  ]}))
  assert.equal((local.match(/<caption>HTTP OPEN refusals<\/caption>/g) || []).length, 2)
  assert.equal((local.match(/aria-label="HTTP OPEN refusals"/g) || []).length, 2)
  assert.match(local, /Authorization window expired<[^>]*>\s*<td[^>]*>4</)
  assert.match(local, /Stream limit<[^>]*>\s*<td[^>]*>3</)
  assert.match(local, /first matched exit refusal of a pending HTTP OPEN/)
  assert.match(local, /queue delays and clock changes/)
  assert.doesNotMatch(local, /authorization_window_expired|admission_full|retention_full/)

  const page = (httpOpenRefusals, target = 'local') => render(report({target,
    steps:[step({metrics:{...step().metrics, httpOpenRefusals}})],
  }))
  assert.doesNotMatch(page({authorization_window_expired:0, stream_limit:0, admission_full:0,
    retention_full:0, other:0}), /HTTP OPEN refusals/)
  assert.doesNotMatch(page(values, 'aws'), /HTTP OPEN refusals|Authorization window expired/)
  for (const invalid of [undefined, {stream_limit:1}, {...values, extra:1},
    {...values, authorization_window_expired:'secret'}, {...values, other:-1}]) {
    const html = page(invalid)
    assert.doesNotMatch(html, /HTTP OPEN refusals|secret/)
  }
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
    intervals, rotations: { a: 2, b: 1 }, recoveries: { a: 1, b: 0 }, originConnections: 3350,
    failures: ['ABOVE_INTERVAL_P95'], metrics: { counters: { rotation: { freezeHoldHeld: 15 } } },
  })] }))
  assert.match(html, /488.19 ms at 300 s/)
  assert.match(html, /HTTP\/2/)
  assert.match(html, /A replacements/)
  assert.match(html, /B recoveries/)
  assert.match(html, /Replacements include rotations and recoveries/)
  assert.match(html, /New origin TCP/)
  assert.match(html, /Requests held during rotation/)
  assert.match(html, /one-second p95 threshold exceeded/)
  assert.match(html, /class="fail"/)
})

test('explains unavailable rotation evidence and only displays numeric recovery counts', () => {
  const html = render(report({ target: 'laptop', steps: [step({
    rotations: { l: 1 }, recoveries: { l: 'private-value' }, failures: ['ROTATION_UNCLASSIFIED'],
  })] }))
  assert.match(html, /Laptop recoveries/)
  assert.match(html, /could not distinguish rotations from recoveries/)
  assert.doesNotMatch(html, /private-value/)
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
  assert.match(html, /Exit A<\/td><td>3<\/td><td>1<\/td><td>0<\/td><td>1 s<\/td><td>2<\/td><td>1 s<\/td>/)
  assert.doesNotMatch(html, /Slower each second/)
  assert.match(html, /1,250 req\/s · Pass/)
  assert.doesNotMatch(html, /per-exit target was not met/)
})

test('reports simultaneous target seconds even when different members dip', () => {
  // A and B each dip twice. Neither dips on the first or last second.
  // The third second is missing and the large sixth bucket is drain.
  const intervals = [[0, 1000, 1000], [1, 900, 1100], [3, 1100, 900],
    [4, 1000, 1000], [5, 3000, 3000]].map(([second, a, b]) =>
    ({second, ok: a + b, failed: 0, p95Ms: 1, exits: {a, b, l: 0}}))
  const view = samples => render(report({
    minExitRps: 1000,
    plan: [{phase: 0, profile: 'small', requests: 0, seconds: 5}],
    steps: [step({phase: 0, elapsedMs: 6100, ok: 14000, attempted: 14000, failed: 0,
      exits: {a: 7000, b: 7000, l: 0}, failures: [], errors: {}, intervals: samples})],
  }))
  const html = view(intervals)
  assert.match(html, /Exit A<\/td><td>5<\/td><td>2<\/td><td>0<\/td><td>2 s<\/td><td>3<\/td><td>2 s<\/td>/)
  assert.match(html, /Exit B<\/td><td>5<\/td><td>2<\/td><td>0<\/td><td>2 s<\/td><td>3<\/td><td>2 s<\/td>/)
  assert.match(html, /Slower each second<\/td><td>5<\/td><td>3<\/td><td>0<\/td><td>2 s<\/td><td>2<\/td><td>3 s<\/td>/)
  assert.doesNotMatch(view(intervals.map(v => ({...v, exits: undefined}))), /One-second dips by exit/)
  assert.doesNotMatch(view(intervals.slice(1)), /One-second dips by exit/)
  assert.doesNotMatch(view([{...intervals[0], second: 1}, ...intervals.slice(1)]), /One-second dips by exit/)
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

test('shows validated origin response stages beside local receipts', () => {
  const stats = {mean:1, p50:1, p95:1, p99:1, max:1}
  const html = render(report({pathTiming:true, steps:[measuredStep({
    pathTiming:{count:200, toOriginMs:stats, uploadMs:stats, originMs:stats,
      toHeadersMs:stats, receiveMs:stats, totalMs:{...stats, mean:5, max:5}},
    originReceipts:{a:100, b:100},
    originResponses:{
      a:{heads:90, finished:80, closedBeforeHead:5, closedAfterHead:10},
      b:{heads:80, finished:70, closedBeforeHead:20, closedAfterHead:10},
    },
    originClientErrors:{a:2, b:3},
    originDroppedConnections:{a:4, b:5},
  })]}))
  assert.match(html, /Response heads queued · A \/ B/)
  assert.match(html, /Responses finished · A \/ B/)
  assert.match(html, /Closed before headers · A \/ B/)
  assert.match(html, /Closed after headers · A \/ B/)
  assert.match(html, /Origin client errors · A \/ B/)
  assert.match(html, /90 \/ 80/)
  assert.match(html, /80 \/ 70/)
  assert.match(html, /5 \/ 20/)
  assert.match(html, /10 \/ 10/)
  assert.match(html, /2 \/ 3/)
  assert.match(html, /4 \/ 5/)
  assert.match(html, /accepted bodies/)
  assert.match(html, /handed the response to the OS/)
  assert.match(html, /warm-up, readiness and shutdown/)
  assert.match(html, /Only the caller verifies delivery/)
})

test('suppresses partial or invalid origin response diagnostics without raw data', () => {
  const stats = {mean:1, p50:1, p95:1, p99:1, max:1}
  const pathTiming = {count:200, toOriginMs:stats, uploadMs:stats, originMs:stats,
    toHeadersMs:stats, receiveMs:stats, totalMs:{...stats, mean:5, max:5}}
  const valid = {
    a:{heads:90, finished:80, closedBeforeHead:5, closedAfterHead:10},
    b:{heads:80, finished:70, closedBeforeHead:20, closedAfterHead:10},
  }
  const show = (changes = {}, extra = {}) => render(report({pathTiming:true, ...extra, steps:[measuredStep({
    pathTiming, originReceipts:{a:100, b:100}, originResponses:valid, ...changes,
  })]}))
  assert.doesNotMatch(show({originResponses:undefined}), /Response heads queued · A \/ B/)
  for (const originResponses of [
    {...valid, a:{...valid.a, extra:'secret'}},
    {...valid, a:{...valid.a, heads:101}},
    {...valid, a:{...valid.a, finished:81, closedAfterHead:10}},
    {...valid, b:{...valid.b, closedBeforeHead:21}},
    {...valid, b:{...valid.b, heads:'secret'}},
    {a:valid.a},
  ]) {
    const html = show({originResponses})
    assert.doesNotMatch(html, /Response heads queued|secret/)
  }
  for (const pair of [{a:1}, {a:-1, b:2}, {a:1.5, b:2}, {a:'secret', b:2}, {a:1, b:2, extra:3}]) {
    const html = show({originClientErrors:pair})
    assert.doesNotMatch(html, /Origin client errors|secret/)
  }
  const noTiming = show({pathTiming:undefined, originResponses:undefined,
    originClientErrors:{a:1, b:2}, originDroppedConnections:{a:3, b:4}})
  assert.doesNotMatch(noTiming, /Response heads queued|Origin client errors/)
  const remote = show({originClientErrors:{a:1, b:2}, originDroppedConnections:{a:3, b:4}}, {target:'aws'})
  assert.doesNotMatch(remote, /Response heads queued|Origin client errors|accepted bodies/)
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

test('rejects saved path measurements whose local timers disagree across a suspend', () => {
  const timed = measuredStep({hostBusyPercent:70, cpuWindowMs:335585.013, elapsedMs:335202.222})
  for (const span of [394578.835, 335000]) {
    timed.processes.relay.sampleElapsedMs = span
    const html = render(report({status:'pass', steps:[timed]}))
    assert.match(html, /class="fail">Fail/)
    assert.match(html, /caller and process timers disagree/)
    assert.doesNotMatch(html, /CPU time per validated request/)
  }
})

test('compares all seven test processes with the whole host on their own sample intervals', () => {
  const timed = measuredStep({hostBusyPercent:97, cpuWindowMs:1000, elapsedMs:900})
  for (const process of Object.values(timed.processes)) process.sampleElapsedMs = 2000
  const view = (value, cpus = 4) => render(report({host:{cpus}, steps:[value]}))
  // 100 ms in 1 s plus 900 ms in 2 s across four cores is 13.75%.
  assert.match(view(timed), /CPU busy[\s\S]*97%[\s\S]*Test processes · estimate[\s\S]*13\.8%/)
  assert.match(view(timed), /exclude warm-up[\s\S]*collection of worker results/)
  assert.match(view({...timed, cpuWindowMs:undefined}), /overstate server cost per call/)
  for (const cpus of [null, false, 0, -1, 3.5, 'external-text', 1e12]) {
    assert.doesNotMatch(view(timed, cpus), /Test processes · estimate|external-text/)
  }
  for (const bad of [measuredStep({hostBusyPercent:97}),
      {...timed, cpuWindowMs:undefined}, {...timed, cpuWindowMs:1},
      {...timed, cpuWindowMs:'external-text'}, {...timed, cpuWindowMs:Infinity},
      {...timed, generatorCpuMs:'external-text'}, {...timed, hostBusyPercent:null},
      {...timed, failed:1}, {...timed, generatorCpuMs:10_000},
      {...timed, processes:{...timed.processes, originA:{sampleElapsedMs:0, cpuMs:12}}}]) {
    assert.doesNotMatch(view(bad), /Test processes · estimate|external-text/)
  }
  assert.doesNotMatch(render(report({target:'aws',host:{cpus:4},steps:[timed]})), /Whole host|Test processes · estimate/)
})

test('whole-host fleet CPU and memory include the idle SDK worker separately from per-call costs', () => {
  const timed = measuredStep({hostBusyPercent:97, cpuWindowMs:1000, elapsedMs:900})
  for (const process of Object.values(timed.processes)) process.sampleElapsedMs = 2000
  const sdk = {cpuMs:500, sampleElapsedMs:1000, cpuPercent:50, endRssKiB:1024}
  const view = (idleSdk, extra = {}) => render(report({host:{cpus:4}, fleet:{}, ...extra,
    steps:[{...timed, processes:{...timed.processes, idleSdk}}]}))
  const html = view(sdk)
  // Seven foreground roles used 0.55 cores. The fleet worker used 0.5.
  assert.match(html, /Test processes · estimate<\/th><td>26\.3%/)
  assert.match(html, /Idle SDK worker<\/th><td>50% · 1 MiB/)
  assert.doesNotMatch(html, /Idle SDK worker<\/th><td>[^<]*(validated request|cores)/)
  for (const invalid of [undefined, {cpuMs:'opaque'}, {...sdk,sampleElapsedMs:0}]) {
    assert.doesNotMatch(view(invalid), /Test processes · estimate|opaque/)
  }
  const ordinary = view(sdk,{fleet:undefined})
  assert.match(ordinary, /Test processes · estimate<\/th><td>13\.8%/)
  assert.doesNotMatch(ordinary, /Idle SDK worker<\/th>/)
})

test('uses a common duration scale and the same slow calls for every measured stage', () => {
  const stats = (mean, max) => ({mean, p50:mean, p95:max, p99:max, max})
  const pathTiming = {
    count:200, toOriginMs:stats(4, 8), uploadMs:stats(0, 0), originMs:stats(1, 10),
    toHeadersMs:stats(2, 6), receiveMs:stats(33, 102), totalMs:stats(40, 110),
  }
  const means = {toOriginMs:3, uploadMs:0, originMs:1, toHeadersMs:4, receiveMs:92, totalMs:100}
  const slowest = {count:10, cutoffMs:90, means}
  const view = group => render(report({pathTiming:true,
    steps:[measuredStep({pathTiming:{...pathTiming, slowest:group}})]}))
  const html = view(slowest)
  assert.match(html, /Where requests spend time/)
  assert.match(html, /Slowest 10 of 200/)
  assert.match(html, /82.5%/)
  assert.match(html, /response body<\/strong>, up 59 ms/)
  assert.match(html, /credit actually granted/)
  assert.match(html, /larger queues than the default profile/)
  assert.doesNotMatch(html, /slow-call comparison is unavailable/)
  assert.match(html, /at least 90 ms/)
  assert.match(html, /Slow calls mean/)
  assert.doesNotMatch(html, /NaN|Infinity/)
  const slowHeaders = view({...slowest, cutoffMs:43,
    means:{...means, toHeadersMs:6, receiveMs:33, totalMs:43}})
  assert.match(slowHeaders, /returning headers<\/strong>, up 4 ms/)
  const slowStart = view({...slowest, cutoffMs:44,
    means:{...means, toOriginMs:8, toHeadersMs:2, receiveMs:33, totalMs:44}})
  assert.match(slowStart, /caller event-loop delay, stream scheduling, connection reuse and TLS setup/)
  assert.match(slowStart, /selection and authorization against Redis round trips/)
  for (const bad of [undefined, null, [], {...slowest, count:11}, {...slowest, cutoffMs:101},
      {...slowest, cutoffMs:-1}, {...slowest, means:{...means, receiveMs:'hostile-string'}},
      {...slowest, means:{...means, receiveMs:NaN}}, {...slowest, means:{...means, totalMs:91}}]) {
    const legacy = view(bad)
    assert.match(legacy, /Validated request path timing/)
    assert.match(legacy, /slow-call comparison is unavailable/)
    assert.doesNotMatch(legacy, /Slowest 10 of 200|Where requests spend time|hostile-string|NaN/)
  }
})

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

test('a missed target keeps reconciled observations without extrapolating CPU or passing', () => {
  const sample = {
    unknownPosts:0, failures:['BELOW_MIN_RPS', 'BELOW_MIN_EXIT_RPS'],
    intervals:[{second:0,ok:200,failed:0,exits:{a:100,b:100,l:0}}],
    metrics:{optional:{localProxy:{heads:200,stageMicroseconds:{
      identity:80000,selection:250000,grant:120000,admission:30000,open:80000,head:990000,
    }}}},
    warmupExits:{a:10,b:10,l:0},redisScripts:{calls:2420,microseconds:41800},
  }
  const view = (change = {}, extra = {}) => render(report({minExitRps:1000,
    steps:[measuredStep({...sample,...change})], ...extra}))
  const observations = /Mean time inside the owning relay|Redis work per call|CPU time per validated request/
  for (const failures of [sample.failures, [], ['ABOVE_MAX_P95'], ['ABOVE_INTERVAL_P95']]) {
    const html = view({failures}, failures[0]?.startsWith('ABOVE') ? {minExitRps:null} : {})
    assert.match(html, /class="fail">Fail/)
    assert.match(html, /Target and exit selection<\/th><td>1\.25 ms/)
    assert.match(html, /Script calls<\/th><td>11<\/td>/)
    assert.match(html, /Relay<\/th><td>2 ms \/ validated request<\/td>/)
    assert.match(html, /missed a performance target/)
    assert.doesNotMatch(html, /Estimated CPU cores|core figure extrapolates/)
  }
  const pin = view({
    exits:{a:200,b:0,l:0},originReceipts:{a:200,b:0},warmupExits:{a:20,b:0,l:0},
    intervals:[{second:0,ok:200,failed:0,exits:{a:200,b:0,l:0}}],
    hostBusyPercent:97,cpuWindowMs:1000,
    processes:{...measuredStep().processes, relay:{cpuMs:400, sampleElapsedMs:1015}},
  }, {selector:'a',host:{cpus:4}})
  assert.match(pin, /Exit A<\/th><td>0\.5 ms \/ validated request/)
  assert.doesNotMatch(pin, /Estimated CPU cores|Test processes · estimate|Exit B<\/th><td>[0-9.]+ ms \/ validated request/)
  const mixed = view({}, {steps:[measuredStep(sample),measuredStep({unknownPosts:0})],minExitRps:null})
  assert.match(mixed, /Relay<\/th><td>Unavailable<\/td><td>4 cores/)
  assert.match(mixed, /Relay<\/th><td>2 ms \/ validated request<\/td><td>2 ms \/ validated request/)
  // Every count must reconcile even for a per-exit threshold found only by the renderer.
  for (const change of [
    {failures:['BELOW_MIN_RPS', 'ROTATION_MISSING']}, {failures:['opaque']},
    {failures:Array(33).fill('BELOW_MIN_RPS')}, {attempted:201}, {unknownPosts:1},
    // The driver emits only positive counts. An extra key is not a clean error ledger.
    {unknownPosts:undefined}, {errors:{opaque:1}}, {errors:{TIMEOUT:0}}, {failed:1}, {bodyMismatches:{opaque:1}},
    {originReceipts:{a:100,b:99}}, {originReceipts:null}, {originRejected:{a:0,b:1}},
    {originAborted:{a:1,b:0},failures:[]}, {intervals:[]}, {intervals:[...sample.intervals,null]},
    {intervals:[{...sample.intervals[0],failed:1}]},
    {intervals:[{...sample.intervals[0],exits:{a:102,b:98,l:0}}]},
    {intervals:[{...sample.intervals[0],second:2}]},
    {intervals:[0,0].map(second=>({second,ok:100,failed:0,exits:{a:50,b:50,l:0}}))},
  ]) {
    const html = view(change)
    assert.doesNotMatch(html, observations)
    assert.doesNotMatch(html, /opaque|Estimated CPU cores/)
  }
  for (const extra of [{target:'aws'}, {selector:'a'}, {interruptAfterKiB:4096}]) {
    assert.doesNotMatch(view({},extra), observations)
  }
})

test('local Redis latency peaks survive a failed step without accepting arbitrary event labels', () => {
  const valid = {fsync:420, write:0, command:17, other:5}
  const view = (redisPeakMs, target = 'local') => render(report({target, pathTiming:true,
    steps:[measuredStep({redisPeakMs, failures:['REQUEST_ERRORS'], failed:1, attempted:201})]}))
  const html = view(valid)
  assert.match(html, /Redis pauses during the step/)
  assert.match(html, /Append-only file sync<\/th><td>420 ms<\/td>/)
  assert.match(html, /Append-only file write<\/th><td>None recorded<\/td>/)
  assert.match(html, /Command execution<\/th><td>17 ms<\/td>/)
  assert.doesNotMatch(html, /Redis work per call/)
  for (const value of [undefined, null, {fsync:10}, {...valid, unsafeLabel:12},
    ...[true, 1, 'unsafeLabel', 5.5, 86400001, -1].map(command => ({...valid, command}))]) {
    assert.doesNotMatch(view(value), /Redis pauses during the step|unsafeLabel/)
  }
  for (const target of ['aws', 'laptop']) assert.doesNotMatch(view(valid, target), /Redis pauses during the step/)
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
