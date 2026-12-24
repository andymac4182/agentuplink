// Public operator checklist. Only the operator can confirm these checks.
const sections = [
  ['Build and recovery', [
    ['Pin both binaries', 'Record the exact source revision, release checksums and GitHub provenance. For containers record both image digests. Boot the same versions on the target Linux architecture.'],
    ['Rehearse a restart', 'Back up the Redis catalog and recovery records off-host. Prove an in-place restart on the original durable volume and a separate restore exercise. A revoked grant must stay denied.'],
    ['Test an alert', 'Confirm private monitoring notices loss of one exit node, a relay outage and a failed Redis authority check. Deliver a test notification to the operator.'],
  ]],
  ['Identity and transport', [
    ['Verify both TLS connections', 'Open the control and data WebSockets via CloudFront on 443. Check origin mTLS and its pinned client key on 9443. A connection without an enrolled viewer certificate must fail.'],
    ['Prove least privilege', 'Use your issuer, audience and JWKS. Confirm an unauthenticated call fails on 8443 and a second tenant cannot reach the same service. Remove a test grant and confirm denial.'],
    ['Watch a rotation', 'With two sockets steady, observe the replacement data socket take over and the old one close. Renew one exit-node certificate, reconnect it and retire its predecessor. Repeat for its peer.'],
  ]],
  ['Routing and failover', [
    ['Check both members', 'Call a harmless status path through the group and both exit-node IDs. Verify each response against the service logs. Confirm that the relay bearer and routing headers stop before the destination.'],
    ['Take one exit node offline', 'Check the next group request on the survivor. Restore the first member, then repeat with the other. Reconcile interrupted writes at the service before considering a retry.'],
    ['Exercise your expected traffic', 'Use a disposable tenant and representative concurrency. Record latency, refusal rate, Redis memory and disk use, then check that session and queue counts recover.'],
  ]],
  ['Optional Envoy authorization', [
    ['Check token exchange', 'Use a real workload identity. Verify the chosen Host and the downstream credential after ext_authz. An invalid workload token or unavailable authorizer must deny the call.'],
    ['Check both gateways', 'Send a read through each exit to each Envoy. Stop one gateway before connection and check the remaining path. A request already sent must never be replayed.'],
  ]],
];

function checklist() {
  return sections.map(([title, checks], index) => {
    const optional = index === sections.length - 1;
    const rows = checks.map(([name, detail]) => `<label class="rollout-row">
      <input type="checkbox" data-check><span><strong>${name}</strong><span>${detail}</span></span>
    </label>`).join('');
    return `<fieldset${optional ? ' data-gateway' : ''}><legend>${title}</legend>${rows}</fieldset>`;
  }).join('');
}

// Twenty-second group diagnostics. The long capacity runs below have
// profiling disabled. verify.cjs checks each series against the run log.
const timings = [
  ['small', '256 B reply', [1.446, 0.002, 0.000, 0.191, 0.053, 1.693], [1.155, 0.665, 0.293, 0.129, 0.046, 2.289]],
  ['medium', '64 KiB each way', [1.585, 0.158, 0.001, 0.222, 0.233, 2.198], [1.581, 1.156, 0.290, 0.260, 0.135, 3.422]],
  ['upload', '1 MiB upload', [2.083, 8.527, 0.001, 0.550, 0.143, 11.304], [4.387, 4.242, 0.312, 1.179, 0.622, 10.743]],
  ['download', '4 MiB reply', [2.699, 0.011, 0.002, 0.927, 38.409, 42.048], [12.621, 9.729, 0.352, 4.641, 0.842, 28.185]],
];

// Total user-space samples, SHA-256 and AES/GCM, pooled by sample count.
const sampled = {
  small: [2356, 2, 51],
  medium: [3515, 156, 249],
  upload: [3890, 433, 509],
  download: [2719, 441, 539],
};

function profileFinding(id, elapsed) {
  const [samples, sha, aes] = sampled[id];
  const [description, duration] = id === 'download'
    ? ['receiving and checking the reply after headers arrived', elapsed[4]]
    : id === 'upload'
      ? ['transferring and checking the upload', elapsed[1]]
      : ['getting the request to the origin', elapsed[0]];
  const fraction = n => (100 * n / samples).toFixed(2) + '%';
  return `<p data-sample-breakdown><strong>${(100 * duration / elapsed.at(-1)).toFixed(1)}% of elapsed time</strong> went to ${description}. Across ${samples.toLocaleString('en-US')} user-space CPU samples from all seven processes, SHA-256 accounted for <strong>${fraction(sha)}</strong> and AES/GCM for <strong>${fraction(aes)}</strong>.</p>`;
}

function timeSeries(heading, labels, values) {
  const total = values.at(-1);
  const rows = labels.map((name, i) => {
    const time = values[i] === 0 ? '&lt;0.001' : values[i].toFixed(3);
    return `<div style="--share:${(100 * values[i] / total).toFixed(3)}%"><dt>${name}</dt><dd>${time} ms</dd></div>`;
  });
  return `<div><p>${heading} <strong>${total.toFixed(3)} ms</strong></p><dl>${rows.join('')}</dl></div>`;
}

const nextChecks = {
  small: ['Time exit selection', 'Compare a group with one pinned exit at the same load. Keep Redis close to the relay. With reservations enabled, a fresh offer at the owning relay can save one round trip for a bodyless GET or HEAD.'],
  medium: ['Check the path to the origin', 'Compare time to origin with time to transfer each body. Check relay authentication, selection and grant times before increasing the tunnel window.'],
  upload: ['Time the upload', 'If one upload is fast but several slow down together, <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#how-many-http2-connections-should-a-caller-open">compare one, three and six caller connections</a> at the same concurrency. Each has its own upload credit. Then vary the tunnel window at a fixed delay.'],
  download: ['Check response credit', 'Check <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#which-caller-receive-window-matters">both HTTP/2 receive windows</a> on the caller first. Then compare tunnel grants and gaps between chunks at a fixed tunnel delay. If a larger window stops helping, check CPU and bandwidth.'],
};

// One caller, two real routes on 17 December. Each p95 is independent.
// Keep these separate from both the Graviton means and the capacity model.
const demoLatency = {
  small: [32, [295, 0.745, 295], [666, 1.328, 666]],
  medium: [8, [325, 30, 342], [759, 477, 1236]],
  upload: [4, [947, 0.134, 947], [4633, 0.517, 4633]],
  download: [4, [410, 1084, 1419], [802, 9282, 10035]],
};

function demoRoutes(id) {
  const [calls, hosted, laptop] = demoLatency[id];
  const labels = ['Until headers', 'Read and check body', 'Whole request'];
  function route(name, times) {
    return `<div><strong>${name}</strong><dl>${times.map((ms, index) =>
      `<div><dt>${labels[index]}</dt><dd>${ms.toLocaleString('en-US')} ms</dd></div>`).join('')}</dl></div>`;
  }
  return `<details class="route-times">
    <summary>Compare the two CloudFront routes</summary>
    <p>The same Mac called the AWS relay on 17 December 2026. Both routes used existing tunnels through CloudFront. One used two hosted exits, the other one exit on the Mac.</p>
    <div class="route-pair">${route('Hosted group · p95', hosted)}${route('Mac exit · p95', laptop)}</div>
    <p>Each route had ${calls} verified calls at up to four in flight. ${calls === 4 ? 'With four calls, p95 describes the slowest one. ' : ''}Different calls can set each p95. Read each row separately.</p>
    <p>These <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#where-the-two-cloudfront-routes-waited">demo measurements</a> predate larger tunnel windows. Both the network and the exit count changed, so they cannot tell us how much time CloudFront added.</p>
  </details>`;
}

// Controlled laptop tests. Left column contains independent whole-call
// percentiles. Right column uses the *same slow calls* for all stage means.
const injectedDelays = {
  small: [[26.06, 13.89, 25.31, 13.97, 15.65, 26.49, 25.86, 25.67], [22.77, 0.02, 0, 7.22, 0.23, 30.03]],
  medium: [[24.77, 18.5, 27.5, 97.98, 16.91, 30.75, 29.73, 41.5], [30.66, 0.76, 0, 12.76, 1.69, 46.23]],
  upload: [[56.11, 34.49, 61.65, 67.45, 66.97, 159.17, 54.72, 75.18], [24.52, 156.34, 0.01, 7.29, 0.17, 188.37]],
  download: [[108.32, 87.1, 102.5, 6178.82, 138.3, 484.99, 136.83, 157.82], [21.7, 0.03, 0, 6.38, 479.09, 507.06]],
};

function timingColumn(title, labels, values, digits = 2) {
  const precision = {minimumFractionDigits: digits, maximumFractionDigits: digits};
  return `<div><strong>${title}</strong><dl>${labels.map((label, i) =>
    `<div><dt>${label}</dt><dd>${values[i].toLocaleString('en-US', precision)} ms</dd></div>`
  ).join('')}</dl></div>`;
}

function delayComparison(id) {
  const [thresholds, slow] = injectedDelays[id];
  return `<details class="delay-times">
    <summary>Where did the slowest calls wait?</summary>
    <p>On one Mac, we added a delay to one part of the path at a time. Each test used two exits and 12 calls in flight. These figures are the middle values from four earlier runs. The test forwarder could add delay of its own. Repeat the test with the current scripts before sizing a deployment.</p>
    <div class="delay-pair">
      ${timingColumn('Whole request · p95', [
        'No added delay', 'Service +10 ms', 'Redis +2 ms',
        'Caller +10 ms · Node defaults', 'Caller +10 ms · tuned',
        'Tunnel +10 ms · 128 KiB', 'Tunnel +10 ms · 512 KiB', 'Tunnel +10 ms · 1 MiB',
      ], thresholds)}
      ${timingColumn('Slowest 5% · mean stage times', [
        'Start to origin', 'Upload and check', 'Service work', 'Return headers', 'Read and check reply', 'Whole request',
      ], slow)}
    </div>
    <p>The stage times use the slowest 5% of calls in the <strong>10 ms tunnel test with 128 KiB credit</strong>. The p95 is the threshold for the slowest calls. Their mean can be higher.</p>
    <p>The tuned caller uses 5 MiB per HTTP/2 stream and up to 16 MiB per connection. Larger tunnel windows also had larger queues. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#which-delay-changes-the-slowest-requests">See the setup and limits</a>.</p>
  </details>`;
}

// Local relay only. Values are medians of per-run means per sent credit update.
function relayCreditTime() {
  const labels = ['Until queued', 'In writer queue', 'Local send', 'Total inside relay'];
  return `<details class="credit-times">
    <summary>How long did the relay take to return credit?</summary>
    <p>When the relay passes data to its HTTP reader, it can tell the exit to send more. We timed each credit update from that handoff until the relay finished its local WebSocket send.</p>
    <div class="credit-pair">
      ${timingColumn('12 calls in flight', labels, [0, 0.781, 0.009, 0.789], 3)}
      ${timingColumn('96 calls in flight', labels, [0.661, 3.512, 0.011, 4.183], 3)}
    </div>
    <p>Each value is the median of four run averages. The same Mac ran two direct mTLS exits with 4 MiB replies, a 512 KiB ceiling and no added network delay. These timings exclude delivery to the exit. Updates overlap, so their times cannot be added to get request latency. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#where-did-response-credit-wait-inside-the-relay">See the full comparison</a>.</p>
  </details>`;
}

// Six passes on the two-exit group at 10 ms of added tunnel RTT. The two
// limits are the first to reach 90% of peak median rate and the highest tested.
const bulkTraffic = {
  upload: [[48, 256.59, 139.62, 100], [96, 149.15, 462.21, 1.7]],
  download: [[48, 78.06, 387.07, 100], [96, 60.55, 1338.37, 6.6]],
};

function concurrentCalls(id) {
  if (!bulkTraffic[id]) return '';
  const columns = bulkTraffic[id].map(([calls, rate, p95, full]) =>
    `<div><strong>${calls} in flight</strong><dl>
      <div><dt>Slower exit</dt><dd>${rate.toFixed(2)} req/s</dd></div>
      <div><dt>Whole request p95</dt><dd>${p95.toFixed(2)} ms</dd></div>
      <div><dt>Full reply grants</dt><dd>${full.toFixed(1)}%</dd></div>
    </dl></div>`);
  return `<details class="ramp-times">
    <summary>Would fewer concurrent requests help?</summary>
    <p>Compare the smallest limit that kept at least 90% of the best measured rate with the highest limit tested. Check the time to finish a request as well as the rate.</p>
    <div class="credit-pair">${columns.join('')}</div>
    <p>These are <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#when-should-i-stop-adding-concurrent-calls">six-pass medians</a> on one Mac with two direct mTLS exits and 10 ms of added tunnel delay. A full grant lets the exit start with 512 KiB of reply credit. The caller limit covers both exits.</p>
    <p>Two earlier attempts stopped after <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#what-did-the-caller-reject-at-96-downloads">17 downloads failed the byte check</a>. The cause remains open. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-load.md#how-many-requests-should-run-at-once">Run the comparison on your own hardware</a>.</p>
  </details>`;
}

function requestBreakdown() {
  const stages = ['Start to origin', 'Upload and check', 'Origin work', 'Return headers', 'Reply and check'];
  const processes = ['Relay', 'Both exits', 'Redis', 'Caller', 'Both origins'];
  return timings.map(([id, label, elapsed, cpu]) => `
    <figure data-breakdown="${id}">
      <figcaption>${label} · Mean per verified request</figcaption>
      <div class="time-series">
        ${timeSeries('Elapsed', stages, elapsed)}
        ${timeSeries('CPU time', processes, cpu)}
      </div>
      ${profileFinding(id, elapsed)}
      <div class="profile-check" data-profile-check>
        <strong>${nextChecks[id][0]}</strong>
        <p>${nextChecks[id][1]}</p>
        <p>At 1,000 requests/s per exit with 12 requests in flight across two exits, the mean time budget is <strong>6 ms</strong> per call.
          ${elapsed.at(-1) > 6 ? 'This profile exceeded it by ' + (elapsed.at(-1) - 6).toFixed(3) + ' ms.' : 'This profile stayed within that budget on average.'}</p>
      </div>
      ${[delayComparison(id), id === 'download' && relayCreditTime(), concurrentCalls(id), demoRoutes(id)]
        .filter(Boolean).join('\n      ')}
    </figure>`).join('');
}

// Rates count verified replies. Pair latency covers all calls and the
// rate is for the slower member. verify.cjs checks both against the guide.
const fleetResults = [
  {
    name: 'first',
    pinned: 16,
    pair: 24,
    verified: [653524, 490297],
    together: 3,
    setup: 'Both runs used 128 KiB of initial credit. The caller offered up to 1,750 starts/s for A or 2,950/s for the pair.',
    rows: [
      [1563.33, 12.83, 532.41, 31.63],
      [1495.73, 14.18, 509.38, 32.90],
      [512.22, 37.09, 446.68, 40.32],
      [155.04, 210.05, 156.51, 90.82],
    ],
  },
  {
    name: 'more',
    pinned: 24,
    pair: 48,
    verified: [750452, 350079],
    together: 1,
    setup: 'Both runs offered up to 2,950 starts/s. A used 128 KiB of initial credit. The pair used larger queues and a 512 KiB ceiling. During rotation the relay counted 40,015 slots, including reserved replacements. That exceeded the test’s 40,008 socket limit. The test stopped before the other three sizes. The peak number of open connections is unknown.',
    rows: [
      [1842.04, 20.13, 522.44, 57.76],
      [1573.53, 23.71],
      [489.19, 62.40],
      [158.91, 162.69],
    ],
  },
];

function fleetSample(sample) {
  const formatted = n => n.toLocaleString('en-US', {minimumFractionDigits: 2, maximumFractionDigits: 2});
  const result = (key, rate, p95) => rate === undefined
    ? '<td>Not run</td>'
    : `<td data-route-rate="${key}" data-rate="${rate}">
        <strong>${formatted(rate)}</strong><span>${formatted(p95)} ms</span>
      </td>`;
  const rows = sample.rows.map(([pin, pinP95, pair, pairP95], index) =>
    `<tr><th scope="row">${timings[index][1]}</th>
      ${result('id', pin, pinP95)}${result('pair', pair, pairP95)}</tr>`).join('');
  const [pinCalls, pairCalls] = sample.verified.map(n => n.toLocaleString('en-US'));
  return `<div data-fleet-sample="${sample.name}">
      <p>The caller verified <strong>${pinCalls} calls</strong> pinned to A with up to ${sample.pinned} in flight and <strong>${pairCalls} calls</strong> through the pair with up to ${sample.pair} in flight.</p>
      <table aria-label="Requests per second per exit and p95 latency with up to ${sample.pinned} pinned calls or ${sample.pair} group calls in flight">
        <thead><tr><th scope="col">Payload</th><th scope="col">Pinned A</th><th scope="col">Active pair</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
      <p>Both members reached 1,000 small replies/s together in <strong>${sample.together} of 335 seconds</strong>. ${sample.setup}</p>
    </div>`;
}

function fleetMeasurement() {
  return `<section class="fleet-evidence" data-fleet-aws aria-labelledby="fleet-aws">
      <h3 id="fleet-aws">Measured with 20,000 exits online</h3>
      <p>One relay served a tenant with 25,000 registered exits on a 64-core EC2 host using WebSockets. All 20,000 connected exits rotated their data sockets. Each column shows verified <strong>requests/s per exit</strong> and p95 latency. For the pair, the rate is the slower member’s average and latency covers the whole group.</p>
      <label class="fleet-run" hidden>Maximum calls in flight
        <select data-fleet-run>
          ${fleetResults.map(s => `<option value="${s.name}">${s.pinned} pinned · ${s.pair} for the pair</option>`).join('')}
        </select>
      </label>
      ${fleetResults.map(fleetSample).join('')}
      <p data-fleet-match hidden aria-live="polite"></p>
      <p data-fleet-cut><strong>When a data socket dropped</strong>, the busy exit recovered once and all 48 concurrent 4 MiB downloads matched their receipts. The replacement carried 1 MiB in 12.89 ms. Caller p95 was 654.85 ms, including 250 ms at the test service.</p>
      <p>All traffic stayed on this host with disk-backed Redis. Test CloudFront and your own network separately. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/exit-fleets.md#20000-online-exits-on-ec2">See the setup, per-second results and limits</a>.</p>
    </section>`;
}

// Values are checked against docs/http-distance.md in verify.cjs.
// Columns are successful requests/s, p99 latency in ms and relay CPU in µs/call.
const directResults = [
  {
    id: 'distant', label: '200 ms · 256 B reply',
    setup: 'Up to 232 calls in flight and 1,120 starts/s. All nine runs averaged over 1,000/s. WebSocket and HTTP/2 MASQUE were within 0.3%. HTTP/3 had the highest p99 and relay CPU cost.',
    rows: [[1097, 213, 843], [1100, 221, 1329], [1061, 401, 1708]],
  },
  {
    id: 'loopback', label: 'Local · 256 B reply',
    setup: '32 calls in flight with up to 10,000 starts/s. Both ends ran on one laptop without simulated delay.',
    rows: [[5184, 13.8, 560], [2042, 27.7, 1221], [1643, 32.6, 1568]],
  },
  {
    id: 'post', label: '200 ms · 64 KiB each way',
    setup: 'Up to 240 calls in flight and 1,100 starts/s. Only WebSocket exceeded 1,000/s. From reply preparation to caller headers, the median of three run averages was 101 ms on WebSocket, 175 ms on HTTP/2 and 319 ms on HTTP/3.',
    rows: [[1081, 256, 1235], [816, 391, 2312], [453, 1048, 3926]],
  },
  {
    id: 'cleanpost', label: 'Local · 64 KiB each way',
    setup: 'Up to 32 calls in flight and 10,000 starts/s. All services shared the same laptop, with no artificial delay.',
    rows: [[2833, 22, 948], [852, 50, 2199], [501, 92, 4071]],
  },
  {
    id: 'normal', label: '200 ms · 64 KiB, Bulk-64',
    setup: 'Up to 16 calls in flight with Bulk-64. Every POST used the ordinary two-round-trip opening. The 240-call test also changes the profile.',
    rows: [[37.47, 449, 1487], [37.65, 453, 2823], [36.07, 844, 5336]],
  },
  {
    id: 'upload', label: '200 ms · 1 MiB upload',
    setup: 'Up to 16 concurrent uploads with Bulk-64. The exit returned a 256 B reply. This upload uses the ordinary opening and needs more credit to finish.',
    rows: [[25.15, 649, 4079], [25.43, 831, 8396], [24.58, 1056, 15691]],
  },
  {
    id: 'download', label: '200 ms · 4 MiB reply',
    setup: 'Up to 16 concurrent downloads with Bulk-64. Most openings used the ordinary path. Each large reply needs several credit updates.',
    rows: [[12.76, 1426, 14062], [12.92, 1296, 27375], [12.5, 1494, 70750]],
  },
];

// Three Linux packet trials per cell on 0dcfb6aa. Rows are ordered by
// WebSocket, HTTP/2 MASQUE and HTTP/3 MASQUE. Each cell shows verified/s,
// p99 ms, failures and uncertain POSTs. Null marks an incomplete set.
const busyExit = [
  {width:24, rows:[[114.71, 404, 0, 0], [115.52, 227, 0, 0], [74.68, 493, 0, 0]]},
  {width:64, rows:[[209.47, 426, 0, 0], [186, 3047, 0, 0], [78.81, 1285, 0, 0]]},
  {width:128, rows:[[171.01, 2589, 0, 0], [160.25, 5624, 0, 0], [65.62, 2843, 0, 0]]},
  {width:240, rows:[[185.87, 3308, 37, 0], [160.01, 6681, 67, 2], [95.52, 3715, 0, 0]]},
];

// Same build and payload, at 240 in flight. Rates and p99 require all
// three trials. Count every timed attempt even when a run ended early.
const tcpLimits = [
  {width:'4 / 6', rows:[[177.65, 2957, 3, 0], [null, null, 216, 0]]},
  {width:'64 / 6', rows:[[50.21, 11993, 58, 0], [68.01, 12722, 21, 0]]},
  {width:'4 / 64', rows:[[220.7, 2107, 37, 1], [247.31, 1966, 45, 0]]},
  {width:'64 / 64', rows:[[880.07, 780, 0, 0], [887.81, 629, 0, 0]]},
];

function comparisonViews(kind, tests, firstColumn, axis, includeQuic) {
  const measures = [
    ['rate', 'Verified calls per second'],
    ['p99', 'p99 latency in milliseconds'],
    ['errors', 'Failed calls across three trials'],
    ['unknown', 'Uncertain POSTs'],
  ];
  const options = measures.map(([key, label]) => `<option value="${key}">${label}</option>`).join('');
  const views = measures.map(([name, label], column) => {
    const peak = Math.max(1, ...tests.flatMap(test => test.rows.map(row => row[column] ?? 0)));
    const rows = tests.map(({width, rows}) => {
      const cells = rows.map(row => {
        const value = row[column];
        if (value === null) return '<td><span aria-label="Incomplete trials">—</span></td>';
        const bar = (100 * value / peak).toFixed(2);
        const number = value.toLocaleString('en-US', {maximumFractionDigits:column === 0 ? 2 : 0});
        return `<td>${number}<svg aria-hidden="true" focusable="false" viewBox="0 0 100 4" preserveAspectRatio="none"><rect width="${bar}" height="4"/></svg></td>`;
      });
      return `<tr><th scope="row">${width}</th>${cells.join('')}</tr>`;
    });
    return `<div data-${kind}-case="${name}">
      <table aria-label="${label} by ${axis} and transport">
        <caption>${label}</caption>
        <thead><tr><th scope="col">${firstColumn}</th><th scope="col">Web<wbr>Socket</th><th scope="col">MASQUE<span>HTTP/2</span></th>${includeQuic ? '<th scope="col">MASQUE<span>HTTP/3</span></th>' : ''}</tr></thead>
        <tbody>${rows.join('')}</tbody>
      </table>
    </div>`;
  });
  return `<label class="fleet-run" hidden>Compare by<select data-${kind}-run>${options}</select></label>
    <div aria-live="polite">${views.join('')}</div>`;
}

function packetComparison() {
  return `<div class="packet-comparison" id="packet-concurrency">
    <p><strong>How many requests at once?</strong> We sent 64 KiB each way with 200 ms round trip on Linux. The TCP limits were 4 MiB for sending and 6 MiB for receiving. HTTP/3 used UDP.</p>
    ${comparisonViews('packet', busyExit, 'In flight', 'concurrent requests', true)}
    <p class="direct-key">Bars share one scale across the table. Each rate and p99 is the median of three 30-second runs. A dash means a run stopped early. Failures include every timed attempt that missed verification. An uncertain POST may have reached the service, so check the destination before retrying it.</p>
    <p>At 64 in flight, all 41,209 POSTs verified. WebSocket led at 209/s and had the lowest p99 at 426 ms. At 240, WebSocket hit 37 stream limits and HTTP/2 had 67 failures, including two uncertain POSTs. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#concurrency-after-the-renewal-change">See the counts and settings</a>.</p>
  </div>`;
}

function windowComparison() {
  return `<div class="packet-comparison" id="packet-windows">
    <p><strong>Which TCP limit matters?</strong> We repeated the 64 KiB POSTs with 240 calls in flight at 200 ms round trip. We changed the Linux send and receive limits separately. HTTP/3 uses UDP.</p>
    ${comparisonViews('buffers', tcpLimits, 'Send / receive<span>MiB</span>', 'TCP limits', false)}
    <p class="direct-key">The first number is the send limit and the second is the receive limit. Rates and p99 use the median of three 30-second runs. A dash means an early stop. Failures and uncertain writes include partial runs.</p>
    <p>Increasing only the send limit produced the lowest rates. In the first three rounds with both ceilings at 64 MiB, all 151,994 calls verified. HTTP/2 reached 888/s and WebSocket 880/s. They met the 1,000/s target in 19 and 18 of 90 full seconds respectively. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#tcp-ceilings-after-the-renewal-change">Compare all 24 TCP trials</a>.</p>
    <p><strong>Three more rounds changed the result.</strong> Across <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#repeating-the-64-mib-comparison">six trials per transport at 64 / 64 MiB</a>, HTTP/2 MASQUE delivered a median 894/s and WebSocket 629/s. They reached 1,000/s in 39 and 18 of 180 seconds. WebSocket ranged from 186.5 to 928.3/s. In the slowest run the two ends recorded 1,781 TCP retransmissions.</p>
  </div>`;
}

function directComparison() {
  const names = ['WebSocket', 'MASQUE HTTP/2', 'MASQUE HTTP/3'];
  const options = directResults.map(item => `<option value="${item.id}">${item.label}</option>`).join('');
  function table(item) {
    const maxima = item.rows[0].map((_, j) => Math.max(...item.rows.map(row => row[j])));
    const body = item.rows.map((row, i) => {
      const cells = row.map((value, j) => {
        const digits = j === 0 && value < 100 ? 2 : j === 1 && item.id === 'loopback' ? 1 : 0;
        const label = value.toLocaleString('en-US', {minimumFractionDigits: digits});
        const width = (100 * value / maxima[j]).toFixed(2);
        return `<td>${label}<svg aria-hidden="true" focusable="false" viewBox="0 0 100 4" preserveAspectRatio="none"><rect width="${width}" height="4"/></svg></td>`;
      });
      return `<tr><th scope="row">${names[i]}</th>${cells.join('')}</tr>`;
    });
    return `<div data-direct-case="${item.id}">
      <p><strong>${item.label}.</strong> ${item.setup}</p>
      <table aria-label="Direct transport results for ${item.label}">
        <thead><tr><th scope="col">Tunnel</th><th scope="col">Calls/s<span>verified</span></th><th scope="col">p99<span>ms</span></th><th scope="col">Relay CPU<span>µs/call</span></th></tr></thead>
        <tbody>${body.join('')}</tbody>
      </table>
    </div>`;
  }
  return `<details class="credit-model fleet-evidence direct-comparison" id="direct-transports">
    <summary>Compare WebSocket and MASQUE</summary>
    <p><strong>Choosing a transport for a distant laptop?</strong> Start with WebSocket. On a simulated direct 200 ms link with 64 concurrent 64 KiB POSTs, it delivered 209/s at 426 ms p99. <a href="#packet-concurrency">Compare all three with packet delay</a> or <a href="#packet-windows">check the TCP limits</a>.</p>
    <p><strong>Are the caller and the exit both far from the relay?</strong> With 200 ms on each side, one exit <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#when-the-caller-is-also-far-away">completed 1,000 calls/s in every full second</a> of a 60-second local run over WebSocket and over HTTP/2 MASQUE. Each call carried 64 KiB each way and the median was 403 ms. HTTP/3 did not hold that rate with 256 B replies. <strong>That test delayed application data, not packets.</strong> With real packet delay on the exit side and default Linux TCP limits, the same payload reached 62 to 205 calls/s at 240 in flight.</p>
    <p><strong>With packet delay on both sides and 64 MiB TCP limits, a warm exit held 1,000 calls/s.</strong> WebSocket and HTTP/2 MASQUE each did so in <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#packet-delay-on-both-legs">two of three 40-second runs</a>, with a median near 415 ms. Raise load gradually and retry on <code>429</code>. Every run that started cold at full load stopped on refused calls, and one WebSocket run stopped around its rotation.</p>
    <p><strong>Raise the TCP limits on both hosts for a distant exit.</strong> With 64 MiB limits and 1,500-byte packets, HTTP/2 MASQUE held about 1,050 calls/s in <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#tcp-ceilings-for-a-distant-exit">all three 30-second runs</a>. WebSocket did so in two of three. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/long-distance-links.md">Copy the Linux, Docker and ECS settings</a>.</p>
    <p>The first comparison shows local macOS tests on one M1 Pro laptop. The caller used HTTP/2 and pinned every request to the same exit. Each value is the median of three runs per transport on <code>0dcfb6aa</code>. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#measurements-with-the-duplex-relay">All 1,307,201 replies</a> matched the origin counts.</p>
    <label class="fleet-run" hidden>Test conditions<select data-direct-run>${options}</select></label>
    <div aria-live="polite">${directResults.map(table).join('')}</div>
    <p class="direct-key">Each column starts at zero and scales to its largest value. Look for more verified calls per second, lower p99 latency and less CPU time per call. At p99, 99% of calls finished in the time shown or less.</p>
    <p>For CloudFront, use WebSocket. <strong>Packet loss slows every transport on a long link.</strong> At 200 ms with 16 calls in flight, <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#packet-loss-with-1500-byte-packets">0.1% random loss</a> cut 64 KiB POSTs from 69–77/s to about 10/s on all three. Small GETs fell from about 229/s to 103/s on WebSocket, 123/s on MASQUE HTTP/2 and 136/s on MASQUE HTTP/3. Test the intended route.</p>
    <p>These macOS runs exclude CloudFront, Wi-Fi loss and Internet bandwidth limits. At 200 ms the simulator delays each direction by 100 ms. It delays QUIC acknowledgements but handles TCP acknowledgements locally.</p>
    <details data-direct-changes>
      <summary>How did the MASQUE fixes affect performance?</summary>
      <p><strong>What changed in the relay?</strong> It now keeps reading a direct MASQUE connection while waiting to send. In <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#what-changed-when-we-switched-only-the-relay">24 trials alternating relay versions</a>, all 539,142 POSTs succeeded. Median gains across pairs were 28.8% for HTTP/2 MASQUE, 13.7% for HTTP/3 MASQUE and 0.2% for WebSocket. The exit binary stayed the same.</p>
      <p><strong>What changed at the exit?</strong> A Ping could leave a busy MASQUE writer asleep after space became available. With the <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#why-a-ping-could-stop-a-busy-exit">wakeup fix on <code>18ca9a87</code></a>, the same pause appeared in 0 of 18 diagnostic runs, down from 15 of 18. The <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#tcp-progress-after-the-split-socket-repair">24 Linux packet tests</a> on the release build verified 230,470 of 230,640 POSTs. With 64 MiB TCP limits in both directions, HTTP/2 MASQUE delivered a median 858/s and WebSocket 669/s. Neither sustained 1,000/s.</p>
      <p><strong>Where did HTTP/3 calls wait?</strong> The tunnel carries requests together on one ordered data stream. With 240 POSTs in flight, the exit read the <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#when-the-first-data-frame-reached-the-exit">first frame</a> a median of almost two seconds after the relay finished its local send. Control messages took about 100 ms.</p>
      <p>The exit now <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#renewals-on-a-busy-http-exit">resumes a due authorization batch</a> when the control queue has room. Median queue wait fell from 300 ms to under 1 ms. The <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#release-results-with-the-renewal-change">paired release tests</a> did not show a consistent speedup. One HTTP/3 session ended early with 183 uncertain POSTs.</p>
      <p><strong>Would a larger QUIC window help?</strong> The sender still had room in <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#what-limited-the-quic-data-connection">all 10,346 samples</a>. With a 200 ms round trip, sending 1,000 bodies of 64 KiB per second needs 12.5 MiB in flight each way. The run medians were 0.55 to 1.14 MiB.</p>
      <p><a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#changing-only-http3-congestion-control">Testing BBR in place of CUBIC</a> raised the HTTP/3 median from 69/s to 327/s at 240 in flight. The six BBR runs also recorded 244,229 UDP receive buffer errors. Another run at 64 in flight left 27 writes uncertain. BBR remains experimental. The release uses CUBIC.</p>
      <p><strong>How much memory moves per download?</strong> For each 4 MiB reply, the relay and exit together allocated 30.2 MiB on WebSocket, 51.9 MiB on MASQUE HTTP/2 and 45.7 MiB on MASQUE HTTP/3. This includes memory freed during the request. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#allocation-costs-after-the-renewal-change">Check allocations and hashing</a>.</p>
    </details>
    <details data-direct-rotation>
      <summary>What failed during the tests and tunnel rotations?</summary>
      <p><strong>Can I retry an interrupted POST?</strong> A write can succeed even if its reply is lost. When the relay reports <code>unknown</code>, check the operation at the destination first. Retry only if the service can deduplicate the request or you know it never ran. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#when-the-exit-never-saw-the-request-head">See what the relay and exit each knew</a> when authorization expired.</p>
      <p><strong>What happened on <code>0dcfb6aa</code>?</strong> In <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#pinned-exit-after-the-renewal-change">twelve scheduled rotations on one pinned exit</a> all 1,913,692 replies verified. Small GETs averaged over 1,000/s on every transport. On 64 KiB POSTs, WebSocket averaged 1,080/s, HTTP/2 MASQUE 792/s and HTTP/3 MASQUE 423/s. Their mean waits from reply preparation to caller headers were 102, 196 and 432 ms. None reached the target with 1 MiB uploads or 4 MiB downloads.</p>
      <p><strong>What if both exits are busy?</strong> In <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#two-busy-exits-after-the-renewal-change">twelve more rotations</a> all 3,651,261 replies verified. Each exit averaged over 1,000 small GETs/s on every transport. With 64 KiB each way, WebSocket averaged 1,093/s on the slower exit, HTTP/2 MASQUE 669/s and HTTP/3 MASQUE 281/s. No pair held 1,000/s for all 335 seconds.</p>
      <p>We repeated both high-concurrency tests in full. In an earlier build, one HTTP/3 GET trial had inconsistent timers. A separate HTTP/3 POST trial recovered its data connection and refused 84 calls before dispatch. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#websocket-and-masque-on-the-same-host">See the original failures and the repeat results</a>.</p>
      <p>On an earlier release, a longer <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#staying-connected-through-rotation">335-second run through handover</a> verified every small GET on all three transports. A separate WebSocket test averaged 1,083 verified 64 KiB POSTs/s but failed with 52 unknown writes. A repeat stopped early. Reconcile interrupted writes before retrying them.</p>
      <p>On that earlier release, the <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#matched-posts-across-a-normal-rotation">full repeats with 64 KiB each way</a> verified every response. WebSocket returned 363,865 at 1,085/s, HTTP/2 MASQUE returned 215,718 at 643/s and HTTP/3 MASQUE returned 135,180 at 403/s. The mean wait for response headers after the service had a reply ready was 101, 268 and 481 ms in the same order.</p>
      <p>At 16 concurrent transfers, the earlier relay refused 26 uploads on HTTP/2 and 47 downloads on HTTP/3 before dispatch. All eight waiting slots had filled during rotation. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#bulk-requests-during-rotation">See the original bulk tests</a>.</p>
      <p>During rotation, the relay can now queue up to 64 openings for a directly connected Bulk-64 exit. With <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#bulk-requests-after-the-queue-change">45 seconds between swaps</a>, all 16,674 transfers completed across the three transports. The relay admitted all 93 queued calls. Two earlier HTTP/3 tests at 12 seconds filled the UDP simulator's six mappings and failed the delay check.</p>
      <p>At 48 calls in flight, one WebSocket download <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#a-failed-4-mib-response">failed a byte check</a>. The cause is still open. The repeat verified all 7,894 downloads at 23.53/s. A separate run verified all 18,043 uploads at 53.71/s. Both completed a scheduled rotation and missed 1,000/s.</p>
    </details>
    <details data-direct-packets>
      <summary>What changes when TCP acknowledgements cross the link?</summary>
      <p>A separate Linux VM delayed TCP and QUIC acknowledgements. The interactive tables use <code>0dcfb6aa</code> with a 200 ms round trip. One warm GET took about 214 ms on each transport. At 16 simultaneous 64 KiB POSTs, WebSocket and MASQUE HTTP/2 delivered about 76 calls/s.</p>
      <p>At 248 simultaneous small GETs, <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#small-gets-across-a-scheduled-rotation-with-packet-delay">an earlier 335-second test</a> measured 1,058/s on WebSocket and 904/s on MASQUE HTTP/3. Their p99 latencies were 359 and 425 ms. Both admitted all requests held during rotation. They still missed 63 and 61 requests respectively. MASQUE HTTP/2 stopped after 25.84 seconds.</p>
      <p>On <code>0dcfb6aa</code>, <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#rotation-after-the-renewal-change">three rounds of that rotation test</a> verified 3,182,631 of 3,182,643 GETs. WebSocket and MASQUE HTTP/2 averaged over 1,000/s each time. MASQUE HTTP/3 averaged 934 to 967/s. The 12 failures are unexplained.</p>
      ${packetComparison()}
      ${windowComparison()}
      <p><strong>How much do results vary?</strong> In an earlier comparison on <code>e5a52278</code>, we ran three more rounds. Across <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#which-direction-slowed-down">all six runs at 64 MiB</a>, HTTP/2 MASQUE verified 161,927 of 161,933 POSTs at a median 891/s. WebSocket verified 138,666 of 138,667 POSTs at a median 855/s. The 4.2% difference was smaller than the variation within each transport. One HTTP/2 POST had an uncertain outcome.</p>
      <p>Check both ends. In one slow WebSocket trial the exit recorded 53 retransmissions and the reply headers took 315 ms to reach the caller. In another the relay recorded 66 and the request took 288 ms to reach the service. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#packet-delay-on-linux">See the packet tests and failure counts</a>.</p>
      <p>Leave room for streams to close before admitting more. In earlier tests some calls were refused before reaching the service. An HTTP/2 run with a higher receive limit <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#the-stalled-http2-profile">stalled with 13 uncertain POSTs</a>. Increasing to <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#increasing-concurrency-from-240-to-252">252 simultaneous calls</a> left 39 uncertain HTTP/2 writes in another test.</p>
      <p><strong>Does the gain last through a rotation?</strong> On <code>0dcfb6aa</code> with 64 MiB limits, MASQUE HTTP/2 averaged <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#rotation-with-the-higher-ceilings-after-the-renewal-change">1,026 and 1,089 POSTs/s</a> at 240 and 252 in flight. WebSocket averaged 512 and 502/s and refused 17 calls before dispatch. This was one 335-second trial per setting.</p>
      <p>On an earlier release, over <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#through-one-scheduled-rotation-with-the-higher-tcp-ceilings">335 seconds with 240 calls in flight</a>, WebSocket averaged 860 verified POSTs/s and MASQUE HTTP/2 averaged 905/s. Both missed 1,000/s. All 830 held calls were admitted across the 240 and 252 tests. Eight HTTP/2 writes still had uncertain outcomes. In a separate WebSocket diagnostic the origin accepted 154 more POSTs than the caller verified. Check the destination before repeating an interrupted write.</p>
      <p>On a <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#the-20-mbits-link-after-the-renewal-change">simulated 20 Mbit/s exit uplink</a>, median small GET rates were 1,009/s on WebSocket, 1,040/s on MASQUE HTTP/2 and 971/s on MASQUE HTTP/3. Across three rounds each, 0, 0 and 5 calls failed respectively. A 64 KiB reply uses that same uplink, which can carry at most 38.15 such replies/s before overhead.</p>
      <p>In the earlier Linux tests with 248 small GETs in flight, WebSocket reached 1,000/s in 953 of 1,005 seconds and MASQUE HTTP/3 in 320. Both complete HTTP/2 runs averaged over 1,000/s, but the third stopped after 126 seconds. All nine runs had errors. The VM clock also moved backwards. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#scheduled-handovers-at-248-requests-in-flight">Check pauses and rotation outcomes</a> before sizing a deployment.</p>
    </details>
    <p><a href="/transport-measurements-0dcfb6aa.csv" download>Download all 282 measured steps (CSV)</a>. It includes failed and incomplete runs.</p>
    <p>MASQUE carries tunnel messages in order on a shared CONNECT stream. Even over HTTP/3, each call can wait for earlier data. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-load.md#compare-websocket-with-masque">Run the application comparison</a>, <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-load.md#delay-packets-and-acknowledgements-in-docker">delay packets in Docker</a> or <a href="/docs/configure#cfg-connection">generate a connection profile</a>.</p>
  </details>`;
}

function fleetPauses() {
  // One 335-second POST run from docs/exit-fleets.md. Keep gaps explicit.
  const rows = [
    [57, 983, 279, 29.1], [58, 581, 260, 1605.5], [59, 0, null, 1605.5],
    [60, 640, 2040, 1605.5], [61, 1080, 230, 24.2],
    [267, 1095, 212, 0.4], [268, 552, 213, 1.4], [269, 700, 1229, 2.1],
    [270, 1095, 214, 1.1], [271, 1051, 240, 10.9],
  ];
  const number = value => value === null ? '—' : value.toLocaleString('en-US');
  function period(caption, entries) {
    return `<table><caption>${caption}</caption>
      <thead><tr><th scope="col">Sec</th><th scope="col">Replies</th><th scope="col">p95<br>ms</th><th scope="col">PING<br>ms</th></tr></thead>
      <tbody>${entries.map(([second, ok, p95, ping]) => `<tr>
        <th scope="row">${second}</th><td>${number(ok)}<svg viewBox="0 0 120 6" aria-hidden="true">
          <rect width="120" height="6"/><rect width="${ok / 10}" height="6"/><path d="M100 0v6"/>
        </svg></td><td>${number(p95)}</td><td>${number(ping)}</td></tr>`).join('')}</tbody></table>`;
  }
  return `<details class="fleet-pauses">
    <summary id="fleet-pauses">How can 1,072 replies/s include a second with zero?</summary>
    <p>In a repeat with a separate Redis timing probe, all 359,204 POSTs verified. Only 319 of 335 seconds reached 1,000 replies. The earlier probe run stopped after 52.56 seconds with 265 failed calls.</p>
    <p>The line marks 1,000 replies. Each row shows the p95 latency of replies that finished in that second and the longest overlapping Redis PING. With no replies there is no p95.</p>
    <div class="fleet-samples">
      ${period('One PING spanned seconds 58–60', rows.slice(0, 5))}
      ${period('Throughput fell with fast PINGs too', rows.slice(5))}
    </div>
    <p>Look at seconds 59 and 60 together. Delayed calls only show up in p95 after they finish. In seconds 268 and 269 the probe stayed below 3 ms. Check the tunnel and relay queues alongside Redis. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/exit-fleets.md#comparing-the-slow-seconds-with-redis">Read the full comparison</a>.</p>
    <p><strong>What about rotation?</strong> In a separate repeat, the two slowest seconds delivered 531 and 573 replies. They overlapped the <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/exit-fleets.md#when-did-the-relay-hold-new-requests">measured rotation interval</a>. All 239 held calls got through. Redis PING stayed below 11 ms in those two seconds. The caller verified all 357,514 POSTs, averaging 1,067/s.</p>
  </details>`;
}

function fleetPlanner() {
  return `<h2 id="fleet">Size a fleet of exit nodes</h2>
    <p>Plan for every connection, then measure the exits that carry traffic. For example, 20,000 connected exits on one relay keep 40,000 WebSockets open even when only one exit handles requests.</p>
    <section class="traffic-plan" data-fleet hidden aria-labelledby="fleet-title">
      <h3 id="fleet-title">Route requests to one service</h3>
      <div class="traffic-controls">
        <label>Online exits on this relay<input data-online type="number" min="1" max="25000" value="20000" required inputmode="numeric"></label>
        <label>Exit limit per owner<input data-owner-limit type="number" min="1" max="64" value="16" required inputmode="numeric"></label>
        <label>Total requests/s for the service<input data-service-rate type="number" min="1" max="100000" value="1000" required inputmode="numeric"></label>
        <label>Route for new calls<select data-route>
          <option value="id">Pin exit A by ID</option>
          <option value="pair">Active pair · A and B</option>
          <option value="survivor">Pair with A offline</option>
        </select></label>
      </div>
      <div aria-live="polite" aria-atomic="true">
        <p data-fleet-invalid hidden></p>
        <div data-fleet-result>
          <dl>
            <div><dt>Steady WebSockets</dt><dd data-steady></dd></div>
            <div><dt>Rotations needed/s</dt><dd data-rotations></dd></div>
            <div><dt>Lease renewals/s</dt><dd data-renewals></dd></div>
          </dl>
          <div class="fleet-split">
            <label>Exit A<meter data-fleet-a min="0" max="1000"></meter><span data-load-a></span></label>
            <label>Exit B<meter data-fleet-b min="0" max="1000"></meter><span data-load-b></span></label>
          </div>
          <p data-outcome></p>
          <p><span data-owners></span> The relay setting <code>max_devices_per_user</code> defaults to 16.</p>
          <p>With scheduled data replacements, these exits can use up to <strong data-overlap></strong> simultaneous WebSockets. Allow extra connections for handshakes and callers.</p>
          <p data-prep-budget></p>
          <details class="credit-model" data-prep-plan>
            <summary>Can this relay keep up with rotations?</summary>
            <p>One relay can prepare up to eight scheduled replacements at once. Time each one from the relay’s request to the exit’s confirmation that the replacement is ready. Include connection setup, authentication and failed attempts.</p>
            <div class="traffic-controls">
              <label>Mean time per attempt (ms)<input data-prep-ms type="number" min="1" max="300000" value="1000" required inputmode="numeric"></label>
              <p data-prep-count></p>
            </div>
            <p>One second is an example. Allow room for bursts, failed attempts and draining the old data connection. The original tunnel can keep serving while a scheduled rotation waits. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/exit-fleets.md#size-replacement-capacity-for-distant-exits">Check the assumptions</a></p>
          </details>
          <details class="credit-model" data-masque-plan>
            <summary>What would direct MASQUE need?</summary>
            <p>Each exit holds two CONNECT slots and four local UDP ports on the relay. WebSockets release their listener slots after upgrade.</p>
            <p data-masque-cost></p>
            <p data-masque-limit></p>
            <p>Assume all exits use the same carrier. HTTP/2 uses the device TCP pool. HTTP/3 uses a separate QUIC pool. Allow additional room for handshakes, reconnects and failover. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/device-transports.md#size-a-direct-masque-listener">Check MASQUE capacity</a></p>
          </details>
          <p>Every 500 ms the relay can schedule up to <strong data-rechecks></strong> identity checks in Redis, plus checks during lease renewal. It runs up to 64 maintenance operations at once.</p>
        </div>
      </div>
      <p class="traffic-note">For 1,000 requests/s on each member, enter 2,000 and select the active pair. Switch to the offline case to plan for one survivor. Estimates assume an even split, five-minute rotations and 30-second leases renewed every ten seconds. The online count excludes disconnected exits.</p>
    </section>
    ${fleetMeasurement()}
    <p data-fleet-measured><strong>What we measured on a laptop.</strong> With 25,000 exits registered and 1,024 online, every connected exit rotated its data socket. One exit served 1,145.06 requests/s with 256 B replies and 130.97/s with 4 MiB replies. All 399,084 responses matched across four sizes. Only the smallest averaged over 1,000/s. It reached that rate in 260 of 335 full seconds. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/exit-fleets.md#one-busy-exit-among-1024-online">Repeat the direct loopback test</a>.</p>
    <p data-fleet-renewal><strong>What if the busy exit is far away?</strong> We added a 200 ms round trip to two exits and kept 1,022 idle exits on loopback. TCP acknowledgements stayed local. The busy WebSocket exit verified all 360,848 GETs at 1,076.51/s and 354,034 POSTs at 1,056.18/s. The POSTs carried 64 KiB each way.</p>
    <p data-fleet-swap>Only 311 of 335 seconds reached 1,000 verified GETs. For POSTs, 299 of 335 reached the target. At handover the slowest seconds delivered 280 GETs and 181 POSTs. All 1,024 exits rotated and the relay admitted all 469 held calls. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/exit-fleets.md#one-busy-exit-after-the-renewal-change">See the two runs on <code>0dcfb6aa</code></a>.</p>
    <p data-fleet-delay><strong>Earlier results on <code>e2385339</code>.</strong> With the same 200 ms round trip and 1,022 idle exits on loopback, exit A verified all 363,597 small GETs at 1,084.71/s. With 64 KiB each way it verified 351,849 of 351,882 POSTs at 1,049.66/s. <strong>33 POSTs had uncertain outcomes.</strong> All 1,024 exits rotated in both runs. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/exit-fleets.md#one-delayed-exit-with-1022-idle-sdk-exits">Check the slowest seconds and the failed requests</a>.</p>
    ${fleetPauses()}
    <p><strong>A connected exit can be unavailable.</strong> If an idle exit’s identity lookup times out, the relay blocks requests to it while it checks the credential and owner again. Both reads share two seconds. A group can use a healthy sibling. A pinned request cannot switch exits. If Redis stays unavailable, both exits can lose their sessions.</p>
    <p>Set <code>max_devices</code> above the expected simultaneous sessions. Its default is 1,024 per relay. Allow eight additional sockets for staggered replacement on the device listener, plus headroom for handshakes, callers and monitoring. Use the <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/exit-fleets.md">fleet test and upgrade guide</a> to check the catalog, leases and rotations with real connections.</p>`;
}

function render() {
  return `<p class="lede">Start with one relay, a durable Redis primary and two exit nodes. This small AWS setup suits services that can pause during a relay restart. Run the checks against the build and account that will carry your traffic.</p>
    <div class="guide-links"><a href="/docs/http-proxy#phone">Here for the live demo? <span>Try two hosted exit nodes from your phone. Your host approves the browser.</span></a><a href="/docs/architecture">Trace a request <span>Follow the two sockets, grant checks and token exchange in a simulation.</span></a></div>
    <h2>Separate the two connections</h2>
    <div class="rollout-routes">
      <section><h3>Calling client</h3><p>HTTPS → relay on <code>8443</code></p><span>The relay checks a caller token and tenant grants. Use one service ID and one exit node or group ID.</span></section>
      <section><h3>Exit node</h3><p>WSS → CloudFront → relay on <code>9443</code></p><span>Each exit node connects outbound. The relay validates the viewer certificate for every upgrade over a separately authenticated origin connection.</span></section>
    </div>
    <p>Place the two exits on separate machines when possible. Give them different keys and certificates, then register the same service and group on both. Each exit fixes the destination. If you use Envoy, enable <code>X-Authorization</code> in both the catalog and export for that service only. Keep the caller’s <code>Authorization</code> separate.</p>
    <p>CloudFront uses a P-256 exit-node certificate with hybrid TLS 1.3 key exchange on the viewer connection. Origin TLS negotiates separately. Direct deployments use ML-DSA-65. See the <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/aws-pqc-compatibility.md">AWS compatibility notes</a>.</p>
    <h2 id="build">Choose a build</h2>
    <p>The <a href="/docs/downloads">downloads page</a> follows the latest complete development build. For a repeatable deployment, use the same release on the relay and both exit nodes. Verify the archive and its checksum before running either binary.</p>
    <div class="guide-links">
      <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/aws-http-production.md#pin-one-verified-build">Pin a release <span>Find the source commit, CI run and verification commands for Linux.</span></a>
      <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#small-aws-http-deployment">Review the test results <span>See what ran on AWS, what ran in isolation and what to check in your account.</span></a>
    </div>
    <p>Before upgrading, check the <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/redis-tls.md">catalog permissions</a>. Relays that reuse Redis scripts need both <code>EVAL</code> and <code>EVALSHA</code>. Each call still checks current grants and ownership.</p>
    <aside class="note">The shared demo uses synthetic identities on one host. Use your own issuer, keys, durable catalog, monitoring and recovery procedure for production.</aside>
    ${fleetPlanner()}
    <h2 id="load">Plan and measure traffic</h2>
    <p>Use WebSocket through CloudFront. For direct connections, <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md">compare WebSocket and both MASQUE transports at 200 ms</a>. In the <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#occasional-and-back-to-back-requests">single-request test</a>, the median GET took about 208 ms on all three when calls ran back to back. At one request per second the previous offer expired and the median rose to about 418 ms. When hundreds overlap, check the connection windows and CPU on both sides.</p>
    ${directComparison()}
    <section class="traffic-plan" data-traffic hidden aria-labelledby="traffic-title">
      <h3 id="traffic-title">Estimate your tunnel traffic</h3>
      <div class="traffic-controls">
        <label>Busy exits in one group<input data-exits type="number" min="1" max="32" value="2" required inputmode="numeric"></label>
        <label>Requests/s per exit<input data-rps type="number" min="1" max="100000" value="1000" required inputmode="numeric"></label>
        <label>Tunnel round trip (ms)<input data-rtt type="number" min="1" max="2000" value="50" required inputmode="numeric"></label>
        <label>Payload per call<select data-profile>
          <option value="small">256 B reply</option>
          <option value="medium">64 KiB each way</option>
          <option value="upload">1 MiB up, 256 B back</option>
          <option value="download">4 MiB reply</option>
        </select></label>
        <label>Opening policy<select data-policy>
          <option value="ordinary" selected>Ordinary · 64 streams</option>
          <option value="bulk-64">Bulk-64 · 64 streams + reservations</option>
          <option value="small-256">Small-256 · 256 streams</option>
        </select></label>
        <label>Request path<select data-path>
          <option value="warm-local" selected>Owner with a fresh offer</option>
          <option value="cold-read">First request or expired offer</option>
          <option value="private-h3">Private HTTP/3 forward</option>
          <option value="legacy">Legacy profile</option>
        </select></label>
      </div>
      <p class="traffic-note">Try a 200 ms round trip and 1,000 requests per second. Compare the time to first byte, then switch to a 4 MiB reply to see how much data the exit must keep in flight.</p>
      <div aria-live="polite" aria-atomic="true">
        <p data-invalid hidden>Enter 1 to 32 busy exits, 1 to 100,000 requests per second per exit and a 1 to 2,000 ms round trip. Use whole numbers.</p>
        <div data-estimate>
          <dl>
            <div><dt>Relay total</dt><dd data-total></dd></div>
            <div><dt>To each exit</dt><dd data-up></dd></div>
            <div><dt>From each exit</dt><dd data-down></dd></div>
          </dl>
          <p data-flight></p>
          <p data-crossings></p>
          <p data-policy-note></p>
          <p class="traffic-note" data-rotation-policy>An exit keeps one control socket and one data socket open. A bounded temporary third socket takes over during rotation. At the default interval the relay can start the first handover up to 15 seconds early. It has 31 half-second phase choices and aims for 3 seconds between simultaneous active-active peers. Larger fleets can share slots. There is no fleet-wide guarantee. Subsequent rotations follow the 300-second interval. If the new socket fails before commit, the exit keeps the old one or reconnects. It does not replay a request just because the socket changed.</p>
          <p data-stream-limit hidden></p>
          <p data-time-budget></p>
          <p data-grants hidden></p>
          <p data-credit hidden></p>
          <p data-larger-credit hidden></p>
          <details class="credit-model" data-window-model>
            <summary>How does one HTTP stream use credit?</summary>
            <p data-window-direction></p>
            <p>The first block can go immediately. Each later block needs the receiver to free more space. The times show the earliest the sender could start its last block if it could send a full window instantly on each round trip.</p>
            ${[128, 512, 1024].map(kib => `<div class="credit-case" data-window-kib="${kib}">
              <div><strong>${kib === 1024 ? '1 MiB' : kib + ' KiB'}</strong><span data-window-count></span><span data-window-time></span></div>
              <div class="credit-track" aria-hidden="true"></div>
            </div>`).join('')}
            <p class="traffic-note">This model counts body bytes only. Actual updates slide forward as the reader consumes data. Headers, other streams and a slow reader can add delay. The relay may grant less than the selected ceiling.</p>
            <p><a href="/docs/configure">Generate matching settings</a> for a self-hosted relay and exit node.</p>
          </details>
          <p data-replay></p>
          <p data-failover></p>
        </div>
      </div>
      <details id="round-trips" class="credit-model trip-model" data-trip-model>
        <summary>How much time could a different design save?</summary>
        <p>Use the tunnel delay set above and choose a round trip to Redis. Each row adds up the network waits for one small call on warm connections. The group has two eligible exits on one relay. Pinning an exit gives up automatic selection of a healthy sibling.</p>
        <label class="trip-input">Round trip to Redis
          <select data-catalog-delay>
            <option value="0.25">0.25 ms</option>
            <option value="0.5">0.5 ms</option>
            <option value="1">1 ms</option>
            <option value="2" selected>2 ms</option>
            <option value="5">5 ms</option>
            <option value="10">10 ms</option>
          </select>
        </label>
        <div class="trip-results" data-trip-results>
          <p class="trip-key" aria-hidden="true"><span>Tunnel</span><span>Redis</span></p>
          ${[
            ['Earlier group · Separate reads', 2, 5],
            ['Experiment · One-second hint, cache miss', 2, 4],
            ['Two-exit group · Fresh lookup', 2, 3],
            ['Pinned exit · Fresh lookup', 2, 2],
            ['Proposal · Group with early opening', 1, 3],
          ].map(([label, tunnel, catalog]) => `<div class="trip-case" data-tunnel-trips="${tunnel}" data-catalog-trips="${catalog}">
            <div><strong>${label}</strong><span data-trip-time></span></div>
            <svg width="100%" height="12" viewBox="0 0 100 12" preserveAspectRatio="none" aria-hidden="true">
              <rect height="12" data-trip-tunnel></rect><rect height="12" data-trip-redis></rect>
            </svg>
            <span data-trip-count></span>
          </div>`).join('')}
          <p data-trip-summary role="status"></p>
        </div>
        <p class="traffic-note">Historical comparison: the group needed three Redis reads even on the first call. A hit on the experimental cache also needed three; a miss needed four. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#does-caching-the-caller-help">Compare the cache tests</a>.</p>
        <p class="traffic-note">The relay still checks the grant, owner and credential in Redis on every request. A recent offer lets it send the new authorization with the request. The exit verifies both before it calls the service. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-tunnel-design.md">Review the opening protocol and failure cases</a>.</p>
      </details>
      <p class="traffic-note">This browser calculator sends no traffic. Its <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#how-many-round-trips-does-a-small-reply-need">timing model</a> assumes equal one-way delays and an even load split. Add caller, Redis, service and queue time. Bandwidth includes HTTP bodies only. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-load.md#size-the-group-and-its-failover-path">See the calculation</a> or <a href="#replay-cost">learn why the receiver hashes each chunk</a>.</p>
    </section>
    <section class="load-results" aria-labelledby="aws-results">
      <h3 id="aws-results">What two exits delivered on AWS</h3>
      <p>Both exits averaged over 1,000 requests/s for the two smaller payloads. <strong>Large uploads and downloads missed that target.</strong> The table shows the slower exit and the time in which 95% of group requests finished.<span data-select-hint hidden> Select a payload to see the time breakdown below.</span></p>
      <table aria-labelledby="aws-results">
        <thead><tr><th scope="col">Payload</th><th scope="col">Req/s per exit</th><th scope="col">Group p95</th></tr></thead>
        <tbody>
          <tr data-result="small"><th scope="row">256 B reply</th><td>1,471.84</td><td>1.95 ms</td></tr>
          <tr data-result="medium"><th scope="row">64 KiB each way</th><td>1,471.46</td><td>2.46 ms</td></tr>
          <tr data-result="upload"><th scope="row">1 MiB upload</th><td>521.78</td><td>13.41 ms</td></tr>
          <tr data-result="download"><th scope="row">4 MiB reply</th><td>146.91</td><td>42.53 ms</td></tr>
        </tbody>
      </table>
      <p>One 64-core Graviton host ran the caller, relay, Redis, both exits and both origins over loopback with build <code>de3baddd</code>. Each size ran for 335 seconds with 12 requests in flight. Both tunnels rotated and all 2,420,061 responses matched origin receipts.</p>
      <p>The averages hide a brief slowdown. In the second when both exits rotated, small replies fell to 742 per exit and the 64 KiB workload fell to 740. Both returned above target the next second.</p>
      <p>In a <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#reducing-the-pause-during-data-rotation">separate laptop test</a>, the writer woke the relay as soon as it finished sending queued data. At 250 requests/s across the group, the median number of small replies in the eight seconds around rotation rose from 1,885 to 1,991. The AWS results above predate this change.</p>
      <p>CloudFront, Envoy and internet transit were outside this test. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#isolated-aws-host">Review the measurements</a>.</p>
      <h3 id="latency">Where a request spent time</h3>
      <p>We profiled the same two exits in separate 20-second runs. Elapsed time follows the request from the caller to the origin and back. CPU time adds work across seven processes, some running in parallel. Each bar shows a share of its column total.</p>
      <div class="load-breakdown" aria-live="polite">${requestBreakdown()}</div>
      <p>The <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#how-much-cpu-work-was-hashing">CPU samples</a> exclude waiting and kernel time. During a large reply, an exit can spend much of the request <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#waiting-for-http-credit-on-one-data-socket">waiting for the relay</a> to consume data and allow more bytes through.</p>
      <p>These <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#end-to-end-cpu-and-timing-on-64-cores">AWS profiles</a> cover 144,522 requests over direct mTLS. The measurements stay fixed when you change the estimated rate, exit count or round trip.</p>
    </section>
    <h3>Measure your deployment</h3>
    <p>Start with an isolated relay, Redis and two exit nodes. The same runner measures small replies, 64 KiB each way, 1 MiB uploads and 4 MiB downloads. It checks every returned byte and the exit that answered.</p>
    <pre><code>cargo build --release --locked --bins -p tunnel-relay -p tunnel-exit-node
python3 -I -B scripts/http-load.py local --steps 1,4,8
python3 -I -B scripts/http-load.py capacity</code></pre>
    <p>The capacity check requires <strong>1,000 successful requests per second on each exit</strong> for each of the four sizes. Each size runs for 335 seconds and both tunnels must rotate. Allow about 23 minutes plus setup. A fast small response cannot offset a slower 4 MiB download. Measure on the hardware and network you intend to use.</p>
    <p>Open the HTML report and check the lowest per-exit average. The one-second breakdown shows when each exit dipped below target, including during rotation. Compare time to first byte with body transfer time as concurrency rises.</p>
    <h3 id="profile">Find the bottleneck</h3>
    <p>Run the <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-load.md#check-the-caller-without-the-tunnel">direct caller check</a> first. It measures large transfers to a local TLS listener without the tunnel. Compare its total rate with 2,000 requests/s for two exits. If it falls short, give the caller more capacity before sizing the relay.</p>
    <p>Then pin a run to one exit to separate tunnel speed from group balancing. Repeat with three caller threads. Each exit has one control WebSocket and one data WebSocket. A replacement data socket overlaps briefly during rotation.</p>
    <pre><code>cargo run --release --locked -p tunnel-test-harness --example caller_capacity -- --measure
python3 -I -B scripts/http-load.py capacity --selector a
python3 -I -B scripts/http-load.py capacity --selector a --generator-workers 3
python3 -I -B scripts/http-load.py profile --mode cpu --payload download
python3 -I -B scripts/http-load.py profile --mode cpu --payload upload
profiles=$(mktemp -d)
for size in small medium upload download; do
  python3 -I -B scripts/http-load.py profile --mode cpu-path --payload "$size" \\
    --out "$profiles/cpu-$size" || break
done
python3 -I -B scripts/http-load-summary.py "$profiles" --cpu-path</code></pre>
    <p>Use <code>cpu-path</code> to sample all seven processes together. The report shows how long the caller waited for the origin, how long the upload took and how much time passed after response headers arrived. Check the relay stages and Redis work to narrow down a slow first byte.</p>
    <p>In <strong>Serialized work</strong>, compare each <strong>ms/s</strong> estimate with 1,000. The relay command loop and Redis run in parallel, each with its own time budget. In the <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#relay-work-and-memory-in-the-64-core-profiles">Graviton example</a>, serving 2,000 large replies per second at the measured cost would take about 910 ms of relay command time and 313 ms of Redis script time each second.</p>
    <p>For a lighter <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-load.md#follow-a-call-from-the-generator-to-the-origin-and-back">request timing test</a>, compare the group with a single exit. Add <code>--redis-rtt-ms 2</code> to simulate two extra milliseconds per round trip to the catalog. The tests use local TLS connections and synthetic data.</p>
    <pre><code>python3 -I -B scripts/http-load.py local --selector group --connection h2 --profiles small,download --steps 1,12 --requests 64 --path-timing
python3 -I -B scripts/http-load.py local --selector a --connection h2 --profiles small,download --steps 1,12 --requests 64 --path-timing
python3 -I -B scripts/http-load-round-trips.py target/http-round-trips</code></pre>
    <p>In <strong>Where requests spend time</strong>, compare all verified calls with the slowest 5%. Both bars use the same scale. Each stage in the second bar measures the same slow calls, even if one caller worker handled all of them. Use <strong>Change from mean</strong> to find the largest increase. Stage p95s can refer to different requests.</p>
    <p><strong>Slow before the origin?</strong> Compare the time spent identifying the caller, selecting an exit and checking the grant with time spent inside Redis. In a <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#does-caching-the-caller-help">two-exit laptop test</a> at 5 ms added Redis delay, combining current reads cut six Redis calls to three. Median latency for 256 B replies fell from 33.4 to 20.9 ms. The one-second identity hint took 21.2 ms. Every stream still requires a fresh grant, owner and credential check.</p>
    <p>The <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-load.md#measure-the-cost-of-each-round-trip">last command</a> compares 6,912 small calls on warm HTTP/2 connections. It delays one link at a time. Across four laptop runs, each extra millisecond of round-trip time added 1.03 ms to median group latency at the caller, 2.02 ms on the tunnel and 3.70 ms at Redis. A pinned exit measured 2.60 ms at Redis. These timings include scheduling and forwarding delays.</p>
    <p>Check <strong>Whole host</strong> against the estimated share used by the seven test processes. If other applications could be affecting the result, repeat on a quiet host. Then <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-load.md#isolate-one-delay-at-a-time">vary one delay at a time</a> to test your explanation.</p>
    <p>The profiler starts a separate local relay and exit nodes. Linux samples CPU with <code>perf</code>. On macOS, <code>sample</code> includes time spent waiting, so compare the stacks with the CPU and resident memory table under <strong>Optional local diagnostics</strong>. Use the unprofiled runs to judge throughput.</p>
    <p>Open <strong>Inside TLS and cryptography</strong> to see where samples landed. The relay decrypts tunnel traffic and encrypts the HTTPS response. Check the connection count before attributing time to mTLS handshakes.</p>
    <details class="replay-cost">
      <summary>Why SHA-256 shows up on large transfers</summary>
      <p id="replay-cost">If the acknowledgement for frame 42 gets lost, the sender can replay it during recovery. The sequence number lets the receiver ignore duplicate frames. A 32-byte fingerprint lets it reject a different payload claiming to be frame 42. The relay does this work on downloads and the exit does it on uploads.</p>
      <p>How much time does that cost? In <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#does-skipping-the-replay-hash-make-http-faster">1,121,528 verified group requests</a> on an M1 Pro, skipping the DATA fingerprint raised per-exit throughput by a median 16.7% for 4 MiB replies and 7.3% for 1 MiB uploads. The test kept TLS and rejected every replay. The release keeps the fingerprint so recovery can accept matching frames.</p>
      <p>SHA-256 is suitable for this local comparison on a post-quantum tunnel. The fingerprint stays on the receiver. Changing it would leave the TLS key exchange and certificate signatures unchanged. If your policy requires NIST Category 3 or higher for every collision check, <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-load.md#does-the-replay-hash-need-to-change-for-post-quantum-tls">review how NIST classifies SHA-256 and SHA-384</a>.</p>
      <p>The receiver hashes the first copy because it may have already forwarded and released those bytes when a duplicate arrives. It keeps fingerprints for the last 128 contiguous frames in each stream direction. At 64 KiB per frame, 8 MiB of payloads leave just 4 KiB of hashes plus bookkeeping. Older duplicates still get ignored while session state survives, but the receiver can no longer compare their contents. A transport acknowledgement cannot tell you whether an upstream POST succeeded.</p>
      <p>On the 64-core AWS host, SHA-256 accounted for 33.6% of relay samples during 4 MiB replies and 30.0% of exit samples during 1 MiB uploads. AES/GCM used 20.1% of relay samples on those replies. The user-space CPU samples cover established connections. They cannot tell you the cost of a new handshake.</p>
      <p>The relay also hashes permissions and the identifiers used to share an upstream HTTP connection safely. Those inputs stay small as the body grows. On macOS, <strong>Where SHA-256 ran</strong> shows how many SHA-256 samples the profiler could trace to the frame fingerprint check. Compare the receiving process in the upload and download reports.</p>
      <p>For DATA of 16 KiB or more, each tunnel reader computes the digest before the shared command loop checks the sequence. In <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#preparing-replay-fingerprints-in-the-reader">eight laptop trials</a>, this cut median time in that loop from 2.89 to 0.47 ms per 4 MiB reply. Relay CPU time per reply only fell from 12.87 to 12.15 ms. Compare <strong>Actor commands per call</strong> and <strong>Actor time per call</strong> with total CPU and response latency.</p>
      <p>Would a different hash help? On the same Mac, BLAKE3 and SHA-384 were slower per 64 KiB frame. AWS-LC computed SHA-256 faster, but it improved download throughput in only 1 of 8 <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#does-a-faster-sha-256-implementation-help-http">paired HTTP trials</a>. We kept RustCrypto SHA-256 for replay checks.</p>
      <p>In <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#sha-256-and-blake3-over-http">327,303 verified HTTP calls</a>, BLAKE3 increased throughput for 4 MiB replies by 5.3% on Linux x86-64 and reduced it by 4.7% on the M1 Pro. It improved 1 MiB upload throughput on both machines. Receiver CPU use fell on Linux and rose on the Mac. Test on the CPU you plan to deploy.</p>
    </details>
    <p>On macOS, replace <code>cpu</code> with <code>alloc-relay</code> or <code>alloc-exit</code> to measure bytes allocated per successful call. That total includes memory freed during the run. Timed runs also report the highest resident memory observed at roughly one-second intervals.</p>
    <p>Each HTTP stream can send up to its credit limit. For a download, the relay acknowledges received frames with <code>ACK</code>. As its reader consumes data, the relay raises the byte limit with <code>WINDOW_UPDATE</code>. The exit can keep sending until it reaches that limit.</p>
    <p>With the default 4 MiB relay queue and 8 MiB exit queue, a request starts with 128 KiB. The relay gives new responses smaller windows as more streams open. With the minimum 256 KiB relay queue, each direction starts at up to 8 KiB. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-forwarding.md#http-windows-on-smaller-relays">Check how credit works</a>.</p>
    <p>For long round trips, <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-load.md#measure-larger-http-windows">compare larger windows</a> with the defaults. To try 512 KiB or 1 MiB per stream, the relay and exit both need to opt in. They select the lower ceiling. With the standard pool these larger windows share up to 20 MiB per direction across that exit’s streams. The large pool raises that budget to 32 MiB when both peers opt in. The <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-forwarding.md#larger-http-windows">settings</a> require 64 MiB of relay queue per exit and a 128 MiB exit queue. Keep the fields out of the older pinned build.</p>
    <p><strong>Choosing a profile.</strong> Ordinary keeps the existing limits. Bulk-64 is the calculator’s name for 64 streams with <code>http_open_reservations = true</code> on the relay and a 1 MiB window and 32 MiB pool on both peers. Use <code>small-256</code> for many overlapping short requests on a dedicated proxy exit. Its 256 slots each reserve 84 KiB, which leaves less credit for large transfers. In a <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#choosing-a-profile-for-48-transfers">48-way WebSocket test at 200 ms</a>, switching from <code>small-256</code> to Bulk-64 raised 1 MiB uploads from 16.74 to 52.71/s and 4 MiB downloads from 11.67 to 23.13/s. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-forwarding.md#long-distance-http-profiles">Match the relay and exit settings</a> before enabling either option.</p>
    <p><strong>When requests wait to start.</strong> A busy exit can still be clearing completed calls. With matching <code>small-256</code> builds it tells the relay which slots it freed. If all 512 journal slots are accounted for, the relay prefers a ready sibling for group traffic. A pinned call can wait up to one second before opening. Check <strong>Exit journal capacity</strong> in the local report and <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/protocol.md#http-exit-capacity-feedback">see how the exit confirms cleanup</a>. On a clean HTTP close, matching peers can also <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/protocol.md#final-http-response-acknowledgement">repeat the final response acknowledgement over control</a> so it can get past queued uploads. The exit still waits for its writers to drain.</p>
    <p><strong>During rotation.</strong> The relay spreads the first handovers of exits that connected together. It tracks recent starts locally, so two relays can still rotate exits at the same time. In one <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-distance.md#two-active-websocket-exits">335-second WebSocket group test</a>, each exit averaged about 1,059 successful GETs per second. Both reached 1,000 in 289 of 334 complete seconds. Check the slowest seconds and any failures alongside the average.</p>
    <p>For a group, the relay tries a ready exit first. While a tunnel switches over, the ordinary queue can hold up to eight requests per exit. A local HTTP proxy that negotiated Bulk-64 can hold up to 64, and a fully matched <code>small-256</code> pair can hold up to 256. Both profiles share a limit of 256 per tenant and 512 per relay. Only opening metadata waits in this queue, for at most 1.5 seconds. A <code>ROTATION_FREEZE</code> refusal here means the relay has yet to dispatch that request.</p>
    <p>In a <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#how-the-negotiated-window-changes-the-wait">local test with 10 ms of added round-trip time</a>, two exits shared 12 concurrent requests for 4 MiB replies. Raising the window from 128 KiB to 512 KiB cut the time an exit spent waiting to write from 414 ms to 116 ms per reply. At 1 MiB it fell to 71 ms. The test used direct mTLS on one laptop. Check the actual grants, p95 latency and peak memory on your own path.</p>
    <p><a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#which-window-should-i-test-first">Start with 512 KiB if a delayed tunnel runs out of credit.</a> With queue sizes fixed, p95 for 12 concurrent 4 MiB downloads fell from 472 ms to 143 ms at 10 ms of added tunnel delay. At 1 MiB it fell to 119 ms, but 1 MiB uploads took longer than at 512 KiB. On local links, larger windows sometimes increased latency.</p>
    <p data-mixed-windows><strong>Do small requests share this exit?</strong> Check their latency during downloads. In <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#what-happens-when-small-calls-share-a-busy-exit">a laptop test with 10 ms of added tunnel delay</a>, moving from 128 to 512 KiB with matching queue limits raised 4 MiB throughput from 25.31 to 86.24 replies/s. Small-request p95 rose from 27.14 to 31.29 ms. At 1 MiB it reached 39.52 ms. Keep the 128 KiB default if small requests take priority.</p>
    <p><strong>Only a few downloads stall?</strong> Check the <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#when-the-exit-data-writer-is-full">exit writer queue</a>. The exit now resumes queued writes when space opens. In a separate <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#did-the-exit-use-the-space-as-soon-as-it-opened">test on busy exits</a>, the writer freed space in under 0.5 ms. The wait from there to the successful retry fell from 62.04 ms to 0.39 ms. These are medians of 12 run averages per policy. With 48 simultaneous 4 MiB downloads on one Mac and a 512 KiB ceiling, the p95 gap between chunks fell from 84.25 ms to 26.22 ms. Whole-request p95 fell from 490.75 ms to 373.50 ms. These are medians across <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#what-reached-the-caller-under-sustained-load">six pairs of release runs</a>. With the default window, p95 rose in the first comparison and fell slightly in a longer repeat. Check for <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#reducing-buffer-pressure-on-a-mac">lost replies</a> before trusting a rate.</p>
    <p>This example uses a temporary stack. Run it again without <code>--http-window-kib 512</code> for the default case.</p>
    <pre><code>python3 -I -B scripts/http-load.py local --selector group --connection h2 --profiles upload,download --generator-workers 3 --steps 12,24 --seconds 15 --warmup 12 --rate 2950 --path-timing --tunnel-rtt-ms 10 --http-window-kib 512</code></pre>
    <p>Start the updated relay first, then connect exits on the same build. An older relay can <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#mixed-versions">interrupt concurrent uploads to an exit with a small queue</a>. Check with the destination before repeating an interrupted POST.</p>
    <div class="guide-links">
      <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-load.md">Run the load tests <span>Check prerequisites, compare HTTP/1.1 with HTTP/2 and set latency limits.</span></a>
      <a href="https://github.com/andymac4182/agentuplink/blob/main/deploy/aws/README.md#operator-load-tests">Compare AWS and laptop routes <span>The demo operator can run the same payloads through CloudFront. Guest browsers only send status requests.</span></a>
      <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-load-ec2.md">Test on an isolated EC2 host <span>Keep high rates off the live demo. Review costs, validate the instance and verify cleanup.</span></a>
      <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-load.md#does-another-websocket-help">Compare WebSocket counts <span>Measure one, two, four or eight data sockets in a separate transport benchmark.</span></a>
    </div>
    <h2 id="checks">Before you route traffic</h2>
    <p>Check each item after you have evidence. This list stays in this tab and clears on reload. It never contacts your relay or asks for a credential.</p>
    <div class="rollout" data-rollout>
      <div class="rollout-tools" hidden>
        <label><input type="checkbox" data-envoy> Include Envoy checks</label>
        <button type="button" data-clear>Clear checks</button>
      </div>
      <div class="rollout-meter" hidden><progress aria-label="Deployment checks"></progress><output aria-live="polite"></output></div>
      ${checklist()}
    </div>
    <h2>If a check fails</h2>
    <p>Keep traffic off the new deployment. A group can route the next request to a surviving exit node. It cannot repair a stopped relay or prove that a previous write finished. Check the service before retrying anything with side effects.</p>
    <p>Preserve the catalog, revocations and identity records. A backup restore or promotion requires fencing the old writers and completing the <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/recovery-cli.md">approved recovery process</a>. Never treat a restored database as a restart of the old primary.</p>
    <div class="guide-links"><a href="https://github.com/andymac4182/agentuplink/blob/main/docs/aws-http-production.md">Operator runbook <span>Build verification, setup, checks and recovery steps.</span></a><a href="/docs/configure">Generate an exit-node profile <span>Configure services in your browser without uploading keys.</span></a></div>`;
}

module.exports = {render};
