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
    </figure>`).join('');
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
    <h2 id="load">Plan and measure traffic</h2>
    <section class="traffic-plan" data-traffic hidden aria-labelledby="traffic-title">
      <h3 id="traffic-title">Estimate your tunnel traffic</h3>
      <div class="traffic-controls">
        <label>Online exits<input data-exits type="number" min="1" max="32" value="2" required inputmode="numeric"></label>
        <label>Requests/s per exit<input data-rps type="number" min="1" max="100000" value="1000" required inputmode="numeric"></label>
        <label>Tunnel round trip (ms)<input data-rtt type="number" min="1" max="2000" value="50" required inputmode="numeric"></label>
        <label>Payload per call<select data-profile>
          <option value="small">256 B reply</option>
          <option value="medium">64 KiB each way</option>
          <option value="upload">1 MiB up, 256 B back</option>
          <option value="download">4 MiB reply</option>
        </select></label>
      </div>
      <div aria-live="polite" aria-atomic="true">
        <p data-invalid hidden>Enter 1 to 32 exits, 1 to 100,000 requests per second per exit and a 1 to 2,000 ms round trip. Use whole numbers.</p>
        <div data-estimate>
          <dl>
            <div><dt>Relay total</dt><dd data-total></dd></div>
            <div><dt>To each exit</dt><dd data-up></dd></div>
            <div><dt>From each exit</dt><dd data-down></dd></div>
          </dl>
          <p data-flight></p>
          <p data-credit hidden></p>
          <p data-replay></p>
          <p data-failover></p>
        </div>
      </div>
      <p class="traffic-note">Estimates assume an even split and count HTTP bodies only. Allow room for headers, TLS, tunnel framing and retransmissions. This calculator runs in your browser and sends no traffic. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-load.md#size-the-group-and-its-failover-path">See the calculation</a> or <a href="#replay-cost">learn why the receiver hashes each chunk</a>.</p>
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
      <h3>Where a request spent time</h3>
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
python3 -I -B scripts/http-load.py local --selector a --connection h2 --profiles small,download --steps 1,12 --requests 64 --path-timing</code></pre>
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
    <p>Each HTTP stream gets a limit on how much data it can send before the receiver frees space. With the default 4 MiB relay queue and 8 MiB exit queue, a request starts with 128 KiB. The relay gives new responses smaller windows as more streams open. With the minimum 256 KiB relay queue, each direction starts at up to 8 KiB. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/http-forwarding.md#http-windows-on-smaller-relays">Check how credit works</a>.</p>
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
