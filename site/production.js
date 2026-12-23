'use strict';

(() => {
  const plan = document.querySelector('[data-traffic]');
  if (!plan) return;
  const find = name => plan.querySelector(`[data-${name}]`);
  const exits = find('exits');
  const rate = find('rps');
  const rtt = find('rtt');
  const profile = find('profile');
  const policy = find('policy');
  const requestPath = find('path');
  const ordinaryStreams = 64;
  const small256Streams = 256;
  function selectComparison(name) {
    const picker = document.querySelector(`[data-${name}-run]`);
    if (!picker) return;
    const cases = document.querySelectorAll(`[data-${name}-case]`);
    function showSelection() {
      for (const item of cases) item.hidden = item.getAttribute(`data-${name}-case`) !== picker.value;
    }
    picker.addEventListener('change', showSelection);
    window.addEventListener('pageshow', showSelection);
    showSelection();
    picker.parentElement.hidden = false;
  }
  selectComparison('direct');
  selectComparison('packet');
  selectComparison('buffers');
  const measured = document.querySelectorAll('.load-results [data-result]');
  const breakdowns = document.querySelectorAll('.load-results [data-breakdown]');
  const hint = document.querySelector('[data-select-hint]');
  if (hint) hint.hidden = false;
  for (const row of measured) {
    const label = row.querySelector('th');
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = label.textContent;
    button.addEventListener('click', () => {
      profile.value = row.dataset.result;
      estimate();
    });
    label.replaceChildren(button);
  }
  // Body bytes in the same directions as PROFILES in scripts/http-load.py.
  const sizes = {
    small: [0, 256],
    medium: [65536, 65536],
    upload: [1048576, 256],
    download: [0, 4194304],
  };
  const number = new Intl.NumberFormat('en-US', {maximumFractionDigits: 2});
  const time = new Intl.NumberFormat('en-US', {maximumSignificantDigits: 5});
  const fleet = document.querySelector('[data-fleet]');
  const field = name => fleet.querySelector('[data-' + name + ']');
  const evidence = document.querySelector('[data-fleet-aws]');
  const observation = evidence?.querySelector('[data-fleet-match]');
  const run = evidence?.querySelector('[data-fleet-run]');
  const samples = evidence?.querySelectorAll('[data-fleet-sample]');
  function compareFleet(problem, online, mode, perExit) {
    if (!observation || !run) return;
    // Only compare like routes. The measurements stay fixed if the
    // calculator is used to plan another fleet or a member outage.
    const compare = !problem && online === 20000 && mode !== 'survivor';
    let reached = 0;
    let measured = 0;
    for (const sample of samples) {
      sample.hidden = sample.dataset.fleetSample !== run.value;
      for (const cell of sample.querySelectorAll('[data-route-rate]')) {
        if (!sample.hidden && compare && cell.dataset.routeRate === mode) {
          cell.setAttribute('aria-current', 'true');
          measured++;
          if (Number(cell.dataset.rate) >= perExit) reached++;
        } else {
          cell.removeAttribute('aria-current');
        }
      }
    }
    observation.hidden = Boolean(problem);
    if (problem) return;
    if (compare && measured < 4) {
      observation.textContent = 'The pair completed only the small workload. The slower member ' +
        (reached ? 'met' : 'missed') + ' your target of ' + number.format(perExit) + ' requests/s on average.';
      return;
    }
    const route = mode === 'pair' ? 'The slower member' : 'Exit A';
    observation.textContent = compare
      ? route + ' averaged at least ' + number.format(perExit) + ' requests/s for ' +
        reached + ' of the 4 payload sizes in this test.'
      : mode === 'survivor'
        ? 'Both exits were online during this test. Measure failover separately before relying on one survivor.'
        : 'These measurements apply to 20,000 online exits. The planner above uses your chosen fleet size.';
  }
  function estimateFleet() {
    const online = field('online').valueAsNumber;
    const mode = field('route').value;
    const active = mode === 'pair' ? 2 : 1;
    const perOwner = field('owner-limit').valueAsNumber;
    const total = field('service-rate').valueAsNumber;
    let problem = '';
    if (!field('online').validity.valid || online < active) {
      problem = 'Enter a whole number from ' + active + ' to 25,000 online exits.';
    } else if (!field('owner-limit').validity.valid) {
      problem = 'Enter a whole number from 1 to 64 exits per owner.';
    } else if (!field('service-rate').validity.valid) {
      problem = 'Enter a whole number from 1 to 100,000 requests/s for the service.';
    }
    field('fleet-invalid').hidden = !problem;
    field('fleet-invalid').textContent = problem;
    field('fleet-result').hidden = Boolean(problem);
    compareFleet(problem, online, mode, total / active);
    if (problem) return;
    const slots = 8;
    const overlapping = online * 2 + Math.min(online, slots);
    field('overlap').textContent = number.format(overlapping);
    field('masque-cost').textContent =
      `Steady state needs ${number.format(online * 2)} slots and ${number.format(online * 4)} local UDP ports. ` +
      `Scheduled replacements can bring that to ${number.format(overlapping)} slots and ${number.format(overlapping * 2)} ports.`;
    let warning = 'This count fits within the default 64 slots. Check other traffic on the same listener.';
    if (overlapping > 4096) warning = 'That exceeds the 4,096-slot limit for one listener. Distribute the connections across relays.';
    else if (overlapping === 4096) warning = 'All 4,096 slots would be in use. Spread exits across relays to leave room for reconnects.';
    else if (overlapping > 64) warning = 'That exceeds the default 64 slots. Review listener_max_connections and available ports before sizing this relay.';
    else if (overlapping === 64) warning = 'All 64 default slots would be in use. Allow room for reconnects.';
    field('masque-limit').textContent = warning;
    field('steady').textContent = number.format(online * 2);
    const cycleMs = 300_000;
    field('rotations').textContent = online < 3 ? '<0.01' : number.format(online / 300);
    const allowed = slots * cycleMs / online;
    field('prep-budget').textContent = online <= slots
      ? 'This fleet fits in one wave of scheduled preparations. Each exit still needs to meet its handshake deadline.'
      : `To rotate every exit in five minutes, preparation must average at most ${number.format(allowed)} ms. ` +
        (allowed <= 200
          ? 'A 200 ms round trip leaves no time for the rest of the handshake. Spread the exits across relays.'
          : 'A slower link can delay scheduled replacements.');
    const duration = field('prep-ms');
    const needed = Math.ceil(online / Math.floor(slots * cycleMs / duration.valueAsNumber));
    field('prep-count').textContent = duration.validity.valid
      ? `At least ${number.format(needed)} ${needed === 1 ? 'relay' : 'relays'} for preparation alone.`
      : 'Enter a whole number from 1 to 300,000 ms.';
    field('renewals').textContent = number.format(online / 10);
    const checks = Math.min(online, Math.max(64, Math.ceil(online / 4)));
    field('rechecks').textContent = number.format(checks);
    const a = mode === 'id' ? total : mode === 'pair' ? total / 2 : 0;
    for (const [key, value] of [['a', a], ['b', total - a]]) {
      const meter = field('fleet-' + key);
      meter.max = total;
      meter.value = value;
      field('load-' + key).textContent = number.format(value) + ' req/s';
    }
    const route = mode === 'id' ? 'X-Exit-Node-ID pins every call to A. If A disconnects, the call fails.' :
      mode === 'pair' ? 'X-Exit-Node-Group-ID lets the relay distribute new calls between two eligible members.' :
      'X-Exit-Node-Group-ID sends new calls to B. Check the origin before retrying an interrupted write on A.';
    field('outcome').textContent = route + ' Idle exits on this relay total ' + number.format(online - active) + '.';
    const owners = Math.ceil(online / perOwner);
    field('owners').textContent = 'Plan for at least ' + number.format(owners) +
      (owners === 1 ? ' owner' : ' owners') + ' in this tenant.';
  }
  if (run) {
    run.addEventListener('change', estimateFleet);
    run.parentElement.hidden = false;
  }
  fleet.addEventListener('input', estimateFleet);
  window.addEventListener('pageshow', estimateFleet);
  estimateFleet();
  fleet.hidden = false;
  function bandwidth(bytes) {
    const bits = bytes * 8;
    if (bits === 0) return '0 bit/s';
    const [scale, unit] = bits >= 1e9 ? [1e9, 'Gbit/s'] : bits >= 1e6 ? [1e6, 'Mbit/s'] : [1e3, 'kbit/s'];
    return number.format(bits / scale) + ' ' + unit;
  }
  function volume(bytes) {
    if (bytes < 1) return 'less than 1 B';
    const unit = bytes >= 2 ** 30 ? 3 : bytes >= 2 ** 20 ? 2 : bytes >= 1024 ? 1 : 0;
    return number.format(bytes / 1024 ** unit) + ' ' + ['B', 'KiB', 'MiB', 'GiB'][unit];
  }
  function hashRate(bytes) {
    return bytes < 2 ** 20 ? volume(bytes) + '/s' : number.format(bytes / 2 ** 20) + ' MiB/s';
  }
  // ResponseBudget::grant for consecutive OPENs on an idle exit, in KiB.
  // Reserve every slot's minimum before sharing the rest. Existing streams
  // keep their grants even when they haven't received any response bytes.
  function lastGrant(active, pool, ceiling, streamLimit, reservedFloor) {
    const floor = reservedFloor ?? 2 ** Math.floor(Math.log2(pool / (2 * streamLimit)));
    let remaining = pool - streamLimit * floor;
    let grant = 0;
    for (let i = 1; i <= active; i++) {
      const share = reservedFloor === undefined
        ? Math.min(pool / i, remaining + floor)
        : floor + Math.floor(Math.min((pool - streamLimit * floor) / i, remaining / 8));
      grant = Math.min(ceiling, Math.max(floor, 2 ** Math.floor(Math.log2(share))));
      remaining -= grant - floor;
    }
    return grant * 1024;
  }
  function compareWindows(request, reply, ms) {
    const body = Math.max(request, reply);
    const model = find('window-model');
    model.hidden = body <= 128 * 1024;
    if (model.hidden) return;
    const path = request > reply ? 'upload from relay to exit' : 'reply from exit to relay';
    find('window-direction').textContent = `${volume(body)} ${path} with a ${number.format(ms)} ms round trip.`;
    for (const row of model.querySelectorAll('[data-window-kib]')) {
      const windows = Math.ceil(body / (Number(row.dataset.windowKib) * 1024));
      row.querySelector('[data-window-count]').textContent = windows === 1 ? '1 block' : `${windows} blocks`;
      row.querySelector('[data-window-time]').textContent = number.format((windows - 1) * ms) + ' ms';
      const track = row.querySelector('.credit-track');
      if (track.childElementCount !== windows) {
        track.replaceChildren(...Array.from({length: windows}, () => document.createElement('span')));
      }
    }
  }
  // Isolate network waits for one small reply on one local owner.
  // In the earlier design concurrent member reads shared a wait. The
  // bandwidth and slot calculations above the comparison stay independent.
  function compareTrips(ms, floorTrips) {
    const redis = Number(find('catalog-delay').value);
    const whole = 2 * ms + 5 * redis;
    for (const row of find('trip-results').querySelectorAll('[data-tunnel-trips]')) {
      const tunnelCount = Number(row.dataset.tunnelTrips);
      const redisCount = Number(row.dataset.catalogTrips);
      const tunnel = tunnelCount * ms;
      const catalog = redisCount * redis;
      const ratio = value => String(100 * value / whole);
      row.querySelector('[data-trip-time]').textContent = number.format(tunnel + catalog) + ' ms';
      row.querySelector('[data-trip-count]').textContent =
        `${tunnelCount} × ${number.format(ms)} ms tunnel + ${redisCount} × ${number.format(redis)} ms Redis`;
      row.querySelector('[data-trip-tunnel]').setAttribute('width', ratio(tunnel));
      const second = row.querySelector('[data-trip-redis]');
      second.setAttribute('x', ratio(tunnel));
      second.setAttribute('width', ratio(catalog));
    }
    find('trip-summary').textContent =
      `Combining group checks saves ${number.format(2 * redis)} ms of network waits in this model. ` +
      (floorTrips === 1
        ? 'This eligible warm owner request can open in one round trip.'
        : `This request uses two round trips before the reply starts. An eligible warm request would save another ${number.format(ms)} ms.`);
  }
  function estimate() {
    for (const row of measured) {
      const selected = row.dataset.result === profile.value;
      row.querySelector('button').setAttribute('aria-pressed', String(selected));
      if (selected) row.setAttribute('aria-current', 'true');
      else row.removeAttribute('aria-current');
    }
    for (const series of breakdowns) series.hidden = series.dataset.breakdown !== profile.value;
    const valid = exits.validity.valid && rate.validity.valid && rtt.validity.valid;
    find('invalid').hidden = valid;
    find('trip-results').hidden = !valid;
    find('estimate').hidden = !valid;
    if (!valid) return;
    const nodes = exits.valueAsNumber;
    const perExit = rate.valueAsNumber;
    const total = perExit * nodes;
    const [request, reply] = sizes[profile.value];
    const legacy = requestPath.value === 'legacy';
    const forwarded = requestPath.value === 'private-h3';
    const ordinaryPolicy = legacy || policy.value === 'ordinary';
    const bulk64Policy = policy.value === 'bulk-64';
    const small256Policy = !legacy && policy.value === 'small-256';
    const streams = small256Policy && !forwarded ? small256Streams : ordinaryStreams;
    const bodylessProxyRead = request === 0 && (profile.value === 'small' || profile.value === 'download');
    const warmRead = requestPath.value === 'warm-local' && bodylessProxyRead;
    const fixedPost = profile.value === 'medium' && requestPath.value === 'warm-local';
    const oneRttFloor = !ordinaryPolicy && (warmRead || (small256Policy && fixedPost));
    const floorTrips = oneRttFloor ? 1 : 2;
    const poolBytes = ordinaryPolicy ? 20 * 2 ** 20 : 32 * 2 ** 20;
    const responseCredit = ordinaryPolicy ? 2560 * 1024 : 32 * 2 ** 20;
    const requestCredit = ordinaryPolicy ? 64 * 128 * 1024 : 32 * 2 ** 20;
    const policyNote = find('policy-note');
    let policyText = ordinaryPolicy
      ? 'Ordinary uses 64 streams. This request uses two round trips before the reply starts. An optional increase to a 1 MiB window uses a 20 MiB shared pool per direction.'
      : bulk64Policy
        ? 'Bulk-64 uses 64 streams with opening reservations, a 32 MiB pool per direction and a 1 MiB per-stream ceiling. Bodyless GET and HEAD requests on a warm connection to the owner can start in one round trip.'
        : 'Small-256 uses 256 streams per dedicated proxy exit with an 84 KiB floor per slot, a 32 MiB pool per direction and a 1 MiB per-stream ceiling. Bodyless GET and HEAD requests on a warm connection to the owner can start in one round trip. A fixed-length POST of 1 byte to 64 KiB can use the same opening path.';
    if (oneRttFloor) policyText += ' The owner must use the offer within 500 ms of receiving it. A connected exit can need two round trips after a quiet period.';
    if (!ordinaryPolicy && !oneRttFloor) policyText += ' This request uses two round trips before the reply starts.';
    if (legacy && policy.value !== 'ordinary') policyText = 'This peer did not negotiate the requested features. ' + policyText;
    if (forwarded && !ordinaryPolicy) {
      policyText = 'A private HTTP/3 forward uses the ordinary opening and a 64-stream limit. The owner still uses the selected 32 MiB tunnel pool per direction. Allow two round trips on the tunnel plus time on the private hop.';
    }
    policyNote.textContent = policyText;
    find('total').textContent = number.format(total) + ' req/s';
    find('up').textContent = bandwidth(request * perExit);
    find('down').textContent = bandwidth(reply * perExit);
    const ms = rtt.valueAsNumber;
    compareWindows(request, reply, ms);
    compareTrips(ms, floorTrips);
    const callsPerRoundTrip = perExit * ms / 1000;
    const directions = request
      ? `receive ${volume(request * callsPerRoundTrip)} and send ${volume(reply * callsPerRoundTrip)}`
      : `send ${volume(reply * callsPerRoundTrip)} in replies`;
    // One round trip determines the body bandwidth-delay product. Opening
    // reservations remove one round trip only for the eligible paths above.
    const setupAndReply = floorTrips * ms;
    const concurrent = Math.ceil(perExit * setupAndReply / 1000);
    const needed = concurrent === 1 ? '1 request' : number.format(concurrent) + ' requests';
    find('flight').textContent = `In one ${number.format(ms)} ms round trip, each exit would ${directions} on average.`;
    find('crossings').textContent =
      `${floorTrips === 1 ? 'The reply can start after one round trip.' : 'The reply can start after two round trips.'} That takes at least ${number.format(setupAndReply)} ms. Allow for at least ${needed} in flight per exit before service time. Complete response transfer can take many more round trips as the window advances.`;
    const slots = find('stream-limit');
    slots.hidden = concurrent <= streams;
    slots.textContent = slots.hidden ? '' :
      `Each exit allows up to ${streams} active streams. Even using every slot, that allows at most ${time.format(streams * 1000 / setupAndReply)} requests/s per exit before any other work.`;
    // Little's law, holding concurrency at the 12 calls in the group benchmark.
    const budget = 12_000 / total;
    find('time-budget').textContent =
      `At the benchmark’s 12 calls in flight across the group, this rate allows ${time.format(budget)} ms per call on average. ` +
      (setupAndReply >= budget
        ? `${floorTrips === 1 ? 'One round trip uses' : 'Two round trips use'} the entire budget or more. At this distance, even an instant service could handle at most ${time.format(12_000 / (setupAndReply * nodes))} requests/s per exit at that concurrency.`
        : `That leaves up to ${time.format(budget - setupAndReply)} ms for every other stage, including any waits for more credit.`);
    // Compare body demand with the upper bounds across all active HTTP
    // streams. Credit is shared, and smaller queues can lower these limits.
    const credit = find('credit');
    // Ordinary keeps its existing 2.5/8 MiB model. Both opt-in profiles use
    // the 32 MiB pool. One trip determines the byte rate below.
    const active = Math.min(concurrent, streams);
    const grants = find('grants');
    const reservedFloorKiB = small256Policy ? 84 : undefined;
    const ordinary = lastGrant(active, responseCredit / 1024, 128, streams, reservedFloorKiB);
    const extended = lastGrant(active, poolBytes / 1024, 1024, small256Policy ? small256Streams : streams, reservedFloorKiB);
    // An exactly window-sized body also needs space for the HTTP records.
    grants.hidden = ordinaryPolicy
      ? ordinary === 128 * 1024 || Math.max(request, reply) < ordinary
      : Math.max(request, reply) < extended;
    grants.textContent = '';
    if (!grants.hidden && !ordinaryPolicy) {
      grants.textContent = `If ${active} streams open on an idle exit before any close, the last starts with ${volume(extended)} each way. A body that fills its grant still needs credit for framing.`;
    } else if (!grants.hidden) {
      const initial = request > reply ? '128 KiB of upload credit' : volume(ordinary) + ' of reply credit';
      const demand = Math.min(reply, 128 * 1024) * active;
      const pressure = demand > responseCredit
        ? ` Covering the first ${volume(Math.min(reply, 128 * 1024))} of every reply at once would need ${volume(demand)} against a ${volume(responseCredit)} pool.` : '';
      grants.textContent = `Each active stream reserves credit before the reply arrives. If ${active} streams open on an idle exit before any close, the last starts with ${initial} by default.`
        + pressure + ` With a 1 MiB ceiling on both ends, the last starts with ${volume(extended)} each way. Actual grants depend on which streams are still present.`;
    }
    function creditRate(bytes, body) {
      // One allowance per round trip. Never multiply a single exit's
      // budget by the number of peers, caller connections or sockets.
      return number.format(bytes * 1000 / (ms * body));
    }
    const limits = [];
    // A stream can carry at most one body in each direction. A short body
    // can exhaust stream slots before it can use all the shared credit.
    const bodiesPerRoundTrip = Math.min(callsPerRoundTrip, streams);
    const replyLimited = reply * bodiesPerRoundTrip > responseCredit;
    const uploadLimited = request * bodiesPerRoundTrip > requestCredit;
    if (replyLimited) {
      limits.push(`Replies in one round trip would exceed the ${volume(responseCredit)} of response credit shared by streams on one exit.`,
        `Moving that many bytes per round trip corresponds to about ${creditRate(responseCredit, reply)} replies/s per exit before overhead.`);
    } else if (uploadLimited) {
      limits.push(`Uploads in one round trip would exceed ${volume(requestCredit)} of request credit shared by streams on one exit.`,
        `Moving that many bytes per round trip corresponds to about ${creditRate(requestCredit, request)} uploads/s per exit before overhead.`);
    }
    credit.hidden = !limits.length;
    credit.textContent = limits.join(' ');
    // An opt-in ceiling is shared by streams on the same exit. It is an
    // upper bound on bytes in flight even when the configured queues are larger.
    const comparison = find('larger-credit');
    comparison.hidden = !replyLimited && !uploadLimited;
    comparison.textContent = '';
    if (!comparison.hidden) {
      const body = replyLimited ? reply : request;
      const pool = poolBytes;
      const usable = Math.min(pool, streams * Math.min(body, 2 ** 20));
      const units = replyLimited ? 'replies' : 'uploads';
      const bound = usable < pool ? ` The ${streams} active streams can carry only ${volume(usable)} of these ${units} at once.` : '';
      const slotsText = streams === small256Streams ? 'Across all 256 slots' : 'Across all 64 slots';
      comparison.textContent = `${slotsText}, a 1 MiB window on both ends allows up to ${volume(pool)} shared per direction.` + bound
        + ` Credit alone allows at most ${creditRate(usable, body)} ${units}/s per exit. The stream and latency limits still apply.`;
    }
    // Count bodies once at the receiving end, before framing and retries.
    find('replay').textContent = `For replay checks, the relay would hash ${hashRate(reply * total)} of replies across the group.`
      + (request ? ` Each exit would hash ${hashRate(request * perExit)} of uploads.` : '');
    find('failover').textContent = nodes === 1
      ? 'If this exit goes offline, the group has no remaining route.'
      : `If one exit goes offline, each remaining exit would need to handle ${number.format(Math.ceil(total / (nodes - 1)))} req/s to keep up. Test that rate separately.`;
  }
  plan.addEventListener('input', estimate);
  window.addEventListener('pageshow', estimate);
  estimate();
  plan.hidden = false;
  function revealComparison() {
    const key = location.hash.slice(1);
    const section = key === 'round-trips' ? find('trip-model')
      : ['direct-transports', 'packet-concurrency', 'packet-windows'].includes(key)
        ? document.getElementById(key) : null;
    if (!section) return;
    for (let parent = section; parent; parent = parent.parentElement) {
      if (parent.tagName === 'DETAILS') parent.open = true;
    }
    section.scrollIntoView({block: 'start'});
  }
  window.addEventListener('hashchange', revealComparison);
  revealComparison();
})();

(() => {
  const root = document.querySelector('[data-rollout]');
  if (!root) return;
  const envoy = root.querySelector('[data-envoy]');
  const gateway = root.querySelector('[data-gateway]');
  const progress = root.querySelector('progress');
  const status = root.querySelector('output');
  const checks = [...root.querySelectorAll('[data-check]')];

  function update() {
    gateway.hidden = !envoy.checked;
    gateway.disabled = !envoy.checked;
    const active = checks.filter(input => !input.matches(':disabled'));
    progress.max = active.length;
    progress.value = active.filter(input => input.checked).length;
    const remaining = progress.max - progress.value;
    status.textContent = remaining === 0
      ? 'All checks marked. Review the evidence with your operator.'
      : `${progress.value} of ${progress.max} checked`;
  }

  function clear() {
    for (const check of checks) check.checked = false;
    update();
  }

  root.querySelector('[data-clear]').addEventListener('click', clear);
  root.addEventListener('change', event => {
    if (event.target === envoy && !envoy.checked) {
      for (const check of gateway.querySelectorAll('input')) check.checked = false;
    }
    update();
  });
  envoy.checked = false;
  clear();
  root.querySelector('.rollout-tools').hidden = false;
  root.querySelector('.rollout-meter').hidden = false;
  window.addEventListener('pageshow', update);
})();
