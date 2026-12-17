'use strict';

const byId = id => document.getElementById(id);
const ALLOWED_PATHS = new Set(['/', '/status', '/status?detail=1']);
const GATEWAY_SERVICES = new Set(['orders', 'reports']);
const GATEWAY_PATHS = new Set(['/status', '/status?detail=1']);
const LIVE_PHASES = new Set(['active', 'rotating', 'offline']);
const LIVE_POLL_MS = 5000;
const LIVE_STALE_SECONDS = 12;
const UUID = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const NIL_UUID = /^0{8}-0{4}-0{4}-0{4}-0{12}$/;
const pair = byId('pair-button');
const signout = byId('signout');
const exitNodeSelect = byId('client-select');
const path = byId('path-select');
const run = byId('run-button');
const badge = byId('session-badge');
const serviceField = byId('service-field');
const serviceSelect = byId('service-select');
const serviceHelp = byId('service-help');
let phase = 'signed_out';
let targets = [];
let until = 0;
let poll;
let generation = 0;
let busy = false;
let lastGroupAnswer = null;
const live = {
  timer: null, controller: null, requestId: 0, busy: false, unsupported: false,
  snapshot: null, receivedAt: 0, serverNow: 0, failure: false,
};

function step(index) {
  byId('workspace-title').textContent = [
    'Get started', 'Pair this browser', 'Send a request', 'Check the reply',
  ][index];
  document.querySelectorAll('.progress li').forEach((item, i) => {
    if (i === index) item.setAttribute('aria-current', 'step');
    else item.removeAttribute('aria-current');
    item.classList.toggle('done', i < index);
  });
}

function canonicalUuid(value) {
  return typeof value === 'string' && UUID.test(value) && !NIL_UUID.test(value);
}

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const actual = Object.keys(value).sort();
  const keys = [...expected].sort();
  return actual.length === keys.length && actual.every((key, index) => key === keys[index]);
}

function validGateways(value) {
  return exactKeys(value, ['orders', 'reports']) &&
    canonicalUuid(value.orders) && canonicalUuid(value.reports);
}

function validTarget(target, group) {
  const keys = group ? ['group', 'name', 'service'] : ['device', 'name', 'service'];
  const selector = group ? target?.group : target?.device;
  const base = exactKeys(target, keys);
  const withGateways = exactKeys(target, [...keys, 'gateways']) && validGateways(target.gateways);
  return (base || withGateways) && typeof target.name === 'string' && target.name.length > 0 &&
    target.name.length <= 128 && canonicalUuid(selector) && canonicalUuid(target.service);
}

function gatewaysFor(target) {
  return validGateways(target?.gateways) ? target.gateways : null;
}

function sessionTargets(value) {
  if (!Array.isArray(value)) return null;
  if (value.length === 2 && value.every(target => validTarget(target, false))) return value;
  if (value.length !== 4 || !validTarget(value[0], true) ||
      !value.slice(1).every(target => validTarget(target, false))) return null;
  const [group, exitNodeA, exitNodeB, local] = value;
  if (exitNodeA.service !== group.service || exitNodeB.service !== group.service ||
      local.service === group.service ||
      new Set([exitNodeA.device, exitNodeB.device, local.device]).size !== 3 ||
      gatewaysFor(local)) return null;
  return value;
}

function selectedTarget() {
  const index = exitNodeSelect.selectedIndex;
  return Number.isInteger(index) && index >= 0 && index < targets.length ? targets[index] : null;
}

function selectedService() {
  const value = serviceSelect?.value;
  return GATEWAY_SERVICES.has(value) ? value : 'status';
}

function serviceLabel(value) {
  return value === 'orders' ? 'Orders via Envoy' : value === 'reports' ? 'Reports via Envoy' : 'Exit node status';
}

function selectedRunService(target, kind = selectedService()) {
  if (!target) return '';
  return kind === 'status' ? target.service : gatewaysFor(target)?.[kind] || '';
}

function targetHint(target, gateway) {
  if (!target) return '';
  if (gateway) return target.group
    ? 'The relay picks an online exit node. The reply names the gateway and service.'
    : 'This exit node can reach either Envoy. The reply names the gateway and service.';
  if (target.group) return 'Two exit nodes share one AWS machine. Run twice to compare their separate HTTP status services.';
  // Both configurations place the operator laptop last, with different names.
  return target === targets.at(-1)
    ? 'This calls the Mac’s local-demo service. If offline, run agentuplink-start on the Mac and leave Terminal open.'
    : 'This calls only this exit node’s HTTP status service on AWS. Look for its name in the JSON reply.';
}

function configureService(target) {
  const available = Boolean(gatewaysFor(target));
  if (!available && serviceSelect) serviceSelect.value = 'status';
  const gateway = available && selectedService() !== 'status';
  if (serviceField) serviceField.hidden = !available;
  if (serviceHelp) {
    serviceHelp.hidden = !available;
    serviceHelp.textContent = gateway
      ? 'The exit node sends the X-Authorization token as Authorization to Envoy. Envoy uses ext_authz to exchange it for a single-use service token.'
      : 'Choose Orders or Reports to see Envoy exchange a workload token.';
  }
  for (const option of path.options) option.disabled = gateway && option.value === '/';
  if (gateway && path.value === '/') path.value = '/status';
  byId('client-help').textContent = targetHint(target, gateway);
  byId('workload-row').hidden = !gateway;
  byId('service-id-value').textContent = selectedRunService(target);
}

function error(message = '') {
  byId('error').textContent = message;
  byId('error').hidden = !message;
}

function buttons(pending) {
  busy = pending;
  pair.disabled = pending;
  signout.disabled = pending && phase !== 'pending';
  const disabled = pending || phase !== 'ready';
  exitNodeSelect.disabled = path.disabled = run.disabled = disabled;
  if (serviceSelect) serviceSelect.disabled = disabled || serviceField.hidden;
}

function clearResponse() {
  byId('response-panel').hidden = true;
  byId('returned-route').hidden = true;
  byId('returned-route').classList.remove('is-animated');
  byId('returned-route-envoy').hidden = true;
  byId('returned-route-note').textContent = '';
  if (phase === 'ready') step(2);
  for (const id of ['response-body', 'response-status', 'response-elapsed', 'response-client', 'previous-client', 'latest-client', 'next-test']) {
    byId(id).textContent = '';
  }
  byId('response-client').hidden = true;
  byId('reply-comparison').hidden = true;
  error();
}

function showTarget() {
  clearResponse();
  const target = selectedTarget();
  const group = Boolean(target?.group);
  byId('selector-label').textContent = group ? 'X-Exit-Node-Group-ID' : 'X-Exit-Node-ID';
  byId('target-kind').textContent = group ? 'Group' : 'Exit node';
  byId('client-id-value').textContent = group ? target.group : target?.device || '';
  configureService(target);
  // Switching targets can reveal a selector disabled by the previous call.
  buttons(busy);
}

function validLiveNode(value) {
  if (value === null) return true;
  return exactKeys(value, ['observed', 'ready', 'expires', 'generation', 'rotations', 'candidate', 'phase']) &&
    Number.isSafeInteger(value.observed) && value.observed >= 0 &&
    typeof value.ready === 'boolean' && Number.isSafeInteger(value.expires) && value.expires >= 0 &&
    Number.isSafeInteger(value.generation) && value.generation >= 0 &&
    Number.isSafeInteger(value.rotations) && value.rotations >= 0 &&
    typeof value.candidate === 'boolean' && LIVE_PHASES.has(value.phase);
}

function validLiveSnapshot(value) {
  return exactKeys(value, ['now', 'nodes']) && Number.isSafeInteger(value.now) && value.now >= 0 &&
    Array.isArray(value.nodes) && value.nodes.length === 2 && value.nodes.every(validLiveNode);
}

function liveHostedTargets() {
  if (targets.length === 4 && targets[0]?.group) return targets.slice(1, 3);
  if (targets.length === 2) return targets;
  return [];
}

function livePart(index, part) {
  return byId('live-node-' + (index === 0 ? 'a' : 'b') + '-' + part);
}

function formatAge(seconds) {
  const value = Math.max(0, Math.floor(seconds));
  if (value < 2) return 'just now';
  if (value < 60) return value + 's ago';
  const minutes = Math.floor(value / 60);
  return minutes + 'm ' + String(value % 60).padStart(2, '0') + 's ago';
}

function formatCountdown(seconds) {
  const value = Math.ceil(seconds);
  if (value <= 0) return 'Expired';
  if (value >= 86400) return Math.floor(value / 86400) + 'd ' + Math.floor(value % 86400 / 3600) + 'h';
  if (value >= 3600) return Math.floor(value / 3600) + 'h ' + Math.floor(value % 3600 / 60) + 'm';
  return Math.floor(value / 60) + ':' + String(value % 60).padStart(2, '0');
}

function liveClockNow() {
  return live.serverNow + Math.max(0, (Date.now() - live.receivedAt) / 1000);
}

function setLiveMetric(element, text, state = '') {
  if (!element) return;
  element.textContent = text;
  element.className = 'live-value' + (state ? ' is-' + state : '');
}

function renderLiveNode(node, index) {
  const card = byId('live-node-' + (index === 0 ? 'a' : 'b'));
  if (!card) return;
  if (!node) {
    card.className = 'live-node-card is-unavailable';
    livePart(index, 'badge').className = 'live-badge is-unavailable';
    livePart(index, 'badge').textContent = 'Unavailable';
    livePart(index, 'age').textContent = 'No live probe returned';
    setLiveMetric(livePart(index, 'control'), 'Unavailable', 'unavailable');
    setLiveMetric(livePart(index, 'data'), 'Unavailable', 'unavailable');
    livePart(index, 'generation').textContent = '—';
    livePart(index, 'rotations').textContent = '—';
    livePart(index, 'expires').textContent = '—';
    livePart(index, 'candidate').hidden = true;
    return;
  }
  const age = Math.max(0, liveClockNow() - node.observed);
  const stale = age > LIVE_STALE_SECONDS;
  const offline = node.phase === 'offline' || !node.ready;
  const rotating = node.phase === 'rotating';
  const state = offline ? 'unavailable' : rotating ? 'rotating' : 'active';
  card.className = 'live-node-card is-' + state + (stale ? ' is-stale' : '');
  const badge = livePart(index, 'badge');
  badge.className = 'live-badge is-' + (stale ? 'stale' : state);
  badge.textContent = stale ? 'Stale' : offline ? 'Unavailable' : rotating ? 'Rotating' : 'Active';
  livePart(index, 'age').textContent = stale ? 'Stale · updated ' + formatAge(age) : 'Updated ' + formatAge(age);
  const controlState = node.ready && node.phase !== 'offline' ? 'active' : 'unavailable';
  const dataState = !node.ready || node.phase === 'offline' ? 'unavailable' : rotating ? 'rotating' : 'active';
  setLiveMetric(livePart(index, 'control'), controlState === 'active' ? 'Active' : 'Unavailable', controlState);
  setLiveMetric(livePart(index, 'data'), dataState === 'active' ? 'Active' : dataState === 'rotating' ? 'Rotating' : 'Unavailable', dataState);
  livePart(index, 'generation').textContent = String(node.generation);
  livePart(index, 'rotations').textContent = String(node.rotations);
  livePart(index, 'expires').textContent = node.expires ? formatCountdown(node.expires - liveClockNow()) : 'No expiry';
  livePart(index, 'candidate').className = 'live-candidate ' + (node.candidate ? 'is-pending' : 'is-steady');
  livePart(index, 'candidate').hidden = false;
  livePart(index, 'candidate').textContent = node.candidate
    ? 'Candidate data socket is rolling in.' : 'No candidate data socket is pending.';
}

function renderLiveClock() {
  if (!live.snapshot) return;
  const responseAge = Math.max(0, (Date.now() - live.receivedAt) / 1000);
  const nodeAges = live.snapshot.nodes.filter(Boolean).map(node => Math.max(0, liveClockNow() - node.observed));
  const stale = responseAge > LIVE_STALE_SECONDS || nodeAges.some(age => age > LIVE_STALE_SECONDS);
  const liveState = byId('live-state');
  const allUnavailable = live.snapshot.nodes.every(node => !node || node.phase === 'offline' || !node.ready);
  const state = live.failure ? 'unavailable' : stale ? 'stale' : allUnavailable ? 'unavailable' : 'active';
  liveState.className = 'live-badge is-' + state;
  liveState.textContent = live.failure ? 'Unavailable' : stale ? 'Stale' : allUnavailable ? 'Unavailable' : 'Live';
  byId('live-anchor').classList.toggle('is-stale', stale);
  byId('live-anchor').classList.toggle('is-unavailable', live.failure || allUnavailable);
  const lastUpdate = responseAge < 2 ? 'just now' : formatAge(responseAge);
  byId('live-updated').textContent = live.failure
    ? 'Live probe unavailable · last update ' + lastUpdate
    : stale ? 'Stale · last update ' + lastUpdate : 'Updated ' + lastUpdate;
  const expiries = live.snapshot.nodes.filter(node => node?.expires > 0).map(node => node.expires);
  const remaining = Math.min(...expiries) - liveClockNow();
  byId('live-expiry-summary').textContent = !expiries.length
    ? 'Certificate expiry unavailable'
    : remaining <= 0 ? 'Certificate expired' : 'First certificate expires in ' + formatCountdown(remaining);
  live.snapshot.nodes.forEach((node, index) => renderLiveNode(node, index));
}

function prepareLiveCards() {
  const hosted = liveHostedTargets();
  if (!byId('live-anchor') || hosted.length !== 2) {
    if (byId('live-anchor')) byId('live-anchor').hidden = true;
    return false;
  }
  hosted.forEach((target, index) => {
    const fallback = 'Hosted exit node ' + (index === 0 ? 'A' : 'B');
    byId('live-node-' + (index === 0 ? 'a' : 'b') + '-name').textContent = safeDisplayName(target.name) || fallback;
  });
  return true;
}

function markLiveUnavailable() {
  if (!byId('live-anchor') || !prepareLiveCards()) return;
  byId('live-anchor').hidden = false;
  live.failure = true;
  if (live.snapshot) {
    renderLiveClock();
    return;
  }
  byId('live-state').className = 'live-badge is-unavailable';
  byId('live-state').textContent = 'Unavailable';
  byId('live-updated').textContent = 'Live probe unavailable';
  byId('live-expiry-summary').textContent = 'Certificate countdown unavailable';
  liveHostedTargets().forEach((_target, index) => renderLiveNode(null, index));
  byId('live-anchor').classList.add('is-unavailable');
}

function renderLiveSnapshot(data) {
  if (!prepareLiveCards()) return;
  if (data.nodes.every(node => !node)) {
    live.unsupported = true;
    byId('live-anchor').hidden = true;
    return;
  }
  byId('live-anchor').hidden = false;
  live.snapshot = data;
  live.serverNow = data.now;
  live.receivedAt = Date.now();
  live.failure = false;
  byId('live-anchor').classList.remove('is-unavailable');
  renderLiveClock();
}

function pauseLive() {
  clearTimeout(live.timer);
  live.timer = null;
  ++live.requestId;
  live.controller?.abort();
  live.controller = null;
  live.busy = false;
}

function hideLive() {
  pauseLive();
  live.unsupported = false;
  live.snapshot = null;
  live.receivedAt = 0;
  live.serverNow = 0;
  live.failure = false;
  if (byId('live-anchor')) {
    byId('live-anchor').hidden = true;
    byId('live-anchor').classList.remove('is-stale', 'is-unavailable');
  }
}

function scheduleLive(delay = 0) {
  clearTimeout(live.timer);
  if (phase !== 'ready' || document.hidden || live.unsupported) return;
  live.timer = setTimeout(pollLive, delay);
}

async function pollLive() {
  live.timer = null;
  if (phase !== 'ready' || document.hidden || live.unsupported || live.busy) return;
  const id = ++live.requestId;
  const controller = new AbortController();
  live.controller = controller;
  live.busy = true;
  const timeout = setTimeout(() => controller.abort(), 3000);
  try {
    const response = await fetch('/api/live', {
      method: 'GET', cache: 'no-store', credentials: 'same-origin',
      headers: {}, signal: controller.signal, redirect: 'error',
    });
    if (response.status === 404 || response.status === 405) {
      if (id === live.requestId) {
        live.unsupported = true;
        byId('live-anchor').hidden = true;
      }
      return;
    }
    if (response.status === 401) {
      markLiveUnavailable();
      return;
    }
    if (!response.ok) throw new Error('live unavailable');
    const data = await response.json();
    if (!validLiveSnapshot(data)) throw new Error('invalid live status');
    if (id === live.requestId && phase === 'ready' && !document.hidden) renderLiveSnapshot(data);
  } catch {
    if (id === live.requestId && phase === 'ready') markLiveUnavailable();
  } finally {
    clearTimeout(timeout);
    if (id === live.requestId) {
      live.busy = false;
      live.controller = null;
      scheduleLive(LIVE_POLL_MS);
    }
  }
}

function startLive() {
  if (phase !== 'ready' || document.hidden || live.unsupported || !prepareLiveCards()) return;
  scheduleLive();
}

function safeDisplayName(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 128 && !canonicalUuid(value) ? value : '';
}

function validGatewayResponse(payload, kind) {
  return payload && typeof payload === 'object' && !Array.isArray(payload) &&
    payload.service === kind && (payload.gateway === 'Envoy 1' || payload.gateway === 'Envoy 2') &&
    payload.exchanged === true;
}

function renderReturnedRoute(target, kind, payload, responder) {
  const gateway = kind !== 'status';
  const exitName = gateway ? safeDisplayName(target?.name) || 'Configured exit node' : safeDisplayName(responder);
  if (!exitName || (gateway && !validGatewayResponse(payload, kind))) return false;
  const route = byId('returned-route');
  byId('returned-route-kind').textContent = gateway ? 'Gateway response' : 'Status response';
  byId('returned-route-exit').textContent = exitName;
  byId('returned-route-service').textContent = serviceLabel(kind);
  byId('returned-route-envoy').hidden = !gateway;
  byId('returned-route-service-index').textContent = gateway ? '06' : '05';
  if (gateway) {
    byId('returned-route-envoy-name').textContent = payload.gateway;
    byId('returned-route-note').textContent = 'Showing the configured ' + (target.group ? 'group' : 'exit node') + '; the gateway response confirmed the exchanged service path.';
  } else {
    byId('returned-route-note').textContent = 'Returned exit: ' + exitName + '.';
  }
  route.hidden = false;
  route.classList.remove('is-animated');
  void route.offsetWidth;
  route.classList.add('is-animated');
  return true;
}

function tick() {
  renderLiveClock();
  if (!until) return;
  const left = Math.ceil((until - Date.now()) / 1000);
  if (left <= 0) {
    const message = phase === 'pending' ? 'Pairing code expired.' : 'Session expired.';
    show({state: 'signed_out'});
    error(message + ' Pair again to continue.');
    return;
  }
  byId('expiry').textContent = 'Expires in ' + Math.floor(left / 60) + ':' + String(left % 60).padStart(2, '0');
}

function scheduleCheck() {
  clearTimeout(poll);
  if (phase === 'pending' && !document.hidden) poll = setTimeout(() => session('session'), 3000);
}

function show(data) {
  const readyTargets = sessionTargets(data.targets);
  const ready = data.state === 'ready' && readyTargets && Number.isFinite(data.expires_in) && data.expires_in > 0;
  const pending = data.state === 'pending' && /^\d{4}-\d{4}$/.test(data.code) &&
    Number.isFinite(data.expires_in) && data.expires_in > 0;
  const previous = phase;
  phase = ready ? 'ready' : pending ? 'pending' : 'signed_out';
  if (!ready) {
    lastGroupAnswer = null;
    hideLive();
  }
  step(ready ? 2 : pending ? 1 : 0);
  ++generation;
  byId('signed-out-view').hidden = ready || pending;
  byId('pending-view').hidden = !pending;
  byId('ready-view').hidden = !ready;
  byId('session-controls').hidden = !(pending || ready);
  byId('pair-code').textContent = pending ? data.code : '';
  badge.textContent = ready ? 'Ready' : pending ? 'Waiting' : 'Not paired';
  badge.className = 'session-badge is-' + phase;
  signout.textContent = pending ? 'Cancel' : 'Sign out';
  byId('expiry').textContent = '';
  until = ready || pending ? Date.now() + data.expires_in * 1000 : 0;
  error();
  if (!ready || previous !== 'ready') {
    targets = ready ? readyTargets : [];
    exitNodeSelect.replaceChildren(...targets.map((t, i) => new Option(t.name, String(i))));
    path.selectedIndex = 0;
    byId('routing').open = false;
    showTarget();
  }
  buttons(false);
  tick();
  if (ready && previous !== 'ready') {
    live.unsupported = false;
    startLive();
  }
  scheduleCheck();
}

async function request(action, data) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 20000);
  try {
    const response = await fetch('/api/' + action, {
      method: data ? 'POST' : 'GET', cache: 'no-store', credentials: 'same-origin',
      headers: data ? {'Content-Type': 'application/json'} : {},
      body: data && JSON.stringify(data), signal: controller.signal, redirect: 'error',
    });
    if (response.status === 401) return {state: 'signed_out'};
    if (response.status === 429) throw new Error('busy');
    if (!response.ok) throw new Error('unavailable');
    return await response.json();
  } finally {
    clearTimeout(timeout);
  }
}

async function session(action) {
  if (busy && action !== 'logout') return;
  const id = ++generation;
  clearTimeout(poll);
  buttons(true);
  if (action === 'logout') signout.disabled = true;
  try {
    const data = await request(action, action === 'session' ? undefined : {});
    if (id === generation) show(data);
  } catch (cause) {
    if (id !== generation) return;
    buttons(false);
    if (phase === 'signed_out') badge.textContent = 'Not paired';
    error(cause.message === 'busy' ? 'Busy. Try again in a minute.'
      : action === 'logout' ? 'Unable to sign out. Try again.'
      : phase === 'pending' ? 'Checking again in a few seconds…'
      : 'Unable to reach the demo. Check your connection and try again.');
    scheduleCheck();
  }
}

byId('run-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (busy || phase !== 'ready' || Date.now() >= until) return tick();
  const id = ++generation;
  const previous = lastGroupAnswer;
  lastGroupAnswer = null;
  const target = selectedTarget();
  const kind = selectedService();
  const selectedPath = ALLOWED_PATHS.has(path.value) ? path.value : null;
  const requestService = selectedRunService(target, kind);
  if (!target || !selectedPath || !requestService || (kind !== 'status' && !GATEWAY_PATHS.has(selectedPath))) {
    error('Choose a configured exit node and path before sending a request.');
    return;
  }
  clearResponse();
  buttons(true);
  run.textContent = 'Running…';
  try {
    const selector = target.group ? {group: target.group} : {device: target.device};
    const data = await request('run', {...selector, service: requestService, path: selectedPath});
    if (id !== generation) return;
    if (data.state === 'signed_out' || data.status === 401) {
      show({state:'signed_out'});
      error('Pair this phone again to continue.');
      return;
    }
    const status = byId('response-status');
    status.textContent = 'HTTP ' + data.status;
    status.className = 'response-badge ' + (data.status === 200 ? 'is-success' : 'is-error');
    byId('response-elapsed').textContent = data.elapsed_ms + ' ms';
    let body = typeof data.body === 'string' ? data.body : '';
    let payload;
    try {
      payload = JSON.parse(body);
      body = JSON.stringify(payload, null, 2);
    } catch { /* Display plain text. */ }
    const responder = typeof data.client === 'string' && data.client.length <= 128
      ? data.client : typeof payload?.client === 'string' && payload.client.length <= 128
        ? payload.client : '';
    const displayResponder = safeDisplayName(responder);
    byId('response-client').textContent = displayResponder ? 'Answered by ' + displayResponder : '';
    byId('response-client').hidden = !displayResponder;
    byId('response-body').textContent = body || '(empty response)';
    byId('response-panel').hidden = false;
    if (data.status === 200) {
      step(3);
      renderReturnedRoute(target, kind, payload, displayResponder);
      let message = kind === 'status'
        ? 'That exit node answered. Choose the hosted group to try load balancing.'
        : 'The configured gateway service answered through the selected route.';
      if (kind === 'status' && target.group && displayResponder) {
        if (previous?.path === selectedPath && previous.group === target.group && previous.service === requestService) {
          byId('response-client').hidden = true;
          byId('previous-client').textContent = previous.responder;
          byId('latest-client').textContent = displayResponder;
          byId('reply-comparison').hidden = false;
          message = previous.responder === displayResponder
            ? 'The same exit node answered twice. Choose each hosted exit node to check which are online.'
            : 'Two exit nodes answered the same request in turn. Try another path or choose a single exit node.';
        } else {
          message = 'Run the same request again to compare which exit node answers.';
        }
        lastGroupAnswer = {responder: displayResponder, path: selectedPath, group: target.group, service: requestService};
      } else if (kind === 'status' && target.group) {
        message = 'The response has no exit-node name. Choose a hosted exit node to check it directly.';
      }
      byId('next-test').textContent = message;
    } else error(kind !== 'status'
      ? 'The gateway service did not answer. Try again or choose exit node status.'
      : target.group
      ? 'The group did not answer. Select a hosted exit node to check its connection, or ask the operator to reconnect it.'
      : 'This exit node did not answer. Check that it is connected, then try again or choose the hosted group.');
    byId('response-panel').scrollIntoView({block: 'nearest'});
  } catch (cause) {
    if (id === generation) error(cause.message === 'busy' ? 'Busy. Try again in a minute.' : 'The relay did not answer. Try again.');
  } finally {
    run.textContent = 'Run request';
    if (id === generation) buttons(false);
  }
});

pair.addEventListener('click', () => session('pair'));
signout.addEventListener('click', () => session('logout'));
exitNodeSelect.addEventListener('change', showTarget);
path.addEventListener('change', clearResponse);
serviceSelect?.addEventListener('change', () => {
  clearResponse();
  configureService(selectedTarget());
});
window.addEventListener('pageshow', event => {
  if (event.persisted) {
    show({state: 'signed_out'});
    session('session');
  }
});
document.addEventListener('visibilitychange', () => {
  clearTimeout(poll);
  if (document.hidden) {
    pauseLive();
  } else {
    tick();
    session('session');
    startLive();
  }
});
setInterval(tick, 1000);
session('session');
