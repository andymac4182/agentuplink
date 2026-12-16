'use strict';

const byId = id => document.getElementById(id);
const ALLOWED_PATHS = new Set(['/', '/status', '/status?detail=1']);
const UUID = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const NIL_UUID = /^0{8}-0{4}-0{4}-0{4}-0{12}$/;
const pair = byId('pair-button');
const signout = byId('signout');
const client = byId('client-select');
const path = byId('path-select');
const run = byId('run-button');
const badge = byId('session-badge');
let phase = 'signed_out';
let targets = [];
let until = 0;
let poll;
let generation = 0;
let busy = false;
let lastGroupAnswer = null;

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

function validTarget(target, group) {
  const keys = group ? ['group', 'name', 'service'] : ['device', 'name', 'service'];
  const selector = group ? target?.group : target?.device;
  return exactKeys(target, keys) && typeof target.name === 'string' && target.name.length > 0 &&
    target.name.length <= 128 && canonicalUuid(selector) && canonicalUuid(target.service);
}

function sessionTargets(value) {
  if (!Array.isArray(value)) return null;
  if (value.length === 2 && value.every(target => validTarget(target, false))) return value;
  if (value.length !== 4 || !validTarget(value[0], true) ||
      !value.slice(1).every(target => validTarget(target, false))) return null;
  const [group, clientA, clientB, local] = value;
  if (clientA.service !== group.service || clientB.service !== group.service ||
      local.service === group.service ||
      new Set([clientA.device, clientB.device, local.device]).size !== 3) return null;
  return value;
}

function selectedTarget() {
  const index = client.selectedIndex;
  return Number.isInteger(index) && index >= 0 && index < targets.length ? targets[index] : null;
}

function error(message = '') {
  byId('error').textContent = message;
  byId('error').hidden = !message;
}

function buttons(pending) {
  busy = pending;
  pair.disabled = pending;
  signout.disabled = pending && phase !== 'pending';
  client.disabled = path.disabled = run.disabled = pending || phase !== 'ready';
}

function clearResponse() {
  byId('response-panel').hidden = true;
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
  byId('selector-label').textContent = group ? 'X-Client-Group-ID' : 'X-Client-ID';
  byId('target-kind').textContent = group ? 'Group' : 'Client';
  byId('client-id-value').textContent = group ? target.group : target?.device || '';
  byId('service-id-value').textContent = target?.service || '';
  byId('client-help').textContent = !target ? '' : group
    ? 'Start here. Leave the path as it is and run twice to see which client answers.'
    : target.name === 'Local client'
      ? 'Open Start local client.command on the operator’s Mac first. Keep its window open.'
      : 'This sends the request to just this client. Look for HTTP 200 and its name below.';
}

function tick() {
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
  if (!ready) lastGroupAnswer = null;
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
    client.replaceChildren(...targets.map((t, i) => new Option(t.name, String(i))));
    path.selectedIndex = 0;
    byId('routing').open = false;
    showTarget();
  }
  buttons(false);
  tick();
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
  const selectedPath = ALLOWED_PATHS.has(path.value) ? path.value : null;
  if (!target || !selectedPath) {
    error('Choose a configured client and path before sending a request.');
    return;
  }
  clearResponse();
  buttons(true);
  run.textContent = 'Running…';
  try {
    const selector = target.group ? {group: target.group} : {device: target.device};
    const data = await request('run', {...selector, service: target.service, path: selectedPath});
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
    byId('response-client').textContent = responder ? 'Answered by ' + responder : '';
    byId('response-client').hidden = !responder;
    byId('response-body').textContent = body || '(empty response)';
    byId('response-panel').hidden = false;
    if (data.status === 200) {
      step(3);
      let message = 'That client answered. Choose the hosted group to try load balancing.';
      if (target.group && responder) {
        if (previous?.path === selectedPath && previous.group === target.group && previous.service === target.service) {
          byId('response-client').hidden = true;
          byId('previous-client').textContent = previous.responder;
          byId('latest-client').textContent = responder;
          byId('reply-comparison').hidden = false;
          message = previous.responder === responder
            ? 'The same client answered twice. Choose each hosted client to check which are online.'
            : 'Two clients answered the same request in turn. Try another path or choose a single client.';
        } else {
          message = 'Run the same request again to compare which client answers.';
        }
        lastGroupAnswer = {responder, path: selectedPath, group: target.group, service: target.service};
      } else if (target.group) {
        message = 'The response has no client name. Choose a hosted client to check it directly.';
      }
      byId('next-test').textContent = message;
    } else error(target.group
      ? 'The group did not answer. Select a hosted client to check its connection, or ask the operator to reconnect it.'
      : 'This client did not answer. Check that it is connected, then try again or choose the hosted group.');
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
client.addEventListener('change', showTarget);
path.addEventListener('change', clearResponse);
window.addEventListener('pageshow', event => {
  if (event.persisted) {
    show({state: 'signed_out'});
    session('session');
  }
});
document.addEventListener('visibilitychange', () => {
  clearTimeout(poll);
  if (!document.hidden) {
    tick();
    session('session');
  }
});
setInterval(tick, 1000);
session('session');
