'use strict';

const byId = id => document.getElementById(id);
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
  for (const id of ['response-body', 'response-status', 'response-elapsed']) byId(id).textContent = '';
  error();
}

function showTarget() {
  clearResponse();
  const target = targets[client.selectedIndex];
  byId('client-id-value').textContent = target?.device || '';
  byId('service-id-value').textContent = target?.service || '';
  byId('client-help').textContent = !target ? '' : client.selectedIndex === 0
    ? 'The hosted client runs in AWS.'
    : 'Start the local demo client on the Mac before calling it.';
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
  const ready = data.state === 'ready' && data.targets?.length === 2;
  const pending = data.state === 'pending' && /^\d{4}-\d{4}$/.test(data.code);
  const previous = phase;
  phase = ready ? 'ready' : pending ? 'pending' : 'signed_out';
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
    targets = ready ? data.targets : [];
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
  const {device, service} = targets[client.selectedIndex];
  clearResponse();
  buttons(true);
  run.textContent = 'Running…';
  try {
    const data = await request('run', {device, service, path: path.value});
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
    let body = data.body;
    try { body = JSON.stringify(JSON.parse(body), null, 2); } catch { /* Display plain text. */ }
    byId('response-body').textContent = body || '(empty response)';
    byId('response-panel').hidden = false;
    if (data.status !== 200 && client.selectedIndex === 1) error('Check that the local client is connected on your Mac.');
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
