'use strict';

const POLL_MS = 3000;
const NAME_PATTERN = /^[A-Za-z0-9 _-]{1,32}$/;
const UUID = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const NIL_UUID = /^0{8}-0{4}-0{4}-0{4}-0{12}$/;
const PHASES = new Set(['invited', 'pending', 'issuing', 'active', 'expired', 'denied', 'revoked', 'uncertain']);
const ERROR_TEXT = {
  auth: 'That password was not accepted. Try again.',
  bad_password: 'That password was not accepted. Try again.',
  csrf: 'This admin session has expired. Sign in again.',
  forbidden: 'This admin action is not available.',
  invalid_name: 'Use 1 to 32 ASCII letters, numbers, spaces, underscores or hyphens.',
  invalid_request: 'Check the form and try again.',
  not_found: 'That exit node is no longer available. Refresh the page.',
  expired: 'That invitation or session has expired. Create a new invitation.',
  busy: 'The enrollment service is busy. Try again shortly.',
  unavailable: 'The enrollment service is unavailable. Try again shortly.',
  uncertain: 'The request outcome is uncertain. Reconcile the exit node before retrying.'
};

const byId = id => document.getElementById(id);
const elements = {
  loginView: byId('login-view'), loginBadge: byId('login-badge'), loginForm: byId('login-form'),
  passwordInput: byId('password-input'), loginButton: byId('login-button'), loginError: byId('login-error'),
  adminView: byId('admin-view'), adminBadge: byId('admin-badge'), groupSummary: byId('group-summary'),
  serviceSummary: byId('service-summary'), edgeSummary: byId('edge-summary'), inviteForm: byId('invite-form'), nameInput: byId('name-input'),
  portInput: byId('port-input'), inviteButton: byId('invite-button'), inviteError: byId('invite-error'), inviteNotices: byId('invite-notices'),
  clientList: byId('client-list'), clientCount: byId('client-count'), sessionExpiry: byId('session-expiry'),
  logoutButton: byId('logout-button'), adminError: byId('admin-error'), journeySteps: byId('journey-steps'), journeyNext: byId('journey-next')
};

const session = {
  ready: false, csrf: '', group: '', service: '', edge: '', expiresAt: 0, pollTimer: null, expiryTimer: null,
  generation: 0, clients: [], visibleCodes: new Map(), hiddenCodes: new Set(), invites: new Map()
};

function canonicalUuid(value) {
  return typeof value === 'string' && UUID.test(value) && !NIL_UUID.test(value);
}

function setError(element, message = '') {
  element.textContent = message;
  element.hidden = !message;
}

function safeError(data, status) {
  const code = typeof data?.error === 'string' ? data.error.toLowerCase() : '';
  if (ERROR_TEXT[code]) return ERROR_TEXT[code];
  if (status === 401) return 'This admin session has expired. Sign in again.';
  if (status === 403) return 'This admin action is not available.';
  if (status === 429) return ERROR_TEXT.busy;
  if (status >= 500) return ERROR_TEXT.unavailable;
  return 'The enrollment service could not complete that action.';
}

function setButtonBusy(button, busy, label) {
  if (!button.dataset.label) button.dataset.label = button.textContent;
  button.disabled = busy;
  button.setAttribute('aria-busy', String(busy));
  button.textContent = busy ? label : button.dataset.label;
}

function stopPolling() {
  clearTimeout(session.pollTimer);
  session.pollTimer = null;
}

function stopExpiry() {
  clearTimeout(session.expiryTimer);
  session.expiryTimer = null;
}

function formatRemaining(seconds) {
  if (seconds >= 60) return `${Math.ceil(seconds / 60)} min`;
  return `${Math.max(0, seconds)} sec`;
}

function formatEpoch(seconds) {
  if (!Number.isSafeInteger(seconds) || seconds <= 0) return 'Not available';
  try {
    return new Intl.DateTimeFormat(undefined, {dateStyle: 'medium', timeStyle: 'short'}).format(new Date(seconds * 1000));
  } catch {
    return 'Not available';
  }
}

function phaseLabel(phase) {
  return phase[0].toUpperCase() + phase.slice(1);
}

function clearSensitiveState() {
  session.generation++;
  elements.passwordInput.value = '';
  session.csrf = '';
  session.ready = false;
  session.group = '';
  session.service = '';
  session.edge = '';
  session.expiresAt = 0;
  session.clients = [];
  session.visibleCodes.clear();
  session.hiddenCodes.clear();
  session.invites.clear();
  elements.inviteNotices.replaceChildren();
  elements.clientList.replaceChildren();
  elements.groupSummary.textContent = '';
  elements.serviceSummary.textContent = '';
  elements.edgeSummary.textContent = '';
  stopPolling();
  stopExpiry();
}

function updateJourney() {
  const pending = session.clients.some(client => ['invited', 'pending', 'issuing'].includes(client.phase));
  const active = session.clients.some(client => client.phase === 'active');
  const uncertain = session.clients.some(client => client.phase === 'uncertain');
  const hasTerminal = session.clients.some(client => ['expired', 'denied', 'revoked'].includes(client.phase));
  let step = 'prepare';
  let message = 'Sign in to invite an exit node. If you already have an invitation, follow the computer setup steps.';
  if (session.ready && !session.clients.length && !session.invites.size) {
    step = 'invite';
    message = 'Name your exit node and choose whether it should join the test group.';
  } else if (session.ready && (pending || session.invites.size)) {
    step = 'verify';
    message = 'Run the helper on the new computer. Compare the exit-node ID and fingerprint before approving.';
  } else if (session.ready && uncertain) {
    step = 'verify';
    message = 'The relay could not confirm registration. Stop the exit node and revoke its access before trying again.';
  } else if (session.ready && active) {
    step = 'test';
    message = 'Choose Test exit node. When you’re done, press Control-C in the exit-node terminal and revoke it here.';
  } else if (session.ready && hasTerminal) {
    step = 'invite';
    message = 'Create a new invitation to try again.';
  }
  for (const item of elements.journeySteps.querySelectorAll('[data-journey-step]')) {
    const itemStep = item.dataset.journeyStep;
    const order = ['prepare', 'invite', 'verify', 'test'];
    const current = order.indexOf(itemStep);
    const selected = order.indexOf(step);
    item.classList.toggle('is-current', itemStep === step);
    item.classList.toggle('is-complete', current < selected);
    if (itemStep === step) item.setAttribute('aria-current', 'step');
    else item.removeAttribute('aria-current');
  }
  elements.journeyNext.textContent = message;
}

function showLogin(message = '') {
  clearSensitiveState();
  elements.loginView.hidden = false;
  elements.adminView.hidden = true;
  elements.loginBadge.textContent = 'Signed out';
  elements.loginBadge.className = 'session-badge';
  elements.passwordInput.value = '';
  setError(elements.loginError, message);
  setError(elements.adminError);
  setError(elements.inviteError);
  if (message) elements.passwordInput.focus({preventScroll: true});
  updateJourney();
}

function updateExpiry() {
  if (!session.ready || !session.expiresAt) return;
  const remaining = Math.max(0, Math.ceil((session.expiresAt - Date.now()) / 1000));
  if (!remaining) {
    showLogin('Your admin session expired. Sign in again.');
    return;
  }
  elements.sessionExpiry.textContent = `Session expires in ${formatRemaining(remaining)}`;
  stopExpiry();
  session.expiryTimer = setTimeout(updateExpiry, 1000);
}

function setReadySession(data) {
  if (typeof data.csrf === 'string' && data.csrf.length > 0) session.csrf = data.csrf;
  if (!session.csrf) {
    showLogin('The admin session is missing its CSRF proof. Sign in again.');
    return false;
  }
  if (!Number.isFinite(data.expires_in) || data.expires_in <= 0) {
    showLogin('The admin session has expired. Sign in again.');
    return false;
  }
  session.ready = true;
  session.expiresAt = Date.now() + data.expires_in * 1000;
  session.group = canonicalUuid(data.group) ? data.group : '';
  session.service = canonicalUuid(data.service) ? data.service : '';
  session.edge = typeof data.edge === 'string' && /^[a-z0-9.-]{1,253}$/.test(data.edge) ? data.edge : '';
  elements.loginView.hidden = true;
  elements.adminView.hidden = false;
  elements.adminBadge.textContent = 'Ready';
  elements.adminBadge.className = 'session-badge is-ready';
  elements.groupSummary.textContent = session.group || 'Not configured';
  elements.serviceSummary.textContent = session.service || 'Not configured';
  elements.edgeSummary.textContent = session.edge || 'Not configured';
  updateExpiry();
  return true;
}

function normalizeClient(raw) {
  if (!raw || typeof raw !== 'object' || !canonicalUuid(raw.device) || typeof raw.name !== 'string' || !raw.name.length) return null;
  const phase = typeof raw.phase === 'string' && PHASES.has(raw.phase) ? raw.phase : 'uncertain';
  const fingerprint = typeof raw.fingerprint === 'string' && raw.fingerprint.length <= 128 ? raw.fingerprint : '';
  const code = typeof raw.code === 'string' && raw.code.length <= 128 ? raw.code : '';
  const expiresAt = Number.isSafeInteger(raw.expires_at) ? raw.expires_at : 0;
  return {device: raw.device, name: raw.name.slice(0, 128), grouped: raw.grouped === true, phase,
    claimed: raw.claimed === true, fingerprint, code, expires_at: expiresAt};
}

function appendText(parent, tag, text, className = '') {
  const element = document.createElement(tag);
  if (className) element.className = className;
  element.textContent = text;
  parent.append(element);
  return element;
}

function appendDetail(parent, label, value, code = false) {
  const wrapper = document.createElement('div');
  const dt = appendText(wrapper, 'dt', label);
  const dd = document.createElement('dd');
  if (code) {
    const valueCode = document.createElement('code');
    valueCode.textContent = value;
    dd.append(valueCode);
  } else {
    dd.textContent = value;
  }
  wrapper.append(dd);
  parent.append(wrapper);
  return {dt, dd};
}

function loopbackPort() {
  const value = Number(elements.portInput.value);
  return Number.isInteger(value) && value >= 1024 && value <= 65535 ? value : null;
}

function configText(client) {
  const edge = session.edge || '<assigned-cloudfront-hostname>';
  const port = loopbackPort() || 19485;
  const lines = [
    '# Assigned Agent Uplink exit-node profile. Paths are relative to this TOML file.',
    '# The helper chooses its own available port. This preview uses a synthetic loopback service.',
    `device_id = "${client.device}"`,
    `relay_url = "wss://${edge}/v1/tunnel/control"`,
    '',
    '[connection]',
    'transport = "websocket"',
    'device_auth = "mtls"',
    '',
    '[credentials]',
    'client_certificate = "credentials/device-cert-chain.pem"',
    'client_key = "credentials/device-key.pem"',
    'server_ca = "credentials/viewer-server-roots.pem"',
    '',
    client.grouped
      ? `# exit_node_group_id = "${session.group || '<assigned group UUID>'}" # set at relay`
      : '# Optional exit_node_group_id is set at relay.',
    `[exports."${session.service || '<assigned service UUID>'}"]`,
    'type = "http-forward"',
    '',
    `[exports."${session.service || '<assigned service UUID>'}".proxy]`,
    `upstream = "http://127.0.0.1:${port}"`,
  ];
  return lines.join('\n');
}

function configFilename(client) {
  const safeName = client.name.replace(/[^A-Za-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '') || 'agent-uplink-exit-node';
  return `${safeName}.toml`;
}

function copyConfig(config, button, output) {
  const original = button.textContent;
  const copied = () => {
    button.textContent = 'Copied';
    setTimeout(() => { button.textContent = original; }, 1800);
  };
  if (navigator.clipboard?.writeText) {
    navigator.clipboard.writeText(config).then(copied).catch(() => selectCode(button, output));
  } else {
    selectCode(button, output);
  }
}

function downloadConfig(config, client) {
  const url = URL.createObjectURL(new Blob([config], {type: 'text/plain;charset=utf-8'}));
  const link = document.createElement('a');
  link.href = url;
  link.download = configFilename(client);
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

function createConfigBlock(client) {
  const config = configText(client);
  const details = document.createElement('details');
  details.className = 'config-preview';
  const summary = document.createElement('summary');
  summary.textContent = 'Assigned profile (client.toml) preview';
  details.append(summary);
  appendText(details, 'p', 'Manual setup only. It contains the exit-node ID and relative credential paths, never a private key or invitation code.', 'helper-text');
  const output = document.createElement('pre');
  output.className = 'config-output';
  output.tabIndex = 0;
  output.setAttribute('aria-label', 'Assigned exit-node configuration preview');
  output.textContent = config;
  details.append(output);
  const actions = document.createElement('div');
  actions.className = 'code-actions';
  const copy = document.createElement('button');
  copy.type = 'button'; copy.className = 'button button-secondary button-small'; copy.textContent = 'Copy config';
  copy.addEventListener('click', () => copyConfig(config, copy, output));
  const download = document.createElement('button');
  download.type = 'button'; download.className = 'button button-secondary button-small'; download.textContent = 'Download TOML';
  download.addEventListener('click', () => downloadConfig(config, client));
  actions.append(copy, download);
  details.append(actions);
  return details;
}

function hideCode(device) {
  session.hiddenCodes.add(device);
  session.visibleCodes.delete(device);
  session.invites.delete(device);
  renderInvitations();
  renderClients();
}

function copyCode(code, button, output) {
  const original = button.textContent;
  const copied = () => {
    button.textContent = 'Copied';
    setTimeout(() => { button.textContent = original; }, 1800);
  };
  if (navigator.clipboard?.writeText) {
    navigator.clipboard.writeText(code).then(copied).catch(() => selectCode(button, output));
  } else {
    selectCode(button, output);
  }
}

function selectCode(button, output) {
  const selection = window.getSelection();
  const range = document.createRange();
  range.selectNodeContents(output);
  selection.removeAllRanges();
  selection.addRange(range);
  button.textContent = 'Code selected'
}

function createCodeBlock(code, device) {
  const block = document.createElement('div');
  block.className = 'code-block';
  const output = document.createElement('output');
  output.className = 'invite-code';
  output.setAttribute('aria-label', 'Single-use invitation code');
  output.textContent = code;
  block.append(output);
  const actions = document.createElement('div');
  actions.className = 'code-actions';
  const copy = document.createElement('button');
  copy.type = 'button';
  copy.className = 'button button-secondary button-small';
  copy.textContent = 'Copy code';
  copy.addEventListener('click', () => copyCode(code, copy, output));
  const hide = document.createElement('button');
  hide.type = 'button';
  hide.className = 'button button-secondary button-small';
  hide.textContent = 'Hide code';
  hide.addEventListener('click', () => hideCode(device));
  actions.append(copy, hide);
  block.append(actions);
  return block;
}

function enrollmentOrigin() {
  const origin = window.location.origin;
  return typeof origin === 'string' && /^https?:\/\/[^/]+$/i.test(origin) ? origin : '';
}

function createCommandBlock(command, inspect = false) {
  const block = document.createElement('div');
  block.className = 'command-block';
  const output = document.createElement('code');
  output.className = 'command-output';
  output.setAttribute('aria-label', 'Copyable enrollment command');
  output.textContent = command;
  block.append(output);
  const copy = document.createElement('button');
  copy.type = 'button';
  copy.className = 'button button-secondary button-small';
  copy.textContent = 'Copy command';
  copy.addEventListener('click', () => copyCode(command, copy, output));
  block.append(copy);
  if (inspect) {
    const link = document.createElement('a');
    link.className = 'command-inspect';
    const origin = enrollmentOrigin();
    link.href = origin ? `${origin}/enroll.sh` : '/enroll.sh';
    link.target = '_blank';
    link.rel = 'noreferrer';
    link.textContent = 'Inspect enroll.sh first';
    block.append(link);
  }
  return block;
}

function renderGuestCommands() {
  const target = byId('guest-command');
  const origin = enrollmentOrigin();
  if (!origin) {
    appendText(target, 'p', 'Open this page from the HTTPS demo URL to get the enrollment command.', 'error-text');
    return;
  }
  const command = suffix => `curl -qfsS ${origin}/enroll.sh${suffix ? ` | bash -s -- --key-policy ${suffix}` : ' | bash'}`;
  target.append(createCommandBlock(command(), true));
  const options = document.createElement('details');
  options.className = 'guest-options';
  const summary = document.createElement('summary');
  summary.textContent = 'Optional key policy commands';
  options.append(summary);
  appendText(options, 'p', 'The default is prefer-hardware. Choose one explicit policy only when the computer requires it.', 'helper-text');
  options.append(createCommandBlock(command('require-hardware')));
  options.append(createCommandBlock(command('software')));
  target.append(options);
}

renderGuestCommands();

function renderInvitations() {
  elements.inviteNotices.replaceChildren();
  for (const invite of session.invites.values()) {
    const code = session.visibleCodes.get(invite.device);
    if (!code || session.hiddenCodes.has(invite.device)) continue;
    const notice = document.createElement('article');
    notice.className = 'invite-notice';
    appendText(notice, 'h3', 'Single-use invitation for ' + invite.name);
    appendText(notice, 'p', 'Run the copied command on the exit-node computer, enter this invitation at its hidden prompt, then compare the exit-node ID and fingerprint here before approval. The private key stays on that computer.');
    const instructions = document.createElement('a');
    instructions.href = '#computer-setup';
    instructions.textContent = 'Show the one-command exit-node setup';
    instructions.addEventListener('click', () => { byId('computer-setup').open = true; });
    notice.append(instructions);
    notice.append(createCodeBlock(code, invite.device));
    const details = document.createElement('p');
    details.className = 'helper-text';
    details.textContent = `Exit node ${invite.device} · Expires ${formatEpoch(invite.expires_at)}`;
    notice.append(details, createConfigBlock({device: invite.device, name: invite.name, grouped: invite.grouped}));
    elements.inviteNotices.append(notice);
  }
}

function appendConfirm(card, client, mode, onConfirm) {
  const panel = document.createElement('form');
  panel.className = 'confirm-panel';
  const text = mode === 'approve'
    ? 'Compare the full fingerprint with the one on the new computer. If they match, enter the eight characters shown in its terminal.'
    : mode === 'revoke'
      ? 'Revocation stops this exit node and cannot be undone from this page.'
      : 'Cancel this invitation before approving it.';
  appendText(panel, 'p', text);
  const label = mode === 'deny' ? null : appendText(panel, 'label', mode === 'approve'
    ? 'Matching code from the exit node' : 'Type the exit-node name to confirm');
  let input;
  if (label) {
    input = document.createElement('input');
    input.type = 'text';
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.required = true;
    input.maxLength = mode === 'approve' ? 9 : 32;
    label.htmlFor = 'confirm-' + client.device;
    input.id = label.htmlFor;
    panel.append(input);
  }
  const actions = document.createElement('div');
  actions.className = 'confirm-actions';
  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.className = 'button button-secondary button-small';
  cancel.textContent = 'Cancel';
  cancel.addEventListener('click', () => panel.remove());
  const confirm = document.createElement('button');
  confirm.type = 'submit';
  confirm.className = mode === 'revoke' ? 'button button-danger button-small' : 'button button-primary button-small';
  confirm.textContent = mode === 'approve' ? 'Confirm approval' : mode === 'revoke' ? 'Confirm revoke' : 'Confirm deny';
  actions.append(cancel, confirm);
  panel.append(actions);
  const confirmError = appendText(panel, 'p', '', 'confirm-error');
  panel.addEventListener('submit', event => {
    event.preventDefault();
    if (input && (mode === 'approve'
      ? !client.fingerprint || input.value.trim().replace('-', '').toUpperCase() !== client.fingerprint.slice(0, 8)
      : input.value.trim() !== client.name)) {
      confirmError.textContent = mode === 'approve' ? 'The code does not match. Check the exit node.' : 'The name does not match.';
      input.focus();
      return;
    }
    onConfirm(panel, confirm);
  });
  card.append(panel);
  if (input) input.focus({preventScroll: true});
}

function appendTestResult(card, data) {
  const result = document.createElement('div');
  result.className = 'test-result';
  const heading = document.createElement('div');
  heading.className = 'test-result-heading';
  appendText(heading, 'strong', 'Test response');
  appendText(heading, 'span', data.status === undefined ? 'Unavailable' : 'HTTP ' + data.status, 'phase-badge ' + (String(data.status).startsWith('2') ? 'is-active' : 'is-error'));
  result.append(heading);
  const meta = document.createElement('div');
  meta.className = 'test-result-meta';
  appendDetail(meta, 'Status', String(data.status ?? 'Unknown'));
  appendDetail(meta, 'Elapsed', data.elapsed_ms === undefined ? 'Unknown' : String(data.elapsed_ms) + ' ms');
  result.append(meta);
  let body = typeof data.body === 'string' ? data.body : '';
  let payload;
  try {
    payload = JSON.parse(body);
    body = JSON.stringify(payload, null, 2);
  } catch {
    // Keep a plain text response as received.
  }
  appendText(result, 'pre', body || '(empty response)', 'test-result-body');
  const responder = typeof data.client === 'string' && data.client.length <= 128
    ? data.client : typeof payload?.client === 'string' && payload.client.length <= 128 ? payload.client : '';
  if (responder) appendText(result, 'p', 'Answered by ' + responder, 'responder');
  appendText(result, 'p', String(data.status).startsWith('2')
    ? 'Success. Stop the exit-node terminal when the demo is done, then revoke this record.'
    : 'Retry only after checking the exit-node terminal and relay state.', 'card-message');
  card.append(result);
}

async function testClient(client, kind, card, button) {
  const body = kind === 'group' ? {group: session.group} : {device: client.device};
  if (kind === 'group' && !session.group) {
    setError(elements.adminError, 'The test group is not configured.');
    return;
  }
  setButtonBusy(button, true, 'Testing…');
  try {
    const result = await post('/api/enroll/test', body);
    if (!result.response.ok) throw new Error(safeError(result.data, result.response.status));
    card.querySelector('.test-result')?.remove();
    appendTestResult(card, result.data);
  } catch (error) {
    setError(elements.adminError, error.message || ERROR_TEXT.unavailable);
  } finally {
    setButtonBusy(button, false, 'Testing…');
  }
}

async function approveClient(client, panel, button) {
  if (!client.fingerprint) {
    setError(elements.adminError, 'The exit-node fingerprint is not available yet. Refresh the state.');
    return;
  }
  setButtonBusy(button, true, 'Approving…');
  try {
    const result = await post('/api/enroll/approve', {device: client.device, fingerprint: client.fingerprint});
    if (!result.response.ok) throw new Error(safeError(result.data, result.response.status));
    session.visibleCodes.delete(client.device);
    session.invites.delete(client.device);
    panel.remove();
    await checkState();
  } catch (error) {
    setError(elements.adminError, error.message || ERROR_TEXT.unavailable);
    setButtonBusy(button, false, 'Confirm approval');
  }
}

async function denyClient(client, panel, button) {
  setButtonBusy(button, true, 'Denying…');
  try {
    const result = await post('/api/enroll/deny', {device: client.device});
    if (!result.response.ok) throw new Error(safeError(result.data, result.response.status));
    session.visibleCodes.delete(client.device);
    session.invites.delete(client.device);
    panel.remove();
    await checkState();
  } catch (error) {
    setError(elements.adminError, error.message || ERROR_TEXT.unavailable);
    setButtonBusy(button, false, 'Confirm deny');
  }
}

async function revokeClient(client, panel, button) {
  setButtonBusy(button, true, 'Revoking…');
  try {
    const result = await post('/api/enroll/revoke', {device: client.device});
    if (!result.response.ok) throw new Error(safeError(result.data, result.response.status));
    panel.remove();
    await checkState();
  } catch (error) {
    setError(elements.adminError, error.message || ERROR_TEXT.unavailable);
    setButtonBusy(button, false, 'Confirm revoke');
  }
}

function appendClientCard(client) {
  const card = document.createElement('article');
  card.className = 'client-card' + (client.phase === 'uncertain' ? ' is-warning' : '');
  const head = document.createElement('div');
  head.className = 'client-card-head';
  const heading = document.createElement('div');
  appendText(heading, 'p', client.grouped ? 'Test group member' : 'This exit node only', 'client-kind');
  appendText(heading, 'h4', client.name);
  head.append(heading);
  appendText(head, 'span', phaseLabel(client.phase), 'phase-badge is-' + client.phase);
  card.append(head);

  const details = document.createElement('dl');
  details.className = 'client-details';
  appendDetail(details, 'Exit-node ID', client.device, true);
  if (client.fingerprint) appendDetail(details, 'SHA-256 fingerprint', client.fingerprint, true);
  appendDetail(details, client.phase === 'active' ? 'Certificate expires' : 'Expires', formatEpoch(client.expires_at));
  card.append(details);
  card.append(createConfigBlock(client));

  if (client.phase === 'invited' || client.phase === 'pending') {
    appendText(card, 'p', client.phase === 'pending'
      ? 'Compare this exit-node ID and fingerprint with the computer before approval. Keep the terminal open.'
      : 'Waiting for the computer to send its signing request. If you lose the invitation, deny it and create a new one.', 'card-message');
    const actions = document.createElement('div');
    actions.className = 'client-actions';
    const approve = document.createElement('button');
    approve.type = 'button'; approve.className = 'button button-primary button-small'; approve.textContent = 'Approve';
    const deny = document.createElement('button');
    deny.type = 'button'; deny.className = 'button button-danger button-small'; deny.textContent = 'Deny';
    approve.addEventListener('click', () => {
      if (!card.querySelector('.confirm-panel')) appendConfirm(card, client, 'approve', (panel, button) => approveClient(client, panel, button));
    });
    deny.addEventListener('click', () => {
      if (!card.querySelector('.confirm-panel')) appendConfirm(card, client, 'deny', (panel, button) => denyClient(client, panel, button));
    });
    if (client.phase === 'pending') actions.append(approve);
    actions.append(deny);
    card.append(actions);
  } else if (client.phase === 'active') {
    const actions = document.createElement('div');
    actions.className = 'client-actions';
    const test = document.createElement('button');
    test.type = 'button'; test.className = 'button button-primary button-small'; test.textContent = 'Test exit node';
    test.addEventListener('click', () => testClient(client, 'device', card, test));
    actions.append(test);
    if (client.grouped && session.group) {
      const groupTest = document.createElement('button');
      groupTest.type = 'button'; groupTest.className = 'button button-secondary button-small'; groupTest.textContent = 'Test group';
      groupTest.addEventListener('click', () => testClient(client, 'group', card, groupTest));
      actions.append(groupTest);
    }
    const revoke = document.createElement('button');
    revoke.type = 'button'; revoke.className = 'button button-danger button-small'; revoke.textContent = 'Revoke';
    revoke.addEventListener('click', () => {
      if (!card.querySelector('.confirm-panel')) appendConfirm(card, client, 'revoke', (panel, button) => revokeClient(client, panel, button));
    });
    card.append(actions, revoke);
  } else if (client.phase === 'issuing') {
    appendText(card, 'p', 'The fingerprint was accepted. The relay is issuing the one-hour certificate. Keep the exit-node terminal open.', 'card-message');
  } else if (client.phase === 'uncertain') {
    appendText(card, 'p', 'The last enrollment action has an uncertain outcome. Reconcile it with the operator before trying again.', 'card-message');
    const revoke = document.createElement('button');
    revoke.type = 'button'; revoke.className = 'button button-danger button-small'; revoke.textContent = 'Revoke';
    revoke.addEventListener('click', () => {
      if (!card.querySelector('.confirm-panel')) appendConfirm(card, client, 'revoke', (panel, button) => revokeClient(client, panel, button));
    });
    const actions = document.createElement('div'); actions.className = 'client-actions'; actions.append(revoke); card.append(actions);
  } else {
    appendText(card, 'p', `This exit node is ${phaseLabel(client.phase).toLowerCase()}. Create a new invitation when it is ready for another enrollment.`, 'card-message');
  }
  return card;
}

function renderClients() {
  elements.clientList.replaceChildren();
  elements.clientCount.textContent = String(session.clients.length);
  updateJourney();
  if (!session.clients.length) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    appendText(empty, 'span', '+', 'empty-mark');
    appendText(empty, 'p', 'No exit nodes yet. Create an invitation to begin.');
    elements.clientList.append(empty);
    return;
  }
  for (const client of session.clients) elements.clientList.append(appendClientCard(client));
}

function applyState(data) {
  if (data?.state === 'signed_out') {
    showLogin();
    return;
  }
  const wasReady = session.ready;
  if (data?.state !== 'ready' || !setReadySession(data)) return;
  const clients = Array.isArray(data.clients) ? data.clients.map(normalizeClient).filter(Boolean) : [];
  // Preserve a partially typed confirmation, expanded config or live reply
  // across polls when only the session countdown changed.
  if (wasReady && JSON.stringify(clients) === JSON.stringify(session.clients)) {
    schedulePoll();
    return;
  }
  session.clients = clients;
  for (const device of session.invites.keys()) {
    if (!clients.some(c => c.device === device && c.phase === 'invited' && !c.claimed)) {
      session.visibleCodes.delete(device);
      session.invites.delete(device);
    }
  }
  renderInvitations();
  renderClients();
  schedulePoll();
}

function schedulePoll() {
  stopPolling();
  if (session.ready && !document.hidden) session.pollTimer = setTimeout(() => checkState(true), POLL_MS);
}

async function requestJson(path, options = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 20000);
  try {
    const response = await fetch(path, {
      ...options, credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: controller.signal
    });
    let data = null;
    try { data = await response.json(); } catch { data = null; }
    return {response, data};
  } finally {
    clearTimeout(timeout);
  }
}

async function post(path, body, csrf = true) {
  const headers = {'Content-Type': 'application/json'};
  if (csrf) headers['X-Enroll-CSRF'] = session.csrf;
  return requestJson(path, {method: 'POST', headers, body: JSON.stringify(body)});
}

async function checkState(fromPoll = false) {
  if (fromPoll && !session.ready) return;
  const generation = ++session.generation;
  try {
    const result = await requestJson('/api/enroll/state');
    if (generation !== session.generation) return;
    if (result.response.status === 401 || result.data?.state === 'signed_out') {
      // A password manager may fill the form while the first state request
      // is in flight. Only clear it when an existing session has ended.
      if (session.ready) showLogin('Your admin session expired. Sign in again.');
      else updateJourney();
      return;
    }
    if (!result.response.ok) throw new Error(safeError(result.data, result.response.status));
    applyState(result.data);
  } catch (error) {
    if (generation !== session.generation) return;
    if (session.ready) {
      setError(elements.adminError, error.message || ERROR_TEXT.unavailable);
      schedulePoll();
    } else {
      setError(elements.loginError, error.message || ERROR_TEXT.unavailable);
    }
  }
}

async function login() {
  const password = elements.passwordInput.value;
  if (!password) {
    setError(elements.loginError, 'Enter the admin password.');
    elements.passwordInput.focus();
    return;
  }
  const generation = ++session.generation;
  setButtonBusy(elements.loginButton, true, 'Signing in…');
  setError(elements.loginError);
  try {
    const result = await post('/api/enroll/login', {password}, false);
    if (generation !== session.generation) return;
    elements.passwordInput.value = '';
    if (!result.response.ok || result.data?.state !== 'ready') throw new Error(safeError(result.data, result.response.status));
    applyState(result.data);
  } catch (error) {
    elements.passwordInput.value = '';
    setError(elements.loginError, error.message || ERROR_TEXT.auth);
  } finally {
    setButtonBusy(elements.loginButton, false, 'Signing in…');
  }
}

async function invite() {
  const name = elements.nameInput.value.trim();
  const grouped = elements.inviteForm.elements.grouped.value === 'true';
  if (!loopbackPort()) {
    setError(elements.inviteError, 'Set a loopback port from 1024 to 65535 for the config preview.');
    elements.portInput.focus();
    return;
  }
  if (!NAME_PATTERN.test(name)) {
    setError(elements.inviteError, 'Use 1 to 32 ASCII letters, numbers, spaces, underscores or hyphens.');
    elements.nameInput.focus();
    return;
  }
  setButtonBusy(elements.inviteButton, true, 'Creating…');
  setError(elements.inviteError);
  try {
    const result = await post('/api/enroll/invite', {name, grouped});
    if (!result.response.ok || !canonicalUuid(result.data?.device) || typeof result.data?.invitation !== 'string') {
      throw new Error(safeError(result.data, result.response.status));
    }
    if (!session.ready) return;
    session.visibleCodes.set(result.data.device, result.data.invitation);
    session.hiddenCodes.delete(result.data.device);
    session.invites.set(result.data.device, {device: result.data.device, name, grouped, expires_at: result.data.expires_at});
    elements.nameInput.value = '';
    renderInvitations();
    elements.inviteNotices.scrollIntoView({block: 'nearest'});
    await checkState();
  } catch (error) {
    setError(elements.inviteError, error.message || ERROR_TEXT.unavailable);
  } finally {
    setButtonBusy(elements.inviteButton, false, 'Creating…');
  }
}

async function logout() {
  session.generation++;
  stopPolling();
  setButtonBusy(elements.logoutButton, true, 'Signing out…');
  try {
    const result = await post('/api/enroll/logout', {});
    if (!result.response.ok) throw new Error(safeError(result.data, result.response.status));
    showLogin();
  } catch (error) {
    setError(elements.adminError, error.message || ERROR_TEXT.unavailable);
  } finally {
    setButtonBusy(elements.logoutButton, false, 'Signing out…');
    schedulePoll();
  }
}

elements.loginForm.addEventListener('submit', event => { event.preventDefault(); login(); });
elements.inviteForm.addEventListener('submit', event => { event.preventDefault(); invite(); });
elements.portInput.addEventListener('change', () => { renderInvitations(); renderClients(); });
elements.logoutButton.addEventListener('click', logout);
document.addEventListener('visibilitychange', () => {
  stopPolling();
  if (!document.hidden && session.ready) checkState();
});

window.addEventListener('pagehide', () => showLogin());
window.addEventListener('pageshow', event => { if (event.persisted) checkState(); });
checkState();
