// Progressive enhancement for the local configuration form. This controller
// never fetches, stores, executes or submits anything.
(() => {
  const root = document.querySelector('.configure');
  const model = globalThis.ConfigureModel;
  if (!root || !model) return;
  const byId = id => root.querySelector('#' + id);
  const form = byId('cfg-form');
  const entriesHost = byId('cfg-entries');
  const status = byId('cfg-status');
  const demo = byId('cfg-demo');
  const ownerOutput = byId('cfg-owner-output');
  const relayOutput = byId('cfg-relay-output');
  const clientOutput = byId('cfg-client-output');
  let latest = null;
  let statusTimer;
  let lastHttpOpenProfile = model.DEFAULTS.httpOpenProfile;
  let savedOrdinaryHttpWindow = String(model.DEFAULTS.httpWindowKib);
  let savedOrdinaryReservations = model.DEFAULTS.httpOpenReservations;

  function value(id) {
    const control = byId(id);
    return control ? control.value : '';
  }

  function lines(value) {
    return String(value ?? '').split(/\r?\n/).filter(line => line.length > 0);
  }

  function fieldElements(card, field) {
    return [...card.querySelectorAll(`[data-field="${field}"]`)].filter(element => {
      const panel = element.closest('.cfg-mcp-stdio, .cfg-mcp-http');
      return !panel || !panel.hidden;
    });
  }

  function readEntry(card) {
    const entry = { kind: card.dataset.kind || 'http' };
    for (const field of [...new Set([...card.querySelectorAll('[data-field]')].map(element => element.dataset.field))]) {
      const elements = fieldElements(card, field);
      if (!elements.length) continue;
      if (['operations', 'capabilities', 'features'].includes(field)) {
        entry[field] = [...card.querySelectorAll(`[data-field="${field}"]:checked`)].map(element => element.value);
        continue;
      }
      const element = elements[0];
      if (element.type === 'checkbox') entry[field] = element.checked;
      else if (element.tagName === 'TEXTAREA' && ['args'].includes(field)) entry[field] = lines(element.value);
      else entry[field] = element.value;
    }
    return entry;
  }

  function readState() {
    const entries = [...entriesHost.querySelectorAll(':scope > [data-entry]')].map(readEntry);
    return model.normalize({
      serverHost: value('cfg-server-host'),
      serverPort: value('cfg-server-port'),
      deviceId: value('cfg-device-id'),
      tenantId: value('cfg-tenant-id'),
      userId: value('cfg-user-id'),
      clientCertificate: value('cfg-device-cert'),
      clientKey: value('cfg-device-key'),
      serverCa: value('cfg-server-ca'),
      transport: value('cfg-transport'),
      deviceAuth: 'mtls',
      keyPolicy: value('cfg-key-policy'),
      httpWindowKib: value('cfg-http-window-kib'),
      httpOpenProfile: value('cfg-http-open-profile'),
      httpOpenReservations: Boolean(byId('cfg-http-open-reservations')?.checked),
      demo: demo.checked,
      entries,
    });
  }

  function cardField(card, field) {
    return card.querySelector(`[data-field="${field}"]`);
  }

  function setCardField(card, field, fieldValue) {
    const controls = [...card.querySelectorAll(`[data-field="${field}"]`)];
    for (const control of controls) {
      if (control.type === 'checkbox') {
        control.checked = Array.isArray(fieldValue) ? fieldValue.includes(control.value) : Boolean(fieldValue);
      } else if (control.tagName === 'TEXTAREA') {
        control.value = Array.isArray(fieldValue) ? fieldValue.join('\n') : String(fieldValue ?? '');
      } else {
        control.value = String(fieldValue ?? '');
      }
    }
  }

  function syncMcpVisibility(card) {
    if (card.dataset.kind !== 'mcp') return;
    const transport = cardField(card, 'transport')?.value;
    const stdio = card.querySelector('.cfg-mcp-stdio');
    const http = card.querySelector('.cfg-mcp-http');
    if (stdio) stdio.hidden = transport !== 'stdio';
    if (http) http.hidden = transport !== 'streamable-http';
  }

  function syncEntryControls() {
    for (const card of entriesHost.querySelectorAll('[data-entry]')) syncMcpVisibility(card);
  }

  function syncDemo() {
    const firstHttp = entriesHost.querySelector('[data-entry][data-kind="http"]');
    const locked = demo.checked;
    if (locked && firstHttp) {
      setCardField(firstHttp, 'enabled', true);
      setCardField(firstHttp, 'upstream', model.DEMO_UPSTREAM);
      setCardField(firstHttp, 'upstreamSecondary', '');
      setCardField(firstHttp, 'hostHeader', '');
      setCardField(firstHttp, 'forwardAuthorization', false);
    }
    for (const card of entriesHost.querySelectorAll('[data-entry]')) {
      const isDemoCard = card === firstHttp;
      const cardLocked = locked && !isDemoCard;
      if (cardLocked) setCardField(card, 'enabled', false);
      for (const control of card.querySelectorAll('[data-field]')) control.disabled = locked && (cardLocked || isDemoCard);
      const remove = card.querySelector('[data-remove-entry]');
      if (remove) remove.disabled = false;
    }
    root.classList.toggle('cfg-demo-active', locked);
    syncEntryControls();
  }

  function syncTransport() {
    const control = byId('cfg-transport');
    const locked = model.websocketOnly({ demo: demo.checked, serverHost: value('cfg-server-host') });
    if (locked) control.value = 'websocket';
    control.disabled = locked;
    const help = byId('cfg-transport-help');
    if (locked) {
      help.textContent = demo.checked
        ? 'The demo uses WebSocket. Turn off the CloudFront preset to configure a direct relay.'
        : 'Use WebSocket for CloudFront. To choose MASQUE, enter the hostname of a direct relay.';
      return;
    }
    const advice = {
      websocket: 'Works over TCP. Use this for CloudFront, including distributions with a custom domain.',
      'masque-h2': 'CONNECT-UDP runs over TCP. Choose this when UDP is blocked and the direct relay accepts HTTP/2 Extended CONNECT.',
      masque: 'CONNECT-UDP runs over QUIC. Allow UDP to the direct relay on the port above.',
      auto: 'The exit tries HTTP/3, HTTP/2 and then WebSocket when a route is unavailable. The first usable transport stays selected for the session. Authentication failures stop the attempt.',
    };
    help.textContent = advice[control.value] + (control.value === 'websocket' ? ''
      : ' Use an exit build with the masque feature. Enable the direct listener on the relay before connecting.');
  }

  function syncHttpPerformance() {
    const panel = byId('cfg-http-performance');
    const control = byId('cfg-http-window-kib');
    const profile = byId('cfg-http-open-profile');
    const reservations = byId('cfg-http-open-reservations');
    if (!panel || !control || !profile || !reservations) return;
    const hasHttp = [...entriesHost.querySelectorAll('[data-entry][data-kind="http"]')]
      .some(card => cardField(card, 'enabled')?.checked);
    const available = !demo.checked && hasHttp;
    panel.hidden = !available;
    if (!available) {
      control.value = String(model.DEFAULTS.httpWindowKib);
      profile.value = model.DEFAULTS.httpOpenProfile;
      reservations.checked = model.DEFAULTS.httpOpenReservations;
      savedOrdinaryHttpWindow = String(model.DEFAULTS.httpWindowKib);
      savedOrdinaryReservations = model.DEFAULTS.httpOpenReservations;
      lastHttpOpenProfile = model.DEFAULTS.httpOpenProfile;
    } else if (profile.value === 'ordinary' && lastHttpOpenProfile !== 'ordinary') {
      control.value = savedOrdinaryHttpWindow;
      reservations.checked = savedOrdinaryReservations;
    } else if (profile.value === 'bulk-64' || profile.value === 'small-256') {
      if (lastHttpOpenProfile === 'ordinary') {
        savedOrdinaryHttpWindow = control.value;
        savedOrdinaryReservations = reservations.checked;
      }
      control.value = '1024';
      reservations.checked = true;
    }
    if (profile.value === 'ordinary') {
      savedOrdinaryHttpWindow = control.value;
      savedOrdinaryReservations = reservations.checked;
    }
    lastHttpOpenProfile = profile.value;
    control.disabled = !available || profile.value === 'bulk-64' || profile.value === 'small-256';
    profile.disabled = !available;
    reservations.disabled = !available || profile.value === 'bulk-64' || profile.value === 'small-256';
  }

  function setActionState(enabled) {
    for (const button of root.querySelectorAll('[data-copy], [data-download]')) button.disabled = !enabled;
  }

  function kindLabel(kind) {
    return ({ http: 'HTTP', mcp: 'MCP', acp: 'ACP', cua: 'Computer-use', files: 'Files', echo: 'Echo' })[kind] || kind;
  }

  function outputBlock(token, filename, name, help, content) {
    const article = document.createElement('article');
    article.className = 'cfg-output';
    article.dataset.output = token;
    article.dataset.file = filename;
    const header = document.createElement('header');
    const heading = document.createElement('div');
    const title = document.createElement('h3');
    title.textContent = name;
    const description = document.createElement('p');
    description.textContent = help;
    heading.append(title, description);
    const actions = document.createElement('div');
    actions.className = 'cfg-actions';
    for (const [attribute, text] of [['data-copy', 'Copy'], ['data-download', 'Download']]) {
      const button = document.createElement('button');
      button.type = 'button';
      button.setAttribute(attribute, token);
      button.textContent = text;
      actions.append(button);
    }
    header.append(heading, actions);
    const pre = document.createElement('pre');
    const code = document.createElement('code');
    code.id = `cfg-${token}-output`;
    code.dataset.generatedOutput = token;
    code.textContent = content;
    pre.append(code);
    article.append(header, pre);
    return article;
  }

  function renderOwnerBlocks(state) {
    const snippets = model.provisioningSnippets(state);
    ownerOutput.replaceChildren();
    if (!snippets.length) {
      const empty = document.createElement('p');
      empty.className = 'cfg-empty';
      empty.textContent = 'Enable an export to generate separate owner files.';
      ownerOutput.append(empty);
      return;
    }
    for (const snippet of snippets) {
      const label = kindLabel(snippet.kind);
      for (const [kind, content, command, filename] of [
        ['service', snippet.service, 'add-service', `${snippet.key}-service.toml`],
        ['grant', snippet.grant, 'set-grant', `${snippet.key}-grant.toml`],
      ]) {
        const token = `${kind}-${snippet.key}`;
        ownerOutput.append(outputBlock(
          token, filename, `${label} ${kind}.toml`,
          `Separate ${command} record for ${snippet.entry.name}.`, content,
        ));
      }
    }
  }

  function renderRelayBlock(state) {
    if (!relayOutput) return;
    relayOutput.replaceChildren();
    const content = model.relaySettingsToml(state);
    relayOutput.hidden = !content;
    if (!content) return;
    const direct = state.transport !== 'websocket';
    const token = direct ? 'relay-settings' : 'relay-http-window';
    const help = direct
      ? 'Use a dedicated mTLS listener. The relay must bind both TCP and UDP on device_bind, even for HTTP/2.'
      : model.httpPerformanceSummary(state);
    const article = outputBlock(
      token, `${token}.toml`, direct ? 'Direct relay settings' : 'Relay HTTP settings',
      `${help} Set these keys once at the top of relay.toml, before the first table. Replace any existing values.`, content,
    );
    article.classList.add('cfg-relay-output');
    relayOutput.append(article);
  }

  function render() {
    syncDemo();
    syncTransport();
    syncHttpPerformance();
    const state = readState();
    const profileHelp = byId('cfg-http-profile-help');
    if (profileHelp) profileHelp.textContent = model.httpPerformanceSummary(state);
    byId('cfg-key-policy-help').textContent = model.cloudfrontProfile(state)
      ? 'CloudFront compatibility uses a P-256 client certificate. Prefer hardware tries Secure Enclave or a TPM first. Require hardware stops enrollment when the provider is unavailable. The issuer cannot infer hardware use from the CSR.'
      : 'Direct connections require ML-DSA-65. Current hardware providers only support P-256. Software and Prefer hardware both create a local software ML-DSA-65 key. Require hardware stops enrollment.';
    const result = model.validate(state);
    latest = result.ok ? state : null;
    root.classList.toggle('cfg-invalid', !result.ok);
    setActionState(result.ok);
    if (!result.ok) {
      status.textContent = result.errors[0];
      status.dataset.state = 'invalid';
      clientOutput.textContent = 'Correct the highlighted profile fields to generate client.toml.';
      ownerOutput.replaceChildren();
      if (relayOutput) {
        relayOutput.hidden = true;
        relayOutput.replaceChildren();
      }
      const empty = document.createElement('p');
      empty.className = 'cfg-empty';
      empty.textContent = 'Correct the profile fields to generate separate owner files.';
      ownerOutput.append(empty);
      return;
    }
    clientOutput.textContent = model.serializeClientToml(state);
    renderOwnerBlocks(state);
    renderRelayBlock(state);
    status.textContent = `Valid local preview. ${model.provisioningSnippets(state).length} service and grant file pair(s) ready.`;
    status.dataset.state = 'valid';
  }

  function localUuid() {
    const cryptoApi = globalThis.crypto;
    if (cryptoApi && typeof cryptoApi.randomUUID === 'function') return cryptoApi.randomUUID();
    if (!cryptoApi || typeof cryptoApi.getRandomValues !== 'function') return null;
    const bytes = new Uint8Array(16);
    cryptoApi.getRandomValues(bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = [...bytes].map(byte => byte.toString(16).padStart(2, '0')).join('');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }

  function selectText(element) {
    const selection = globalThis.getSelection();
    if (!selection || !element) return;
    selection.removeAllRanges();
    const range = document.createRange();
    range.selectNodeContents(element);
    selection.addRange(range);
  }

  function outputText(kind) {
    const output = kind === 'client' ? clientOutput : root.querySelector(`[data-generated-output="${kind}"]`);
    return output ? output.textContent : '';
  }

  function filenameFor(kind) {
    if (kind === 'client') return 'client.toml';
    return root.querySelector(`[data-output="${kind}"]`)?.dataset.file || `${kind}.toml`;
  }

  async function copy(kind, button) {
    const text = outputText(kind);
    if (!latest) return;
    clearTimeout(statusTimer);
    try {
      if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') throw new Error('clipboard unavailable');
      await navigator.clipboard.writeText(text);
      button.textContent = 'Copied';
      status.textContent = `Copied ${filenameFor(kind)} locally.`;
    } catch {
      selectText(kind === 'client' ? clientOutput : root.querySelector(`[data-generated-output="${kind}"]`));
      button.textContent = 'Select and copy';
      status.textContent = `The browser did not grant clipboard access. ${filenameFor(kind)} is selected for local copying.`;
    }
    statusTimer = setTimeout(() => { button.textContent = 'Copy'; render(); }, 2400);
  }

  function download(kind, button) {
    if (!latest) return;
    const filename = filenameFor(kind);
    const blob = new Blob([outputText(kind)], { type: 'application/toml;charset=utf-8' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 0);
    button.textContent = 'Downloaded';
    clearTimeout(statusTimer);
    status.textContent = `Downloaded ${filename} locally. No network request was made.`;
    statusTimer = setTimeout(() => { button.textContent = 'Download'; render(); }, 2400);
  }

  function populateCard(card, entry) {
    card.dataset.entryId = entry.id;
    for (const [field, fieldValue] of Object.entries(entry)) {
      if (field !== 'kind') setCardField(card, field, fieldValue);
    }
    syncMcpVisibility(card);
  }

  function addEntry(kind) {
    const generated = localUuid();
    if (!generated) {
      status.textContent = 'This browser cannot generate a local UUID. Paste an operator-assigned UUID instead.';
      status.dataset.state = 'invalid';
      return;
    }
    const template = byId(`cfg-template-${kind}`);
    if (!template) return;
    const card = template.content.firstElementChild.cloneNode(true);
    populateCard(card, model.newEntry(kind, generated));
    entriesHost.append(card);
    demo.checked = false;
    syncDemo();
    render();
    card.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    card.querySelector('[data-field="name"]')?.focus();
  }

  function removeEntry(card) {
    const cards = entriesHost.querySelectorAll('[data-entry]');
    if (cards.length <= 1) {
      status.textContent = 'Keep at least one export entry. Disable it if you only want to keep a draft.';
      status.dataset.state = 'invalid';
      return;
    }
    demo.checked = false;
    card.remove();
    render();
  }

  function firstHttpField(field) {
    const card = entriesHost.querySelector('[data-entry][data-kind="http"]');
    return card ? cardField(card, field) : null;
  }

  form.addEventListener('submit', event => event.preventDefault());
  form.addEventListener('input', event => {
    if (event.target.closest('[data-entry]')?.dataset.kind === 'mcp' && event.target.dataset.field === 'transport') syncEntryControls();
    render();
  });
  form.addEventListener('change', event => {
    if (event.target.closest('[data-entry]')?.dataset.kind === 'mcp' && event.target.dataset.field === 'transport') syncEntryControls();
    render();
  });
  for (const button of root.querySelectorAll('[data-generate]')) {
    button.addEventListener('click', () => {
      const generated = localUuid();
      if (!generated) {
        status.textContent = 'This browser cannot generate a local UUID. Paste an operator-assigned UUID instead.';
        status.dataset.state = 'invalid';
        return;
      }
      const target = button.dataset.generate === 'device' ? byId('cfg-device-id') : firstHttpField('groupId');
      if (!target) return;
      target.value = generated;
      target.dispatchEvent(new Event('input', { bubbles: true }));
      target.focus();
    });
  }
  byId('cfg-envoy-preset').addEventListener('click', () => {
    demo.checked = false;
    const card = entriesHost.querySelector('[data-entry][data-kind="http"]');
    if (!card) {
      addEntry('http');
      return;
    }
    setCardField(card, 'enabled', true);
    setCardField(card, 'upstream', 'http://127.0.0.1:10000');
    setCardField(card, 'upstreamSecondary', 'http://127.0.0.1:10001');
    setCardField(card, 'hostHeader', 'orders.demo.internal');
    setCardField(card, 'forwardAuthorization', true);
    render();
    cardField(card, 'hostHeader')?.focus();
  });
  root.addEventListener('click', event => {
    const addButton = event.target.closest('[data-add-kind]');
    if (addButton && root.contains(addButton)) addEntry(addButton.dataset.addKind);
    const removeButton = event.target.closest('[data-remove-entry]');
    if (removeButton && root.contains(removeButton)) removeEntry(removeButton.closest('[data-entry]'));
    const copyButton = event.target.closest('[data-copy]');
    if (copyButton && root.contains(copyButton)) copy(copyButton.dataset.copy, copyButton);
    const downloadButton = event.target.closest('[data-download]');
    if (downloadButton && root.contains(downloadButton)) download(downloadButton.dataset.download, downloadButton);
  });
  syncDemo();
  render();
  root.classList.add('cfg-ready');
})();
