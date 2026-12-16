// Progressive enhancement for the local configuration form. This controller
// never fetches, stores, executes or submits anything.
(() => {
  const root = document.querySelector('.configure');
  const model = globalThis.ConfigureModel;
  if (!root || !model) return;
  const byId = id => root.querySelector('#' + id);
  const form = byId('cfg-form');
  const status = byId('cfg-status');
  const demo = byId('cfg-demo');
  const httpEnabled = byId('cfg-http-enabled');
  const echoEnabled = byId('cfg-echo-enabled');
  const upstream = byId('cfg-http-upstream');
  const ownerOutput = byId('cfg-owner-output');
  const clientOutput = byId('cfg-client-output');
  let latest = null;
  let statusTimer;

  function value(id) { return byId(id).value; }

  function readState() {
    return model.normalize({
      serverHost: value('cfg-server-host'),
      serverPort: value('cfg-server-port'),
      deviceId: value('cfg-device-id'),
      tenantId: value('cfg-tenant-id'),
      userId: value('cfg-user-id'),
      clientCertificate: value('cfg-device-cert'),
      clientKey: value('cfg-device-key'),
      serverCa: value('cfg-server-ca'),
      transport: 'websocket',
      deviceAuth: 'mtls',
      keyPolicy: value('cfg-key-policy'),
      demo: demo.checked,
      services: {
        http: { enabled: httpEnabled.checked, id: value('cfg-http-id'), groupId: value('cfg-http-group'), upstream: value('cfg-http-upstream') },
        echo: { enabled: echoEnabled.checked, id: value('cfg-echo-id'), canary: value('cfg-echo-canary') },
      },
    });
  }

  function syncDemo() {
    const locked = demo.checked;
    if (locked) {
      httpEnabled.checked = true;
      echoEnabled.checked = false;
      upstream.value = model.DEMO_UPSTREAM;
    }
    httpEnabled.disabled = locked;
    echoEnabled.disabled = locked;
    upstream.disabled = locked;
    root.classList.toggle('cfg-demo-active', locked);
  }

  function setActionState(enabled) {
    for (const button of root.querySelectorAll('[data-copy], [data-download]')) button.disabled = !enabled;
  }

  function renderOwnerBlocks(state) {
    const snippets = model.provisioningSnippets(state);
    ownerOutput.replaceChildren();
    if (!snippets.length) {
      const empty = document.createElement('p');
      empty.className = 'cfg-empty';
      empty.textContent = 'Enable a service to generate separate owner files.';
      ownerOutput.append(empty);
      return;
    }
    for (const snippet of snippets) {
      const label = snippet.key === 'http' ? 'HTTP' : 'Echo';
      for (const [kind, content, command, filename] of [
        ['service', snippet.service, 'add-service', `${snippet.key}-service.toml`],
        ['grant', snippet.grant, 'set-grant', `${snippet.key}-grant.toml`],
      ]) {
        const token = `${kind}-${snippet.key}`;
        const article = document.createElement('article');
        article.className = 'cfg-output';
        article.dataset.output = token;
        article.dataset.file = filename;
        const header = document.createElement('header');
        const heading = document.createElement('div');
        const title = document.createElement('h3');
        title.textContent = `${label} ${kind}.toml`;
        const description = document.createElement('p');
        description.textContent = `Separate ${command} record.`;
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
        ownerOutput.append(article);
      }
    }
  }

  function render() {
    syncDemo();
    const state = readState();
    const result = model.validate(state);
    latest = result.ok ? state : null;
    root.classList.toggle('cfg-invalid', !result.ok);
    setActionState(result.ok);
    if (!result.ok) {
      status.textContent = result.errors[0];
      status.dataset.state = 'invalid';
      clientOutput.textContent = 'Correct the highlighted profile fields to generate client.toml.';
      ownerOutput.replaceChildren();
      const empty = document.createElement('p');
      empty.className = 'cfg-empty';
      empty.textContent = 'Correct the profile fields to generate separate owner files.';
      ownerOutput.append(empty);
      return;
    }
    clientOutput.textContent = model.serializeClientToml(state);
    renderOwnerBlocks(state);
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
    if (!selection) return;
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
      selectText(byId(`cfg-${kind}-output`));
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

  form.addEventListener('submit', event => event.preventDefault());
  form.addEventListener('input', render);
  form.addEventListener('change', render);
  for (const button of root.querySelectorAll('[data-generate]')) {
    button.addEventListener('click', () => {
      const generated = localUuid();
      if (!generated) {
        status.textContent = 'This browser cannot generate a local UUID. Paste an operator-assigned UUID instead.';
        status.dataset.state = 'invalid';
        return;
      }
      const target = button.dataset.generate === 'device' ? byId('cfg-device-id') : byId('cfg-http-group');
      target.value = generated;
      target.dispatchEvent(new Event('input', { bubbles: true }));
      target.focus();
    });
  }
  root.addEventListener('click', event => {
    const copyButton = event.target.closest('[data-copy]');
    if (copyButton && root.contains(copyButton)) copy(copyButton.dataset.copy, copyButton);
    const downloadButton = event.target.closest('[data-download]');
    if (downloadButton && root.contains(downloadButton)) download(downloadButton.dataset.download, downloadButton);
  });
  syncDemo();
  render();
  root.classList.add('cfg-ready');
})();
