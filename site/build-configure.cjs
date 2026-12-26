// Static form shell for the browser-only configuration helper. The model and
// browser controller progressively enhance this plain, readable page.
const model = require('./configure-model.js');

const escape = value => String(value).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;');
const id = model.DEFAULTS.deviceId;
const http = model.DEFAULTS.services.http;
const echo = model.DEFAULTS.services.echo;
const defaultClient = model.serializeClientToml(model.DEFAULTS);
const defaultService = model.serviceRecord(model.DEFAULTS, 'http');
const defaultGrant = model.grantRecord(model.DEFAULTS, 'http');
const envoyExample = `[exports."${http.id}".proxy]
upstreams = ["http://127.0.0.1:10000", "http://127.0.0.1:10001"]
host_header = "orders.demo.internal"
forward_authorization = true

[service]
tenant = "${model.DEFAULTS.tenantId}"
device = "${model.DEFAULTS.deviceId}"
id = "${http.id}"
type = "http-forward"
operations = ["http:invoke"]
http_forward_profile = "http-proxy-v1"
forward_authorization = true`;

const kindInfo = {
  http: ['HTTP proxy', 'Fixed HTTP destination with optional active-active pooling, Host authority and explicit authorization forwarding.'],
  mcp: ['MCP server', 'Pinned MCP 2026 or 2025 profile over a supervised stdio process or loopback Streamable HTTP.'],
  acp: ['ACP agent', 'The pinned ACP HTTP profile starts one fixed agent executable and workspace.'],
  cua: ['Computer use', 'The computer-v1 export is for a dedicated disposable VM only and never an active personal desktop.'],
  files: ['Files export', 'A rooted filesystem export with explicit capabilities, case behavior and optional provider features.'],
  echo: ['Synthetic echo', 'An implicit relay smoke test with no command, host path or destination.'],
};

function input(field, value, type = 'text', extra = '') {
  const idPart = extra.includes('id=') ? '' : '';
  return `<input type="${type}" data-field="${field}" value="${escape(value ?? '')}" ${idPart}${extra}>`;
}

function textArea(field, value, extra = '') {
  return `<textarea data-field="${field}" rows="3" ${extra}>${escape(Array.isArray(value) ? value.join('\n') : value ?? '')}</textarea>`;
}

function select(field, options, selected, extra = '') {
  return `<select data-field="${field}" ${extra}>${options.map(option => `<option value="${escape(option[0])}"${option[0] === selected ? ' selected' : ''}>${escape(option[1])}</option>`).join('')}</select>`;
}

function check(field, value, label, description = '', extra = '') {
  return `<label class="cfg-check"><input type="checkbox" data-field="${field}" value="${escape(value)}" ${extra}><span><strong>${escape(label)}</strong>${description ? `<small>${escape(description)}</small>` : ''}</span></label>`;
}

function operations(kind, values) {
  const list = kind === 'cua' ? model.CUA_OPERATIONS : [];
  return `<fieldset class="cfg-subpanel cfg-operation-panel"><legend>${kind === 'cua' ? 'Allowed operations' : 'Capabilities'}</legend><div class="cfg-check-grid">${list.map(operation => check('operations', operation, operation, operation === 'type_text' || operation === 'press_key' || operation === 'hotkey' ? 'Input changes the VM and should be reviewed.' : '', values.includes(operation) ? 'checked' : '')).join('')}</div></fieldset>`;
}

function fileCapabilities(values, features) {
  return `<fieldset class="cfg-subpanel"><legend>Filesystem scope</legend><div class="cfg-check-grid">${model.FS_CAPABILITIES.map(capability => check('capabilities', capability, capability, capability === 'delete' ? 'Destructive operations require a matching relay grant.' : '', values.includes(capability) ? 'checked' : '')).join('')}</div><p class="cfg-help">The relay grant is intersected with this device-side maximum. Keep the root narrow.</p><div class="cfg-check-grid">${model.FS_FEATURES.map(feature => check('features', feature, feature, '', features.includes(feature) ? 'checked' : '')).join('')}</div></fieldset>`;
}

function commonFields(entry, legacyIds = false) {
  const prefix = legacyIds ? 'cfg-' : '';
  const idAttr = legacyIds ? ` id="cfg-${entry.kind}-id"` : '';
  const enabledId = legacyIds ? ` id="cfg-${entry.kind}-enabled"` : '';
  const fieldsClass = `cfg-entry-fields${legacyIds ? ' cfg-service-fields' : ''}${legacyIds && entry.kind === 'echo' ? ' cfg-echo-fields' : ''}`;
  return `<div class="cfg-entry-heading"><label class="cfg-check"${enabledId ? ` for="${enabledId.slice(5, -1)}"` : ''}><input type="checkbox" data-field="enabled"${enabledId} ${entry.enabled ? 'checked' : ''}><span><strong>${escape(kindInfo[entry.kind][0])}</strong><small>${escape(kindInfo[entry.kind][1])}</small></span></label><span class="cfg-badge">${escape(entry.kind === 'http' ? 'http-proxy-v1' : entry.kind === 'files' ? 'fs' : entry.kind === 'echo' ? 'echo' : entry.kind === 'cua' ? 'computer-v1' : entry.kind === 'acp' ? 'acp-http-v1' : 'mcp')}</span><button type="button" class="cfg-remove-entry" data-remove-entry>Remove</button></div><div class="${fieldsClass}"><label>Entry name${input('name', entry.name)}</label><label>Service UUID${input('id', entry.id, 'text', idAttr ? `${idAttr} autocomplete="off" spellcheck="false"` : 'autocomplete="off" spellcheck="false"')}</label>`;
}

function renderEntry(entry, legacyIds = false, template = false) {
  const kind = entry.kind;
  const data = `data-entry data-kind="${kind}" data-service-row="${kind}"${template ? ' data-template-entry' : ''}`;
  const legacy = legacyIds && !template;
  const common = commonFields(entry, legacy);
  let fields = '';
  if (kind === 'http') {
    const groupId = legacy ? ' id="cfg-http-group"' : '';
    const upstreamId = legacy ? ' id="cfg-http-upstream"' : '';
    const secondaryId = legacy ? ' id="cfg-http-upstream-secondary"' : '';
    const hostId = legacy ? ' id="cfg-http-host-header"' : '';
    const authId = legacy ? ' id="cfg-http-forward-auth"' : '';
    fields = `<div class="cfg-field"><label>Exit-node group UUID <span class="cfg-label-note">optional, relay-side</span><span class="cfg-input-row">${input('groupId', entry.groupId, 'text', `${groupId} autocomplete="off" spellcheck="false"`)}${legacy ? '<button type="button" class="cfg-secondary" data-generate="group">Generate local UUID</button>' : ''}</span></label></div><label class="cfg-upstream-primary">Fixed local upstream${input('upstream', entry.upstream, 'text', `${upstreamId} autocomplete="off" spellcheck="false"`)}</label><label class="cfg-upstream-secondary">Second fixed local upstream <span class="cfg-label-note">optional, active-active</span>${input('upstreamSecondary', entry.upstreamSecondary, 'text', `${secondaryId} placeholder="http://127.0.0.1:10001" autocomplete="off" spellcheck="false"`)}</label><p class="cfg-help cfg-upstream-help">Set a second origin only for active-active Envoy. Both exit nodes can use both listeners, with per-request rotation and fallback only on connect failure.</p><div class="cfg-field cfg-host-field"><label>HTTP Host header <span class="cfg-label-note">optional</span>${input('hostHeader', entry.hostHeader, 'text', `${hostId} placeholder="orders.demo.internal" autocomplete="off" spellcheck="false"`)}<p class="cfg-help">Changes only the HTTP Host authority. The upstream URL still selects the DNS or IP dial target and HTTPS TLS name.</p></label></div>${check('forwardAuthorization', 'true', 'Forward caller Authorization', 'Opt in to the Envoy credential exchange for this fixed origin.', `${authId} ${entry.forwardAuthorization ? 'checked' : ''}`)}<p class="cfg-help cfg-forward-help">The calling client Authorization authenticates to the relay first. When enabled in both records, the relay sends it as X-Authorization through the tunnel and the exit node presents it as Authorization at the destination. Plain HTTP is limited to localhost or loopback IPs and the exit node checks all DNS results. No credential is entered here.</p>`;
  } else if (kind === 'mcp') {
    const stdioHidden = entry.transport === 'stdio' ? '' : ' hidden';
    const httpHidden = entry.transport === 'streamable-http' ? '' : ' hidden';
    fields = `<label>MCP profile${select('profile', model.MCP_PROFILES.map(value => [value, value]), entry.profile)}</label><label>Backend transport${select('transport', [['stdio', 'Supervised stdio'], ['streamable-http', 'Loopback Streamable HTTP']], entry.transport)}</label><div class="cfg-mcp-stdio${stdioHidden}"><label>Executable path${input('command', entry.command, 'text', 'autocomplete="off" spellcheck="false"')}</label><label>One argument per line${textArea('args', entry.args)}</label><label>Working directory${input('workspace', entry.workspace, 'text', 'autocomplete="off" spellcheck="false"')}</label><div class="cfg-grid cfg-grid-two"><label>Max children${input('maxChildren', entry.maxChildren, 'number', 'min="1" max="64" step="1"')}</label><label>Session idle seconds${input('sessionIdleSeconds', entry.sessionIdleSeconds, 'number', 'min="1" max="86400" step="1"')}</label></div></div><div class="cfg-mcp-http${httpHidden}"><label>Loopback MCP URL${input('url', entry.url, 'text', 'autocomplete="off" spellcheck="false"')}</label><label>Bearer-token file path <span class="cfg-label-note">optional, path only</span>${input('bearerTokenFile', entry.bearerTokenFile, 'text', 'autocomplete="off" spellcheck="false"')}</label><label>Session idle seconds${input('sessionIdleSeconds', entry.sessionIdleSeconds, 'number', 'min="1" max="86400" step="1"')}</label></div><p class="cfg-help">The helper never reads environment values, bearer tokens or private keys. MCP stdio commands run directly with at most 64 arguments and 64 environment names configured by the operator.</p>`;
  } else if (kind === 'acp') {
    fields = `<input type="hidden" data-field="profile" value="acp-http-v1"><label>Agent executable path${input('command', entry.command, 'text', 'autocomplete="off" spellcheck="false"')}</label><label>One argument per line${textArea('args', entry.args)}</label><label>Agent workspace${input('workspace', entry.workspace, 'text', 'autocomplete="off" spellcheck="false"')}</label><p class="cfg-help">ACP uses the fixed acp-http-v1 profile. The calling client cannot choose the executable, arguments, environment or workspace.</p>`;
  } else if (kind === 'cua') {
    fields = `<div class="cfg-warning"><strong>Dedicated disposable VM only</strong><span>Computer use can move a pointer and type on the configured machine. Never point this export at a personal or active desktop.</span></div><input type="hidden" data-field="profile" value="computer-v1"><label>Target session name${input('target', entry.target, 'text', 'autocomplete="off" spellcheck="false"')}</label><div class="cfg-grid cfg-grid-two"><label>Point width${input('pointWidth', entry.pointWidth, 'number', 'min="1" max="65535" step="1"')}</label><label>Point height${input('pointHeight', entry.pointHeight, 'number', 'min="1" max="65535" step="1"')}</label></div>${operations('cua', entry.operations)}<label>Backend executable path${input('command', entry.command, 'text', 'autocomplete="off" spellcheck="false"')}</label><label>One argument per line${textArea('args', entry.args)}</label><label>Backend workspace${input('workspace', entry.workspace, 'text', 'autocomplete="off" spellcheck="false"')}</label><label>Backend address file${input('addressFile', entry.addressFile, 'text', 'autocomplete="off" spellcheck="false"')}</label><label>Startup seconds${input('startupSeconds', entry.startupSeconds, 'number', 'min="1" max="120" step="1"')}</label><p class="cfg-help">The backend must publish a loopback address file. CUA is parsed by every build but served only by the explicit computer-use feature and opt-in environment.</p>`;
  } else if (kind === 'files') {
    fields = `<label>Export root${input('root', entry.root, 'text', 'autocomplete="off" spellcheck="false"')}</label><label>Case behavior${select('caseSensitivity', [['sensitive', 'Case-sensitive'], ['insensitive-preserving', 'Insensitive, preserving spelling']], entry.caseSensitivity)}</label>${fileCapabilities(entry.capabilities, entry.features)}<p class="cfg-help">The export is rooted at this directory. The relay grant must include fs:connect and at least one requested capability.</p>`;
  } else {
    const canaryId = legacy ? ' id="cfg-echo-canary"' : '';
    fields = `<label>Device canary${input('canary', entry.canary, 'text', `${canaryId} autocomplete="off" spellcheck="false"`)}</label><p class="cfg-help">Implicit synthetic echo checks transport and authorization without launching a backend or exposing a filesystem path.</p>`;
  }
  const idText = template ? '' : ` data-entry-id="${escape(entry.id)}"`;
  return `<article class="cfg-entry cfg-service-row"${data}${idText}>${common}${fields}</div></article>`;
}

function render() {
  return `<p class="lede">Generate an exit-node profile for one enrolled exit node. The browser prepares TOML locally and never reads, stores or sends credential material.</p>
  <section class="configure" aria-label="Exit-node configuration generator">
    <div class="cfg-notice"><strong>Local preview only</strong><p>Nothing is provisioned, enrolled or deployed. Certificate, private-key and CA fields are relative paths. The generator never creates a key, asks for an invite or handles a password. An exit node may be an employee desktop or a shared organization server, but each machine keeps one assigned identity and a narrowly scoped service grant.</p><p>No company, user, bearer-token or private-key secret is entered here, and the generated records never contain wildcard grants. See <a href="/docs/organization">organization guidance</a> before assigning a shared server.</p></div>
    <form class="cfg-form" id="cfg-form" novalidate>
      <fieldset class="cfg-panel" id="cfg-connection">
        <legend>Relay and exit node</legend>
        <label class="cfg-check cfg-demo-toggle" for="cfg-demo"><input id="cfg-demo" type="checkbox" checked><span><strong>Use the HTTP-only CloudFront demo preset</strong><small>Locks the safe synthetic origin to <code>${escape(model.DEMO_UPSTREAM)}</code>, WebSocket and mTLS.</small></span></label>
        <p class="cfg-help">Use the hostname and port your operator gives you. The CloudFront demo uses an outbound WebSocket on port 443.</p>
        <div class="cfg-grid cfg-grid-two"><label for="cfg-server-host">Server hostname<input id="cfg-server-host" name="serverHost" type="text" value="${escape(model.DEFAULTS.serverHost)}" autocomplete="off" spellcheck="false" required></label><label for="cfg-server-port">Server port<input id="cfg-server-port" name="serverPort" type="text" value="${escape(model.DEFAULTS.serverPort)}" inputmode="numeric" autocomplete="off" required></label></div>
        <div class="cfg-static-grid">
          <label for="cfg-transport">Exit-node transport${select('exitTransport', [
            ['websocket', 'WebSocket'],
            ['masque-h2', 'MASQUE · HTTP/2'],
            ['masque', 'MASQUE · HTTP/3'],
            ['auto', 'Automatic'],
          ], model.DEFAULTS.transport, 'id="cfg-transport" name="transport" aria-describedby="cfg-transport-help" disabled')}</label>
          <div><span>Exit-node authentication</span><strong>mTLS</strong><small>Required on this page</small></div>
        </div>
        <p class="cfg-help" id="cfg-transport-help" aria-live="polite">The demo uses WebSocket. Turn off the CloudFront preset to configure a direct relay.</p>
        <p class="cfg-help"><a href="/docs/production#direct-transports">Compare transport performance</a> · <a href="/docs/architecture#exit-transports">How each connection works</a></p>
        <div class="cfg-field"><label for="cfg-device-id">Exit-node UUID <span class="cfg-label-note">editable</span></label><span class="cfg-input-row"><input id="cfg-device-id" name="deviceId" type="text" value="${escape(id)}" autocomplete="off" spellcheck="false" required><button type="button" class="cfg-secondary" data-generate="device">Generate local UUID</button></span></div>
        <p class="cfg-help">The UUID must match the exit-node record and certificate URI SAN. Generating a UUID does not enroll an exit node. Each exit node has one unique key and identity. Read <a href="/docs#rolling-mtls">rolling mTLS</a> for the replacement boundary.</p>
        <div class="cfg-grid cfg-grid-two"><label for="cfg-tenant-id">Tenant UUID<input id="cfg-tenant-id" name="tenantId" type="text" value="${escape(model.DEFAULTS.tenantId)}" autocomplete="off" spellcheck="false" required></label><label for="cfg-user-id">Owner user UUID<input id="cfg-user-id" name="userId" type="text" value="${escape(model.DEFAULTS.userId)}" autocomplete="off" spellcheck="false" required></label></div>
        <p class="cfg-help">These synthetic IDs scope the owner files. Replace them with records from your relay operator. They do not create a user or grant access.</p>
        <div class="cfg-grid cfg-grid-three"><label for="cfg-device-cert">Exit-node certificate path<input id="cfg-device-cert" name="clientCertificate" type="text" value="${escape(model.DEFAULTS.clientCertificate)}" autocomplete="off" spellcheck="false" required></label><label for="cfg-device-key">Exit-node key path<input id="cfg-device-key" name="clientKey" type="text" value="${escape(model.DEFAULTS.clientKey)}" autocomplete="off" spellcheck="false" required></label><label for="cfg-server-ca">Relay CA path<input id="cfg-server-ca" name="serverCa" type="text" value="${escape(model.DEFAULTS.serverCa)}" autocomplete="off" spellcheck="false" required></label></div>
        <div class="cfg-http-performance" id="cfg-http-performance" hidden><label for="cfg-http-open-profile">HTTP opening profile${select('httpOpenProfile', [['ordinary', 'Ordinary · 64 streams'], ['bulk-64', 'Bulk-64 · 64 streams + 32 MiB pool'], ['small-256', 'Small-256 · 256 streams']], model.DEFAULTS.httpOpenProfile, 'id="cfg-http-open-profile" name="httpOpenProfile" aria-describedby="cfg-http-profile-help"')}</label>${check('httpOpenReservations', 'true', 'Warm GET/HEAD reservations', 'On by default. Independent of the window size on the ordinary 64-stream profile.', 'id="cfg-http-open-reservations" checked aria-describedby="cfg-http-profile-help"')}<p class="cfg-help" id="cfg-http-profile-help">Ordinary and warm reservations are active by default. Reservations apply to eligible GET and HEAD requests. Bulk-64 adds a 32 MiB pool. Small-256 uses 256 streams and the same pool with larger admission limits. A peer without the selected profile falls back to ordinary admission.</p><label for="cfg-http-window-kib">HTTP performance window${select('httpWindowKib', [['128', 'Standard · 128 KiB'], ['512', 'Larger · 512 KiB'], ['1024', 'Largest · 1 MiB']], String(model.DEFAULTS.httpWindowKib), 'id="cfg-http-window-kib" name="httpWindowKib" aria-describedby="cfg-http-window-help"')}</label><p class="cfg-help" id="cfg-http-window-help">A larger window lets each HTTP transfer send more data before waiting for credit. Start with 128 KiB. For longer round trips, try 512 KiB and check memory use with slow readers. Larger settings raise the queue limits to 64 MiB per relay session and 128 MiB per exit. Use compatible builds and merge the relay snippet into its existing configuration. The relay and exit node negotiate the lower ceiling and may grant less under load. This setting applies to every HTTP service here and leaves the hosted demo unchanged.</p></div>
        <div class="cfg-field cfg-policy-field"><label for="cfg-key-policy">Store the exit-node key<select id="cfg-key-policy" name="keyPolicy" aria-describedby="cfg-key-policy-help"><option value="software" selected>Software (default)</option><option value="prefer-hardware">Prefer hardware</option><option value="require-hardware">Require hardware</option></select></label></div>
        <p class="cfg-help" id="cfg-key-policy-help" aria-live="polite">Direct connections require an ML-DSA-65 key. Current Secure Enclave and TPM providers only sign with P-256. Choose software or prefer hardware to create the key locally in software.</p>
        <p class="cfg-help">This page creates a profile. Run <code>credentials create</code> on the exit node to generate its private key. See the <a href="/docs/architecture">certificate and WebSocket rotation walkthrough</a>.</p>
      </fieldset>

      <fieldset class="cfg-panel">
        <legend>Independent exports</legend>
        <p class="cfg-help">Each export below has its own stable service UUID, fixed backend configuration and relay service plus grant pair. Add as many independent exports as the relay policy allows. Disabled entries remain in the local draft but are omitted from generated files.</p>
        <div id="cfg-entries" class="cfg-entry-list">${renderEntry({ ...http, kind: 'http', enabled: true, name: http.name || 'HTTP proxy' }, true)}${renderEntry({ ...echo, kind: 'echo', enabled: false, name: echo.name || 'Synthetic echo' }, true)}</div>
        <div class="cfg-kind-picker" aria-labelledby="cfg-add-title"><div><p class="cfg-kicker">ADD AN EXPORT</p><h3 id="cfg-add-title">Choose a pinned service kind</h3><p class="cfg-help">Adding creates a local synthetic UUID. Replace it with the operator-assigned service UUID before provisioning.</p></div><div class="cfg-add-grid">${model.ENTRY_KINDS.map(kind => `<button type="button" class="cfg-add-kind" id="cfg-add-${kind}" data-add-kind="${kind}"><strong>${escape(kindInfo[kind][0])}</strong><small>${escape(kindInfo[kind][1])}</small></button>`).join('')}</div></div>
        <aside class="cfg-envoy" aria-labelledby="cfg-envoy-title"><div><p class="cfg-kicker">ENVOY PRESET</p><h3 id="cfg-envoy-title">Forward one caller credential to Envoy</h3><p>Use this only when the two fixed local Envoy listeners expect the caller credential. Both exit nodes can use both listeners, with per-request rotation and fallback only on connect failure. The preset fills <code>http://127.0.0.1:10000</code>, <code>http://127.0.0.1:10001</code>, <code>orders.demo.internal</code> and both authorization opt-ins. It never asks for or stores a token.</p></div><pre><code>${escape(envoyExample)}</code></pre><div class="cfg-envoy-actions"><button type="button" id="cfg-envoy-preset" data-preset="envoy" class="cfg-secondary">Load Envoy preset</button><a href="/docs/http-proxy#envoy">Read the Envoy exchange guide</a></div></aside>
        <p class="cfg-help">The calling client selects an exit node with <code>X-Exit-Node-ID</code> or <code>X-Exit-Node-Group-ID</code> and sends <code>X-Service-ID</code>. The relay consumes those selectors before the exit node reaches the fixed destination. See <a href="/docs/tenant-routing">tenant routing</a> for group grants and fail-closed selection.</p>
        <p class="cfg-help">Run <code>tunnel-exit-node</code> on the employee desktop or shared server that will be the enrolled exit node. MCP, ACP, filesystem and computer-use exports include their fixed backend paths here, but no environment values, private keys or bearer-token contents. Computer use requires a dedicated disposable VM only.</p>
      </fieldset>
    </form>

    <template id="cfg-template-http">${renderEntry({ ...model.newEntry('http'), kind: 'http' }, false, true)}</template>
    <template id="cfg-template-mcp">${renderEntry(model.newEntry('mcp'), false, true)}</template>
    <template id="cfg-template-acp">${renderEntry(model.newEntry('acp'), false, true)}</template>
    <template id="cfg-template-cua">${renderEntry(model.newEntry('cua'), false, true)}</template>
    <template id="cfg-template-files">${renderEntry(model.newEntry('files'), false, true)}</template>
    <template id="cfg-template-echo">${renderEntry(model.newEntry('echo'), false, true)}</template>

    <section class="cfg-preview" aria-labelledby="cfg-preview-title"><div class="cfg-preview-heading"><div><p class="cfg-kicker">LOCAL OUTPUT</p><h2 id="cfg-preview-title">Review the generated files</h2></div><p id="cfg-status" class="cfg-status" role="status" aria-live="polite">Checking this profile…</p></div><article class="cfg-output" data-output="client"><header><div><h3>Exit-node TOML</h3><p>Save this as <code>client.toml</code> beside the relative paths.</p></div><div class="cfg-actions"><button type="button" data-copy="client">Copy</button><button type="button" data-download="client">Download</button></div></header><pre><code id="cfg-client-output">${escape(defaultClient)}</code></pre></article><div class="cfg-owner-grid" id="cfg-owner-output"><article class="cfg-output" data-output="service-http" data-file="http-service.toml"><header><div><h3>HTTP service.toml</h3><p>Separate <code>add-service</code> record.</p></div><div class="cfg-actions"><button type="button" data-copy="service-http">Copy</button><button type="button" data-download="service-http">Download</button></div></header><pre><code id="cfg-service-http-output">${escape(defaultService)}</code></pre></article><article class="cfg-output" data-output="grant-http" data-file="http-grant.toml"><header><div><h3>HTTP grant.toml</h3><p>Separate <code>set-grant</code> record.</p></div><div class="cfg-actions"><button type="button" data-copy="grant-http">Copy</button><button type="button" data-download="grant-http">Download</button></div></header><pre><code id="cfg-grant-http-output">${escape(defaultGrant)}</code></pre></article></div><div id="cfg-relay-output" hidden></div><p class="cfg-boundary">The exit-node group UUID lives on the relay service record. Neither it nor the upstream destination is a secret. The generated exit-node file contains no token, private key, invite or password. Copy and download stay in this browser tab and make no network request.</p></section>
  </section>
  <h2>What this helper does not do</h2><p>It does not enroll an exit node, sign a certificate, provision Redis, configure CloudFront, store a draft or run a service. An operator still approves the exit-node certificate and writes one service and one grant record per enabled export. Every executable, workspace and destination is fixed by the exit-node owner, not selected by a caller.</p>
  <h2>Next steps</h2><ol><li>Give the exit-node TOML and your certificate request to the relay operator. Never give anyone the private key file.</li><li>Have the operator run <code>add-service</code> with each service file, then <code>set-grant</code> with each matching grant file. Both commands have a dry-run mode.</li><li>On the assigned desktop or server, run <code>tunnel-exit-node config check --config client.toml</code> and then launch the exact profile with <code>tunnel-exit-node connect --config client.toml</code>. Keep that one device identity bound to that machine.</li><li>Run <a href="/docs/setup">Setup</a> for enrollment and the relevant <a href="/docs/http-proxy">protocol guide</a>. The CloudFront demo stays WebSocket plus mTLS and its synthetic fixed origin uses <code>http://127.0.0.1:19485</code>.</li></ol>
  <p>The CloudFront consumer listener is dedicated to the HTTP proxy profile and cannot serve other export kinds. For MCP, ACP, files and computer use, enable the matching relay profile and follow the operator policy for the backend.</p>`;
}

module.exports = { render };
