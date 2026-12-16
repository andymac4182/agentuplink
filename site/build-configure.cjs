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

function render() {
  return `<p class="lede">Generate a client profile for one enrolled computer. The browser prepares TOML locally and never reads, stores or sends credential material.</p>
  <section class="configure" aria-label="Client configuration generator">
    <div class="cfg-notice">
      <strong>Local preview only</strong>
      <p>Nothing is provisioned, enrolled or deployed. Certificate, private-key and CA fields are relative paths. The generator never creates a key, asks for an invite or handles a password.</p>
    </div>
    <form class="cfg-form" id="cfg-form" novalidate>
      <fieldset class="cfg-panel">
        <legend>Relay and device</legend>
        <p class="cfg-help">Use the hostname and port your operator gives you. The CloudFront demo uses an outbound WebSocket on port 443.</p>
        <div class="cfg-grid cfg-grid-two">
          <label for="cfg-server-host">Server hostname<input id="cfg-server-host" name="serverHost" type="text" value="${escape(model.DEFAULTS.serverHost)}" autocomplete="off" spellcheck="false" required></label>
          <label for="cfg-server-port">Server port<input id="cfg-server-port" name="serverPort" type="text" value="${escape(model.DEFAULTS.serverPort)}" inputmode="numeric" autocomplete="off" required></label>
        </div>
        <div class="cfg-field"><label for="cfg-device-id">Device UUID <span class="cfg-label-note">editable</span></label><span class="cfg-input-row"><input id="cfg-device-id" name="deviceId" type="text" value="${escape(id)}" autocomplete="off" spellcheck="false" required><button type="button" class="cfg-secondary" data-generate="device">Generate local UUID</button></span></div>
        <p class="cfg-help">The UUID must match the device record and the certificate URI SAN. Generating a UUID does not enroll the device.</p>
        <div class="cfg-grid cfg-grid-two">
          <label for="cfg-tenant-id">Tenant UUID<input id="cfg-tenant-id" name="tenantId" type="text" value="${escape(model.DEFAULTS.tenantId)}" autocomplete="off" spellcheck="false" required></label>
          <label for="cfg-user-id">Owner user UUID<input id="cfg-user-id" name="userId" type="text" value="${escape(model.DEFAULTS.userId)}" autocomplete="off" spellcheck="false" required></label>
        </div>
        <p class="cfg-help">These synthetic IDs scope the owner files. Replace them with records from your relay operator. They do not create a user or grant access.</p>
        <div class="cfg-grid cfg-grid-three">
          <label for="cfg-device-cert">Client certificate path<input id="cfg-device-cert" name="clientCertificate" type="text" value="${escape(model.DEFAULTS.clientCertificate)}" autocomplete="off" spellcheck="false" required></label>
          <label for="cfg-device-key">Client key path<input id="cfg-device-key" name="clientKey" type="text" value="${escape(model.DEFAULTS.clientKey)}" autocomplete="off" spellcheck="false" required></label>
          <label for="cfg-server-ca">Relay CA path<input id="cfg-server-ca" name="serverCa" type="text" value="${escape(model.DEFAULTS.serverCa)}" autocomplete="off" spellcheck="false" required></label>
        </div>
        <div class="cfg-static-grid">
          <div><span>Transport</span><strong>WebSocket</strong><small>CloudFront-compatible default</small></div>
          <div><span>Device authentication</span><strong>mTLS</strong><small>Required on this page</small></div>
        </div>
        <div class="cfg-field cfg-policy-field">
          <label for="cfg-key-policy">Store the device key<select id="cfg-key-policy" name="keyPolicy" aria-describedby="cfg-key-policy-help">
            <option value="software" selected>Software (default)</option>
            <option value="prefer-hardware">Prefer hardware</option>
            <option value="require-hardware">Require hardware</option>
          </select></label>
        </div>
        <p class="cfg-help" id="cfg-key-policy-help">Choose <strong>Prefer hardware</strong> to use Secure Enclave or a TPM. If neither is available at first setup, the client creates a software key. <strong>Require hardware</strong> stops setup instead. Keep the local key file private in every mode. This setting gives the issuer no proof of hardware use.</p>
        <p class="cfg-help">The AWS demo uses WebSockets with mutual TLS through CloudFront.</p>
      </fieldset>

      <fieldset class="cfg-panel">
        <legend>Services</legend>
        <label class="cfg-check cfg-demo-toggle" for="cfg-demo"><input id="cfg-demo" type="checkbox" checked><span><strong>Use the HTTP-only CloudFront demo preset</strong><small>Locks the safe synthetic origin to <code>${escape(model.DEMO_UPSTREAM)}</code>, WebSocket and mTLS.</small></span></label>
        <div class="cfg-service-row" data-service-row="http">
          <div class="cfg-service-heading"><label class="cfg-check" for="cfg-http-enabled"><input id="cfg-http-enabled" type="checkbox" checked><span><strong>Fixed HTTP service</strong><small>One configured <code>http://</code> or <code>https://</code> origin. The caller cannot choose a destination.</small></span></label><span class="cfg-badge">http-forward-v1</span></div>
          <div class="cfg-service-fields">
            <label for="cfg-http-id">Service UUID<input id="cfg-http-id" type="text" value="${escape(http.id)}" autocomplete="off" spellcheck="false"></label>
            <div class="cfg-field"><label for="cfg-http-group">Client group UUID <span class="cfg-label-note">optional, relay-side</span></label><span class="cfg-input-row"><input id="cfg-http-group" type="text" value="" autocomplete="off" spellcheck="false"><button type="button" class="cfg-secondary" data-generate="group">Generate local UUID</button></span></div>
            <label for="cfg-http-upstream">Fixed local upstream<input id="cfg-http-upstream" type="text" value="${escape(http.upstream)}" autocomplete="off" spellcheck="false"></label>
          </div>
        </div>
        <div class="cfg-service-row" data-service-row="echo">
          <div class="cfg-service-heading"><label class="cfg-check" for="cfg-echo-enabled"><input id="cfg-echo-enabled" type="checkbox"><span><strong>Synthetic echo service</strong><small>Safe transport smoke test. It does not launch a command or expose a host path.</small></span></label><span class="cfg-badge cfg-badge-muted">echo</span></div>
          <div class="cfg-service-fields cfg-echo-fields">
            <label for="cfg-echo-id">Service UUID<input id="cfg-echo-id" type="text" value="${escape(echo.id)}" autocomplete="off" spellcheck="false"></label>
            <label for="cfg-echo-canary">Synthetic canary<input id="cfg-echo-canary" type="text" value="${escape(echo.canary)}" autocomplete="off" spellcheck="false"></label>
          </div>
        </div>
        <p class="cfg-help">MCP, ACP, filesystem and computer-use exports are intentionally not emitted by this public helper. They require separate operator policy and backend checks.</p>
      </fieldset>
    </form>

    <section class="cfg-preview" aria-labelledby="cfg-preview-title">
      <div class="cfg-preview-heading"><div><p class="cfg-kicker">LOCAL OUTPUT</p><h2 id="cfg-preview-title">Review the generated files</h2></div><p id="cfg-status" class="cfg-status" role="status" aria-live="polite">Checking this profile…</p></div>
      <article class="cfg-output" data-output="client">
        <header><div><h3>Client TOML</h3><p>Save this as <code>client.toml</code> beside the relative paths.</p></div><div class="cfg-actions"><button type="button" data-copy="client">Copy</button><button type="button" data-download="client">Download</button></div></header>
        <pre><code id="cfg-client-output">${escape(defaultClient)}</code></pre>
      </article>
      <div class="cfg-owner-grid" id="cfg-owner-output">
        <article class="cfg-output" data-output="service-http" data-file="http-service.toml">
          <header><div><h3>HTTP service.toml</h3><p>Separate <code>add-service</code> record.</p></div><div class="cfg-actions"><button type="button" data-copy="service-http">Copy</button><button type="button" data-download="service-http">Download</button></div></header>
          <pre><code id="cfg-service-http-output">${escape(defaultService)}</code></pre>
        </article>
        <article class="cfg-output" data-output="grant-http" data-file="http-grant.toml">
          <header><div><h3>HTTP grant.toml</h3><p>Separate <code>set-grant</code> record.</p></div><div class="cfg-actions"><button type="button" data-copy="grant-http">Copy</button><button type="button" data-download="grant-http">Download</button></div></header>
          <pre><code id="cfg-grant-http-output">${escape(defaultGrant)}</code></pre>
        </article>
      </div>
      <p class="cfg-boundary">The group UUID lives on the relay service record. Neither it nor the upstream destination is a secret. The generated client file contains no token, private key, invite or password. Copy and download stay in this browser tab and make no network request.</p>
    </section>
  </section>
  <h2>What this helper does not do</h2>
  <p>It does not enroll a device, sign a certificate, provision Redis, configure CloudFront, store a draft or run a service. An operator still approves the device certificate and writes the service and grant records. The generated HTTP export is a fixed origin chosen by the device owner, not an arbitrary proxy.</p>
  <h2>Next steps</h2>
  <ol>
    <li>Give the client TOML and your certificate request to the relay operator. Never give anyone the private key file.</li>
    <li>Have the operator run <code>add-service</code> with the service file, then <code>set-grant</code> with the matching grant file. Both commands have a dry-run mode.</li>
    <li>Run <a href="/docs/setup">Setup</a> for enrollment and <a href="/docs/http-proxy">HTTP proxy</a> for the request path. The CloudFront demo stays WebSocket plus mTLS and its synthetic fixed origin uses <code>http://127.0.0.1:19485</code>.</li>
  </ol>
  <p>The CloudFront consumer listener is dedicated to the HTTP proxy profile and cannot serve echo calls. Test echo separately with <code>examples/m1-relay.toml</code>, <code>examples/m1-client.toml</code> and the standalone echo workflow in <a href="/docs/setup">Setup</a>.</p>`;
}

module.exports = { render };
