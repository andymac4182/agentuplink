// Build-time content for the HTTP proxy walkthrough. Each step describes
// the active path in travel order. The browser only selects existing content.
const repo = 'https://github.com/andymac4182/agentuplink/blob/main/';
const { device, group, service, target, statusCall, groupCall } = require('./build-curl.cjs');
const deviceB = '44444444-4444-4444-8444-444444444444';
const client = 'examples/http-proxy-client.toml';
const relay = 'examples/cloudfront-relay.toml';
const catalog = 'examples/m6-catalog-proxy.toml';
const aws = 'deploy/aws/http-proxy.yaml';
const envoyExample = 'examples/envoy/README.md';
const steps = [
  {
    phase: 'Connect', label: 'Viewer TLS', path: 'client edge',
    title: 'The exit node opens the tunnel',
    detail: 'The exit node makes an outbound WebSocket connection to CloudFront on port 443. Nothing needs to listen for inbound connections on the exit node.',
    auth: 'The exit node checks the CloudFront hostname and server certificate. It proves that it holds its private key. In passthrough mode CloudFront leaves the decision to trust the exit node to the relay.',
    file: client,
    snippet: `relay_url = "wss://dexample.cloudfront.net/v1/tunnel/control"
[connection]
transport = "websocket"
device_auth = "mtls"
[credentials]
client_certificate = "credentials/device-cert-chain.pem"
client_key = "credentials/device-key.pem"
server_ca = "credentials/viewer-server-roots.pem"`,
  },
  {
    phase: 'Connect', label: 'Origin TLS', path: 'edge relay',
    title: 'CloudFront authenticates to the relay',
    detail: 'CloudFront ends the viewer TLS connection and opens a separate TLS connection to port 9443. It forwards the viewer certificate in <code>Client-Cert</code> and any intermediates in <code>Client-Cert-Chain</code>.',
    auth: 'CloudFront checks the relay’s public server certificate. The relay checks the CloudFront client certificate against a dedicated CA and pins its public key. Only this authenticated origin connection can supply viewer certificates.',
    file: relay,
    snippet: `device_bind = "0.0.0.0:9443"
device_tls_cert_chain = "examples/credentials/origin-server-chain.pem"
device_tls_client_ca = "examples/credentials/device-ca.pem"

[cloudfront]
origin_client_ca = "examples/credentials/origin-client-ca.pem"
origin_client_spki_sha256 = ["<64 lowercase hex digits>"]`,
    refusal: ['origin', 'Wrong origin key', 'The relay refuses the origin connection', 'The public key CloudFront presented does not match a configured pin. The relay closes the connection before reading viewer identity headers.'],
  },
  {
    phase: 'Connect', label: 'Enrollment', path: 'relay redis',
    title: 'The relay checks the exit-node identity',
    detail: 'The relay verifies the viewer chain on every WebSocket upgrade. After the control socket sends <code>HELLO</code>, the relay checks enrollment and issues a short-lived, single-use ticket for the data socket.',
    auth: 'The exit-node CA, certificate validity, client usage and device URI must check out. The relay matches the enrolled key in Redis. The second socket needs the same exit-node identity and the ticket. Each replacement repeats these checks.',
    file: catalog,
    snippet: `[device]
id = "${device}"
display_name = "Trial exit node"
certificate = "device-cert.pem"`,
    refusal: ['viewer', 'Untrusted exit node', 'The relay refuses the viewer certificate', 'CloudFront can pass through a certificate from an unknown issuer. The relay returns 403 before the WebSocket upgrade. There is no control session or data ticket.'],
  },
  {
    phase: 'Request', label: 'Calling client', path: 'curl relay',
    title: 'The calling client calls the relay directly',
    detail: 'The URL contains the service path and query. <code>X-Exit-Node-ID</code> selects the exit node and <code>X-Service-ID</code> selects its export. The calling client never supplies an upstream hostname.',
    auth: 'The calling client verifies the relay’s HTTPS certificate on port 8443. The relay checks the bearer token’s signature using the issuer’s public keys, then checks the issuer, audience, expiry and the <code>http:invoke</code> scope.',
    file: relay,
    snippet: `consumer_bind = "0.0.0.0:8443"
oidc_issuer = "https://issuer.example.test/"
oidc_audience = ["agent-tunnel"]
oidc_jwks_path = "examples/credentials/oidc-jwks.json"

[http_forward]
profiles = ["http-proxy-v1"]`,
    request: true,
  },
  {
    phase: 'Request', label: 'Grant', path: 'relay redis',
    title: 'The relay checks the service grant',
    detail: 'The relay looks up this exact exit node and service under the calling client’s tenant. The service record selects the HTTP profile. Redis stores permissions and ownership. The HTTP body stays out of Redis.',
    auth: 'The relay connects to Redis over TLS. The catalog must grant this user <code>http:invoke</code> for the selected pair. Changing either header triggers a different authorization check.',
    file: catalog,
    snippet: `[service]
id = "${service}"
type = "http-forward"
display_name = "Trial HTTP service"
operations = ["http:invoke"]
http_forward_profile = "http-proxy-v1"

[grant]
operations = ["http:invoke"]`,
    refusal: ['grant', 'No service grant', 'The request stops at the relay', 'The token is valid, but this calling client has no grant for the selected pair. The relay refuses the call before opening a stream. The exit node and upstream receive nothing.'],
  },
  {
    phase: 'Request', label: 'Tunnel', path: 'relay edge client',
    title: 'The request travels down the open socket',
    detail: 'The relay opens one logical stream on the existing data connection. The method, path, query, approved headers and body travel through CloudFront to the exit node. CloudFront sees WebSocket frames on the connection the exit node opened earlier.',
    auth: 'The relay consumes the calling client token and both routing headers. It does not send them to the service, and passes cookies only if the relay and the exit node both allow them for it. The exit node admits only a configured export. CloudFront terminates TLS, so it is part of the trusted path.',
    file: aws,
    snippet: `ViewerMtlsConfig:
  Mode: passthrough
Origins:
  - Id: DeviceOrigin
    CustomOriginConfig:
      HTTPSPort: 9443
      OriginProtocolPolicy: https-only
      OriginMtlsConfig:
        ClientCertificateArn: !Ref OriginClientCertificateArn
# All behaviors use managed CachingDisabled`,
  },
  {
    phase: 'Request', label: 'Upstream', path: 'client service',
    title: 'The exit node calls its configured service',
    detail: 'The exit node uses the service UUID to find its local export. It rebuilds <code>Host</code> from the configured origin and sends <code>GET /status?detail=1</code> to <code>api.example.com</code>.',
    auth: 'For HTTPS the exit node checks the upstream server name and certificate chain against public roots. Only the explicit workload option permits a separate bearer. A configured plain HTTP service has no TLS identity check.',
    file: client,
    snippet: `[exports."${service}"]
type = "http-forward"

[exports."${service}".proxy]
upstream = "https://api.example.com"`,
  },
  {
    phase: 'Reply', label: 'Response', path: 'service client edge relay curl',
    title: 'The response returns on the same stream',
    detail: 'The exit node sends the status, approved response headers and body through the existing data socket. The relay writes the response to the original HTTPS request. The control and data connections remain open for the next call.',
    auth: 'The reply stays bound to the admitted stream. No new inbound exit-node connection or bearer token is needed. The exit node does not follow redirects, and returns upstream cookies only for a service that allows them.',
    file: relay,
    snippet: `[http_forward]
profiles = ["http-proxy-v1"]
# Default cumulative body limits
request_body_bytes = 1048576
response_body_bytes = 16777216`,
  },
];

// Each pictogram has a 24-unit viewBox. The labels also work without icons.
const parts = {
  curl: ['Calling client', 'curl', 'M3 4h18v16H3z M6 9l3 3-3 3m6 0h5'],
  relay: ['Relay', '8443 / 9443', 'M3 4h18v6H3z M3 14h18v6H3z M6 7h1m-1 10h1 M15 7h3m-3 10h3'],
  edge: ['CloudFront', 'WSS · 443', 'M6 18a4.5 4.5 0 0 1-.3-9 6.5 6.5 0 0 1 12.8 1.5A3.8 3.8 0 0 1 18 18H6Z M9 13h6m-3-3 3 3-3 3'],
  client: ['Exit node', 'tunnel-exit-node', 'M4 4h16v12H4z M4 16l-2 4h20l-2-4m-10 2h4'],
  service: ['HTTP service', 'api.example.com', 'M3 4h18v16H3z M3 9h18M6 6.5h.3m2 0h.3 M10 12l-2 2.5 2 2.5m4-5 2 2.5-2 2.5'],
  redis: ['Redis', 'Catalog · TLS', 'M4 6a8 3 0 1 0 16 0 8 3 0 1 0-16 0v12a8 3 0 0 0 16 0V6M4 12a8 3 0 0 0 16 0'],
};

const escape = value => value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
const link = (path, label) => `<a href="${repo}${path}">${label}</a>`;
function node(id) {
  const [name, description, drawing] = parts[id];
  return `<div class="hp-node" data-node="${id}"><svg width="26" height="26" viewBox="0 0 24 24" aria-hidden="true"><path d="${drawing}"/></svg><strong>${name}</strong><small>${description}</small></div>`;
}

function wire(pair, vertical = false) {
  return `<div aria-hidden="true" class="hp-wire${vertical ? ' hp-branch' : ''}" data-wire="${pair}"><i></i></div>`;
}

function step({ phase, title, detail, auth, path, file, snippet, refusal, request }, i) {
  const [key, , stop, why] = refusal || [];
  return `<li class="hp-step" id="step-${i + 1}" data-path="${path}">
    <div class="hp-story">
      <p class="hp-stamp">${phase} &nbsp; / &nbsp; ${i + 1} of ${steps.length}</p>
      <h3>${title}</h3><p>${detail}</p>
      <h4>Who checks what</h4><p>${auth}</p>
      ${refusal ? `<div class="hp-stop" data-stop="${key}"${key === 'viewer' ? ' data-path="edge relay"' : ''}><strong>${stop}</strong><p>${why}</p></div>` : ''}
    </div>
    <div class="hp-config">
      ${request ? `<h4>Request headers</h4><pre><code>Authorization: Bearer $TOKEN
X-Exit-Node-ID: ${device}
X-Service-ID: ${service}</code></pre>` : ''}
      <h4>${link(file, file.split('/').pop())}</h4>
      <pre><code>${escape(snippet)}</code></pre>
    </div>
  </li>`.replace(/^ +$/gm, '');
}

function render() {
  return `<p class="lede">An exit node connects out through CloudFront. A calling client sends two IDs to the relay. Follow a request to the service and back, <a href="#envoy">explore workload auth with Envoy</a>, or <a href="#phone">try it on your phone</a>.</p>
  <section class="hp" aria-label="HTTP proxy walkthrough">
    <div class="hp-bar" hidden>
      <label for="hp-scenario">Scenario</label>
      <select id="hp-scenario"><option value="ok">Allowed request</option>${steps.filter(s => s.refusal).map(({ refusal: [key, label] }) => `<option value="${key}">${label}</option>`).join('')}</select>
      <button type="button" class="hp-play">Play</button>
      <button type="button" class="hp-prev">Back</button>
      <button type="button" class="hp-next">Next <span aria-hidden="true">→</span></button>
    </div>
    <div class="hp-map" role="group" aria-label="calling client, relay, CloudFront, exit node and HTTP service. Only the relay queries Redis.">
      ${node('curl')}${wire('curl relay')}${node('relay')}${wire('relay edge')}${node('edge')}${wire('edge client')}${node('client')}${wire('client service')}${node('service')}
      ${wire('relay redis', true)}${node('redis')}
      <span class="hp-status" role="status"></span><p class="hp-caption">Request &nbsp;·&nbsp; calling client → relay → CloudFront → exit node → service</p>
    </div>
    <nav class="hp-progress" aria-label="Walkthrough steps" hidden>${steps.map((s, i) => `<button type="button" aria-controls="step-${i+1}" aria-label="Step ${i+1}. ${s.title}"><b>${i+1}</b><span>${s.label}</span></button>`).join('')}</nav>
    <ol class="hp-steps">${steps.map(step).join('')}</ol>
  </section>
  <h2 id="phone">Try the live AWS demo</h2>
  <div class="hp-phone">
    <img src="/phone-qr.png" width="156" height="156" alt="QR code for https://demo.agentuplink.dev/">
    <div>
      <p><a href="https://demo.agentuplink.dev/">Open the live tester ↗</a> on your phone or laptop. You can also scan this QR code. It contains only the public web address. You need a few minutes with the person who invited you. No installation or admin password is required.</p>
      <ol>
        <li>Tap <strong>Try the hosted exit nodes</strong>. Share the eight digits privately with your host. Keep the page open while they approve your browser.</li>
        <li>Your host has three minutes to enter the code. If it expires, start again. While you wait, <a href="/docs/architecture" target="_blank" rel="noopener noreferrer">trace a sample request</a> in a separate tab.</li>
        <li>Leave <strong>Hosted group</strong> selected. Tap <strong>Run request</strong> twice and compare <strong>Previous reply</strong> with <strong>Latest reply</strong>.</li>
      </ol>
      <p>Two exit nodes share one AWS machine. The local HTTP services behind <strong>Hosted A</strong> and <strong>Hosted B</strong> reply as <code>aws-demo</code> and <code>aws-demo-replica</code>. Choose <strong>Laptop direct</strong> to reach <code>local-demo</code> on the prepared Mac. The enrolled process is <code>tunnel-exit-node</code>; if it’s offline, run <code>agentuplink-start</code> there.</p>
      <p>When other visitors use the group between calls, you may see the same node twice. Pick each hosted node directly to check both. If the optional gateway is available, choose <strong>Orders via Envoy</strong> and then <strong>Reports via Envoy</strong> to see how a workload token reaches a different service.</p>
      <p>Tap <strong>Sign out</strong> when you finish. The session lasts up to ten minutes.</p>
      <details><summary>Hosting the demo</summary><p>On the prepared Mac, run <code>agentuplink-check</code> to test the hosted group and both exit nodes. Then <a href="/agent-uplink-demo.pdf">share the one-page guest guide (PDF)</a>.</p><p>When your guest sends their code privately, confirm who sent it. Run <code>agentuplink-approve</code> in Terminal or double-click <strong>Approve phone.command</strong> in Finder and enter the code. Keep the enrollment password on the admin device.</p></details>
      <p>Have an invitation? <a href="https://demo.agentuplink.dev/enroll">Connect your computer ↗</a> to test a new exit node on its own or in a group. For your own deployment, <a href="/docs/configure">configure an exit node</a>.</p>
    </div>
  </div>
  <p>To compare response times through two hosted exits and a laptop, see <a href="/docs/production#load">HTTP load testing</a>. The operator runs the measurements separately from the guest walkthrough.</p>
  <h2>Try the request on your relay</h2>
  <p>This walkthrough runs entirely in your browser. The example below needs a running relay, an enrolled exit node and a token with <code>http:invoke</code>. Use Bash and curl with OpenSSL 3.5 or newer for hybrid TLS 1.3. Replace the relay hostname and catalog IDs before running the command. Enter the caller token at the hidden prompt.</p>
  <div class="hp-command"><button type="button" hidden>Copy curl</button><pre><code>${escape(statusCall)}</code></pre></div>
  <p>The relay consumes the routing headers and its relay bearer. In the optional Envoy flow below, a distinct <code>X-Authorization</code> workload bearer is forwarded only when both records opt in. The exit node chooses the origin from its service configuration. With this example, the service receives <code>GET https://api.example.com${target}</code>. To use another service, register it, grant access and configure its export on the exit node.</p>
  <section id="envoy" class="hp-envoy" aria-labelledby="hp-envoy-title">
    <div class="hp-envoy-head">
      <div>
        <p class="hp-envoy-kicker">WORKLOAD AUTH &nbsp;·&nbsp; SIMULATED</p>
        <h2 id="hp-envoy-title">Two bearers, four paths to one fixed vhost</h2>
        <p>Use the relay bearer to enter the tunnel and a separate workload OIDC JWT for the backend. The browser controls below model the auth decisions only. They do not call a live relay, Envoy, issuer or AWS STS.</p>
      </div>
      <div class="hp-envoy-controls" hidden>
        <label for="hp-envoy-scenario">Simulate a case</label>
        <select id="hp-envoy-scenario">
          <option value="orders">Orders vhost · allowed</option>
          <option value="reports">Reports vhost · allowed</option>
          <option value="denied">Relay denied · no grant</option>
          <option value="rejected">Envoy rejected · workload JWT</option>
          <option value="unavailable">Backend unavailable</option>
        </select>
        <label for="hp-envoy-exit-presence">Exit nodes online</label>
        <select id="hp-envoy-exit-presence">
          <option value="both">Exit node A + Exit node B</option>
          <option value="a-offline">Exit node B only</option>
          <option value="b-offline">Exit node A only</option>
          <option value="none">Neither exit node</option>
        </select>
        <label for="hp-envoy-envoy-presence">Envoy backends online</label>
        <select id="hp-envoy-envoy-presence">
          <option value="both">Envoy 1 + Envoy 2</option>
          <option value="one-offline">Envoy 2 only</option>
          <option value="two-offline">Envoy 1 only</option>
          <option value="none">Neither Envoy backend</option>
        </select>
        <button type="button" id="hp-envoy-dispatch">Dispatch sample request</button>
      </div>
    </div>
    <div class="hp-envoy-flow" role="group" aria-label="Calling client to relay to CloudFront to approved exit node to fixed Envoy to backend">
      <article class="hp-envoy-node" data-envoy-node="caller">
        <span class="hp-envoy-node-kicker">CALLING CLIENT</span><strong>Browser or CI</strong>
        <small><code>X-Exit-Node-ID</code> or <code>X-Exit-Node-Group-ID</code> + <code>X-Service-ID</code></small>
        <span class="hp-envoy-token hp-envoy-token-relay"><code>Authorization</code><small>relay bearer</small></span>
        <span class="hp-envoy-token hp-envoy-token-workload"><code>X-Authorization</code><small>optional workload OIDC JWT</small></span>
      </article>
      <span class="hp-envoy-arrow" aria-hidden="true">→</span>
      <article class="hp-envoy-node" data-envoy-node="relay">
        <span class="hp-envoy-node-kicker">RELAY :8443</span><strong>Tenant + grant</strong>
        <small>validates and consumes <code>Authorization</code></small>
        <small>passes <code>X-Authorization</code> only when opted in</small>
      </article>
      <span class="hp-envoy-arrow" aria-hidden="true">→</span>
      <article class="hp-envoy-node" data-envoy-node="cloudfront">
        <span class="hp-envoy-node-kicker">EDGE</span><strong>CloudFront</strong>
        <small>existing WSS path</small><small>viewer and origin TLS</small>
      </article>
      <span class="hp-envoy-arrow" aria-hidden="true">→</span>
      <article class="hp-envoy-node" data-envoy-node="device">
        <span class="hp-envoy-node-kicker">EXIT NODES A + B</span><strong>Approved tunnel-exit-node pair</strong>
        <small>each has an enrolled mTLS cert · <a href="/docs#rolling-mtls">rolling certs</a></small><small>fixed upstreams only</small>
      </article>
      <span class="hp-envoy-arrow" aria-hidden="true">→</span>
      <article class="hp-envoy-node" data-envoy-node="envoy">
        <span class="hp-envoy-node-kicker">ENVOY 1 + 2</span><strong>ext_authz pair</strong>
        <small>each checks the workload JWT</small><small>replaces <code>Authorization</code></small>
      </article>
      <span class="hp-envoy-arrow" aria-hidden="true">→</span>
      <article class="hp-envoy-node" data-envoy-node="backend">
        <span class="hp-envoy-node-kicker">BACKEND</span><strong data-envoy-backend>orders.demo.internal</strong>
        <small>Host selects the vhost</small><small>short-lived scoped auth</small>
      </article>
    </div>
    <div class="hp-envoy-routes" role="group" aria-label="Four active-active paths from two exit nodes to two Envoy backends">
      <div class="hp-envoy-routes-head"><strong>Active-active path set</strong><span>Each exit node can reach either Envoy backend.</span></div>
      <article class="hp-envoy-path" data-envoy-path="a-1" data-exit-node="a" data-envoy-backend-id="1">
        <span>PATH A → 1</span><strong>Exit node A → Envoy 1</strong><small>mTLS WSS via CloudFront · ext_authz · <code>127.0.0.1:10000</code></small>
      </article>
      <article class="hp-envoy-path" data-envoy-path="a-2" data-exit-node="a" data-envoy-backend-id="2">
        <span>PATH A → 2</span><strong>Exit node A → Envoy 2</strong><small>mTLS WSS via CloudFront · ext_authz · <code>127.0.0.1:10001</code></small>
      </article>
      <article class="hp-envoy-path" data-envoy-path="b-1" data-exit-node="b" data-envoy-backend-id="1">
        <span>PATH B → 1</span><strong>Exit node B → Envoy 1</strong><small>mTLS WSS via CloudFront · ext_authz · <code>127.0.0.1:10000</code></small>
      </article>
      <article class="hp-envoy-path" data-envoy-path="b-2" data-exit-node="b" data-envoy-backend-id="2">
        <span>PATH B → 2</span><strong>Exit node B → Envoy 2</strong><small>mTLS WSS via CloudFront · ext_authz · <code>127.0.0.1:10001</code></small>
      </article>
    </div>
    <p class="hp-envoy-routing-note">Members share <code>exit_node_group_id</code> in the catalog, while grants stay per exit node. The relay selects an online, granted exit node with a free request slot on this relay. A full exit can be skipped before dispatch. Each exit node uses round-robin selection across its two gateways. It may try the other gateway only if the connection fails before HTTP is sent. A request is never retried after the exit node starts sending it upstream.</p>
    <p id="hp-envoy-status" class="hp-envoy-status" role="status" aria-live="polite">Orders request accepted. Envoy ext_authz returns short-lived scoped authorization for <code>orders.demo.internal</code>; nothing is returned to the calling client.</p>
    <div class="hp-envoy-legs" aria-label="Authorization checks by leg">
      <div data-envoy-leg="relay"><strong>Relay leg</strong><p><code>Authorization</code> is the relay bearer. The relay validates tenant and grant, consumes it, and does not send it to the exit node.</p></div>
      <div data-envoy-leg="tunnel"><strong>Tunnel leg</strong><p>The approved exit node authenticates with mTLS. When the grant and export allow it, the relay sends the workload bearer over WSS and the exit node maps <code>X-Authorization</code> to <code>Authorization</code> for Envoy.</p></div>
      <div data-envoy-leg="envoy"><strong>Envoy leg</strong><p>HTTP ext_authz checks issuer, signature, audience, expiry and subject policy, then replaces the workload <code>Authorization</code> with a new, short-lived bearer for the downstream service.</p></div>
    </div>
    <div class="hp-envoy-configs">
      <div class="hp-envoy-config">
        <h3>Relay catalog opt-in</h3>
        <pre><code>[service]
id = "${service}"
type = "http-forward"
http_forward_profile = "http-proxy-v1"
forward_authorization = true</code></pre>
      </div>
      <div class="hp-envoy-config">
        <h3>Exit-node export opt-in</h3>
        <pre><code>[exports."${service}".proxy]
upstreams = ["http://127.0.0.1:10000", "http://127.0.0.1:10001"]
host_header = "<span data-envoy-host>orders.demo.internal</span>"
forward_authorization = true</code></pre>
      </div>
    </div>
    <p class="hp-envoy-boundary">Both exit nodes use the same ordered upstream list and <code>Host</code> value. This synthetic demo uses plain loopback HTTP. Real HA on independent hosts needs HTTPS on both upstreams rather than one shared host, with each exit node verifying the configured TLS identity. The calling client cannot choose the scheme, port, path prefix or <code>Host</code>. See <a href="/docs/configure">Configure an exit node</a>, <a href="/docs/tenant-routing">tenant routing</a> and ${link(envoyExample, 'the Envoy example')}. AWS STS is a conceptual comparison only.</p>
    <dl class="hp-envoy-outcomes" aria-label="Workload authorization outcomes without JavaScript">
      <div><dt>Orders allowed</dt><dd>Relay consumes its bearer, Envoy authorizes the workload JWT and the fixed orders vhost receives new scoped authorization.</dd></div>
      <div><dt>Reports allowed</dt><dd>The same relay path selects <code>reports.demo.internal</code>; the fixed Host value changes, not the calling client's authority.</dd></div>
      <div><dt>Relay denied</dt><dd>Tenant or grant validation fails before dispatch. The workload bearer never leaves the relay.</dd></div>
      <div><dt>Workload rejected</dt><dd>Envoy ext_authz rejects the synthetic CI JWT. No backend call and no token return to the calling client.</dd></div>
      <div><dt>Backend unavailable</dt><dd>Envoy has no healthy backend. The request stops without a backend call or a token return to the calling client.</dd></div>
    </dl>
  </section>
  <section id="groups" class="hp-ha" aria-labelledby="hp-ha-title">
    <div class="hp-ha-head">
      <div>
        <p class="hp-ha-kicker">ACTIVE-ACTIVE &nbsp;·&nbsp; SIMULATED</p>
        <h2 id="hp-ha-title">One group, two authorized exit nodes</h2>
        <p>Replace <code>X-Exit-Node-ID</code> with <code>X-Exit-Node-Group-ID</code>. Keep the same <code>X-Service-ID</code>. The relay chooses an authorized online exit node for each new request.</p>
      </div>
      <div class="hp-ha-controls" hidden>
        <label for="hp-ha-presence">Online members</label>
        <select id="hp-ha-presence">
          <option value="both">Exit node A + Exit node B</option>
          <option value="a-offline">Exit node B only</option>
          <option value="b-offline">Exit node A only</option>
          <option value="none">Neither exit node</option>
        </select>
        <button type="button" class="hp-ha-send">Send request</button>
      </div>
    </div>
    <p class="hp-ha-note">This browser-only example is simulated. Change which exit nodes are online, then send a request.</p>
    <div class="hp-ha-flow" role="group" aria-label="Simulated relay dispatch to active-active exit-node members">
      <div class="hp-ha-relay"><span class="hp-ha-icon" aria-hidden="true">↔</span><strong>Relay</strong><small>round robin</small></div>
      <div class="hp-ha-link" aria-hidden="true"><i></i></div>
      <div class="hp-ha-members">
        <article class="hp-ha-member" data-member="a" aria-label="Exit node A">
          <div><strong>Exit node A</strong><span class="hp-ha-member-state">Online</span></div>
          <small>own certificate · own ID · two sockets</small>
          <code>${device}</code>
        </article>
        <article class="hp-ha-member" data-member="b" aria-label="Exit node B">
          <div><strong>Exit node B</strong><span class="hp-ha-member-state">Online</span></div>
          <small>own certificate · own ID · two sockets</small>
          <code>${deviceB}</code>
        </article>
      </div>
    </div>
    <p class="hp-ha-status" role="status" aria-live="polite">Both exit nodes are online. Requests alternate between Exit node A and Exit node B. No request is replayed after dispatch.</p>
    <div class="hp-ha-records">
      <h3>Same group and service, separate exit-node trust records</h3>
      <p>Give each exit node its own ID, mTLS key and certificate, and an exact per-exit-node Redis grant for <code>http:invoke</code>. Register the same service on both exit nodes. Add the following group ID to each <code>[service]</code> section.</p>
      <pre><code>exit_node_group_id = "${group}"</code></pre>
      <p>Each exit node opens its own two sockets to the relay. Its export maps the shared service ID to its own configured origin.</p>
      <pre><code>${escape(groupCall)}</code></pre>
      <p>See <a href="/docs/tenant-routing">tenant routing</a>, ${link('docs/http-proxy.md#active-active-client-groups', 'group registration and failure behavior')} and ${link('docs/device-certificate-lifecycle.md', 'how each key binds to one exit node')}.</p>
    </div>
    <dl class="hp-ha-outcomes" aria-label="Active-active outcomes without JavaScript">
      <div><dt>Both online</dt><dd>New requests alternate between A and B.</dd></div>
      <div><dt>Exit node A offline</dt><dd>Exit node B receives the next request. An already dispatched request is never replayed.</dd></div>
      <div><dt>Exit node B offline</dt><dd>Exit node A receives the next request. The group and service headers do not change.</dd></div>
      <div><dt>Neither online</dt><dd>The relay returns HTTP 503 before dispatch.</dd></div>
    </dl>
  </section>
  <h2>Match the four configurations</h2>
  <dl class="hp-files">${[
    [client, 'The exit node connects to the distribution. Each service UUID maps to one fixed HTTP or HTTPS origin.'],
    [relay, 'The two listeners use distinct authentication rules. The relay trusts the exit-node CA and the pinned CloudFront origin key separately.'],
    [catalog, 'The exit-node certificate, service and user grant must agree with the two selectors and the token subject.'],
    [aws, 'The distribution forwards exit-node upgrades only. The demo places the relay and its local TLS Redis on one EC2 host.'],
  ].map(([file, description]) => `<div><dt>${link(file, file.split('/').pop())}</dt><dd>${description}</dd></div>`).join('')}</dl>
  <p>Read the ${link('deploy/aws/README.md', 'AWS demo guide')} for setup, costs and cleanup. See <a href="/docs/architecture">Architecture</a> for the private HTTP/3 link used when a different relay owns the exit node.</p>`;
}
module.exports = { render };
