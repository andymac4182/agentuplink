// Build-time content for the HTTP proxy walkthrough. Each step describes
// the active path in travel order. The browser only selects existing content.
const repo = 'https://github.com/andymac4182/agentuplink/blob/main/';
const device = '33333333-3333-4333-8333-333333333333';
const deviceB = '44444444-4444-4444-8444-444444444444';
const group = '77777777-7777-4777-8777-777777777777';
const service = '88888888-8888-4888-8888-888888888888';
const client = 'examples/http-proxy-client.toml';
const relay = 'examples/cloudfront-relay.toml';
const catalog = 'examples/m6-catalog-proxy.toml';
const aws = 'deploy/aws/http-proxy.yaml';
const target = '/status?detail=1';
const curl = `curl 'https://relay.example.test:8443${target}' \\
  -H 'X-Client-ID: ${device}' \\
  -H 'X-Service-ID: ${service}' \\
  -H @- <<EOF
Authorization: Bearer $TOKEN
EOF`;

const steps = [
  {
    phase: 'Connect', label: 'Viewer TLS', path: 'client edge',
    title: 'The device opens the tunnel',
    detail: 'The client makes an outbound WebSocket connection to CloudFront on port 443. Nothing needs to listen for inbound connections on the device.',
    auth: 'The client checks the CloudFront hostname and server certificate. The device proves it holds its private key. In passthrough mode CloudFront leaves the decision to trust the device to the relay.',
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
    title: 'The relay checks the device identity',
    detail: 'The relay verifies the viewer chain on every WebSocket upgrade. After the control socket sends <code>HELLO</code>, the relay checks enrollment and issues a short-lived, single-use ticket for the data socket.',
    auth: 'The device CA, certificate validity, client usage and device URI must check out. The relay matches the enrolled key in Redis. The second socket needs the same device identity and the ticket. Each replacement repeats these checks.',
    file: catalog,
    snippet: `[device]
id = "${device}"
display_name = "Trial device"
certificate = "device-cert.pem"`,
    refusal: ['viewer', 'Untrusted device', 'The relay refuses the viewer certificate', 'CloudFront can pass through a certificate from an unknown issuer. The relay returns 403 before the WebSocket upgrade. There is no control session or data ticket.'],
  },
  {
    phase: 'Request', label: 'Caller', path: 'curl relay',
    title: 'curl calls the relay directly',
    detail: 'The URL contains the service path and query. <code>X-Client-ID</code> selects the device and <code>X-Service-ID</code> selects its export. The caller never supplies an upstream hostname.',
    auth: 'curl verifies the relay’s HTTPS certificate on port 8443. The relay checks the bearer token’s signature using the issuer’s public keys, then checks the issuer, audience, expiry and the <code>http:invoke</code> scope.',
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
    detail: 'The relay looks up this exact device and service under the caller’s tenant. The service record selects the HTTP profile. Redis stores permissions and ownership. The HTTP body stays out of Redis.',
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
    refusal: ['grant', 'No service grant', 'The request stops at the relay', 'The token is valid, but this user has no grant for the selected pair. The relay refuses the call before opening a stream. The device and upstream receive nothing.'],
  },
  {
    phase: 'Request', label: 'Tunnel', path: 'relay edge client',
    title: 'The request travels down the open socket',
    detail: 'The relay opens one logical stream on the existing data connection. The method, path, query, approved headers and body travel through CloudFront to the client. CloudFront sees WebSocket frames on the connection the device opened earlier.',
    auth: 'The relay consumes the caller token and both routing headers. It does not send them or cookies to the service. The device admits only a configured export. CloudFront terminates TLS, so it is part of the trusted path.',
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
    title: 'The client calls its configured service',
    detail: 'The device uses the service UUID to find its local export. It rebuilds <code>Host</code> from the configured origin and sends <code>GET /status?detail=1</code> to <code>api.example.com</code>.',
    auth: 'For HTTPS the client checks the upstream server name and certificate chain against public roots. It supplies no application credentials. A configured plain HTTP service has no TLS identity check.',
    file: client,
    snippet: `[exports."${service}"]
type = "http-forward"

[exports."${service}".proxy]
upstream = "https://api.example.com"`,
  },
  {
    phase: 'Reply', label: 'Response', path: 'service client edge relay curl',
    title: 'The response returns on the same stream',
    detail: 'The client sends the status, approved response headers and body through the existing data socket. The relay writes the response to the original HTTPS request. The control and data connections remain open for the next call.',
    auth: 'The reply stays bound to the admitted stream. No new inbound device connection or bearer token is needed. The client does not follow redirects or return upstream cookies.',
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
  curl: ['curl', 'Caller', 'M3 4h18v16H3z M6 9l3 3-3 3m6 0h5'],
  relay: ['Relay', '8443 / 9443', 'M3 4h18v6H3z M3 14h18v6H3z M6 7h1m-1 10h1 M15 7h3m-3 10h3'],
  edge: ['CloudFront', 'WSS · 443', 'M6 18a4.5 4.5 0 0 1-.3-9 6.5 6.5 0 0 1 12.8 1.5A3.8 3.8 0 0 1 18 18H6Z M9 13h6m-3-3 3 3-3 3'],
  client: ['Client', 'Device', 'M4 4h16v12H4z M4 16l-2 4h20l-2-4m-10 2h4'],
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
X-Client-ID: ${device}
X-Service-ID: ${service}</code></pre>` : ''}
      <h4>${link(file, file.split('/').pop())}</h4>
      <pre><code>${escape(snippet)}</code></pre>
    </div>
  </li>`.replace(/^ +$/gm, '');
}

function render() {
  return `<p class="lede">A device connects out through CloudFront. A caller sends two IDs to the relay. Follow one HTTP request to the service and back.</p>
  <section class="hp" aria-label="HTTP proxy walkthrough">
    <div class="hp-bar" hidden>
      <label for="hp-scenario">Scenario</label>
      <select id="hp-scenario"><option value="ok">Allowed request</option>${steps.filter(s => s.refusal).map(({ refusal: [key, label] }) => `<option value="${key}">${label}</option>`).join('')}</select>
      <button type="button" class="hp-play">Play</button>
      <button type="button" class="hp-prev">Back</button>
      <button type="button" class="hp-next">Next <span aria-hidden="true">→</span></button>
    </div>
    <div class="hp-map" role="group" aria-label="curl, relay, CloudFront, client and HTTP service. Only the relay queries Redis.">
      ${node('curl')}${wire('curl relay')}${node('relay')}${wire('relay edge')}${node('edge')}${wire('edge client')}${node('client')}${wire('client service')}${node('service')}
      ${wire('relay redis', true)}${node('redis')}
      <span class="hp-status" role="status"></span><p class="hp-caption">Request &nbsp;·&nbsp; curl → relay → CloudFront → client → service</p>
    </div>
    <nav class="hp-progress" aria-label="Walkthrough steps" hidden>${steps.map((s, i) => `<button type="button" aria-controls="step-${i+1}" aria-label="Step ${i+1}. ${s.title}"><b>${i+1}</b><span>${s.label}</span></button>`).join('')}</nav>
    <ol class="hp-steps">${steps.map(step).join('')}</ol>
  </section>
  <h2 id="phone">Try it from a phone</h2>
  <div class="hp-phone">
    <img src="/phone-qr.png" width="156" height="156" alt="QR code for https://demo.agentuplink.dev/">
    <div>
      <p><a href="https://demo.agentuplink.dev/">Open the live tester ↗</a> or scan the code. The QR opens the page. Only the demo operator can approve a phone.</p>
      <ol>
        <li>Tap <strong>Pair this phone</strong>. Enter the eight digits in <strong>Approve phone.command</strong> on the operator’s Mac.</li>
        <li>Select <strong>Hosted group</strong> and tap <strong>Run request</strong> twice. The response names the client that handled each call.</li>
      </ol>
      <p>Each session lasts up to ten minutes. This pilot uses synthetic status services.</p>
    </div>
  </div>
  <h2>Try the request on your relay</h2>
  <p>This walkthrough runs entirely in your browser. The example below needs a running relay, an enrolled client and a token with <code>http:invoke</code>. Set <code>TOKEN</code> in your shell, replace the relay hostname and use your catalog IDs.</p>
  <div class="hp-command"><button type="button" hidden>Copy curl</button><pre><code>${escape(curl)}</code></pre></div>
  <p>The relay consumes both headers. The device chooses the origin from its service configuration. With this example, the service receives <code>GET https://api.example.com${target}</code>. To use another service, register it, grant access and configure its export on the client.</p>
  <section id="groups" class="hp-ha" aria-labelledby="hp-ha-title">
    <div class="hp-ha-head">
      <div>
        <p class="hp-ha-kicker">ACTIVE-ACTIVE &nbsp;·&nbsp; SIMULATED</p>
        <h2 id="hp-ha-title">One group, two authorized clients</h2>
        <p>Replace <code>X-Client-ID</code> with <code>X-Client-Group-ID</code>. Keep the same <code>X-Service-ID</code>. The relay chooses an authorized online client for each new request.</p>
      </div>
      <div class="hp-ha-controls" hidden>
        <label for="hp-ha-presence">Online members</label>
        <select id="hp-ha-presence">
          <option value="both">Client A + Client B</option>
          <option value="a-offline">Client B only</option>
          <option value="b-offline">Client A only</option>
          <option value="none">Neither client</option>
        </select>
        <button type="button" class="hp-ha-send">Send request</button>
      </div>
    </div>
    <p class="hp-ha-note">This browser-only example is simulated. Change which clients are online, then send a request.</p>
    <div class="hp-ha-flow" role="group" aria-label="Simulated relay dispatch to active-active client members">
      <div class="hp-ha-relay"><span class="hp-ha-icon" aria-hidden="true">↔</span><strong>Relay</strong><small>round robin</small></div>
      <div class="hp-ha-link" aria-hidden="true"><i></i></div>
      <div class="hp-ha-members">
        <article class="hp-ha-member" data-member="a" aria-label="Client A">
          <div><strong>Client A</strong><span class="hp-ha-member-state">Online</span></div>
          <small>own certificate · own ID · two sockets</small>
          <code>${device}</code>
        </article>
        <article class="hp-ha-member" data-member="b" aria-label="Client B">
          <div><strong>Client B</strong><span class="hp-ha-member-state">Online</span></div>
          <small>own certificate · own ID · two sockets</small>
          <code>${deviceB}</code>
        </article>
      </div>
    </div>
    <p class="hp-ha-status" role="status" aria-live="polite">Both clients are online. Requests alternate between Client A and Client B. No request is replayed after dispatch.</p>
    <div class="hp-ha-records">
      <h3>Same group and service, separate trust records</h3>
      <p>Give each client its own ID, mTLS key and certificate, and an exact per-device Redis grant for <code>http:invoke</code>. Register the same service on both devices. Add the following group ID to each <code>[service]</code> section.</p>
      <pre><code>client_group_id = "${group}"</code></pre>
      <p>Each device opens its own two sockets to the relay. Its export maps the shared service ID to its own configured origin.</p>
      <pre><code>${escape(curl.replace('X-Client-ID: ' + device, 'X-Client-Group-ID: ' + group))}</code></pre>
      <p>See ${link('docs/http-proxy.md#active-active-client-groups', 'group registration and failure behavior')} and ${link('docs/device-certificate-lifecycle.md', 'how each key binds to one device')}.</p>
    </div>
    <dl class="hp-ha-outcomes" aria-label="Active-active outcomes without JavaScript">
      <div><dt>Both online</dt><dd>New requests alternate between A and B.</dd></div>
      <div><dt>Client A offline</dt><dd>Client B receives the next request. An already dispatched request is never replayed.</dd></div>
      <div><dt>Client B offline</dt><dd>Client A receives the next request. The group and service headers do not change.</dd></div>
      <div><dt>Neither online</dt><dd>The relay returns HTTP 503 before dispatch.</dd></div>
    </dl>
  </section>
  <h2>Match the four configurations</h2>
  <dl class="hp-files">${[
    [client, 'The client connects to the distribution. Each service UUID maps to one fixed HTTP or HTTPS origin.'],
    [relay, 'The two listeners use distinct authentication rules. The relay trusts the device CA and the pinned CloudFront origin key separately.'],
    [catalog, 'The device certificate, service and user grant must agree with the two selectors and the token subject.'],
    [aws, 'The distribution forwards device upgrades only. The demo places the relay and its local TLS Redis on one EC2 host.'],
  ].map(([file, description]) => `<div><dt>${link(file, file.split('/').pop())}</dt><dd>${description}</dd></div>`).join('')}</dl>
  <p>Read the ${link('deploy/aws/README.md', 'AWS demo guide')} for setup, costs and cleanup. See <a href="/docs/architecture">Architecture</a> for the private HTTP/3 link used when a different relay owns the device.</p>`;
}
module.exports = { render };
