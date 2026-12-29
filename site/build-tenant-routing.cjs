// Build-time content for the tenant routing walkthrough. The page is a
// browser-only explanation and never handles a real credential or request.
const repo = 'https://github.com/andymac4182/agentuplink/blob/main/';
const tenant = '11111111-1111-4111-8111-111111111111';
const otherTenant = '22222222-2222-4222-8222-222222222222';
const device = '33333333-3333-4333-8333-333333333333';
const deviceB = '44444444-4444-4444-8444-444444444444';
const group = '77777777-7777-4777-8777-777777777777';
const service = '88888888-8888-4888-8888-888888888888';

const escape = value => value
  .replaceAll('&', '&amp;')
  .replaceAll('<', '&lt;')
  .replaceAll('>', '&gt;');
const code = value => '<pre><code>' + escape(value) + '</code></pre>';
const link = (path, label = path) => '<a href="' + repo + path + '">' + escape(label) + '</a>';
const localLink = (path, label) => '<a href="' + path + '">' + escape(label) + '</a>';

const directHeaders = [
  'Authorization: Bearer <relay-bearer>',
  'X-Exit-Node-ID: ' + device,
  'X-Service-ID: ' + service,
].join('\n');
const groupHeaders = [
  'Authorization: Bearer <relay-bearer>',
  'X-Exit-Node-Group-ID: ' + group,
  'X-Service-ID: ' + service,
].join('\n');

const stages = [
  {
    label: 'Calling client',
    title: 'The calling client supplies a relay credential and selectors',
    body: 'The HTTP caller sends a relay bearer in <code>Authorization</code>. It chooses one exact <code>device_id</code> with <code>X-Exit-Node-ID</code>, or one active-active group with <code>X-Exit-Node-Group-ID</code>. It also sends <code>X-Service-ID</code>. There is no tenant header in this contract.',
    source: link('docs/http-proxy.md', 'HTTP proxy selectors'),
  },
  {
    label: 'OIDC',
    title: 'The relay verifies the calling identity',
    body: 'The relay verifies the token signature and checks the <code>iss</code>, <code>aud</code>, <code>exp</code> and <code>sub</code> claims. It splits <code>scope</code> and requires <code>http:invoke</code> for this route. The pair <code>(iss, sub)</code> is resolved to a durable principal and tenant membership. A caller-supplied tenant value is not trusted.',
    source: link('crates/tunnel-catalog/src/oidc.rs', 'OIDC verifier'),
  },
  {
    label: 'Catalog',
    title: 'Redis checks one tenant-scoped relationship',
    body: 'The catalog joins the verified tenant and principal to the selected service and exit node. It checks the exact grant for <code>http:invoke</code>. A grant replacement advances its revision atomically in the catalog, while each request still takes a fresh bounded authorization snapshot. Redis stores these records and revisions. It does not store the signed bearer as an OIDC authority.',
    source: link('crates/tunnel-catalog/src/lib.rs', 'catalog contract') + ' and ' + link('crates/tunnel-catalog/src/redis.rs', 'Redis catalog'),
  },
  {
    label: 'Selector',
    title: 'Direct and group selectors have different reach',
    body: 'A direct selector names one exact <code>device_id</code> and never fails over to a sibling. A group selector matches active service records carrying the same <code>exit_node_group_id</code>. The relay lists only records visible to this principal, checks each exact grant, sorts eligible IDs and keeps a bounded round-robin position for this tenant, principal, group and service. It reserves one slot on the next eligible exit with room on this relay. If all preferred members are full, it returns HTTP 429 before dispatch.',
    source: link('crates/tunnel-relay-engine/src/http/forward.rs', 'HTTP selector parsing') + ' and ' + link('crates/tunnel-relay-engine/src/http/exit_node_group.rs', 'group selection'),
  },
  {
    label: 'Live owner',
    title: 'A selected exit node must have a fresh owner claim',
    body: 'Being listed in Redis does not mean that an exit node is online. Its live owner claim carries the deployment incarnation, tenant, device, node, boot, session, epoch and <code>lease_expires_at</code>. Exact-token renewal, node fences and a fresh local or peer owner check keep a stale process from dispatching.',
    source: link('crates/tunnel-catalog/src/types.rs', 'owner claim types') + ' and ' + link('docs/cluster.md', 'cluster ownership'),
  },
  {
    label: 'Dispatch',
    title: 'The exit node uses its fixed service origin',
    body: 'The selected <code>tunnel-exit-node</code> maps the service ID to a configured origin or a pool of Envoys. The catalog field remains <code>device_id</code>. The relay consumes its own bearer and routing selectors before dispatch. <code>X-Authorization</code> is a separate optional application credential and passes only through an explicit service and export opt-in. It is not the relay bearer.',
    source: link('crates/tunnel-exit-node/src/main.rs', 'tunnel-exit-node') + ', ' + localLink('/docs/http-proxy#envoy', 'workload auth with Envoy') + ' and ' + localLink('/docs#rolling-mtls', 'rolling mTLS'),
  },
];

const cases = [
  {
    id: 'allowed-group',
    label: 'Allowed group',
    status: 'Allowed group request',
    path: 'tenant-alpha / group / service',
    text: 'The token maps to tenant alpha, <code>' + tenant + '</code>, and principal <code>demo-user-7</code>. Both exit nodes carry the same group and service records, and this principal has a separate exact grant for each one. The relay selects one eligible <code>device_id</code> for this request.',
  },
  {
    id: 'direct',
    label: 'Direct scope',
    status: 'Direct request stays scoped',
    path: 'tenant-alpha / one device / service',
    text: 'The direct header names <code>' + device + '</code>. Only that exit node is checked. If it is offline or revoked, the request stops. A direct call never silently switches to <code>' + deviceB + '</code>.',
  },
  {
    id: 'same-label',
    label: 'Same label elsewhere',
    status: 'Other tenant is isolated',
    path: 'tenant-beta / same label / separate records',
    text: 'Tenant beta, <code>' + otherTenant + '</code>, may use the same display label and even the same synthetic group UUID. The verified beta identity sees beta records and grants only. Copying an alpha selector does not cross the tenant boundary.',
  },
  {
    id: 'offline',
    label: 'Member offline',
    status: 'Fresh group selection skips an offline member',
    path: 'tenant-alpha / group / live owner check',
    text: 'If exit node A has no live owner, an expired lease or no verified peer route, exit node B can receive the next new request when its own grant and owner claim pass. The relay does not replay an already dispatched request. If no authorized member is online, the result is HTTP 503 before dispatch.',
  },
  {
    id: 'revoked',
    label: 'Revoked member',
    status: 'Revocation removes a member from fresh admission',
    path: 'tenant-alpha / grant or credential revoked',
    text: 'A fresh catalog read excludes a revoked grant, device or credential. B can still receive a group request only with its own active exact grant. If no authorized member remains, the relay answers without dispatch. Revocation does not retroactively cancel work that was already admitted.',
  },
  {
    id: 'cross-tenant',
    label: 'Cross-tenant attempt',
    status: 'Cross-tenant selectors are denied',
    path: 'tenant-beta identity / alpha selectors',
    text: 'A beta token for <code>' + otherTenant + '</code> paired with alpha selectors cannot authorize alpha records. The catalog repeats tenant predicates for identity, service, exit node and grant before a stream opens. A made-up <code>X-Tenant-ID</code> is not an authority input and is not accepted as a shortcut.',
  },
];

function stage(item, index) {
  return '<li class="tr-stage" data-tr-stage="' + (index + 1) + '">' +
    '<span class="tr-stage-number" aria-hidden="true">' + (index + 1) + '</span>' +
    '<div><p class="tr-stage-label">' + escape(item.label) + '</p><h3>' + item.title + '</h3><p>' + item.body + '</p><p class="tr-source">Source ' + item.source + '</p></div>' +
    '</li>';
}

function scenario(item) {
  return '<article class="tr-case" data-tr-case="' + item.id + '" data-tr-path="' + item.path + '">' +
    '<p class="tr-case-label">' + escape(item.status) + '</p>' +
    '<h4>' + escape(item.label) + '</h4>' +
    '<p>' + item.text + '</p>' +
    '</article>';
}

function render() {
  const config = [
    '[service]',
    'type = "http-forward"',
    'http_forward_profile = "http-proxy-v1"',
    'exit_node_group_id = "' + group + '"',
    'operations = ["http:invoke"]',
  ].join('\n');
  return [
    '<p class="lede">Tenant routing starts with a verified calling identity and ends at one authorized service on an enrolled exit node. Headers choose a scoped record. They never choose a tenant.</p>',
    '<section class="tr" aria-labelledby="tr-title">',
    '  <div class="tr-heading">',
    '    <div>',
    '      <p class="tr-kicker">TENANT ROUTING &nbsp;·&nbsp; BROWSER TRACE</p>',
    '      <h2 id="tr-title">Who may reach which exit node</h2>',
    '      <p>The examples use synthetic IDs. The controls change the explanation only. They do not call a relay, Redis, an issuer or an exit node.</p>',
    '    </div>',
    '    <div class="tr-controls" data-tr-controls hidden>',
    '      <label for="tr-scenario">Trace a case</label>',
    '      <select id="tr-scenario">',
    cases.map(item => '        <option value="' + item.id + '">' + escape(item.label) + '</option>').join('\n'),
    '      </select>',
    '    </div>',
    '  </div>',
    '',
    '  <div class="tr-route" role="group" aria-label="Calling client to relay and Redis to an exit node and fixed service">',
    '    <div class="tr-route-node" data-tr-node="caller"><strong>Calling client</strong><small>OIDC bearer</small></div>',
    '    <span class="tr-route-arrow" aria-hidden="true">→</span>',
    '    <div class="tr-route-node" data-tr-node="relay"><strong>Relay</strong><small>verify and select</small></div>',
    '    <span class="tr-route-arrow" aria-hidden="true">→</span>',
    '    <div class="tr-route-node" data-tr-node="exit"><strong>Exit node</strong><small>tunnel-exit-node</small></div>',
    '    <span class="tr-route-arrow" aria-hidden="true">→</span>',
    '    <div class="tr-route-node" data-tr-node="service"><strong>Fixed service</strong><small>configured origin</small></div>',
    '    <div class="tr-route-redis" data-tr-node="redis"><strong>Redis catalog</strong><small>tenant-scoped records</small></div>',
    '  </div>',
    '',
    '  <div class="tr-headers">',
    '    <div class="tr-card">',
    '      <p class="tr-card-label">Direct request</p>',
    '      <p>One exact exit node. No sibling failover.</p>',
    '      ' + code(directHeaders),
    '    </div>',
    '    <div class="tr-card">',
    '      <p class="tr-card-label">Active-active request</p>',
    '      <p>One group. Each member still needs its own grant.</p>',
    '      ' + code(groupHeaders),
    '    </div>',
    '    <div class="tr-card tr-card-boundary">',
    '      <p class="tr-card-label">Separate application credential</p>',
    '      <p><code>Authorization</code> enters the relay. <code>X-Authorization</code> is an optional app credential for an opted-in fixed upstream.</p>',
    '      <p>Envoy can validate <code>X-Authorization</code> and replace it with short-lived backend authorization. It never turns the relay bearer into an app credential.</p>',
    '      ' + code('X-Authorization: Bearer <app-credential>'),
    '    </div>',
    '  </div>',
    '',
    '  <div class="tr-config">',
    '    <p class="tr-card-label">Group membership is a service fact</p>',
    '    <p>Register each exit node separately. The shared group value does not grant access and does not replace the per-device grant.</p>',
    '    ' + code(config),
    '    <p class="tr-source">See ' + link('docs/http-proxy.md#active-active-exit-node-groups', 'group registration') + ' and ' + link('crates/tunnel-relay/src/provisioning.rs', 'catalog provisioning') + '.</p>',
    '  </div>',
    '',
    '  <ol class="tr-stages" aria-label="Tenant routing gates">',
    stages.map(stage).join('\n'),
    '  </ol>',
    '',
    '  <div class="tr-outcomes">',
    '    <div class="tr-outcomes-heading">',
    '      <div><p class="tr-kicker">SYNTHETIC OUTCOMES</p><h3>Change one condition</h3></div>',
    '      <p class="tr-status" data-tr-status role="status" aria-live="polite">Allowed group request</p>',
    '    </div>',
    '    <p class="tr-path" data-tr-path>tenant-alpha / group / service</p>',
    '    <div class="tr-case-list">',
    cases.map(scenario).join('\n'),
    '    </div>',
    '  </div>',
    '</section>',
    '',
    '<h2>What “claims in Redis” means</h2>',
    '<p>The signed OIDC bearer is checked by the relay and is not copied into the catalog. Redis stores durable tenant, principal, exit-node, service and grant records, plus ephemeral owner claims used for liveness and fencing. The owner claim is a time-limited coordination record, not a new OIDC claim and not proof that a request completed.</p>',
    '<p>For a group request the relay uses the verified tenant and principal as part of the selection scope. It checks the group capability, the service profile, the exact <code>http:invoke</code> grant and a live owner before opening a stream. A response can still be unknown after dispatch, so this route never promises replay safety for side effects.</p>',
    '<p>Read ' + link('docs/http-proxy.md', 'the HTTP proxy contract') + ', ' + link('docs/cluster.md', 'cluster ownership') + ' and ' + link('crates/tunnel-authority-core/src/lib.rs', 'verified identity types') + '. The separate workload path is explained in <a href="/docs/http-proxy#envoy">HTTP proxy Envoy auth</a>, and device certificate rotation is covered by <a href="/docs#rolling-mtls">rolling mTLS</a>.</p>',
  ].join('\n');
}

module.exports = { render };
