// Build-time article body for company administrators. This module has no
// runtime dependencies and never handles credentials or makes a network call.
const exitNode = '33333333-3333-4333-8333-333333333333';
const group = '77777777-7777-4777-8777-777777777777';
const service = '88888888-8888-4888-8888-888888888888';

const escape = value => String(value)
  .replaceAll('&', '&amp;')
  .replaceAll('<', '&lt;')
  .replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;');

const code = value => '<pre><code>' + escape(value) + '</code></pre>';
const link = (href, label = href) => '<a href="' + href + '">' + escape(label) + '</a>';

const directHeaders = [
  'Authorization: Bearer <relay-bearer>',
  'X-Exit-Node-ID: ' + exitNode,
  'X-Service-ID: ' + service,
].join('\n');

const groupHeaders = [
  'Authorization: Bearer <relay-bearer>',
  'X-Exit-Node-Group-ID: ' + group,
  'X-Service-ID: ' + service,
].join('\n');

const relayDryRun = [
  'tunnel-relay add-service --config /etc/agent-tunnel/relay.toml \\',
  '  --records /etc/agent-tunnel/service.toml --dry-run',
  'tunnel-relay set-grant --config /etc/agent-tunnel/relay.toml \\',
  '  --records /etc/agent-tunnel/grant.toml --dry-run',
  'tunnel-relay provision-catalog --config /etc/agent-tunnel/relay.toml \\',
  '  --records /etc/agent-tunnel/catalog.toml --dry-run',
].join('\n');

function row(cells) {
  return '<tr>' + cells.map(cell => '<td>' + cell + '</td>').join('') + '</tr>';
}

function render() {
  return [
    '<p class="lede">An organization deployment gives each calling identity only the exit nodes and services its tenant policy names. This guide is for the person who registers those records, approves employee machines and reviews changes on shared servers.</p>',
    '<section class="org" aria-labelledby="org-roles-title">',
    '  <h2 id="org-roles-title">Start with the four roles</h2>',
    '  <p>Keep the roles separate when you design a rollout. The <strong>calling client</strong> is the application or operator that sends a request. The <strong>relay</strong> authenticates that caller and applies the catalog policy. An <strong>exit node</strong> is the enrolled employee desktop or server process that owns the outbound connection. A <strong>service</strong> is one fixed export on that exit node, such as an HTTP origin, MCP server, ACP agent or rooted filesystem.</p>',
    '  <p>A tenant is the authorization boundary. The relay derives the tenant and principal from the verified caller identity, then joins that identity to exact tenant, user, exit-node, service and grant records. A header can select a record inside that boundary, but it cannot choose a tenant. See ' + link('/docs/tenant-routing', 'the tenant-routing walkthrough') + ' for the request trace.</p>',
    '</section>',
    '',
    '<h2>Choose an operating shape</h2>',
    '<div class="org-grid">',
    '  <article class="org-card"><p class="org-card-label">Individual exit node</p><h3>One employee desktop</h3><p>Give one enrolled exit node one or more fixed services. Grant a named calling principal only the operation it needs on each service. Use a direct exit-node selector when a request must stay on that machine. This is the simplest shape for a developer workstation or a dedicated support computer.</p><p>' + link('/docs/configure', 'Generate the reviewed exit-node profile') + ' and keep the resulting private files on that machine.</p></article>',
    '  <article class="org-card"><p class="org-card-label">Active-active group</p><h3>Several exit nodes or a shared server pool</h3><p>Register each exit node with its own identity and service record. Give the same logical service UUID and <code>exit_node_group_id</code> to the members that may answer the same request. The group is a routing choice, not a grant. Every user, exit node and service combination still needs its own exact grant.</p><p>A group balances new requests across eligible live members. It never moves an in-flight response or replays an accepted side effect.</p></article>',
    '</div>',
    '<p class="org-callout"><strong>Shared server rule.</strong> Treat a shared server as a controlled exit-node host, not as a place to share a user private key. Use one unique key and identity per exit node, narrow the service origins, and give each calling principal only the grants it needs.</p>',
    '',
    '<h2>Onboard one desktop or server</h2>',
    '<ol class="org-steps">',
    '  <li><strong>Define the scope.</strong> Record the tenant, the caller subject, one exit-node UUID and one service UUID. Name the exact operation, such as <code>http:invoke</code>. For a group, choose the group UUID only after deciding which independently enrolled exit nodes may answer.</li>',
    '  <li><strong>Create exact catalog records.</strong> Add the exit node, its fixed service export and the per-user grant. Keep service UUIDs equal to the UUID in the exit-node export. Do not use a wildcard service, device, tenant or operation.</li>',
    '  <li><strong>Prepare the machine.</strong> Use the ' + link('/docs/configure', 'configuration helper') + ' to create a local profile, then have an operator review the fixed origins, capabilities, paths and IDs. The helper does not enroll a key, write Redis, provision the relay or store a company password.</li>',
    '  <li><strong>Enroll and compare.</strong> Install the approved exit-node release in a private directory. The machine creates or imports its own key and shows an enrollment identity or fingerprint. Compare that value out of band before approving the exact device record. Keep the terminal open while the identity is being approved.</li>',
    '  <li><strong>Check and connect.</strong> Run the local check before starting the long-lived process. These commands validate the profile and keep the exit node in the foreground so its state is visible</li>',
    '</ol>',
    code('tunnel-exit-node config check --config /absolute/path/client.toml\ntunnel-exit-node connect --config /absolute/path/client.toml'),
    '<p>For relay-side changes, dry-run the record file first. Apply one small policy change at a time and retain the reviewed record with its change ticket.</p>',
    code(relayDryRun),
    '<p>Use the ' + link('/docs/setup', 'setup workflow') + ' for the relay listener, OIDC verification, Redis authority and certificate trust. Keep private keys, issuer material and bearer tokens out of record files and source control.</p>',
    '',
    '<h2>Route a request without crossing the tenant boundary</h2>',
    '<p>The calling client sends the relay bearer and exactly one selector. A direct request names one exit node</p>',
    code(directHeaders),
    '<p>An active-active request names the group instead. It still names one service</p>',
    code(groupHeaders),
    '<p>The relay verifies the bearer issuer, audience, expiry, subject and required scope, then resolves that subject to a tenant-scoped principal. It consumes the routing headers before dispatch and checks the exact service, exit node, group membership, live owner and <code>http:invoke</code> grant. There is no trusted <code>X-Tenant-ID</code> shortcut and the caller cannot supply an origin, device role or arbitrary destination.</p>',
    '<p>For HTTP proxy, <code>Authorization</code> authenticates the caller to the relay. <code>X-Authorization</code> is a separate optional workload credential. It is forwarded only when the relay service record and exit-node export both opt in, then the fixed destination may receive it as <code>Authorization</code>. Do not put a workload credential in the relay bearer slot. Read the ' + link('/docs/http-proxy#envoy', 'Envoy credential exchange') + ' rules before enabling it.</p>',
    '',
    '<h2>Apply least privilege per tenant and user</h2>',
    '<div class="table-scroll"><table class="org-table"><thead><tr><th>Policy object</th><th>Admin decision</th><th>Safe default</th></tr></thead><tbody>',
    row(['Tenant', 'Which organization owns the records and issuer mapping', 'One explicit tenant boundary per catalog namespace']),
    row(['Calling principal', 'Which verified issuer and subject may invoke', 'A separate grant for each user and service']),
    row(['Exit node', 'Which enrolled machine may hold a service export', 'One key and identity per exit node']),
    row(['Service', 'Which fixed origin or local capability is exposed', 'One UUID, narrow origin and minimum operations']),
    row(['Grant', 'Which principal may use which service on which exit node', 'Exact operation names such as <code>http:invoke</code>, never <code>*</code>']),
    '</tbody></table></div>',
    '<p>Use the intersection of the service capability and the user grant as the effective permission. A files export should have a narrow root and explicit read or write capabilities. MCP and ACP profiles should expose only the intended server or agent. Computer use belongs on a dedicated disposable VM with reviewed operations, never on an active personal desktop. The ' + link('/docs/configure', 'profile generator') + ' keeps these choices visible, but the relay catalog remains the authority for caller grants.</p>',
    '<p>For a group, repeat the grant for every member that a principal may reach. Removing one member from a group or revoking one device does not grant access to another member and does not change the tenant of the caller.</p>',
    '',
    '<h2>Manage the policy lifecycle</h2>',
    '<ol class="org-steps">',
    '  <li><strong>Plan.</strong> Choose the tenant and caller subjects, list each exit node and service, and write the exact operations. Decide whether a direct selector or group selector is appropriate.</li>',
    '  <li><strong>Review.</strong> Compare the service UUID in the relay record with the exit-node export. Check every origin, local path, executable, capability, group value and principal. Dry-run provisioning before it can mutate Redis.</li>',
    '  <li><strong>Enroll.</strong> Approve one machine identity after its fingerprint is compared. Start the exit node and verify its live owner claim. A catalog row alone does not mean that the machine is online.</li>',
    '  <li><strong>Exercise.</strong> Make a safe read-only request through the direct selector first. Test the group only after each member passes its own direct check. Record the response status and which exit node answered when the caller exposes that diagnostic.</li>',
    '  <li><strong>Change.</strong> Add a new service or group member as a separate exact record. Rotate certificates one exit node at a time using the ' + link('/docs#rolling-mtls', 'rolling mTLS procedure') + '. Keep the old identity until the replacement is connected and the owner handoff is verified.</li>',
    '  <li><strong>Revoke and reconcile.</strong> Revoke the grant for a departing user, then the service or exit node if the machine is leaving the organization. Remove an unintended group member. Confirm a fresh request is refused and preserve the record of the change.</li>',
    '</ol>',
    '<p>Revocation is enforced on fresh authorization and ownership checks, with bounded propagation through live sessions. It does not retroactively cancel work already admitted. If a request breaks after dispatch, its external side effect can be ambiguous. Reconcile with the destination before retrying.</p>',
    '',
    '<h2>Known limits to put in the runbook</h2>',
    '<ul class="org-limits">',
    '  <li>The relay is a trusted path. It authenticates the caller and can observe proxied service traffic. Use destination TLS and workload authentication where the service requires it.</li>',
    '  <li>Redis is the authoritative catalog and coordination store. It does not hold private keys or turn an owner lease into proof that a request completed. Backup restore and recovery require an operator decision and a new deployment incarnation.</li>',
    '  <li>A direct selector never silently fails over. A group selects only active, authorized members. Current HTTP group admission examines at most 32 visible members per request, and a group never replays an accepted request on a sibling.</li>',
    '  <li>Certificate expiry, grant revocation, group membership and owner leases have different deadlines. Plan rotations and incident response around those separate states rather than assuming one switch is immediate everywhere.</li>',
    '  <li>The configuration helper is a browser-side profile aid. It does not install software, create a private key on the administrator machine, enroll a host, configure CloudFront or write the relay catalog.</li>',
    '  <li>HTTP proxy destinations remain fixed in the exit-node export. A Host authority override does not change the DNS or IP dial target or the HTTPS TLS name. Forwarded credentials require the explicit Envoy opt-in and the documented HTTPS or loopback plaintext constraints.</li>',
    '</ul>',
    '',
    '<h2>Administrator review checklist</h2>',
    '<ul class="org-checklist">',
    '  <li>Tenant, issuer and principal subject are the intended values</li>',
    '  <li>Each exit node has its own key, certificate identity and service export</li>',
    '  <li>Every service UUID matches between the relay record and the exit-node profile</li>',
    '  <li>Every user grant names one tenant, one principal, one exit node, one service and allowed operations</li>',
    '  <li>Group members share only the intended <code>exit_node_group_id</code> and still have independent grants</li>',
    '  <li>No wildcard grant, bearer, private key, password or workload credential appears in a profile or ticket</li>',
    '  <li>Direct request succeeds before group testing, and revocation has a documented refusal check</li>',
    '</ul>',
    '<p>For the protocol and deployment details, continue to ' + link('/docs/http-proxy', 'HTTP proxy') + ', ' + link('/docs/tenant-routing', 'tenant routing') + ' and ' + link('/docs/configure', 'configure an exit node') + '. These pages describe the current contract and its explicit limits rather than promising unattended organization-wide provisioning.</p>',
  ].join('\n');
}

module.exports = { render };
