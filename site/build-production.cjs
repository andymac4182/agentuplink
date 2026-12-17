// Public operator checklist. Only the operator can confirm these checks.
const sections = [
  ['Build and recovery', [
    ['Pin both binaries', 'Record the exact source revision, release checksums and GitHub provenance. For containers record both image digests. Boot the same versions on the target Linux architecture.'],
    ['Rehearse a restart', 'Back up the Redis catalog and recovery records off-host. Prove an in-place restart on the original durable volume and a separate restore exercise. A revoked grant must stay denied.'],
    ['Test an alert', 'Confirm private monitoring notices loss of one exit node, a relay outage and a failed Redis authority check. Deliver a test notification to the operator.'],
  ]],
  ['Identity and transport', [
    ['Verify both TLS connections', 'Open the control and data WebSockets via CloudFront on 443. Check origin mTLS and its pinned client key on 9443. A connection without an enrolled viewer certificate must fail.'],
    ['Prove least privilege', 'Use your issuer, audience and JWKS. Confirm an unauthenticated call fails on 8443 and a second tenant cannot reach the same service. Remove a test grant and confirm denial.'],
    ['Watch a rotation', 'With two sockets steady, observe the replacement data socket take over and the old one close. Renew one exit-node certificate, reconnect it and retire its predecessor. Repeat for its peer.'],
  ]],
  ['Routing and failover', [
    ['Check both members', 'Call a harmless status path through the group and both exit-node IDs. Verify each response against the service logs. Confirm that the relay bearer and routing headers stop before the destination.'],
    ['Take one exit node offline', 'Check the next group request on the survivor. Restore the first member, then repeat with the other. Reconcile interrupted writes at the service before considering a retry.'],
    ['Exercise your expected traffic', 'Use a disposable tenant and representative concurrency. Record latency, refusal rate, Redis memory and disk use, then check that session and queue counts recover.'],
  ]],
  ['Optional Envoy authorization', [
    ['Check token exchange', 'Use a real workload identity. Verify the chosen Host and the downstream credential after ext_authz. An invalid workload token or unavailable authorizer must deny the call.'],
    ['Check both gateways', 'Send a read through each exit to each Envoy. Stop one gateway before connection and check the remaining path. A request already sent must never be replayed.'],
  ]],
];

function checklist() {
  return sections.map(([title, checks], index) => {
    const optional = index === sections.length - 1;
    const rows = checks.map(([name, detail]) => `<label class="rollout-row">
      <input type="checkbox" data-check><span><strong>${name}</strong><span>${detail}</span></span>
    </label>`).join('');
    return `<fieldset${optional ? ' data-gateway' : ''}><legend>${title}</legend>${rows}</fieldset>`;
  }).join('');
}

function render() {
  return `<p class="lede">Start with one relay, a durable Redis primary and two exit nodes. This small AWS setup suits services that can pause during a relay restart. Run the checks against the build and account that will carry your traffic.</p>
    <div class="guide-links"><a href="/docs/http-proxy#phone">Here for the live demo? <span>Try two hosted exit nodes from your phone. Your host approves the browser.</span></a><a href="/docs/architecture">Trace a request <span>Follow the two sockets, grant checks and token exchange in a simulation.</span></a></div>
    <h2>Separate the two connections</h2>
    <div class="rollout-routes">
      <section><h3>Calling client</h3><p>HTTPS → relay on <code>8443</code></p><span>The relay checks a caller token and tenant grants. Use one service ID and one exit node or group ID.</span></section>
      <section><h3>Exit node</h3><p>WSS → CloudFront → relay on <code>9443</code></p><span>Each exit node connects outbound. The relay validates the viewer certificate for every upgrade over a separately authenticated origin connection.</span></section>
    </div>
    <p>Place the two exits on separate machines when possible. Give them different keys and certificates, then register the same service and group on both. Each exit fixes the destination. If you use Envoy, enable <code>X-Authorization</code> in both the catalog and export for that service only. Keep the caller’s <code>Authorization</code> separate.</p>
    <p>CloudFront uses a P-256 exit-node certificate with hybrid TLS 1.3 key exchange on the viewer connection. Origin TLS negotiates separately. Direct deployments use ML-DSA-65. See the <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/aws-pqc-compatibility.md">AWS compatibility notes</a>.</p>
    <h2 id="build">Choose a build</h2>
    <p>The <a href="/docs/downloads">downloads page</a> follows the latest complete development build. For a repeatable deployment, use the same release on the relay and both exit nodes. Verify the archive and its checksum before running either binary.</p>
    <div class="guide-links">
      <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/aws-http-production.md#pin-one-verified-build">Pin a release <span>Find the source commit, CI run and verification commands for Linux.</span></a>
      <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/production-readiness.md#small-aws-http-deployment">Review the test results <span>See what ran on AWS, what ran in isolation and what to check in your account.</span></a>
    </div>
    <aside class="note">The shared demo uses synthetic identities on one host. Use your own issuer, keys, durable catalog, monitoring and recovery procedure for production.</aside>
    <h2 id="checks">Before you route traffic</h2>
    <p>Check each item after you have evidence. This list stays in this tab and clears on reload. It never contacts your relay or asks for a credential.</p>
    <div class="rollout" data-rollout>
      <div class="rollout-tools" hidden>
        <label><input type="checkbox" data-envoy> Include Envoy checks</label>
        <button type="button" data-clear>Clear checks</button>
      </div>
      <div class="rollout-meter" hidden><progress aria-label="Deployment checks"></progress><output aria-live="polite"></output></div>
      ${checklist()}
    </div>
    <h2>If a check fails</h2>
    <p>Keep traffic off the new deployment. A group can route the next request to a surviving exit node. It cannot repair a stopped relay or prove that a previous write finished. Check the service before retrying anything with side effects.</p>
    <p>Preserve the catalog, revocations and identity records. A backup restore or promotion requires fencing the old writers and completing the <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/recovery-cli.md">approved recovery process</a>. Never treat a restored database as a restart of the old primary.</p>
    <div class="guide-links"><a href="https://github.com/andymac4182/agentuplink/blob/main/docs/aws-http-production.md">Operator runbook <span>Build verification, setup, checks and recovery steps.</span></a><a href="/docs/configure">Generate an exit-node profile <span>Configure services in your browser without uploading keys.</span></a></div>`;
}

module.exports = {render};
