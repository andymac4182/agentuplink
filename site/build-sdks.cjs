// Build-time body for the SDK guide. build-docs.cjs supplies the page title and
// outer document; this module deliberately exports only the article fragment.
const { statusCall } = require('./build-curl.cjs');
const escape = value => String(value)
  .replaceAll('&', '&amp;')
  .replaceAll('<', '&lt;')
  .replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;');

const code = value => `<pre><code>${escape(value)}</code></pre>`;
const repo = 'https://github.com/andymac4182/agentuplink/blob/main/';
const doc = (file, label) => `<a href="${repo}${file}">${label}</a>`;

function render() {
  const rustBuild = `cargo build --release --locked \\
  -p tunnel-caller -p tunnel-exit-node -p tunnel-relay \\
  -p tunnel-authority -p tunnel-deadman`;
  const rustCaller = `use bytes::Bytes;
use tunnel_caller::{CallRequest, Caller, CallerConfig, Origin, Target, Trust};
use uuid::Uuid;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let caller = Caller::new(
        Origin::https("https://relay.example.test:8443")?,
        CallerConfig {
            trust: Trust::CustomPem(std::fs::read("relay-ca.pem")?),
            require_hybrid: true, // strict direct profile
            ..CallerConfig::default()
        },
    )?;
    let device_id = Uuid::parse_str("33333333-3333-4333-8333-333333333333")?;
    let service_id = Uuid::parse_str("88888888-8888-4888-8888-888888888888")?;
    let target = Target::ExitNode(device_id); // direct HTTP target
    // let target = Target::Group(group_id); // active-active HTTP only
    let request = CallRequest::post("/status?detail=1")?
        .with_header("accept", "application/json")?
        .with_header("content-type", "application/octet-stream")?
        .with_bearer_token(&std::env::var("AGENT_UPLINK_TOKEN")?)?
        // Optional: use only when the service capability enables it.
        .with_workload_authorization("Bearer synthetic-workload-token")?
        .with_body(Bytes::from_static(b"synthetic request"));
    let response = caller
        .call(target, service_id, request)
        .await?;
    println!("status={}", response.status());
    Ok(())
}`;
  const nodeExample = `const { createRelayClient } = require('@agentuplink/sdk')

const relay = createRelayClient({
  origin: 'https://relay.example.test:8443',
  token: () => getCurrentAccessToken(),
  ca: operatorCaPem,
  requireHybrid: true, // strict direct profile; omit for preference mode
  timeoutMs: 30_000,
})

const response = await relay.call({
  exitNodeId: '33333333-3333-4333-8333-333333333333',
  serviceId: '88888888-8888-4888-8888-888888888888',
  path: '/status?detail=1',
  method: 'GET',
})`;
  const nodeExit = `const { startExitNode, createExitNodeCsr } = require('@agentuplink/sdk/exit-node')

const { privateKeyPem, csrPem } = createExitNodeCsr(deviceId)
// Send csrPem to the company's issuer; keep privateKeyPem on this host.
const exitNode = startExitNode(
  { profileToml, certificatePem, privateKeyPem, serverCaPem },
  event => {
    if (event.type === 'ready') console.log('exit node ready')
  },
)
process.on('SIGTERM', () => exitNode.stop())
await exitNode.wait()`;
  const embeddedRelay = `const http = require('node:http')
const { startRelay } = require('@agentuplink/sdk/relay')

const relay = await startRelay('/etc/agentuplink/relay.toml')
const server = http.createServer((request, response) =>
  relay.handleRequest(request, response),
)
server.on('upgrade', (request, socket, head) =>
  relay.handleUpgrade(request, socket, head),
)
server.listen(8080)`;

  return `<p class="lede">Choose the boundary that matches the process your company owns. Rust runs the tunnel or calling client itself, the dependency-free Node SDK supplies the same calling boundary and optional native role wrappers, and every service destination remains fixed in the exit-node configuration.</p>

  <h2 id="roles">Company roles</h2>
  <p>Use one enrolled <strong>exit node</strong> per host. A <strong>calling client</strong> acts for an authorized user and, only for the dedicated <code>http-proxy-v1</code> profile, selects an exit node or active-active group with <code>X-Exit-Node-ID</code> or <code>X-Exit-Node-Group-ID</code>, plus <code>X-Service-ID</code>. Protocol-specific transports use a device ID. It never supplies an upstream host.</p>
  <div class="table-scroll"><table><thead><tr><th>Deployment role</th><th>Boundary</th><th>Current status</th></tr></thead><tbody>
    <tr><td>Exit-node host</td><td><code>tunnel-exit-node</code>, or <code>@agentuplink/sdk/exit-node</code> in a Node/Electron utility process</td><td>Rust release/source build; the wrapper lazily loads the optional native binding from a matching local tarball until npm publication</td></tr>
    <tr><td>Company-owned relay</td><td><code>tunnel-relay</code></td><td>Rust release/source build with Redis TLS, OIDC and relay trust</td></tr>
    <tr><td>Existing Node server</td><td><code>@agentuplink/sdk/relay</code></td><td>The wrapper lazily loads optional <code>@agentuplink/relay-napi</code>; Node owns the public listener</td></tr>
    <tr><td>Calling application</td><td><code>tunnel-caller</code>, HTTPS contract or local <code>@agentuplink/sdk</code></td><td>Rust crate is in the workspace; the dependency-free Node package is in this checkout and is not published</td></tr>
  </tbody></table></div>
  <p>Read the ${doc('docs/sdks.md', 'full SDK guide')}, ${doc('docs/embedding.md', 'embedding reference')} and ${doc('docs/embedding-guide.md', 'integration guide')} for the configuration and certificate contracts.</p>

  <h2 id="rust">Rust on exit nodes and calling services</h2>
  <p>The same <code>tunnel-exit-node</code> binary serves the fixed export on a desktop, server or other approved host. The local export owns its destination, so the caller cannot turn an enrolled host into an arbitrary HTTP proxy. A separate <code>tunnel-relay</code> owns the relay listeners and catalog checks.</p>
  ${code(rustBuild)}
  <p>Use the pinned Rust toolchain and <code>Cargo.lock</code>. Release archives are development pre-releases, not a claim of company signing or notarisation. <code>tunnel-caller</code> is the bounded HTTPS caller for the dedicated <code>http-proxy-v1</code> profile; ${doc('docs/reusable-crates.md', '<code>tunnel-identity</code>, <code>tunnel-http-forward</code> and the filesystem crates')} cover lower-level boundaries and leave authorization, I/O ownership and cancellation with the caller.</p>
  ${code(rustCaller)}
  <p><code>Caller::call</code> adds <code>X-Exit-Node-ID</code> or <code>X-Exit-Node-Group-ID</code> and <code>X-Service-ID</code>; the group target is only for the dedicated <code>http-proxy-v1</code> listener. Protocol routes such as MCP and files are device-specific. <code>Trust::CustomPem</code> supplies the private relay CA and does not disable certificate verification. <code>require_hybrid: true</code> is strict direct-profile mode: only TLS 1.3 <code>X25519MLKEM768</code> is offered. The default <code>false</code> retains classical groups while AWS-LC prefers hybrid. This controls key exchange independently of ML-DSA-65 certificate public keys and chain signatures. The caller never retries an uncertain transport failure.</p>
  <h3 id="reuse">Reuse an HTTP/2 connection</h3>
  <p><code>Caller::call</code> opens a fresh HTTPS connection each time. For repeated requests to one relay, open a session once and share it within one tenant. Every request still supplies its own caller token and routing headers.</p>
  ${code(`let session = caller.connect_http2().await?;
for path in ["/status", "/status?detail=1"] {
    let request = CallRequest::get(path)?
        .with_bearer_token(&std::env::var("AGENT_UPLINK_TOKEN")?)?;
    let response = session.call(target, service_id, request).await?;
    println!("status={}", response.status());
}`)}
  <p>For concurrent large uploads or downloads, try <code>caller.connect_http2_pool(3).await?</code> at startup. Each connection has its own flow control. All connections and clones share 16 call slots. The exit keeps its usual control and data sockets. Compare the ${doc('docs/production-readiness.md#how-many-http2-connections-should-a-caller-open', 'measured latency and throughput')} before increasing the pool size.</p>
  <p><code>Http2CallError::Busy</code> means the SDK declined the request before sending it. A timeout after dispatch can leave the outcome unknown. The SDK never replays a request. Read about ${doc('docs/sdks.md#reuse-a-connection-for-repeated-http-requests', 'connection lifetime, flow control and recovery')}.</p>
  <p>Check the HTTP exit node and CloudFront relay templates without connecting to a relay or Redis. Replace the example IDs, certificate paths and hostnames before serving traffic.</p>
  ${code(`cargo run --locked -p tunnel-exit-node -- config check --config examples/http-proxy-client.toml
cargo run --locked -p tunnel-relay -- check-serve-config \\
  --config examples/cloudfront-relay.toml`)}
  <p>For active-active service hosts, register the same service UUID separately on each exit node and use one <code>exit_node_group_id</code>. Grants remain exact per tenant, principal, exit node and service. A group is routing, not a wildcard permission.</p>

  <h2 id="node-exit">Node and Electron exit nodes</h2>
  <p><code>@agentuplink/sdk/exit-node</code> is the role-specific wrapper. It is dependency-free until started, then lazily loads the optional <code>@agentuplink/client-napi</code> binding. The wrapper package requires Node 22 or later; the optional native binding has its own release compatibility matrix. In Electron, load it in a <code>utilityProcess</code>, not the main process, and unpack the native <code>.node</code> file from asar. The binding supports Node 20 or later on macOS, Linux glibc and Windows x64; the relay does not run on Windows.</p>
  ${code(`npm install --save-exact ./agentuplink-client-napi-0.1.0.tgz`)}
  ${code(nodeExit)}
  <p><code>startClient</code> and <code>createDeviceCsr</code> remain compatibility aliases in the wrapper and in the optional native package. Create CSRs in the trusted utility process and send only the CSR to the company's issuer. Keep private keys and issued certificates outside source control. The wrapper reports <code>NATIVE_CLIENT_UNAVAILABLE</code> if its optional native package is absent.</p>

  <h2 id="relay">Standalone and embedded relays</h2>
  <h3>Standalone Rust relay</h3>
  <p>Run <code>tunnel-relay</code> when the relay should own its public HTTPS listener and mTLS exit-node listener. It needs the Redis TLS catalog, OIDC issuer/audience/JWKS, relay and device trust material, and cluster configuration where applicable. See ${doc('docs/operator.md', 'operator')}, ${doc('docs/cluster.md', 'cluster')}, ${doc('docs/cloudfront.md', 'CloudFront')} and <a href="/docs/http-proxy">HTTP proxy</a>.</p>
  <p>The dedicated <code>http-proxy-v1</code> consumer listener is a standalone-relay feature. CloudFront is a device connection path, not a general consumer proxy.</p>
  <h3>Node server embedding</h3>
  <p><code>@agentuplink/sdk/relay</code> lazily wraps optional <code>@agentuplink/relay-napi</code>, which opens no public listener. The wrapper requires Node 22 or later. Node owns HTTP, TLS termination and route policy, then hands authenticated requests and WebSocket upgrades to the addon. Every Node instance is a cluster member with its own private peer identity and the shared Redis TLS configuration.</p>
  ${code(embeddedRelay)}
  <p>The embedded listener intentionally does not serve <code>http-proxy-v1</code> on its shared listener. Use a dedicated standalone listener for that profile; grouped consumer calls are valid only there. <code>EmbeddedRelay.start</code> remains available from the wrapper, and <code>startRelay</code> is its compatibility factory. Install matching native relay tarballs until npm publication; they do not support Windows or musl Linux.</p>

  <h2 id="calling">Calling examples</h2>
  <p>To send a status request from Bash, use curl with OpenSSL 3.5 or newer for hybrid TLS 1.3. Replace the relay hostname and IDs before pasting this block. Enter the caller token at the hidden prompt. Curl reads it through standard input.</p>
  ${code(statusCall)}
  <p>The token must satisfy issuer, audience, expiry, <code>http:invoke</code> and the exact Redis grant. Replace the first selector with <code>X-Exit-Node-Group-ID</code> for a group, never send both, and expect no redirect following or automatic replay after an ambiguous outcome.</p>
  <h3>Node HTTPS client</h3>
  <p>The dependency-free local SDK keeps the origin fixed, calls the token provider once, rejects reserved caller headers, bounds bodies and never follows redirects or retries:</p>
  ${code(nodeExample)}
  <p>Use <code>exitNodeGroupId</code> instead of <code>exitNodeId</code> only for active-active routing through this dedicated standalone <code>http-proxy-v1</code> listener; never send both. Optional <code>workloadToken</code> is a separate <code>X-Authorization: Bearer ...</code> credential and requires the service capability and caller opt-in. A transport error may be <code>uncertain</code>; let the application decide whether a new side-effecting call is safe. The same client is available from <code>@agentuplink/sdk/client</code>; run <code>npm test</code> from <code>packages/sdk</code> before adopting this local package.</p>
  <p>The package declares Node 22 or later, but the current ML-DSA-65 and strict hybrid path is tested with Node 26 and OpenSSL 3.5 or newer. <code>requireHybrid: true</code> offers only <code>X25519MLKEM768</code>; the default <code>false</code> uses Node's TLS 1.3 groups and retains classical interoperability. This controls key exchange independently of the relay certificate's public key and chain signature, so an ML-DSA-65 certificate does not by itself prove that the session used hybrid exchange.</p>
  <h3 id="node-pool">Reuse Node HTTPS connections</h3>
  <p>For repeated HTTP proxy calls, keep one pool for the lifetime of an application and trust context. Use the <code>relay</code> client above. Each valid call asks for a current token and keeps the same TLS checks. Set a timeout inside the token provider because the HTTP deadline starts after it returns.</p>
  ${code(`const { createRelayCallPool } = require('@agentuplink/sdk')
const pool = createRelayCallPool(relay, 3)
const target = {
  exitNodeGroupId: '77777777-7777-4777-8777-777777777777',
  serviceId: '88888888-8888-4888-8888-888888888888',
}

try {
  for (const path of ['/status', '/status?detail=1']) {
    const response = await pool.call({ ...target, path })
    console.log(response.status)
  }
} finally {
  pool.close()
}`)}
  <p>Choose 1–16 concurrent calls. The limit includes calls waiting for a token and caps HTTP/1.1 sockets. <code>POOL_BUSY</code> and <code>POOL_CLOSED</code> reject work before token acquisition or dispatch. <code>close()</code> drains admitted calls. A disconnect never triggers a retry. Plain <code>relay.call()</code> and scoped requests keep using fresh connections. Exit-node tunnel sockets stay unchanged.</p>
  <h3>Verified package artifact</h3>
  <p>The reproducible packaging check is ${doc('scripts/sdk-pack-verify.sh', '<code>scripts/sdk-pack-verify.sh</code>')}. It runs the tests, packs with scripts disabled, installs into a fresh consumer, type-checks all four export paths, loads the exports and writes <code>SHA256SUMS</code>:</p>
  ${code(`(cd packages/client && npm ci --ignore-scripts)
bash scripts/sdk-pack-verify.sh "$PWD/dist/role-sdk"
(cd dist/role-sdk && shasum -a 256 -c SHA256SUMS)`)}
  <p>The <code>role-sdk</code> CI job uploads that directory as the <code>agentuplink-sdk</code> artifact. Download it from the matching run, verify the checksum, and install the exact tarball into the company application:</p>
  ${code(`gh run download RUN_ID -R andymac4182/agentuplink -n agentuplink-sdk -D role-sdk
(cd role-sdk && shasum -a 256 -c SHA256SUMS)
npm install --save-exact --ignore-scripts \\
  ./role-sdk/agentuplink-sdk-0.1.0.tgz`)}
  <p>This is a verified local/CI artifact, not a claim that the package is available from the public npm registry. Install and verify optional native role packages separately.</p>
  <h3>Protocol-specific paths</h3>
  <p>ACP, MCP and 9P are not generic proxy calls. Use the protocol's client with a fixed service route and device ID; these adapters do not accept a group selector. The SDK provides transport boundaries, not protocol conformance:</p>
  ${code(`const acp = relay.acp({ deviceId, serviceId })
const acpUrl = acp.url // pass to an HTTP/2-capable ACP client

const mcp = relay.mcp({ deviceId, serviceId, path: '/mcp' })
await mcp.request({ method: 'POST', body: jsonRpcMessage })`)}
  <ul>
    <li>ACP uses <code>/v1/devices/{device_id}/services/{service_id}/http/acp</code> and requires an HTTP/2-capable consumer. The SDK's generic adapters use HTTP/1.1 and do not implement ACP.</li>
    <li>Computer use uses the corresponding <code>/http/computer</code> route and is for a dedicated disposable VM only.</li>
    <li>MCP uses <code>/v1/devices/{device_id}/services/{service_id}/http{export-path}</code>, where the operator's explicit path begins with <code>/</code>; the SDK does not guess <code>/mcp</code>.</li>
    <li>Files uses <code>/v1/devices/{device_id}/services/{service_id}/fs</code> for the descriptor and the reviewed <code>agent-tunnel.9p.v1</code> WebSocket client from <code>packages/client</code>. The SDK does not implement 9P.</li>
  </ul>

  <h2 id="boundaries">What is local and what is proven</h2>
  <p>The current checkout contains local Node tests, Rust tests and development packaging checks. They describe this revision, not hosted availability, company OIDC, Redis durability or a production cluster. The native packages and the new <code>@agentuplink/sdk</code> should be treated as local/matched artifacts until a release process publishes and signs the exact versions your company pins.</p>
  <p>Keep private keys and OIDC signing material in the operator's secret store. Keep grants tenant-scoped, expose only identifiers/phases/counters in diagnostics, and remember that the relay is trusted with traffic. Before rollout, repeat the locked checks and a synthetic Redis/TLS/OIDC deployment in the target exit-node and server environments. See the <a href="/docs/http-proxy">HTTP proxy guide</a> and ${doc('docs/production-readiness.md', 'production readiness review')} for remaining limits.</p>`;
}

module.exports = { render };
