// Pure model checks for the browser-only configuration helper.
const assert = require('node:assert/strict');
const model = require('./configure-model.js');
const page = require('./build-configure.cjs').render();

assert.match(page, /id="cfg-key-policy"/);
assert.match(page, /value="prefer-hardware"/);
assert.match(page, /value="require-hardware"/);
assert.match(page, /Secure Enclave|TPM-backed/);
assert.match(page, /id="cfg-http-host-header"/);
assert.match(page, /id="cfg-http-forward-auth"/);
assert.match(page, /id="cfg-http-upstream-secondary"/);
assert.match(page, /id="cfg-envoy-preset"/);
assert.match(page, /href="\/docs\/http-proxy#envoy"/);
assert.match(page, /href="\/docs\/tenant-routing"/);
assert.match(page, /href="\/docs#rolling-mtls"/);
assert.match(page, /X-Exit-Node-ID/);
assert.match(page, /X-Exit-Node-Group-ID/);
assert.match(page, /X-Service-ID/);
assert.match(page, /tunnel-exit-node/);
assert.match(page, /one unique key and identity/);
assert.match(page, /Exit-node TOML/);
assert.doesNotMatch(page, /Client group UUID/);
assert.match(page, /orders\.demo\.internal/);
assert.match(page, /upstreams = \[&quot;http:\/\/127\.0\.0\.1:10000&quot;, &quot;http:\/\/127\.0\.0\.1:10001&quot;\]/);
assert.match(page, /per-request rotation and fallback only on connect failure/);
assert.match(page, /forward_authorization = true/);
assert.match(page, /calling client Authorization authenticates to the relay/);
assert.match(page, /X-Authorization/);
assert.match(page, /exit node checks all DNS results/);
assert.match(page, /cfg-http-window-kib/);
assert.match(page, /compatible builds/);
assert.match(page, /lower ceiling/);
assert.match(page, /leaves the hosted demo unchanged/);
assert.match(page, /employee desktop or a shared organization server/);
assert.match(page, /never contain wildcard grants/);
assert.match(page, /tunnel-exit-node connect --config client\.toml/);
assert.match(page, /href="\/docs\/organization"/);
for (const kind of ['http', 'mcp', 'acp', 'cua', 'files', 'echo']) {
  assert.match(page, new RegExp(`id="cfg-add-${kind}"`));
  assert.match(page, new RegExp(`id="cfg-template-${kind}"`));
}
assert.match(page, /Streamable HTTP/);
assert.match(page, /Dedicated disposable VM only/);
assert.match(page, /Filesystem scope/);
const browserController = require('node:fs').readFileSync(require('node:path').join(__dirname, 'configure.js'), 'utf8');
assert.match(browserController, /replaceChildren/);
assert.doesNotMatch(browserController, /innerHTML/);

const defaults = model.normalize();
const valid = model.validate(defaults);
assert.equal(valid.ok, true, valid.errors.join('; '));
assert.equal(model.relayUrl(defaults), 'wss://relay.example.test:443/v1/tunnel/control');
assert.equal(defaults.services.http.hostHeader, '');
assert.equal(defaults.services.http.forwardAuthorization, false);
assert.equal(defaults.services.http.upstreamSecondary, '');
assert.equal(defaults.httpWindowKib, 128);

const demo = model.serializeClientToml(defaults);
assert.match(demo, /transport = "websocket"/);
assert.match(demo, /device_auth = "mtls"/);
assert.match(demo, /one enrolled exit node/);
assert.match(demo, /upstream = "http:\/\/127\.0\.0\.1:19485"/);
assert.doesNotMatch(demo, /^upstreams = /m);
assert.doesNotMatch(demo, /key_policy/);
assert.doesNotMatch(demo, /exit_node_group_id/);
assert.doesNotMatch(demo, /host_header|forward_authorization/);
assert.doesNotMatch(demo, /Authorization|Bearer|BEGIN [A-Z ]+ KEY|password|invite/i);
assert.doesNotMatch(demo, /\[limits\]|http_window_kib|max_queue_bytes/);
assert.equal(model.relayHttpWindowToml(defaults), '');

const demoSnippets = model.provisioningSnippets(defaults);
assert.deepEqual(demoSnippets.map(snippet => snippet.key), ['http']);
assert.match(demoSnippets[0].service, /tenant = "11111111-1111-4111-8111-111111111111"/);
assert.match(demoSnippets[0].service, /device = "33333333-3333-4333-8333-333333333333"/);
assert.match(demoSnippets[0].service, /http_forward_profile = "http-proxy-v1"/);
assert.doesNotMatch(demoSnippets[0].service, /127\.0\.0\.1/);
assert.match(demoSnippets[0].grant, /user = "22222222-2222-4222-8222-222222222222"/);
assert.match(demoSnippets[0].grant, /service = "88888888-8888-4888-8888-888888888888"/);
assert.match(demoSnippets[0].grant, /operations = \["http:invoke"\]/);

const general = model.normalize({
  demo: false,
  keyPolicy: 'prefer-hardware',
  services: {
    http: {
      enabled: true,
      id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      groupId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      upstream: 'https://api.example.test',
      upstreamSecondary: 'https://api-backup.example.test',
      hostHeader: 'orders.demo.internal:8080',
      forwardAuthorization: true,
    },
    echo: {
      enabled: true,
      id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
      canary: 'test-device',
    },
  },
});
assert.equal(model.validate(general).ok, true);
const generalToml = model.serializeClientToml(general);
assert.match(generalToml, /^key_policy = "prefer-hardware"$/m);
assert.doesNotMatch(generalToml, /#.*key_policy/);
assert.match(generalToml, /type = "echo"/);
assert.match(generalToml, /upstreams = \["https:\/\/api\.example\.test", "https:\/\/api-backup\.example\.test"\]/);
assert.doesNotMatch(generalToml, /^upstream = /m);
assert.match(generalToml, /host_header = "orders\.demo\.internal:8080"/);
assert.match(generalToml, /forward_authorization = true/);

for (const [window, queue] of [[512, 67108864], [1024, 67108864]]) {
  const tuned = model.normalize({ demo: false, httpWindowKib: window });
  assert.equal(model.validate(tuned).ok, true);
  const tunedToml = model.serializeClientToml(tuned);
  assert.equal((tunedToml.match(/^\[limits\]$/gm) || []).length, 1);
  assert.match(tunedToml, new RegExp(`max_queue_bytes = ${134217728}`));
  assert.match(tunedToml, new RegExp(`http_window_kib = ${window}`));
  assert.equal(model.relayHttpWindowToml(tuned), `max_queue_bytes = ${queue}\nhttp_window_kib = ${window}\n`);
  assert.doesNotMatch(model.serviceRecord(tuned, 'http'), /max_queue_bytes|http_window_kib|\[limits\]/);
  assert.doesNotMatch(model.grantRecord(tuned, 'http'), /max_queue_bytes|http_window_kib|\[limits\]/);
}
for (const invalidWindow of [0, 127, 256, 513, 2048, '512.0', '512 KiB', ' 512 ', null, [512], {}, true]) {
  const invalidWindowState = model.normalize({ demo: false, httpWindowKib: invalidWindow });
  assert.equal(model.validate(invalidWindowState).ok, false, String(invalidWindow));
}
assert.equal(model.validate(model.normalize({ httpWindowKib: 512 })).ok, false);
assert.equal(model.relayHttpWindowToml({ demo: false, services: { http: { httpWindowKib: 512 } } }), '');
assert.equal(model.relayHttpWindowToml({ demo: false, httpWindowKib: '512' }), model.relayHttpWindowToml({ demo: false, httpWindowKib: 512 }));
const noHttpWindow = model.normalize({ demo: false, httpWindowKib: 1024, entries: [model.newEntry('echo')] });
assert.equal(model.validate(noHttpWindow).ok, true);
assert.doesNotMatch(model.serializeClientToml(noHttpWindow), /\[limits\]|http_window_kib|max_queue_bytes/);
assert.equal(model.relayHttpWindowToml(noHttpWindow), '');
const generalSnippets = model.provisioningSnippets(general);
assert.deepEqual(generalSnippets.map(snippet => snippet.key), ['http', 'echo']);
assert.match(generalSnippets[0].service, /exit_node_group_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"/);
assert.match(generalSnippets[0].service, /forward_authorization = true/);
assert.match(generalSnippets[1].grant, /echo:invoke/);

const required = model.normalize({ demo: false, keyPolicy: 'require-hardware', serverHost: 'dexample.cloudfront.net' });
for (const patch of [
  { serverHost: 'relay.example.test' },
  { serverHost: 'nested.dexample.cloudfront.net' },
  { serverHost: 'dexample.cloudfront.net.example.test' },
  { serverPort: '8443' },
]) {
  const direct = { ...required, ...patch };
  assert.equal(model.cloudfrontProfile(direct), false);
  assert.equal(model.validate(direct).ok, false);
  assert.equal(model.validate({ ...direct, keyPolicy: 'prefer-hardware' }).ok, true);
}
assert.equal(model.validate(required).ok, true);
assert.match(model.serializeClientToml(required), /^key_policy = "require-hardware"$/m);
assert.equal(model.validate(model.normalize({ keyPolicy: 'hardware' })).ok, false);

const invalidDemo = model.normalize({ demo: true, services: { http: { upstream: 'https://arbitrary.example.test' } } });
assert.equal(model.validate(invalidDemo).ok, false);
assert.throws(() => model.serializeClientToml(invalidDemo), /CloudFront demo origin is fixed/);
assert.equal(model.validate(model.normalize({ demo: false, services: { http: { enabled: false }, echo: { enabled: false } } })).ok, false);
assert.equal(model.validate(model.normalize({ serverHost: 'https://evil.example', demo: false })).ok, false);
assert.equal(model.validate(model.normalize({ services: { http: { groupId: 'not-a-uuid' } } })).ok, false);
assert.equal(model.validate(model.normalize({ services: { http: { upstream: 'http://127.0.0.1:99999' }, echo: { enabled: false } } })).ok, false);
assert.equal(model.validate(model.normalize({ services: { http: { upstream: 'http://api.example.test:0' } } })).ok, false);
assert.equal(model.validate(model.normalize({ demo: false, services: { http: { upstream: 'http://api.example.test', forwardAuthorization: true } } })).ok, false);
assert.equal(model.validate(model.normalize({ demo: false, services: { http: { upstream: 'http://localhost:10000', forwardAuthorization: true } } })).ok, true);
assert.equal(model.validate(model.normalize({ demo: false, services: { http: { upstream: 'http://[::1]:10000', forwardAuthorization: true } } })).ok, true);
assert.equal(model.validate(model.normalize({ demo: false, services: { http: { upstream: 'https://api.example.test', upstreamSecondary: 'https://api-backup.example.test' } } })).ok, true);
assert.equal(model.validate(model.normalize({ demo: false, services: { http: { upstream: 'https://api.example.test', upstreamSecondary: 'http://api-backup.example.test' } } })).ok, false);
assert.equal(model.validate(model.normalize({ demo: false, services: { http: { upstream: 'https://api.example.test', upstreamSecondary: 'https://api.example.test/' } } })).ok, false);
assert.equal(model.validate(model.normalize({ demo: false, services: { http: { upstream: 'https://api.example.test', upstreamSecondary: 'not an origin' } } })).ok, false);
assert.equal(model.validate(model.normalize({ demo: false, services: { http: { upstream: 'https://api.example.test', upstreamSecondary: 'http://api-backup.example.test', forwardAuthorization: true } } })).ok, false);
const noForward = model.normalize({ demo: false, services: { http: { hostHeader: 'orders.demo.internal', forwardAuthorization: false } } });
assert.doesNotMatch(model.serializeClientToml(noForward), /forward_authorization/);
assert.doesNotMatch(model.serviceRecord(noForward, 'http'), /forward_authorization/);
assert.equal(model.validate(model.normalize({ demo: false, services: { http: { hostHeader: 'orders.demo.internal/path' } } })).ok, false);
assert.equal(model.validate(model.normalize({ demo: false, services: { http: { hostHeader: 'orders_demo.internal' } } })).ok, false);
assert.equal(model.validate(model.normalize({ demo: false, services: { http: { hostHeader: '256.256.256.256' } } })).ok, false);
assert.equal(model.validate(model.normalize({ clientKey: 'credentials/device\u0001-key.pem' })).ok, false);
assert.equal(model.validate(model.normalize({ serverHost: 'relay example.test', demo: false })).ok, false);
assert.equal(model.validate(model.normalize({ services: { http: { upstream: 'https://api.example.test/\u0001' } } })).ok, false);

const multiEntries = [
  { ...model.newEntry('http', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'), name: 'Primary proxy', upstream: 'https://orders.example.test', upstreamSecondary: 'https://orders-backup.example.test', hostHeader: 'orders.demo.internal', forwardAuthorization: true },
  { ...model.newEntry('http', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'), name: 'Secondary proxy', upstream: 'https://api.example.test' },
  { ...model.newEntry('mcp', 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'), name: 'MCP stdio' },
  { ...model.newEntry('mcp', 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'), name: 'MCP HTTP', transport: 'streamable-http', url: 'http://127.0.0.1:8931/v1/mcp', bearerTokenFile: '/etc/agent-uplink/mcp.token' },
  { ...model.newEntry('acp', 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee'), name: 'ACP service', args: ['agent', '--safe'] },
  { ...model.newEntry('cua', 'ffffffff-ffff-4fff-8fff-ffffffffffff'), name: 'Disposable VM', operations: ['describe', 'capture', 'click'] },
  { ...model.newEntry('files', '11111111-1111-4111-8111-111111111111'), name: 'Read files', capabilities: ['read', 'list'], caseSensitivity: 'insensitive-preserving' },
  { ...model.newEntry('echo', '22222222-2222-4222-8222-222222222222'), name: 'Smoke echo' },
];
const multi = model.normalize({ demo: false, entries: multiEntries });
assert.equal(model.validate(multi).ok, true, model.validate(multi).errors.join('; '));
const multiToml = model.serializeClientToml(multi);
for (const entry of multiEntries) assert.match(multiToml, new RegExp(`exports\\."${entry.id}"`));
assert.match(multiToml, /profile = "mcp-2026-07-28"/);
assert.match(multiToml, /kind = "streamable-http"/);
assert.match(multiToml, /url = "http:\/\/127\.0\.0\.1:8931\/v1\/mcp"/);
assert.match(multiToml, /profile = "acp-http-v1"/);
assert.match(multiToml, /profile = "computer-v1"/);
assert.match(multiToml, /type = "fs"/);
assert.match(multiToml, /operations = \["describe", "capture", "click"\]/);
assert.doesNotMatch(multiToml, /bearer_token_file = ".*token contents/i);
const multiSnippets = model.provisioningSnippets(multi);
assert.equal(multiSnippets.length, multiEntries.length);
assert.equal(new Set(multiSnippets.map(snippet => snippet.key)).size, multiSnippets.length);
assert.match(multiSnippets.find(snippet => snippet.kind === 'mcp').service, /http_forward_profile = "mcp-2026-07-28"/);
assert.match(multiSnippets.find(snippet => snippet.kind === 'acp').service, /http_forward_profile = "acp-http-v1"/);
assert.match(multiSnippets.find(snippet => snippet.kind === 'cua').service, /http_forward_profile = "computer-v1"/);
assert.match(multiSnippets.find(snippet => snippet.kind === 'files').service, /fs_case_sensitivity = "insensitive-preserving"/);
assert.match(multiSnippets.find(snippet => snippet.kind === 'files').grant, /operations = \["fs:connect", "fs:read", "fs:list"\]/);

const duplicateId = model.normalize({ demo: false, entries: [model.newEntry('mcp', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'), model.newEntry('acp', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa')] });
assert.equal(model.validate(duplicateId).ok, false);
const invalidMcp = model.normalize({ demo: false, entries: [{ ...model.newEntry('mcp', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'), transport: 'streamable-http', url: 'http://example.test/mcp' }] });
assert.equal(model.validate(invalidMcp).ok, false);
const invalidCua = model.normalize({ demo: false, entries: [{ ...model.newEntry('cua', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'), pointWidth: 1280, pointHeight: '', operations: [] }] });
assert.equal(model.validate(invalidCua).ok, false);
const invalidFiles = model.normalize({ demo: false, entries: [{ ...model.newEntry('files', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'), capabilities: ['read'], caseSensitivity: 'unknown' }] });
assert.equal(model.validate(invalidFiles).ok, false);

console.log('configure model tests: ok');
