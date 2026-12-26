// Offline compatibility checks for generated service profiles.
//
// This uses already-built binaries (target/debug by default). It never
// starts a relay, exit node, backend, desktop session or network listener.
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const model = require('./configure-model.js');

const ROOT = path.resolve(__dirname, '..');
const DEFAULT_BIN_DIR = path.join(ROOT, 'target', 'debug');
const DEVICE_ID = '33333333-3333-4333-8333-333333333333';
const TENANT_ID = '11111111-1111-4111-8111-111111111111';
const USER_ID = '22222222-2222-4222-8222-222222222222';

function requireBinary(binary, command) {
  if (path.isAbsolute(binary) || binary.includes(path.sep)) {
    try { fs.accessSync(binary, fs.constants.X_OK); return; } catch { /* report below */ }
  } else {
    const probe = childProcess.spawnSync(binary, ['--version'], { stdio: 'ignore' });
    if (probe.status === 0) return;
  }
  throw new Error(`missing ${command} at ${binary}. Build it before running this offline check`);
}

function run(binary, args, cwd) {
  const result = childProcess.spawnSync(binary, args, {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, RUST_BACKTRACE: '0' },
    timeout: 30_000,
  });
  if (result.error) throw result.error;
  return result;
}

function openssl(args, cwd, direct = false) {
  const result = run('openssl', args, cwd);
  if (result.status !== 0) {
    if (direct || args.includes('ML-DSA-65')) {
      throw new Error('OpenSSL 3.5+ with ML-DSA-65 support is required for direct TLS fixtures');
    }
    assert.equal(result.status, 0, `openssl ${args.join(' ')} failed\n${result.stderr}`);
  }
  return result.stdout;
}

function writeSyntheticCertificate(directory) {
  const caConfig = path.join(directory, 'ca.cnf');
  fs.writeFileSync(caConfig, `[req]\ndistinguished_name = distinguished_name\nx509_extensions = v3_ca\nprompt = no\n\n[distinguished_name]\nCN = Agent Uplink synthetic direct-device CA\n\n[v3_ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\nsubjectKeyIdentifier = hash\n`);
  // Direct device sockets use the same AWS-LC ML-DSA-65 profile as production.
  // Do not add a digest flag: ML-DSA chooses its own signature parameters.
  openssl(['req', '-x509', '-newkey', 'ML-DSA-65', '-nodes', '-days', '2', '-config', caConfig, '-extensions', 'v3_ca', '-keyout', path.join(directory, 'ca-key.pem'), '-out', path.join(directory, 'device-ca.pem')], directory);

  openssl(['req', '-new', '-newkey', 'ML-DSA-65', '-nodes', '-subj', '/CN=Agent Uplink synthetic exit node', '-keyout', path.join(directory, 'device-key.pem'), '-out', path.join(directory, 'device.csr')], directory);
  const extensions = path.join(directory, 'device-ext.cnf');
  fs.writeFileSync(extensions, `basicConstraints = CA:FALSE\nkeyUsage = digitalSignature\nextendedKeyUsage = clientAuth\nsubjectAltName = URI:urn:agent-tunnel:device:${DEVICE_ID}\n`);
  openssl(['x509', '-req', '-in', path.join(directory, 'device.csr'), '-CA', path.join(directory, 'device-ca.pem'), '-CAkey', path.join(directory, 'ca-key.pem'), '-CAcreateserial', '-days', '1', '-extfile', extensions, '-out', path.join(directory, 'device-cert.pem')], directory, true);

  const relayExtensions = path.join(directory, 'relay-ext.cnf');
  fs.writeFileSync(relayExtensions, 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n');
  openssl(['req', '-new', '-newkey', 'ML-DSA-65', '-nodes', '-subj', '/CN=Agent Uplink synthetic direct relay', '-keyout', path.join(directory, 'relay-key.pem'), '-out', path.join(directory, 'relay.csr')], directory, true);
  openssl(['x509', '-req', '-in', path.join(directory, 'relay.csr'), '-CA', path.join(directory, 'device-ca.pem'), '-CAkey', path.join(directory, 'ca-key.pem'), '-CAcreateserial', '-days', '1', '-extfile', relayExtensions, '-out', path.join(directory, 'relay-cert.pem')], directory, true);

  // Public consumer HTTPS is intentionally a separate normal-WebPKI stand-in.
  // It must not inherit the direct device CA or its ML-DSA-only policy.
  const publicCaConfig = path.join(directory, 'public-ca.cnf');
  fs.writeFileSync(publicCaConfig, `[req]\ndistinguished_name = distinguished_name\nx509_extensions = v3_ca\nprompt = no\n\n[distinguished_name]\nCN = Agent Uplink synthetic public WebPKI CA\n\n[v3_ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\nsubjectKeyIdentifier = hash\n`);
  openssl(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2', '-config', publicCaConfig, '-extensions', 'v3_ca', '-keyout', path.join(directory, 'public-ca-key.pem'), '-out', path.join(directory, 'public-ca.pem')], directory);
  openssl(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=localhost', '-keyout', path.join(directory, 'consumer-key.pem'), '-out', path.join(directory, 'consumer.csr')], directory);
  const consumerExtensions = path.join(directory, 'consumer-ext.cnf');
  fs.writeFileSync(consumerExtensions, 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n');
  openssl(['x509', '-req', '-in', path.join(directory, 'consumer.csr'), '-CA', path.join(directory, 'public-ca.pem'), '-CAkey', path.join(directory, 'public-ca-key.pem'), '-CAcreateserial', '-days', '1', '-extfile', consumerExtensions, '-out', path.join(directory, 'consumer-cert.pem')], directory);
}

function entries() {
  const http = model.newEntry('http', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa');
  http.name = 'HTTPS pooled proxy';
  http.upstream = 'https://orders.example.test';
  http.upstreamSecondary = 'https://orders-backup.example.test';
  http.hostHeader = 'orders.demo.internal';
  http.forwardAuthorization = true;

  const mcpStdio = model.newEntry('mcp', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb');
  mcpStdio.name = 'MCP stdio';
  mcpStdio.profile = 'mcp-2026-07-28';

  const mcpHttp = model.newEntry('mcp', 'cccccccc-cccc-4ccc-8ccc-cccccccccccc');
  mcpHttp.name = 'MCP loopback';
  mcpHttp.profile = 'mcp-2025-11-25';
  mcpHttp.transport = 'streamable-http';
  mcpHttp.url = 'http://127.0.0.1:8931/mcp';
  mcpHttp.bearerTokenFile = '/etc/agent-uplink/mcp-backend.token';

  const acp = model.newEntry('acp', 'dddddddd-dddd-4ddd-8ddd-dddddddddddd');
  acp.name = 'ACP agent';

  const cua = model.newEntry('cua', 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee');
  cua.name = 'Disposable computer-use VM';
  cua.operations = ['describe', 'capture', 'click'];

  const files = model.newEntry('files', 'ffffffff-ffff-4fff-8fff-ffffffffffff');
  files.name = 'Shared server files';
  files.caseSensitivity = 'insensitive-preserving';

  const echo = model.newEntry('echo', '11111111-1111-4111-8111-111111111111');
  echo.name = 'Implicit synthetic echo';

  return [http, mcpStdio, mcpHttp, acp, cua, files, echo];
}

function clientState(exportEntries) {
  return model.normalize({
    demo: false,
    deviceId: DEVICE_ID,
    tenantId: TENANT_ID,
    userId: USER_ID,
    clientCertificate: 'device-cert.pem',
    clientKey: 'device-key.pem',
    serverCa: 'device-ca.pem',
    entries: exportEntries,
  });
}

function relayProfile(entry) {
  if (entry.kind === 'http') return 'http-proxy-v1';
  if (entry.kind === 'mcp') return entry.profile;
  if (entry.kind === 'acp') return 'acp-http-v1';
  if (entry.kind === 'cua') return 'computer-v1';
  return null;
}

function relayConfig(directory, profile) {
  const httpForward = profile ? `[http_forward]\nprofiles = [${JSON.stringify(profile)}]\n` : '';
  return `consumer_bind = "127.0.0.1:18443"\ndevice_bind = "127.0.0.1:19443"\noidc_issuer = "https://issuer.example.test/"\noidc_audience = ["agent-tunnel"]\noidc_jwks_path = "oidc-jwks.json"\nredis_url = "rediss://redis.example.test:6379/0"\nredis_namespace = "profile-check"\ndevice_tls_cert_chain = "relay-cert.pem"\ndevice_tls_private_key = "relay-key.pem"\ndevice_tls_client_ca = "device-ca.pem"\nconsumer_tls_cert_chain = "consumer-cert.pem"\nconsumer_tls_private_key = "consumer-key.pem"\nnode_id = "relay-profile-check"\ndeployment_incarnation = "profile-check"\n${httpForward}`;
}

function catalogRecords(entry) {
  const serviceType = entry.kind === 'files' ? 'fs' : entry.kind === 'echo' ? 'echo' : 'http-forward';
  const operations = entry.kind === 'files'
    ? ['fs:connect', ...model.FS_CAPABILITIES.filter(capability => entry.capabilities.includes(capability)).map(capability => `fs:${capability}`)]
    : [entry.kind === 'echo' ? 'echo:invoke' : 'http:invoke'];
  const lines = [
    '[tenant]',
    `id = ${JSON.stringify(TENANT_ID)}`,
    'display_name = "Synthetic organization account"',
    '',
    '[user]',
    `id = ${JSON.stringify(USER_ID)}`,
    'display_name = "Synthetic organization operator"',
    'oidc_subject = "synthetic-organization-operator"',
    'role = "member"',
    '',
    '[device]',
    `id = ${JSON.stringify(DEVICE_ID)}`,
    'display_name = "Synthetic exit node on a shared server"',
    'certificate = "device-cert.pem"',
    '',
    '[service]',
    `id = ${JSON.stringify(entry.id)}`,
    `type = ${JSON.stringify(serviceType)}`,
    `display_name = ${JSON.stringify(entry.name)}`,
    `operations = ${JSON.stringify(operations)}`,
  ];
  if (entry.kind === 'http') {
    lines.push('http_forward_profile = "http-proxy-v1"');
    if (entry.forwardAuthorization) lines.push('forward_authorization = true');
    if (entry.groupId) lines.push(`exit_node_group_id = ${JSON.stringify(entry.groupId)}`);
  } else if (entry.kind === 'mcp') lines.push(`http_forward_profile = ${JSON.stringify(entry.profile)}`);
  else if (entry.kind === 'acp') lines.push('http_forward_profile = "acp-http-v1"');
  else if (entry.kind === 'cua') lines.push('http_forward_profile = "computer-v1"');
  else if (entry.kind === 'files') lines.push(`fs_case_sensitivity = ${JSON.stringify(entry.caseSensitivity)}`);
  lines.push('', '[grant]', `operations = ${JSON.stringify(operations)}`, '');
  return lines.join('\n');
}

function parseJsonResult(result, command) {
  assert.equal(result.status, 0, `${command} failed\nstdout=${result.stdout}\nstderr=${result.stderr}`);
  const output = String(result.stdout).trim();
  const json = JSON.parse(output);
  assert.equal(json.ok, true, `${command} did not report ok\n${output}`);
  return json;
}

async function runOfflineChecks({ binDir = DEFAULT_BIN_DIR, masque = false } = {}) {
  const EXIT_BIN = path.resolve(binDir, 'tunnel-exit-node');
  const RELAY_BIN = path.resolve(binDir, 'tunnel-relay');
  requireBinary(EXIT_BIN, 'tunnel-exit-node');
  requireBinary(RELAY_BIN, 'tunnel-relay');
  requireBinary('openssl', 'openssl');

  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'agent-uplink-service-profiles-'));
  try {
    writeSyntheticCertificate(directory);
    fs.writeFileSync(path.join(directory, 'oidc-jwks.json'), '{"keys":[]}');
    const exportEntries = entries();
    const state = clientState(exportEntries);
    const validation = model.validate(state);
    assert.equal(validation.ok, true, validation.errors.join('; '));
    const http = exportEntries.find(entry => entry.kind === 'http');
    const variants = [
      ...model.HTTP_WINDOW_KIB.map(httpWindowKib => ({ httpWindowKib })),
      { httpOpenReservations: false },
      { httpOpenProfile: 'bulk-64' },
      { httpOpenProfile: 'small-256' },
    ];
    if (masque) {
      variants.push(
        { transport: 'masque-h2' },
        { transport: 'masque', httpOpenProfile: 'small-256' },
        { transport: 'auto', httpOpenProfile: 'bulk-64' },
      );
    }
    for (const variant of variants) {
      const profile = model.normalize({ ...state, ...variant });
      assert.equal(model.validate(profile).ok, true, JSON.stringify(variant));
      const exitPath = path.join(directory, 'client.toml');
      fs.writeFileSync(exitPath, model.serializeClientToml(profile));
      parseJsonResult(run(EXIT_BIN, ['config', 'check', '--config', exitPath, '--json'], directory), 'tunnel-exit-node config check');
      const settings = model.relaySettingsToml(profile);
      if (variant.transport) assert.match(settings, /^device_masque = true/m);
      if (!settings) {
        assert.equal(variant.httpWindowKib, 128, 'missing relay settings for a tuned profile');
        continue;
      }
      const relayPath = path.join(directory, 'relay.toml');
      const recordsPath = path.join(directory, 'records.toml');
      fs.writeFileSync(relayPath, settings + relayConfig(directory, relayProfile(http)));
      fs.writeFileSync(recordsPath, catalogRecords(http));
      const check = run(RELAY_BIN, ['provision-catalog', '--config', relayPath, '--records', recordsPath, '--dry-run'], directory);
      assert.equal(check.status, 0, `relay refused ${JSON.stringify(variant)} settings\n${check.stderr}`);
    }

    for (const entry of exportEntries) {
      const relay = path.join(directory, `${entry.kind}-${entry.id.slice(0, 8)}-relay.toml`);
      const records = path.join(directory, `${entry.kind}-${entry.id.slice(0, 8)}-records.toml`);
      fs.writeFileSync(relay, relayConfig(directory, relayProfile(entry)));
      fs.writeFileSync(records, catalogRecords(entry));
      const result = run(RELAY_BIN, ['provision-catalog', '--config', relay, '--records', records, '--dry-run'], directory);
      assert.equal(result.status, 0, `tunnel-relay provision-catalog ${entry.kind} failed\nstdout=${result.stdout}\nstderr=${result.stderr}`);
      const output = `${result.stdout}\n${result.stderr}`;
      assert.match(output, new RegExp(`service=${entry.id}`), `missing ${entry.kind} service summary`);
      if (relayProfile(entry)) assert.match(output, new RegExp(`http_forward_profile=${relayProfile(entry)}`));

      // The browser's two owner files use the separate add-service and
      // set-grant documents. Exercise those exact generated records too.
      const serviceRecord = path.join(directory, `${entry.kind}-${entry.id.slice(0, 8)}-service.toml`);
      const grantRecord = path.join(directory, `${entry.kind}-${entry.id.slice(0, 8)}-grant.toml`);
      const generatedService = model.serviceRecordForEntry(state, entry);
      const generatedGrant = model.grantRecordForEntry(state, entry);
      assert.doesNotMatch(generatedGrant, /\*/);
      fs.writeFileSync(serviceRecord, generatedService);
      fs.writeFileSync(grantRecord, generatedGrant);
      const serviceResult = run(RELAY_BIN, ['add-service', '--config', relay, '--records', serviceRecord, '--dry-run'], directory);
      assert.equal(serviceResult.status, 0, `generated ${entry.kind} service record failed\nstdout=${serviceResult.stdout}\nstderr=${serviceResult.stderr}`);
      const grantResult = run(RELAY_BIN, ['set-grant', '--config', relay, '--records', grantRecord, '--dry-run'], directory);
      assert.equal(grantResult.status, 0, `generated ${entry.kind} grant record failed\nstdout=${grantResult.stdout}\nstderr=${grantResult.stderr}`);
    }
    return { directory, entries: exportEntries.length, checked: true };
  } finally {
    if (!process.env.KEEP_SERVICE_PROFILE_FIXTURE) fs.rmSync(directory, { recursive: true, force: true });
  }
}

if (require.main === module) {
  const { values } = require('node:util').parseArgs({
    options: { 'bin-dir': { type: 'string' }, masque: { type: 'boolean' } },
  });
  runOfflineChecks({ binDir: values['bin-dir'], masque: values.masque }).then(result => {
    const targets = values.masque ? 'all four exit transports' : 'WebSocket';
    console.log(`service profile compatibility checks: ok (${result.entries} exports, ${targets}, offline CLIs)`);
  }).catch(error => {
    console.error(error.stack || error);
    process.exitCode = 1;
  });
}

module.exports = { runOfflineChecks, entries, catalogRecords };
