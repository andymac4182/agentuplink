// Opt-in first-time enrollment verifier. Everything stays on an ephemeral
// loopback HTTPS origin with a synthetic issuer and random admin password.
'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');
const {once} = require('node:events');
const {setTimeout: delay} = require('node:timers/promises');
const playwright = (() => {
  try { return require('playwright'); } catch { return require('playwright-core'); }
})();
const {chromium, request: playwrightRequest} = playwright;
const {createTester, pages} = require('./phone-server.cjs');

const domain = 'enrollment.demo.example.test';
const edge = 'd1111111111111111111111111111111.cloudfront.net';
const group = '77777777-7777-4777-8777-777777777777';
const service = '88888888-8888-4888-8888-888888888888';
const localService = '99999999-9999-4999-8999-999999999999';
const targets = [
  {name: 'Hosted group', group, service},
  {name: 'Hosted A', device: '33333333-3333-4333-8333-333333333333', service},
  {name: 'Hosted B', device: '44444444-4444-4444-8444-444444444444', service},
  {name: 'Local exit node', device: '55555555-5555-4555-8555-555555555555', service: localService},
];

const UUID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
const INVITATION = /^[0-9A-F]{24}$/;
const CLAIM = /^[0-9a-f]{64}$/;
const FINGERPRINT = /^[0-9A-F]{64}$/;
const CERTIFICATE = '-----BEGIN CERTIFICATE-----\n' +
  Buffer.from('synthetic-enrollment-certificate').toString('base64') +
  '\n-----END CERTIFICATE-----\n';

function fingerprintFor(device) {
  return crypto.createHash('sha256').update('synthetic-fingerprint:' + device).digest('hex').toUpperCase();
}

function csrFor(device) {
  const body = Buffer.from('synthetic-csr:' + device).toString('base64');
  return `-----BEGIN CERTIFICATE REQUEST-----\n${body}\n-----END CERTIFICATE REQUEST-----\n`;
}

function isCsr(value) {
  return typeof value === 'string' &&
    /^-----BEGIN CERTIFICATE REQUEST-----\n[\s\S]+\n-----END CERTIFICATE REQUEST-----\n?$/.test(value);
}

function assertSafe(value, label, secrets) {
  const text = String(value);
  for (const secret of secrets) {
    if (secret) assert.equal(text.includes(secret), false, `${label} contains a credential`);
  }
  assert.equal(/BEGIN (?:CERTIFICATE|PRIVATE KEY|CERTIFICATE REQUEST)/.test(text), false,
    `${label} contains PEM material`);
  assert.equal(/Bearer\s+/i.test(text), false, `${label} contains a bearer credential`);
}

async function waitFor(check, label, timeout = 15_000) {
  const deadline = Date.now() + timeout;
  let lastError;
  while (Date.now() < deadline) {
    try {
      if (await check()) return;
    } catch (error) {
      lastError = error;
    }
    await delay(100);
  }
  throw new Error(`${label}${lastError ? `: ${lastError.message}` : ''}`);
}

async function visible(locator) {
  return locator.isVisible().catch(() => false);
}

async function assertResponsive(page, width, label) {
  const metrics = await page.evaluate(() => {
    const rect = document.querySelector('main')?.getBoundingClientRect();
    return {
      innerWidth: window.innerWidth,
      scrollWidth: document.documentElement.scrollWidth,
      mainRight: rect?.right ?? 0,
    };
  });
  assert.ok(metrics.scrollWidth <= metrics.innerWidth + 1, `${label} has horizontal overflow`);
  assert.ok(metrics.mainRight <= metrics.innerWidth + 1, `${label} main content overflows`);
  assert.equal(metrics.innerWidth, width, `${label} viewport changed unexpectedly`);
}

async function assertBrowserStorage(page, context, secrets, label) {
  const storage = await page.evaluate(() => ({
    local: Object.entries(localStorage),
    session: Object.entries(sessionStorage),
  }));
  assertSafe(JSON.stringify(storage), `${label} web storage`, secrets);
  const state = await context.storageState();
  assertSafe(JSON.stringify(state), `${label} storage state`, secrets);
}

async function verifyGuestCommands(page, base, secrets) {
  const setup = page.locator('#computer-setup');
  await setup.locator(':scope > summary').click();
  const commands = await setup.locator('.command-output').allTextContents();
  assert.deepEqual(commands, [
    `curl -qfsS ${base}/enroll.sh | bash`,
    `curl -qfsS ${base}/enroll.sh | bash -s -- --key-policy require-hardware`,
    `curl -qfsS ${base}/enroll.sh | bash -s -- --key-policy software`,
  ], 'guest command policies changed');
  const inspect = setup.locator('.command-inspect').first();
  assert.equal(await inspect.getAttribute('href'), `${base}/enroll.sh`);
  assert.equal(await inspect.getAttribute('target'), '_blank');
  assert.equal(await setup.locator('.command-inspect').count(), 1, 'enroll.sh should have one inspect link');
  assert.match(await setup.textContent(), /SHA-256 pin/);
  assert.match(await setup.textContent(), /does not perform a GitHub attestation check/);
  assert.match(await setup.textContent(), /unique exit-node identity/);
  assert.match(await setup.textContent(), /one hour/);
  assert.match(await setup.textContent(), /no automatic renewal/);
  assert.match(await setup.textContent(), /No earlier visit to a download page/);
  assert.match(await setup.textContent(), /Windows is not supported/);
  assert.equal(await setup.locator('a[href="https://agentuplink.dev/docs/downloads"]').count(), 1);
  assert.match(await setup.textContent(), /agentuplink-enroll/);
  assert.match(await page.locator('#login-view').textContent(), /agentuplink-password/);
  assert.match(await setup.textContent(), /tunnel-exit-node/);
  assert.doesNotMatch(await setup.textContent(), /python|openssl|jq/i);
  assert.equal(await setup.locator('.setup-option').count(), 2, 'prepared and new-computer paths should be distinct');
  assertSafe(commands.join('\n'), 'guest command', secrets);

  const copy = setup.locator('.command-block').first().getByRole('button', {name: 'Copy command'});
  await copy.click();
  await waitFor(async () => {
    let clipboard = '';
    try { clipboard = await page.evaluate(() => navigator.clipboard?.readText() || ''); } catch { /* fallback selects */ }
    const selected = await page.evaluate(() => window.getSelection()?.toString() || '');
    return clipboard === commands[0] || selected === commands[0] ||
      ['Copied', 'Code selected'].includes((await copy.textContent())?.trim());
  }, 'guest command copy did not complete');
}

function invitationValue(text) {
  const compact = text.replaceAll('-', '').trim();
  assert.match(compact, INVITATION, 'invitation must be a bounded single-use code');
  return compact;
}

async function startFixture() {
  const password = crypto.randomBytes(24).toString('base64url');
  const salt = crypto.randomBytes(16).toString('hex');
  const verifier = crypto.scryptSync(password, Buffer.from(salt, 'hex'), 32).toString('hex');
  const clock = {value: Date.now()};
  const records = {dispatch: [], issue: []};
  const fixture = createTester({
    domain,
    targets,
    assets: pages(path.join(__dirname, 'phone'), true),
    now: () => clock.value,
    dispatch: async (server, bearer, target, route) => {
      records.dispatch.push({server, bearer, target: {...target}, route});
      return {
        status: 200,
        body: JSON.stringify({
          route,
          selector: target.device || target.group,
          selector_kind: target.group ? 'group' : 'device',
        }),
      };
    },
    enrollment: {
      edge,
      service,
      group,
      salt,
      verifier,
      issue: async data => {
        records.issue.push({
          kind: data?.kind,
          device: data?.device,
          grouped: data?.grouped,
          fingerprint: data?.fingerprint,
          deadline: data?.deadline,
          csrEnvelope: isCsr(data?.csr),
        });
        switch (data?.kind) {
          case 'inventory':
            return {clients: []};
          case 'inspect':
            if (!isCsr(data.csr)) throw new Error('synthetic CSR envelope invalid');
            return {fingerprint: fingerprintFor(data.device)};
          case 'approve':
            if (!isCsr(data.csr) || data.fingerprint !== fingerprintFor(data.device)) {
              throw new Error('synthetic approval proof invalid');
            }
            return {certificate: CERTIFICATE, expires_at: Math.floor(clock.value / 1000) + 1800};
          case 'revoke':
            return {ok: true};
          case 'token':
            return {token: 'synthetic-bearer'};
          default:
            throw new Error('unknown synthetic issuance kind');
        }
      },
    },
  });
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'enrollment-verify-'));
  const key = path.join(directory, 'key.pem');
  const cert = path.join(directory, 'cert.pem');
  execFileSync('openssl', [
    'req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-x509',
    '-days', '1', '-subj', '/CN=localhost', '-out', cert, '-keyout', key,
  ], {stdio: 'ignore'});

  let base = '';
  const server = https.createServer({key: fs.readFileSync(key), cert: fs.readFileSync(cert)}, (req, res) => {
    const loopbackHost = `127.0.0.1:${server.address().port}`;
    const loopbackOrigin = `https://${loopbackHost}`;
    if (req.headers.host === loopbackHost) req.headers.host = domain;
    if (req.headers.origin === loopbackOrigin) req.headers.origin = `https://${domain}`;
    fixture.handle(req, res);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  base = `https://127.0.0.1:${server.address().port}`;
  return {
    base,
    password,
    clock,
    records,
    directory,
    fixture,
    async close() {
      await new Promise(resolve => server.close(resolve));
      fs.rmSync(directory, {recursive: true, force: true});
    },
  };
}

async function guestPost(api, base, route, data) {
  const response = await api.post(`${base}/api/enroll/${route}`, {data});
  let body = null;
  try { body = await response.json(); } catch { /* assertion below reports malformed responses */ }
  return {response, body};
}

async function waitForCard(page, device, phase) {
  const card = page.locator('.client-card').filter({hasText: device}).first();
  await card.waitFor({state: 'visible'});
  await waitFor(async () => {
    const badge = card.locator('.phase-badge').first();
    return (await badge.textContent().catch(() => ''))?.trim().toLowerCase() === phase;
  }, `exit node ${device} did not reach ${phase}`);
  return card;
}

async function verifyConfig(page, container, expected, secrets, directory, label) {
  const details = container.locator('details.config-preview').first();
  if (!(await details.evaluate(element => element.open))) await details.locator('summary').click();
  const config = await details.locator('pre.config-output').textContent();
  assert.ok(config, `${label} config preview is empty`);
  assert.match(config, new RegExp(`device_id = "${expected.device}"`));
  assert.match(config, new RegExp(`wss://${edge.replaceAll('.', '\\.')}/v1/tunnel/control`));
  assert.match(config, new RegExp(`\\[exports\\."${expected.service}"\\]`));
  if (expected.grouped) assert.match(config, new RegExp(`exit_node_group_id = "${group}"`));
  assertSafe(config, `${label} config preview`, [...secrets]);

  const copy = details.getByRole('button', {name: 'Copy config'});
  await copy.click();
  let clipboard = '';
  await waitFor(async () => {
    try { clipboard = await page.evaluate(() => navigator.clipboard?.readText() || ''); } catch { /* fallback selects */ }
    const selected = await page.evaluate(() => window.getSelection()?.toString() || '');
    return clipboard === config || selected === config ||
      ['Copied', 'Code selected'].includes((await copy.textContent())?.trim());
  }, `${label} config copy did not complete`);
  if (clipboard) assert.equal(clipboard, config, `${label} copied config changed`);
  else assert.equal(await page.evaluate(() => window.getSelection()?.toString()), config,
    `${label} config fallback did not select the profile`);

  const [download] = await Promise.all([
    page.waitForEvent('download'),
    details.getByRole('button', {name: 'Download TOML'}).click(),
  ]);
  const filename = path.join(directory, `${label.replaceAll(/[^A-Za-z0-9_-]+/g, '-')}.toml`);
  await download.saveAs(filename);
  const downloaded = fs.readFileSync(filename, 'utf8');
  assert.equal(downloaded, config, `${label} downloaded config differs from preview`);
  assertSafe(downloaded, `${label} downloaded config`, [...secrets]);
  assert.equal(downloaded.includes('BEGIN PRIVATE KEY'), false);
  return config;
}

async function createInvitation(page, name, grouped) {
  await page.locator(`input[name="grouped"][value="${grouped}"]`).check();
  await page.locator('#name-input').fill(name);
  await page.locator('#invite-button').click();
  const notice = page.locator('.invite-notice').filter({hasText: `Single-use invitation for ${name}`}).last();
  await notice.waitFor({state: 'visible'});
  const code = invitationValue(await notice.locator('.invite-code').textContent());
  const preview = notice.locator('pre.config-output');
  await notice.locator('summary').first().click();
  const config = await preview.textContent();
  const device = config.match(/device_id = "([^"]+)"/)?.[1];
  assert.ok(device && UUID.test(device), `${name} config did not expose a valid assigned device ID`);
  return {name, grouped, code, device, notice};
}

async function claimAndSubmit(api, base, invitation, secrets) {
  const claimed = await guestPost(api, base, 'claim', {invitation: invitation.code});
  assert.equal(claimed.response.status(), 200, 'single-use invitation claim failed');
  assert.equal(claimed.body.device, invitation.device);
  assert.ok(CLAIM.test(claimed.body.claim));
  assert.equal(claimed.body.group, invitation.grouped ? group : null);
  assert.equal(claimed.body.service, service);
  assert.equal(claimed.body.edge, edge);
  assertSafe(JSON.stringify(claimed.body), 'claim response', secrets);

  const reused = await guestPost(api, base, 'claim', {invitation: invitation.code});
  assert.ok(reused.response.status() >= 400, 'invitation was not single-use');

  const csr = csrFor(claimed.body.device);
  const submitted = await guestPost(api, base, 'submit', {claim: claimed.body.claim, csr});
  assert.equal(submitted.response.status(), 200, 'CSR submission failed');
  assertSafe(JSON.stringify(submitted.body), 'CSR response', secrets);
  return {claim: claimed.body.claim, csr};
}

async function approveFromUi(page, invitation, fingerprint, dashed = false) {
  const card = await waitForCard(page, invitation.device, 'pending');
  const cardText = await card.textContent();
  assert.ok(cardText.includes(fingerprint), 'pending card did not show the full fingerprint');
  await card.getByRole('button', {name: 'Approve', exact: true}).click();
  const panel = card.locator('.confirm-panel');
  await panel.waitFor({state: 'visible'});
  const input = panel.locator('input').first();
  const label = panel.locator('label').first();
  assert.equal(await label.textContent(), 'Matching code from the exit node', 'approval should request the short fingerprint code');
  assert.equal(await input.getAttribute('maxlength'), '9', 'approval should allow a short code with an optional dash');
  const code = dashed ? `${fingerprint.slice(0, 4)}-${fingerprint.slice(4, 8)}` : fingerprint.slice(0, 8);
  await input.fill(code);
  await panel.getByRole('button', {name: 'Confirm approval', exact: true}).click();
  return waitForCard(page, invitation.device, 'active');
}

async function denyFromUi(page, invitation) {
  const card = await waitForCard(page, invitation.device, 'invited');
  await card.getByRole('button', {name: 'Deny', exact: true}).click();
  const panel = card.locator('.confirm-panel');
  await panel.waitFor({state: 'visible'});
  assert.equal(await panel.locator('input').count(), 0, 'deny should not request a confirmation input');
  await panel.getByRole('button', {name: 'Confirm deny', exact: true}).click();
  await waitForCard(page, invitation.device, 'denied');
}

async function testClient(page, card, kind, secrets) {
  const button = card.getByRole('button', {name: kind === 'group' ? 'Test group' : 'Test exit node', exact: true});
  await button.click();
  const result = card.locator('.test-result').first();
  await result.waitFor({state: 'visible'});
  await waitFor(async () => (await result.textContent()).includes('HTTP 200'), `${kind} test did not succeed`);
  const body = await result.locator('.test-result-body').textContent();
  assertSafe(body, `${kind} test response`, secrets);
  return body;
}

async function revokeFromUi(page, invitation) {
  const card = page.locator('.client-card').filter({hasText: invitation.device}).first();
  await card.getByRole('button', {name: 'Revoke', exact: true}).click();
  const panel = card.locator('.confirm-panel');
  await panel.waitFor({state: 'visible'});
  const input = panel.locator('input').first();
  const label = panel.locator('label').first();
  assert.equal(await label.textContent(), 'Type the exit-node name to confirm', 'revoke should request the exact device name');
  assert.equal(await input.getAttribute('maxlength'), '32', 'revoke should bound the confirmation name');
  await input.fill(invitation.name);
  await panel.getByRole('button', {name: 'Confirm revoke', exact: true}).click();
  await waitForCard(page, invitation.device, 'revoked');
}

async function login(page, password) {
  await page.locator('#password-input').fill(password);
  await page.locator('#login-button').click();
  await page.locator('#admin-view').waitFor({state: 'visible'});
  assert.equal(await page.locator('#password-input').inputValue(), '', 'password remained in the form');
  assert.equal(await visible(page.locator('#login-view')), false);
}

async function verifyViewport(browser, fixture, width, height, runNumber) {
  const groupDispatchesBefore = fixture.records.dispatch.filter(call => call.target.group === group).length;
  const context = await browser.newContext({
    viewport: {width, height},
    ignoreHTTPSErrors: true,
    permissions: ['clipboard-read', 'clipboard-write'],
  });
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], {origin: fixture.base});
  const api = await playwrightRequest.newContext({ignoreHTTPSErrors: true});
  const page = await context.newPage();
  page.setDefaultTimeout(12_000);
  const pageErrors = [];
  const networkErrors = [];
  const cspErrors = [];
  const requests = [];
  page.on('pageerror', error => pageErrors.push(error.message));
  page.on('console', message => {
    if (['error', 'warning'].includes(message.type()) || /content security policy/i.test(message.text())) {
      pageErrors.push(`${message.type()}: ${message.text()}`);
    }
  });
  page.on('requestfailed', request => networkErrors.push(`${request.url()} ${request.failure()?.errorText || ''}`));
  page.on('request', request => requests.push(request.url()));
  page.on('response', response => {
    if (!response.url().startsWith(fixture.base)) return;
    const csp = response.headers()['content-security-policy'];
    if (!csp || !csp.includes("script-src 'self'")) cspErrors.push(response.url());
  });

  const secrets = [fixture.password, ...[]];
  const downloadDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'enrollment-downloads-'));
  try {
    await page.goto(fixture.base + '/', {waitUntil: 'domcontentloaded'});
    // Model autofill on a slow link, before the first anonymous state reply.
    await page.route('**/api/enroll/state', async route => {
      await page.locator('#password-input').fill('fixture-autofill');
      await route.continue();
    }, {times: 1});
    await page.locator('a[href="/enroll"]').click();
    await page.locator('#login-button').waitFor({state: 'visible'});
    await page.locator('#journey-next').filter({hasText: 'If you already have an invitation'}).waitFor();
    assert.equal(await page.locator('#password-input').inputValue(), 'fixture-autofill');
    await verifyGuestCommands(page, fixture.base, secrets);
    await assertResponsive(page, width, `${width}px enrollment entry`);
    assert.equal(new URL(page.url()).pathname, '/enroll');
    assertSafe(page.url(), 'enrollment URL', secrets);

    await login(page, fixture.password);
    await assertResponsive(page, width, `${width}px signed-in enrollment`);
    assert.equal(await page.locator('#group-summary').textContent(), group);
    assert.equal(await page.locator('#service-summary').textContent(), service);
    assert.equal(await page.locator('#edge-summary').textContent(), edge);

    const initialCookie = (await context.cookies()).find(cookie => cookie.name === '__Host-uplink-admin');
    assert.ok(initialCookie?.httpOnly && initialCookie.secure && initialCookie.sameSite === 'Strict');
    assert.equal(initialCookie.path, '/');
    assert.equal(initialCookie.domain.includes(domain), false, 'admin cookie must remain host-only');

    const direct = await createInvitation(page, `Direct ${runNumber}-${width}`, false);
    const directSecrets = [...secrets, direct.code, direct.code.match(/.{4}/g).join('-')];
    await verifyConfig(page, direct.notice, {
      device: direct.device, service, grouped: false,
    }, directSecrets, downloadDirectory, `direct-${width}`);
    await assertResponsive(page, width, `${width}px direct invitation`);
    const directClaim = await claimAndSubmit(api, fixture.base, direct, directSecrets);
    const directFingerprint = fingerprintFor(direct.device);
    const directCard = await approveFromUi(page, direct, directFingerprint, true);
    const directCollected = await guestPost(api, fixture.base, 'collect', {claim: directClaim.claim});
    assert.equal(directCollected.response.status(), 200);
    assert.equal(directCollected.body.phase, 'active');
    assert.match(directCollected.body.certificate, /BEGIN CERTIFICATE/);
    await testClient(page, directCard, 'direct', directSecrets);
    assert.deepEqual(fixture.records.dispatch.at(-1).target, {device: direct.device, service});
    await revokeFromUi(page, direct);
    const directAfterRevoke = await guestPost(api, fixture.base, 'collect', {claim: directClaim.claim});
    assert.equal(directAfterRevoke.response.status(), 200);
    assert.equal(directAfterRevoke.body.phase, 'revoked');
    assert.equal(directAfterRevoke.body.certificate, undefined);

    const grouped = await createInvitation(page, `Grouped ${runNumber}-${width}`, true);
    const groupedSecrets = [...secrets, grouped.code, grouped.code.match(/.{4}/g).join('-')];
    await verifyConfig(page, grouped.notice, {
      device: grouped.device, service, grouped: true,
    }, groupedSecrets, downloadDirectory, `grouped-${width}`);
    const groupedClaim = await claimAndSubmit(api, fixture.base, grouped, groupedSecrets);
    const groupedFingerprint = fingerprintFor(grouped.device);
    const groupedCard = await approveFromUi(page, grouped, groupedFingerprint);
    const groupedCollected = await guestPost(api, fixture.base, 'collect', {claim: groupedClaim.claim});
    assert.equal(groupedCollected.response.status(), 200);
    assert.equal(groupedCollected.body.phase, 'active');
    assert.match(groupedCollected.body.certificate, /BEGIN CERTIFICATE/);
    await testClient(page, groupedCard, 'group', groupedSecrets);
    assert.deepEqual(fixture.records.dispatch.at(-1).target, {group, service});
    await revokeFromUi(page, grouped);
    const groupedAfterRevoke = await guestPost(api, fixture.base, 'collect', {claim: groupedClaim.claim});
    assert.equal(groupedAfterRevoke.response.status(), 200);
    assert.equal(groupedAfterRevoke.body.phase, 'revoked');
    assert.equal(groupedAfterRevoke.body.certificate, undefined);

    const denied = await createInvitation(page, `Denied ${runNumber}-${width}`, false);
    const deniedSecrets = [...secrets, denied.code, denied.code.match(/.{4}/g).join('-')];
    await denyFromUi(page, denied);

    const approvals = fixture.records.issue.filter(call => call.kind === 'approve');
    assert.ok(approvals.some(call => call.device === direct.device && call.csrEnvelope));
    assert.ok(approvals.some(call => call.device === grouped.device && call.csrEnvelope));
    assert.equal(fixture.records.dispatch.filter(call => call.target.device === direct.device).length, 1);
    assert.equal(
      fixture.records.dispatch.filter(call => call.target.group === group).length - groupDispatchesBefore,
      1,
      'group test should dispatch exactly once for this viewport',
    );

    await page.locator('#logout-button').click();
    await page.locator('#login-view').waitFor({state: 'visible'});
    assert.equal(await visible(page.locator('#admin-view')), false);
    await assertBrowserStorage(page, context, [...deniedSecrets, direct.code, grouped.code], 'after logout');

    await login(page, fixture.password);
    const secondCookie = (await context.cookies()).find(cookie => cookie.name === '__Host-uplink-admin');
    assert.ok(secondCookie?.value && secondCookie.value !== initialCookie.value, 'admin session was not renewed');
    fixture.clock.value += 16 * 60_000;
    await page.reload({waitUntil: 'domcontentloaded'});
    await page.locator('#login-view').waitFor({state: 'visible'});
    assert.equal(await visible(page.locator('#admin-view')), false);
    await assertBrowserStorage(page, context, [...deniedSecrets, direct.code, grouped.code], 'after expiry');
    for (const url of requests) assertSafe(url, 'browser request URL', [...deniedSecrets, direct.code, grouped.code]);
    assert.deepEqual(pageErrors, [], `${width}px browser console/page errors`);
    assert.deepEqual(networkErrors, [], `${width}px failed browser requests`);
    assert.deepEqual(cspErrors, [], `${width}px missing CSP headers`);
    console.log(`PASS enrollment ${width}x${height}: direct/group claim, CSR, code approval, deny, tests, config copy/download, revoke, logout and expiry`);
  } finally {
    await api.dispose();
    await context.close();
    fs.rmSync(downloadDirectory, {recursive: true, force: true});
  }
}

(async () => {
  let fixture;
  let browser;
  try {
    fixture = await startFixture();
    browser = await chromium.launch({headless: true, channel: 'chrome'});
    for (const [width, height] of [[320, 740], [390, 844], [1440, 1000]]) {
      await verifyViewport(browser, fixture, width, height, `${Date.now()}`);
    }
    console.log('PASS synthetic loopback enrollment verification; no live endpoints or credentials used');
  } finally {
    if (browser) await browser.close();
    if (fixture) await fixture.close();
  }
})().catch(error => {
  console.error(error.stack || error);
  process.exitCode = 1;
});
