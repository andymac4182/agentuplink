// Run with Playwright, Chrome and OpenSSL. All HTTPS and pairing are on
// loopback using an ephemeral self-signed test certificate and mock relay.
'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const https = require('node:https');
const {once} = require('node:events');
const {chromium} = (() => { try { return require('playwright'); } catch { return require('playwright-core'); } })();
const {createTester, pages} = require('./phone-server.cjs');

const domain = 'demo.example.test';
const service = '88888888-8888-4888-8888-888888888888';
const targets = [
  {name: 'Hosted group', group: '77777777-7777-4777-8777-777777777777', service},
  {name: 'Hosted A', device: '33333333-3333-4333-8333-333333333333', service},
  {name: 'Hosted B', device: '44444444-4444-4444-8444-444444444444', service},
  {name: 'Laptop direct', device: '55555555-5555-4555-8555-555555555555',
    service: '99999999-9999-4999-8999-999999999999'},
];
const gatewayServices = {
  orders: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
  reports: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
};
let now = Date.now();
let detailRequests = 0;
const dispatch = async (_domain, _token, t, route) => ({
  status: 200, elapsed_ms: 20, body: JSON.stringify({name: t.name, route, client: t.group && route === '/status?detail=1' && detailRequests++ % 2 ? 'demo-b' : 'demo-a', text: '<strong>text only</strong>'}),
});
const app = createTester({domain, targets, enrollment: false, assets: pages(path.join(__dirname, 'phone')), dispatch, now: () => now});

const gatewayKeyPair = crypto.generateKeyPairSync('rsa', {modulusLength: 2048});
let enhancedNow = Date.now();
const gatewayCalls = [];
const workloadTokens = [];
const liveFixtures = {
  device: {ready: true, expires: 0, generation: 7, rotations: 3, candidate: false, phase: 'active'},
  replica: {ready: true, expires: 0, generation: 8, rotations: 4, candidate: true, phase: 'rotating'},
};
const enhancedDispatch = async (_domain, _token, target, route, workload) => {
  if (workload) {
    const serviceName = Object.entries(gatewayServices).find(([, id]) => id === target.service)?.[0];
    assert(serviceName, 'gateway dispatch should use a configured service UUID');
    gatewayCalls.push({target: {...target}, route, service: serviceName, hasWorkload: true});
    workloadTokens.push(workload);
    const body = {status: 'ok', service: serviceName, exchanged: true, path: '/status',
      gateway: serviceName === 'orders' ? 'Envoy 1' : 'Envoy 2'};
    if (route === '/status?detail=1') body.detail = 1;
    return {status: 200, elapsed_ms: 21, body: JSON.stringify(body)};
  }
  return {status: 200, elapsed_ms: 19,
    body: JSON.stringify({name: target.name, route, client: target.group ? 'Hosted A' : target.name})};
};
const enhancedApp = createTester({
  domain, targets, enrollment: false, assets: pages(path.join(__dirname, 'phone')),
  dispatch: enhancedDispatch, now: () => enhancedNow,
  gateway: {services: gatewayServices, key: gatewayKeyPair.privateKey},
  live: role => ({...liveFixtures[role], observed: Math.floor(enhancedNow / 1000),
    expires: Math.floor(enhancedNow / 1000) + (role === 'device' ? 40 * 86400 + 1800 : 5400)}),
});

async function verify(browser, base, width, height, colorScheme) {
  const context = await browser.newContext({
    viewport: {width, height}, colorScheme, isMobile: width < 800, hasTouch: width < 800,
    ignoreHTTPSErrors: true,
  });
  const page = await context.newPage();
  page.setDefaultTimeout(12000);
  const errors = [];
  page.on('pageerror', e => errors.push(e.name));
  page.on('console', e => { if (e.text().includes('Content Security Policy')) errors.push('CSP'); });
  const el = id => page.locator('#' + id);
  async function fits(view, action) {
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), view);
    if (action) {
      const box = await el(action).boundingBox();
      assert(box && box.y + box.height <= height, action + ' should be in view');
    }
    if (view !== 'pending' && process.env.SITE_SHOTS) {
      await page.screenshot({path: path.join(process.env.SITE_SHOTS, 'phone-' + view + '-' + width + '.png'), fullPage: true});
    }
  }
  await page.goto(base);
  await page.waitForSelector('#pair-button:enabled');
  await fits('entry', 'pair-button');
  await el('pair-button').click();
  await el('pair-code').waitFor();
  await fits('pending', 'pair-code');
  assert.match(await el('pending-view').innerText(), /privately.*three minutes/s);
  const host = el('host-approval');
  assert.equal(await host.locator('code').isVisible(), false);
  await host.locator('summary').click();
  assert.equal(await host.locator('code').innerText(), 'agentuplink-approve');
  assert.equal(await host.locator('strong').innerText(), 'Approve phone.command');
  await host.locator('summary').click();
  assert.equal(await page.evaluate(() => document.cookie), '');
  const code = await el('pair-code').textContent();
  assert(/^\d{4}-\d{4}$/.test(code));
  const token = 'fixture.' + Buffer.from(JSON.stringify({exp: Math.floor(now / 1000) + 600})).toString('base64url') + '.test';
  const approved = await context.request.post(base + '/api/approve', {
    headers: {Origin: base, Authorization: 'Bearer ' + token}, data: {code},
  });
  assert.equal(approved.status(), 200);
  await el('run-button').waitFor();
  await fits('ready', 'run-button');
  assert.equal(await el('pair-code').textContent(), '');
  assert.equal(await el('service-field').isHidden(), true, 'older deployment without gateway selectors stays status-only');
  assert.equal(await el('live-anchor').isHidden(), true, 'older deployment without live probes keeps the live panel hidden');
  for (const [index, route, compare] of [
    [0, '/status?detail=1'], [0, '/status?detail=1', true], [0, '/status'], [0, '/status', true],
    [1, '/status'], [2, '/'], [3, '/status'], [0, '/'],
  ]) {
    await el('client-select').selectOption(String(index));
    await el('path-select').selectOption(route);
    const hint = await el('client-help').innerText();
    assert.match(hint, index === 0 ? /share one AWS machine/ : index === 3 ? /local-demo.*agentuplink-start/ : /HTTP status service on AWS/);
    assert(await el('response-panel').isHidden());
    assert.equal(await el('client-id-value').textContent(), targets[index].device || targets[index].group);
    assert.equal(await el('target-kind').textContent(), index === 0 ? 'Group' : 'Exit node');
    assert.equal(await el('selector-label').textContent(), index === 0 ? 'X-Exit-Node-Group-ID' : 'X-Exit-Node-ID');
    assert.equal(await el('service-id-value').textContent(), targets[index].service);
    await el('run-button').click();
    await el('response-body').waitFor();
    assert.equal(await el('response-status').textContent(), 'HTTP 200');
    const response = JSON.parse(await el('response-body').textContent());
    assert.equal(response.name, targets[index].name);
    assert.equal(response.route, route);
    assert.equal(await el('response-client').textContent(), 'Answered by ' + response.client);
    assert.equal(await el('reply-comparison').isVisible(), Boolean(compare));
    if (compare) {
      assert.equal(await el('previous-client').textContent(), 'demo-a');
      assert.equal(await el('latest-client').textContent(), route.includes('?') ? 'demo-b' : 'demo-a');
      assert.match(await el('next-test').textContent(), route.includes('?') ? /Two exit nodes/ : /same exit node/);
      await fits('two replies');
    }
    assert.equal(await el('response-body').locator('strong').count(), 0);
  }
  await el('routing').locator('summary').click();
  assert.equal(await el('workload-row').locator('dt').isVisible(), false);
  assert.match(await el('routing').innerText(), /Authorization\s+Relay access token \(hidden\)/);
  await fits('result');
  if (width === 320) {
    now += 601000;
    await page.reload();
  } else {
    await el('signout').click();
  }
  await el('pair-button').waitFor();
  for (const id of ['client-id-value', 'service-id-value', 'pair-code', 'response-body', 'previous-client', 'latest-client']) {
    assert.equal(await el(id).textContent(), '');
  }
  assert.equal((await (await context.request.get(base + '/api/session')).json()).state, 'signed_out');
  assert.deepEqual(errors, []);
  await context.close();
  console.log('PASS ' + width + 'px ' + colorScheme + ' pairing, group and three exit nodes, paths, cleanup and layout');
}

async function verifyEnhanced(browser, base, shotDir) {
  const context = await browser.newContext({
    viewport: {width: 390, height: 844}, colorScheme: 'light', isMobile: true, hasTouch: true,
    ignoreHTTPSErrors: true,
  });
  const page = await context.newPage();
  page.setDefaultTimeout(12000);
  const errors = [];
  const liveRequests = [];
  let liveInFlight = 0;
  let maxLiveInFlight = 0;
  page.on('pageerror', error => errors.push(error.name));
  page.on('console', message => { if (message.text().includes('Content Security Policy')) errors.push('CSP'); });
  page.on('request', request => {
    if (request.url() !== base + '/api/live') return;
    liveRequests.push(request);
    maxLiveInFlight = Math.max(maxLiveInFlight, ++liveInFlight);
  });
  const finishedLive = request => { if (request.url() === base + '/api/live') --liveInFlight; };
  page.on('requestfinished', finishedLive);
  page.on('requestfailed', finishedLive);
  const el = id => page.locator('#' + id);
  const pageText = () => page.locator('body').innerText();
  const token = 'fixture-enhanced.' + Buffer.from(JSON.stringify({exp: Math.floor(enhancedNow / 1000) + 600})).toString('base64url') + '.test';
  try {
    await page.goto(base);
    await page.waitForSelector('#pair-button:enabled');
    assert.equal(await el('live-anchor').isHidden(), true);
    assert.equal(liveRequests.length, 0, 'unpaired browser must not poll live status');
    const unpaired = await context.request.get(base + '/api/live');
    assert.equal(unpaired.status(), 401, 'unpaired live reads must be rejected');

    await el('pair-button').click();
    await el('pair-code').waitFor();
    const code = await el('pair-code').textContent();
    const approved = await context.request.post(base + '/api/approve', {
      headers: {Origin: base, Authorization: 'Bearer ' + token}, data: {code},
    });
    assert.equal(approved.status(), 200);
    await el('run-button').waitFor();
    await el('live-node-a-badge').waitFor();
    assert(liveRequests.length > 0, 'paired visible browser should poll live status');
    assert.equal(await el('live-state').textContent(), 'Live');
    assert.equal(await el('live-node-a-name').textContent(), 'Hosted A');
    assert.equal(await el('live-node-b-name').textContent(), 'Hosted B');
    assert.equal(await el('live-node-a-control').textContent(), 'Active');
    assert.equal(await el('live-node-a-data').textContent(), 'Active');
    assert.equal(await el('live-node-b-data').textContent(), 'Rotating');
    assert.equal(await el('live-node-b-candidate').isVisible(), true);
    assert.match(await el('live-node-a-generation').textContent(), /^7$/);
    assert.match(await el('live-node-b-rotations').textContent(), /^4$/);
    const liveText = await el('live-anchor').innerText();
    assert.match(liveText, /control WebSocket stays open/i);
    assert.match(liveText, /300 seconds by default/);
    assert.match(liveText, /same certificate\. Renew it separately/);
    assert.equal(await el('live-node-a-expires').textContent(), '40d 0h');
    assert.match(await el('live-node-b-expires').textContent(), /^1h (29|30)m$/);
    assert.match(await el('live-expiry-summary').textContent(), /^First certificate expires in 1h (29|30)m$/);
    for (const identifier of [targets[0].group, targets[1].device, targets[2].device,
      ...Object.values(gatewayServices)]) assert(!liveText.includes(identifier), 'live display must not expose raw IDs');
    assert.doesNotMatch(await pageText(), new RegExp(token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
    assert.equal(await page.evaluate(() => document.cookie), '');

    const session = await (await context.request.get(base + '/api/session')).json();
    assert.equal(session.state, 'ready');
    assert.deepEqual(session.targets[0].gateways, gatewayServices);
    assert.deepEqual(session.targets[1].gateways, gatewayServices);
    assert.deepEqual(session.targets[2].gateways, gatewayServices);
    assert.equal(session.targets[3].gateways, undefined, 'personal laptop must not receive gateway selectors');

    await el('routing').locator('summary').click();
    const workloadHeader = el('workload-row').locator('dt');
    assert.equal(await workloadHeader.isVisible(), false);
    await el('client-select').selectOption('1');
    assert.equal(await el('service-field').isVisible(), true);
    await el('service-select').selectOption('orders');
    assert.equal(await workloadHeader.isVisible(), true, 'direct Envoy requests include the workload header');
    assert.equal(await workloadHeader.innerText(), 'X-Authorization');
    assert.equal(await el('workload-row').locator('dd').innerText(), 'Workload JWT (hidden)');
    assert.match(await el('service-help').innerText(), /Authorization.*Envoy.*ext_authz/);
    assert.doesNotMatch(await el('client-help').innerText(), /HTTP status service/);
    assert.equal(await el('service-id-value').textContent(), gatewayServices.orders);
    assert.equal(await el('path-select').inputValue(), '/status?detail=1');
    assert.equal(await el('path-select').locator('option').nth(2).isDisabled(), true);
    await el('run-button').click();
    await el('returned-route').waitFor();
    const directGateway = JSON.parse(await el('response-body').textContent());
    assert.deepEqual(directGateway, {
      status: 'ok', service: 'orders', gateway: 'Envoy 1', exchanged: true,
      path: '/status', detail: 1,
    });
    assert.equal(await el('returned-route-kind').textContent(), 'Gateway response');
    assert.equal(await el('returned-route-exit').textContent(), 'Hosted A');
    assert.equal(await el('returned-route-envoy-name').textContent(), 'Envoy 1');
    assert.equal(await el('response-client').isHidden(), true, 'gateway response must not infer a member');
    assert.equal(gatewayCalls.at(-1).target.device, targets[1].device);
    assert.equal(gatewayCalls.at(-1).service, 'orders');
    assert.equal(gatewayCalls.at(-1).route, '/status?detail=1');
    assert.equal(gatewayCalls.at(-1).hasWorkload, true);
    assert.match(workloadTokens.at(-1), /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    assert.doesNotMatch(await pageText(), /fixture-enhanced\./);
    assert.doesNotMatch(await el('response-body').textContent(), /Bearer|eyJ/);
    assert.equal((await pageText()).includes(workloadTokens.at(-1)), false);

    const rejectedGatewayPath = await context.request.post(base + '/api/run', {
      headers: {Origin: base}, data: {device: targets[1].device, service: gatewayServices.orders, path: '/'},
    });
    assert.equal(rejectedGatewayPath.status(), 400, 'gateway service must reject root path');

    await el('client-select').selectOption('0');
    await el('service-select').selectOption('reports');
    assert.equal(await workloadHeader.isVisible(), true, 'group Envoy requests include the workload header');
    assert.equal(await el('selector-label').innerText(), 'X-Exit-Node-Group-ID');
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    assert.equal(await el('service-id-value').textContent(), gatewayServices.reports);
    assert.doesNotMatch(await el('client-help').innerText(), /status services/);
    await el('path-select').selectOption('/status');
    await el('run-button').click();
    await el('response-body').waitFor();
    const groupGateway = JSON.parse(await el('response-body').textContent());
    assert.equal(groupGateway.service, 'reports');
    assert.equal(groupGateway.gateway, 'Envoy 2');
    assert.equal(groupGateway.exchanged, true);
    assert.equal(groupGateway.client, undefined, 'group gateway response must not include a member');
    assert.equal(await el('returned-route-exit').textContent(), 'Hosted group');
    assert.match(await el('returned-route-note').textContent(), /configured group/);
    assert.equal(gatewayCalls.at(-1).target.group, targets[0].group);
    assert.equal(gatewayCalls.at(-1).service, 'reports');
    assert.equal(gatewayCalls.at(-1).route, '/status');
    assert.equal((await pageText()).includes(workloadTokens.at(-1)), false);
    await el('service-select').selectOption('status');
    assert.equal(await workloadHeader.isVisible(), false);
    assert.equal(await el('service-id-value').textContent(), targets[0].service);
    assert.match(await el('client-help').innerText(), /share one AWS machine/);
    await el('service-select').selectOption('orders');
    assert.equal(await workloadHeader.isVisible(), true);

    await el('client-select').selectOption('3');
    assert.equal(await workloadHeader.isVisible(), false);
    assert.equal(await el('service-field').isHidden(), true, 'personal laptop must not show gateway services');
    assert.equal(await el('service-select').inputValue(), 'status');
    await el('path-select').selectOption('/status');
    await el('run-button').click();
    await el('response-body').waitFor();
    assert.equal(await el('returned-route-kind').textContent(), 'Status response');
    assert.equal(await el('returned-route-exit').textContent(), 'Laptop direct');
    assert.equal(await el('returned-route').evaluate(element => element.classList.contains('is-animated')), true);

    await page.screenshot({path: path.join(shotDir, 'phone-live-direct.png'), fullPage: true});

    // Completing a laptop call disables its hidden gateway selector. Returning
    // to a hosted target must make it usable before another request is sent.
    for (const hosted of ['1', '0']) {
      await el('client-select').selectOption(hosted);
      assert.equal(await el('service-field').isVisible(), true);
      assert.equal(await el('service-select').isEnabled(), true);
      await el('service-select').selectOption('orders');
      assert.equal(await el('service-id-value').textContent(), gatewayServices.orders);
      await el('client-select').selectOption('3');
      assert.equal(await el('service-select').isDisabled(), true);
      assert.equal(await el('service-select').inputValue(), 'status');
    }

    let staleOnce = true;
    await page.route(base + '/api/live', async route => {
      if (!staleOnce) return route.continue();
      staleOnce = false;
      const observed = Math.floor(Date.now() / 1000) - 13;
      await route.fulfill({status: 200, contentType: 'application/json', body: JSON.stringify({
        now: Math.floor(Date.now() / 1000),
        nodes: [
          {observed, ready: true, expires: observed + 180, generation: 9, rotations: 5, candidate: false, phase: 'active'},
          null,
        ],
      })});
    });
    await page.waitForFunction(() => document.querySelector('#live-state')?.textContent === 'Stale', null, {timeout: 10000});
    assert.equal(await el('live-node-a-badge').textContent(), 'Stale');
    assert.equal(await el('live-node-b-badge').textContent(), 'Unavailable');
    assert.match(await el('live-node-a-expires').textContent(), /^2:\d\d$/);
    assert.match(await el('live-updated').textContent(), /Stale/);
    await page.screenshot({path: path.join(shotDir, 'phone-live-stale.png'), fullPage: true});

    await page.unroute(base + '/api/live');
    await page.reload();
    await el('run-button').waitFor();
    await el('live-node-a-badge').waitFor();
    assert.equal(await el('live-state').textContent(), 'Live', 'paired session should resume after reload');
    assert.equal(await el('returned-route').isHidden(), true);
    assert.equal(await el('service-select').inputValue(), 'status');
    assert.doesNotMatch(await pageText(), /fixture-enhanced\./);
    await page.screenshot({path: path.join(shotDir, 'phone-live-resumed.png'), fullPage: true});

    await el('signout').click();
    await el('pair-button').waitFor();
    assert.equal(await el('live-anchor').isHidden(), true);
    assert.equal(await el('returned-route').isHidden(), true);
    const readsAfterSignout = liveRequests.length;
    await page.waitForTimeout(250);
    assert.equal(liveRequests.length, readsAfterSignout, 'signed-out browser must stop live polling');
    const afterSignout = await context.request.get(base + '/api/live');
    assert.equal(afterSignout.status(), 401);
    assert.equal(maxLiveInFlight, 1, 'live polls must not overlap');
    assert.deepEqual(errors, []);
    console.log('PASS enhanced live/gateway selectors, response redaction, stale state and session resume');
  } finally {
    await context.close();
  }
}

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'phone-verify-'));
  const shotDir = fs.mkdtempSync(path.join(os.tmpdir(), 'phone-verify-shots-'));
  let server, enhancedServer, browser;
  try {
    const key = path.join(dir, 'key.pem'), cert = path.join(dir, 'cert.pem');
    execFileSync('openssl', ['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
      '-nodes', '-x509', '-days', '1', '-subj', '/CN=localhost', '-out', cert, '-keyout', key], {stdio: 'ignore'});
    server = https.createServer({key: fs.readFileSync(key), cert: fs.readFileSync(cert)}, (req, res) => {
      // Map the ephemeral loopback port to the HTTPS test hostname only.
      if (req.headers.host === base.slice(8)) req.headers.host = domain;
      if (req.headers.origin === base) req.headers.origin = 'https://' + domain;
      app.handle(req, res);
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const base = 'https://127.0.0.1:' + server.address().port;
    browser = await chromium.launch({headless: true, channel: 'chrome'});
    for (const viewport of [[390, 844, 'light'], [320, 740, 'dark'], [1440, 1000, 'light']]) {
      await verify(browser, base, ...viewport);
    }
    enhancedServer = https.createServer({key: fs.readFileSync(key), cert: fs.readFileSync(cert)}, (req, res) => {
      if (req.headers.host === enhancedBase.slice(8)) req.headers.host = domain;
      if (req.headers.origin === enhancedBase) req.headers.origin = 'https://' + domain;
      enhancedApp.handle(req, res);
    });
    enhancedServer.listen(0, '127.0.0.1');
    await once(enhancedServer, 'listening');
    const enhancedBase = 'https://127.0.0.1:' + enhancedServer.address().port;
    await verifyEnhanced(browser, enhancedBase, shotDir);
  } finally {
    if (browser) await browser.close();
    if (server) server.close();
    if (enhancedServer) enhancedServer.close();
    fs.rmSync(dir, {recursive: true, force: true});
    fs.rmSync(shotDir, {recursive: true, force: true});
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
