// Run with Playwright, Chrome and OpenSSL. All HTTPS and pairing are on
// loopback using an ephemeral self-signed test certificate and mock relay.
'use strict';
const assert = require('node:assert/strict');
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
  {name: 'Local client', device: '55555555-5555-4555-8555-555555555555',
    service: '99999999-9999-4999-8999-999999999999'},
];
let now = Date.now();
let detailRequests = 0;
const dispatch = async (_domain, _token, t, route) => ({
  status: 200, elapsed_ms: 20, body: JSON.stringify({name: t.name, route, client: t.group && route === '/status?detail=1' && detailRequests++ % 2 ? 'demo-b' : 'demo-a', text: '<strong>text only</strong>'}),
});
const app = createTester({domain, targets, enrollment: false, assets: pages(path.join(__dirname, 'phone')), dispatch, now: () => now});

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
  for (const [index, route, compare] of [
    [0, '/status?detail=1'], [0, '/status?detail=1', true], [0, '/status'], [0, '/status', true],
    [1, '/status'], [2, '/'], [3, '/status'], [0, '/'],
  ]) {
    await el('client-select').selectOption(String(index));
    await el('path-select').selectOption(route);
    assert(await el('response-panel').isHidden());
    assert.equal(await el('client-id-value').textContent(), targets[index].device || targets[index].group);
    assert.equal(await el('selector-label').textContent(), index === 0 ? 'X-Client-Group-ID' : 'X-Client-ID');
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
      assert.match(await el('next-test').textContent(), route.includes('?') ? /Two clients/ : /same client/);
      await fits('two replies');
    }
    assert.equal(await el('response-body').locator('strong').count(), 0);
  }
  await page.locator('summary').click();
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
  console.log('PASS ' + width + 'px ' + colorScheme + ' pairing, group and three clients, paths, cleanup and layout');
}

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'phone-verify-'));
  let server, browser;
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
  } finally {
    if (browser) await browser.close();
    if (server) server.close();
    fs.rmSync(dir, {recursive: true, force: true});
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
