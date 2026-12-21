// Browser verification for the static site. Run from this directory:
//   node verify.cjs
// Needs Playwright (or playwright-core) resolvable by Node and a local Chrome.
// The local server sends the same response headers as vercel.json, including
// the Content-Security-Policy, so a CSP violation fails the run.
const assert = require('node:assert/strict');
const http = require('node:http');
const os = require('node:os');
const fs = require('node:fs/promises');
const path = require('node:path');
const { chromium } = (() => { try { return require('playwright'); } catch { return require('playwright-core'); } })();

const TOKENS = { light: 'rgb(251, 248, 242)', dark: 'rgb(11, 23, 36)' };
const DOCS = ['', 'production', 'downloads', 'join', 'setup', 'architecture', 'http-proxy', 'tenant-routing', 'organization', 'sdks', 'containers', 'configure', 'mcp', 'acp', 'cua', 'filesystems', 'support'];
const shots = process.env.SITE_SHOTS || os.tmpdir();

(async () => {
  const root = __dirname;
  const headers = JSON.parse(await fs.readFile(path.join(root, 'vercel.json'), 'utf8')).headers[0].headers;
  const server = http.createServer(async (req, res) => {
    const route = new URL(req.url, 'http://localhost').pathname;
    const files = { '/': 'index.html', '/style.css': 'style.css', '/hero.jpg': 'hero.jpg', '/theme.css': 'theme.css', '/theme.js': 'theme.js', '/brand-lab': 'brand-lab.html', '/brand-lab.css': 'brand-lab.css', '/brand-lab.js': 'brand-lab.js', '/logo-board.png': 'logo-board.png' };
    files['/docs.css'] = 'docs.css';
    files['/favicon.svg'] = 'favicon.svg';
    files['/releases.js'] = 'releases.js';
    files['/architecture.css'] = 'architecture.css';
    files['/architecture.js'] = 'architecture.js';
    files['/deployments.js'] = 'deployments.js';
    files['/http-proxy.css'] = 'http-proxy.css';
    files['/http-proxy.js'] = 'http-proxy.js';
    for (const asset of ['request-path.js', 'request-path.css', 'tenant-routing.js', 'tenant-routing.css', 'configure.js', 'configure.css', 'configure-model.js']) files['/' + asset] = asset;
    files['/phone-qr.png'] = 'phone-qr.png';
    files['/agent-uplink-demo.pdf'] = 'agent-uplink-demo.pdf';
    files['/production.css'] = 'production.css';
    files['/production.js'] = 'production.js';
    const doc = route.match(/^\/docs(?:\/([\w-]+))?\/?$/);
    if (doc && (doc[1] === 'index' || DOCS.includes(doc[1] || ''))) files[route] = `docs/${doc[1] || 'index'}.html`;
    if (!files[route]) { res.writeHead(404).end(); return; }
    for (const { key, value } of headers) res.setHeader(key, value);
    res.setHeader('Content-Type', route.endsWith('.svg') ? 'image/svg+xml' : route.endsWith('.css') ? 'text/css' : route.endsWith('.js') ? 'text/javascript' : route.endsWith('.jpg') ? 'image/jpeg' : route.endsWith('.png') ? 'image/png' : 'text/html');
    if (route.endsWith('.pdf')) res.setHeader('Content-Type', 'application/pdf');
    res.end(await fs.readFile(path.join(root, files[route])));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const base = process.env.SITE_URL || `http://127.0.0.1:${server.address().port}`;
  const url = route => new URL(route, base).href;
  let browser;

  // A page whose console errors, CSP violations, script errors and failed
  // responses are all collected, so each check can assert there were none.
  async function open(options) {
    const context = await browser.newContext(options);
    // The release lookup is the site's only cross-origin request; keep local runs hermetic.
    if (!process.env.SITE_URL) await context.route('https://api.github.com/**', route => route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }));
    const page = await context.newPage();
    const failures = [];
    page.on('pageerror', error => failures.push(`pageerror: ${error.message}`));
    page.on('console', message => { if (message.type() === 'error') failures.push(`console: ${message.text()}`); });
    page.on('response', response => { if (response.status() >= 400) failures.push(`${response.status()} ${response.url()}`); });
    return { context, page, failures };
  }
  const background = page => page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  // Every page declares the icon, and it loads: without the link a browser asks
  // for /favicon.ico, which the site does not have, and logs a 404.
  const icon = async page => {
    assert.equal(await page.locator('link[rel="icon"]').getAttribute('href'), '/favicon.svg');
    const response = await page.request.get(new URL('/favicon.svg', page.url()).href);
    assert.equal(response.status(), 200);
    assert.match(response.headers()['content-type'], /^image\/svg\+xml/);
  };
  const fits = page => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth);
  const httpProxyLayout = page => page.evaluate(() => {
    const visible = element => {
      const style = getComputedStyle(element);
      const rect = element.getBoundingClientRect();
      return style.display !== 'none' && style.visibility !== 'hidden' && rect.width > 0 && rect.height > 0;
    };
    const labels = [...document.querySelectorAll('.hp :where(h3, h4, p, strong, small, dt, dd, code), .hp-ha :where(h2, h3, p, strong, small, dt, dd, code), .hp-phone :where(p, li, img)')];
    const clipped = labels
      .filter(visible)
      .filter(element => {
        const rect = element.getBoundingClientRect();
        return rect.left < -1 || rect.right > innerWidth + 1;
      })
      .map(element => element.textContent.trim().slice(0, 80));
    const containers = [...document.querySelectorAll('.hp, .hp-map, .hp-progress, .hp-step, .hp-story, .hp-config, .hp-files, .hp-ha, .hp-ha-flow, .hp-ha-member, .hp-ha-records, .hp-ha-outcomes, .hp-envoy, .hp-envoy-flow, .hp-envoy-routes, .hp-envoy-path')];
    const overflow = containers
      .filter(visible)
      .filter(element => element.scrollWidth > element.clientWidth + 1)
      .map(element => element.className + ' ' + element.scrollWidth + ' > ' + element.clientWidth);
    return { clipped, overflow, pageOverflow: document.documentElement.scrollWidth > innerWidth + 1 };
  });

  async function verifyHttpProxy() {
    await fs.mkdir(shots, { recursive: true });
    const phoneHtml = await fs.readFile(path.join(__dirname, '../deploy/aws/phone/index.html'), 'utf8');
    const viewports = [[1440, 1000], [390, 844], [320, 740]];
    for (const [width, height] of viewports) {
      for (const colorScheme of ['light', 'dark']) {
        const { context, page, failures } = await open({ viewport: { width, height }, colorScheme });
        const response = await page.goto(url('/docs/http-proxy'), { waitUntil: 'networkidle' });
        await icon(page);
        assert.equal(response.status(), 200);
        assert.match(await page.locator('h1').innerText(), /HTTP request reaches an exit node/);
        assert.equal(await page.locator('link[href="/http-proxy.css"]').count(), 1);
        assert.equal(await page.locator('script[src="/http-proxy.js"]').count(), 1);
        assert.equal(await page.locator('.hp-step').count(), 8);
        assert.equal(await page.locator('.hp-files dt').count(), 4);
        assert.equal(await page.locator('.hp-ha').count(), 1);
        const walkthroughText = await page.locator('.hp-ha').innerText();
        assert.match(walkthroughText, /X-Exit-Node-Group-ID/);
        assert.match(walkthroughText, /exit_node_group_id/);
        assert.match(walkthroughText, /simulated/i);
        assert.equal(await page.locator('.lede a[href="#phone"]').count(), 1);
        assert.equal(await page.locator('#phone + .hp-phone').count(), 1);
        const phone = page.locator('.hp-phone');
        assert.deepEqual(await phone.locator('a').evaluateAll(links => links.map(a => a.getAttribute('href'))), [
          'https://demo.agentuplink.dev/', '/docs/architecture', '/agent-uplink-demo.pdf', 'https://demo.agentuplink.dev/enroll', '/docs/configure',
        ]);
        const guestGuide = await page.request.get(url('/agent-uplink-demo.pdf'));
        assert.equal(guestGuide.status(), 200);
        assert.match(guestGuide.headers()['content-type'], /^application\/pdf/);
        assert.equal((await guestGuide.body()).subarray(0, 5).toString(), '%PDF-');
        // Keep the public instructions in sync with the actual demo without starting a pairing.
        const actions = await page.evaluate(source => {
          const template = document.createElement('template');
          template.innerHTML = source;
          return ['#pair-button', '#run-button', '#reply-comparison dt', '#signout']
            .flatMap(selector => [...template.content.querySelectorAll(selector)].map(node => node.textContent.trim()));
        }, phoneHtml);
        assert.equal(actions.length, 5);
        const guide = await phone.locator('strong').allTextContents();
        for (const label of [...actions, 'Hosted group', 'Hosted A', 'Hosted B', 'Laptop direct', 'Approve phone.command']) {
          assert(guide.includes(label), 'Phone walkthrough is missing the current label ' + label);
        }
        assert.deepEqual(await phone.locator('code').allTextContents(), [
          'aws-demo', 'aws-demo-replica', 'local-demo', 'tunnel-exit-node',
          'agentuplink-start', 'agentuplink-check', 'agentuplink-approve',
        ]);
        assert(await page.locator('.hp-phone img').evaluate(img => img.complete && img.naturalWidth === 468 && img.naturalHeight === 468));
        assert.equal(await background(page), TOKENS[colorScheme]);
        assert(await fits(page), 'HTTP proxy page overflows at ' + width + 'px');
        const layout = await httpProxyLayout(page);
        assert.equal(layout.pageOverflow, false, 'HTTP proxy document has horizontal overflow at ' + width + 'px');
        assert.deepEqual(layout.overflow, [], 'HTTP proxy container overflows at ' + width + 'px');
        assert.deepEqual(layout.clipped, [], 'HTTP proxy labels are clipped at ' + width + 'px');
        const files = await page.locator('.hp-files dt').allInnerTexts();
        for (const name of ['http-proxy-client.toml', 'cloudfront-relay.toml', 'm6-catalog-proxy.toml', 'http-proxy.yaml']) {
          assert(files.some(file => file.includes(name)), 'visible config list is missing ' + name);
        }
        await page.screenshot({
          path: path.join(shots, 'agentuplink-http-proxy-' + colorScheme + '-' + width + '.png'),
          fullPage: true,
        });
        assert.deepEqual(failures, []);
        await context.close();
      }
      console.log('PASS HTTP proxy layout ' + width + 'px: light and dark, config links, labels and overflow');
    }

    // No-JavaScript fallback keeps every walkthrough step and the static
    // configuration list, while progressive controls remain absent.
    {
      const { context, page, failures } = await open({
        viewport: { width: 390, height: 844 },
        colorScheme: 'dark',
        javaScriptEnabled: false,
      });
      await page.goto(url('/docs/http-proxy'), { waitUntil: 'networkidle' });
      await icon(page);
      assert.equal(await page.locator('.hp-step:visible').count(), 8);
      assert.equal(await page.locator('.hp-bar:visible').count(), 0);
      assert.equal(await page.locator('.hp-progress:visible').count(), 0);
      assert.equal(await page.locator('.hp-command button:visible').count(), 0);
      assert.equal(await page.locator('.hp-files dt:visible').count(), 4);
      assert.equal(await page.locator('.hp-ha-controls:visible').count(), 0);
      assert.equal(await page.locator('.hp-ha-outcomes dd:visible').count(), 4);
      assert.match(await page.locator('.hp-ha').innerText(), /exact per-exit-node Redis grant/);
      assert(await fits(page), 'no-JavaScript HTTP proxy page overflows');
      const layout = await httpProxyLayout(page);
      assert.deepEqual(layout.clipped, [], 'no-JavaScript HTTP proxy labels are clipped');
      assert.deepEqual(failures, []);
      await context.close();
      console.log('PASS HTTP proxy without JavaScript: all 8 steps and configuration text remain visible');
    }

    // Controls, keyboard stepping, scenario stops and URL hash restoration.
    {
      const { context, page, failures } = await open({ viewport: { width: 1440, height: 1000 }, colorScheme: 'light' });
      await page.goto(url('/docs/http-proxy'), { waitUntil: 'networkidle' });
      const status = () => page.locator('.hp-status').innerText();
      const progress = page.locator('.hp-progress button');
      const scenario = page.locator('#hp-scenario');
      assert.equal(await page.locator('.hp-bar:visible').count(), 1);
      assert.equal(await page.locator('.hp-progress:visible').count(), 1);
      assert.match(await status(), /^Step 1\./);
      assert.equal(await page.locator('.hp-step:visible').count(), 1);

      await page.locator('.hp-next').click();
      assert.match(await status(), /^Step 2\./);
      assert(page.url().includes('step=2'));
      await page.locator('.hp-prev').click();
      assert.match(await status(), /^Step 1\./);
      await progress.nth(5).click();
      assert.match(await status(), /^Step 6\./);
      assert((await page.locator('.hp-config h4:visible').allInnerTexts()).some(text => text.includes('http-proxy.yaml')));

      await progress.nth(0).focus();
      await page.keyboard.press('ArrowRight');
      assert.match(await status(), /^Step 2\./);
      await page.keyboard.press('End');
      assert.match(await status(), /^Step 8\./);
      await page.keyboard.press('Home');
      assert.match(await status(), /^Step 1\./);
      assert.equal(await page.locator('.hp-progress button[aria-current="step"]').count(), 1);
      assert.equal(await progress.first().getAttribute('aria-current'), 'step');

      await scenario.selectOption('origin');
      assert.equal(await scenario.inputValue(), 'origin');
      assert.equal(await page.locator('.hp-stop[data-stop="origin"]:visible').count(), 1);
      assert.match(await status(), /refuses the origin connection/);
      assert(page.url().includes('scenario=origin') && page.url().includes('step=2'));
      assert.equal(await page.locator('.hp-progress button:disabled').count(), 6);
      await scenario.selectOption('viewer');
      assert.equal(await page.locator('.hp-stop[data-stop="viewer"]:visible').count(), 1);
      assert.match(await status(), /refuses the viewer certificate/);
      assert(page.url().includes('scenario=viewer') && page.url().includes('step=3'));
      await scenario.selectOption('grant');
      assert.equal(await page.locator('.hp-stop[data-stop="grant"]:visible').count(), 1);
      assert.match(await status(), /request stops at the relay/);
      assert(page.url().includes('scenario=grant') && page.url().includes('step=5'));
      await scenario.selectOption('ok');
      assert.equal(await page.locator('.hp-stop:visible').count(), 0);
      assert.match(await status(), /^Step 1\./);

      await page.goto(url('/docs/http-proxy#scenario=grant&step=5'), { waitUntil: 'networkidle' });
      assert.equal(await scenario.inputValue(), 'grant');
      assert.match(await status(), /^Step 5\./);
      assert.equal(await page.locator('.hp-stop[data-stop="grant"]:visible').count(), 1);
      await page.evaluate(() => { location.hash = 'step=6'; });
      await page.waitForFunction(() => document.querySelector('#hp-scenario').value === 'ok' && document.querySelector('.hp-status').textContent.startsWith('Step 6.'));
      assert.equal(await page.locator('.hp-stop:visible').count(), 0);
      assert.deepEqual(failures, []);
      await context.close();
      console.log('PASS HTTP proxy controls: steps, keyboard, refusal scenarios, visible config and hash restore');
    }

    // The active-active panel is a local, accessible simulation of group
    // rotation and failover. It never makes a network request.
    {
      const { context, page, failures } = await open({ viewport: { width: 1440, height: 1000 }, colorScheme: 'light' });
      await page.goto(url('/docs/http-proxy'), { waitUntil: 'networkidle' });
      const panel = page.locator('.hp-ha');
      const presence = panel.locator('#hp-ha-presence');
      const send = panel.locator('.hp-ha-send');
      const status = panel.locator('.hp-ha-status');
      assert.equal(await panel.getByText('This browser-only example is simulated.', { exact: false }).count(), 1);
      assert.equal(await presence.isVisible(), true);
      assert.equal(await send.isVisible(), true);
      assert.equal(await panel.locator('[data-member]').count(), 2);

      await send.click();
      assert.match(await status.innerText(), /Request 1 dispatched to Exit node A/);
      await send.click();
      assert.match(await status.innerText(), /Request 2 dispatched to Exit node B/);
      assert.equal(await panel.locator('[data-member="b"].is-selected').count(), 1);

      await presence.selectOption('a-offline');
      assert.equal(await panel.locator('[data-member="a"][data-online="false"]').count(), 1);
      await send.click();
      assert.match(await status.innerText(), /dispatched to Exit node B/);
      assert.match(await status.innerText(), /not replay/);

      await presence.selectOption('b-offline');
      await send.click();
      assert.match(await status.innerText(), /dispatched to Exit node A/);

      await presence.focus();
      await page.keyboard.press('Tab');
      assert.equal(await send.evaluate(button => document.activeElement === button), true);
      await page.keyboard.press('Enter');
      assert.match(await status.innerText(), /Request 2 dispatched to Exit node A/);
      await presence.selectOption('none');
      assert.equal(await send.isDisabled(), true);
      assert.match(await status.innerText(), /Neither exit node is available/);
      assert.deepEqual(failures, []);
      await context.close();
      console.log('PASS HTTP proxy active-active: A/B rotation, offline failover, unavailable state and keyboard controls');
    }

    // Reduced motion removes packet animations while preserving highlighted state.
    {
      const { context, page, failures } = await open({
        viewport: { width: 390, height: 844 },
        colorScheme: 'dark',
        reducedMotion: 'reduce',
      });
      await page.goto(url('/docs/http-proxy#step=6'), { waitUntil: 'networkidle' });
      assert.equal(await page.locator('.hp-wire.hp-active i').evaluateAll(elements => elements.every(element => getComputedStyle(element).display === 'none')), true);
      assert.equal(await page.evaluate(() => document.getAnimations().length), 0);
      await page.locator('.hp-next').click();
      assert.match(await page.locator('.hp-status').innerText(), /^Step 7\./);
      assert.equal(await page.evaluate(() => document.getAnimations().length), 0);
      assert.deepEqual(failures, []);
      await context.close();
      console.log('PASS HTTP proxy reduced motion: active path without packet animation');
    }

    // The copy control is tested with a rejected in-page clipboard mock. This
    // exercises the selection fallback without touching the operating system.
    {
      const { context, page, failures } = await open({ viewport: { width: 1440, height: 1000 }, colorScheme: 'light' });
      await context.addInitScript(() => {
        Object.defineProperty(navigator, 'clipboard', {
          configurable: true,
          value: { writeText: () => Promise.reject(new Error('clipboard denied')) },
        });
      });
      await page.goto(url('/docs/http-proxy'), { waitUntil: 'networkidle' });
      const copy = page.getByRole('button', { name: 'Copy curl', exact: true });
      assert.equal(await copy.isVisible(), true);
      await copy.click();
      await page.waitForFunction(() => document.querySelector('.hp-command button').textContent === 'Select and copy');
      assert((await page.evaluate(() => window.getSelection().toString())).includes('curl'));
      assert.deepEqual(failures, []);
      await context.close();
      console.log('PASS HTTP proxy copy fallback: rejected mocked clipboard selects the sample locally');
    }
  }

  async function verifyConfigure() {
    for (const width of [320, 390, 1440]) {
      const { context, page, failures } = await open({ viewport: {width, height: 850}, colorScheme: width === 390 ? 'dark' : 'light' });
      await page.addInitScript(() => {
        Object.defineProperty(navigator, 'clipboard', {value: {writeText: async text => { window.copiedSample = text; }}});
      });
      const response = await page.goto(url('/docs/configure'), {waitUntil: 'networkidle'});
      assert.equal(response.status(), 200);
      const activity = [];
      page.on('request', request => { if (!request.url().startsWith('blob:')) activity.push(request.method()); });
      const get = id => page.locator('#cfg-' + id);
      assert(await get('demo').isChecked());
      assert(await get('echo-enabled').isDisabled());
      assert(await get('http-upstream').isDisabled());
      assert.equal(await get('http-upstream').inputValue(), 'http://127.0.0.1:19485');
      await get('server-host').fill('dexample.cloudfront.net');
      await page.locator('[data-generate="group"]').click();
      const group = await get('http-group').inputValue();
      assert.match(group, /^[a-f0-9-]{36}$/);
      assert.equal(await get('key-policy').inputValue(), 'software');
      assert.doesNotMatch(await get('client-output').textContent(), /key_policy/);
      for (const policy of ['prefer-hardware', 'require-hardware']) {
        await get('key-policy').selectOption(policy);
        assert((await get('client-output').textContent()).includes(`key_policy = "${policy}"`));
        assert.doesNotMatch(await get('service-http-output').textContent(), /key_policy/);
        assert.doesNotMatch(await get('grant-http-output').textContent(), /key_policy/);
        assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1));
      }
      const client = await get('client-output').textContent();
      assert.match(client, /wss:\/\/dexample\.cloudfront\.net/);
      assert.match(client, /transport = "websocket"/);
      assert.match(client, /device_auth = "mtls"/);
      assert.doesNotMatch(client, /masque|BEGIN .*KEY/i);
      assert(!client.includes(group));
      assert((await get('service-http-output').textContent()).includes(`exit_node_group_id = "${group}"`));
      assert(!(await get('grant-http-output').textContent()).includes(group));
      await page.locator('[data-copy="client"]').click();
      assert.equal(await page.evaluate(() => window.copiedSample), client);
      for (const kind of ['client', 'service-http', 'grant-http']) {
        const [download] = await Promise.all([
          page.waitForEvent('download'),
          page.locator(`[data-download="${kind}"]`).click(),
        ]);
        assert.equal(await fs.readFile(await download.path(), 'utf8'), await get(kind + '-output').textContent());
      }
      await get('server-host').fill('https://invalid.example/');
      assert(await page.locator('[data-download="client"]').isDisabled());
      await get('server-host').fill('relay.example');
      assert.match(await get('key-policy-help').textContent(), /ML-DSA-65/);
      assert(await page.locator('[data-download="client"]').isDisabled());
      await get('key-policy').selectOption('prefer-hardware');
      assert(await page.locator('[data-download="client"]').isEnabled());
      await get('demo').uncheck();
      await get('echo-enabled').check();
      assert.match(await get('client-output').textContent(), /type = "echo"/);
      assert.equal(await page.locator('#cfg-owner-output [data-output]').count(), 4);
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
      await get('demo').check();
      assert(!(await get('echo-enabled').isChecked()));
      assert.deepEqual(activity, []);
      assert.deepEqual(failures, []);
      await context.close();
      console.log(`PASS local configuration at ${width}px including copy, files, group, invalid host and service selection`);
    }
  }

  try {
    browser = await chromium.launch({ headless: true, channel: 'chrome' });
    const only = process.env.SITE_ONLY;
    if (!only || only === 'configure') {
      await verifyConfigure();
      const { context, page, failures } = await open({ viewport: { width: 1440, height: 1000 } });
      await page.goto(url('/docs/configure'));
      await require('./verify-services.cjs')(page);
      assert.deepEqual(failures, []);
      await context.close();
    }
    if (!only || only === 'http-proxy') await verifyHttpProxy();
    for (const width of [1440, 390, 320]) {
      const { context, page, failures } = await open({ viewport: { width, height: 920 } });
      if (!only || only === 'production') {
        await page.goto(url('/docs/production'), { waitUntil: 'networkidle' });
        assert.equal(await page.locator('h2#build').count(), 1);
        const repository = 'https://github.com/andymac4182/agentuplink/blob/main/docs/';
        assert.equal(await page.locator('h2#load').count(), 1);
        assert.equal(await page.locator('a[href="' + repository + 'http-load.md"]').count(), 1);
        assert.equal(await page.locator('a[href$="/deploy/aws/README.md#operator-load-tests"]').count(), 1);
        assert((await page.locator('h2#load ~ pre').first().innerText()).includes('scripts/http-load.py local'));
        assert((await page.locator('h2#load ~ pre').first().innerText()).includes('scripts/http-load.py capacity'));
        const profileCommands = page.locator('h3#profile ~ pre').first();
        const control = page.locator('a[href="' + repository + 'http-load.md#check-the-caller-without-the-tunnel"]');
        assert.equal(await control.count(), 1);
        assert.match(await control.locator('..').innerText(), /total rate with 2,000 requests\/s for two exits/);
        assert.match(await profileCommands.innerText(), /--example caller_capacity -- --measure/);
        assert.match(await profileCommands.innerText(), /capacity --selector a --generator-workers 3/);
        assert.match(await profileCommands.innerText(), /profile --mode cpu --payload download/);
        assert.match(await profileCommands.innerText(), /profile --mode cpu-path --payload "\$size"/);
        assert.match(await profileCommands.innerText(), /http-load-summary\.py "\$profiles" --cpu-path/);
        const pathCommands = await page.locator('h3#profile ~ pre').nth(1).innerText();
        assert.match(pathCommands, /http-load-round-trips\.py target\/http-round-trips/);
        const delayGuide = page.locator('a[href="' + repository + 'http-load.md#measure-the-cost-of-each-round-trip"]');
        assert.match(await delayGuide.locator('..').innerText(), /6,912.*four laptop runs.*1\.03 ms.*2\.02 ms.*3\.70 ms.*2\.60 ms/);
        for (const route of ['group', 'a']) {
          assert(pathCommands.split('\n').some(line =>
            line.includes(`--selector ${route} `) && line.endsWith('--path-timing')));
        }
        const replayCost = page.locator('details.replay-cost');
        const replayLink = replayCost.locator('a[href="' + repository +
          'http-load.md#does-the-replay-hash-need-to-change-for-post-quantum-tls"]');
        assert.equal(await replayLink.count(), 1);
        assert(await replayLink.isHidden());
        await replayCost.locator('summary').click();
        assert(await replayLink.isVisible());
        const source = await fs.readFile(path.join(__dirname, '..', 'docs', 'production-readiness.md'), 'utf8');
        const creditLink = page.locator('a[href="' + repository + 'production-readiness.md#how-the-negotiated-window-changes-the-wait"]');
        const creditText = await creditLink.locator('..').innerText();
        const comparison = source.split('##### How the negotiated window changes the wait')[1].split('#####')[0];
        for (const size of ['128 KiB', '512 KiB', '1 MiB']) {
          const row = comparison.split('\n').find(line => line.startsWith('| ' + size + ' |'));
          const blocked = Math.round(parseFloat(row.split('|')[3]));
          assert(creditText.includes(size) && creditText.includes(blocked + ' ms'), size);
        }
        assert(creditText.includes('10 ms') && creditText.includes('direct mTLS on one laptop'));
        const fixedQueue = page.locator('a[href="' + repository +
          'production-readiness.md#which-window-should-i-test-first"]');
        const fixedText = await fixedQueue.locator('..').innerText();
        const fixedSource = source.split('##### Which window should I test first?')[1].split('#####')[0];
        const fixedRow = fixedSource.split('\n').find(line => line.startsWith('| 10 ms | 4 MiB reply | 12 |'));
        for (const p95 of fixedRow.split('|').slice(4, 7)) {
          assert(fixedText.includes(Math.round(Number(p95)) + ' ms'));
        }
        const writerLink = page.locator('a[href="' + repository +
          'production-readiness.md#when-the-exit-data-writer-is-full"]');
        const writerText = await writerLink.locator('..').innerText();
        const writerData = source.split('##### What reached the caller under sustained load?')[1].split('#####')[0];
        const busyExit = writerData.split('\n').find(line => line.startsWith('| 48 on one exit | 512 KiB |'));
        const busyCells = busyExit.split('|').map(cell => cell.trim());
        for (const pair of [busyCells[3], busyCells[5]]) {
          const values = pair.replace(/ ms$/, '').split(' → ');
          assert.equal(values.length, 2);
          for (const value of values) assert(writerText.includes(value + ' ms'), value);
        }
        assert(writerText.includes('gap between chunks') && writerText.includes('lost replies'));
        assert(writerText.includes('default window') && writerText.includes('longer repeat'));
        const retrySource = source.split('##### Did the exit use the space as soon as it opened?')[1].split('#####')[0];
        const retryLink = writerLink.locator('..').locator('a[href="' + repository +
          'production-readiness.md#did-the-exit-use-the-space-as-soon-as-it-opened"]');
        assert.equal(await retryLink.count(), 1);
        for (const policy of ['Stream events and maintenance', 'Also wake when the writer has room']) {
          const row = retrySource.split('\n').find(line => line.startsWith('| ' + policy + ' |'));
          const [, , , untilSpace, afterSpace] = row.split('|');
          assert(parseFloat(untilSpace) < 0.5);
          assert(writerText.includes(parseFloat(afterSpace).toFixed(2) + ' ms'));
        }
        const skipHashLink = replayCost.locator('a[href="' + repository +
          'production-readiness.md#does-skipping-the-replay-hash-make-http-faster"]');
        const skipHashSource = source.split('##### Does skipping the replay hash make HTTP faster?')[1].split('#####')[0];
        const skipHashCount = skipHashSource.match(/group verified \*\*([\d,]+)\*\* calls/)[1];
        assert.equal(await skipHashLink.innerText(), skipHashCount + ' verified group requests');
        const skipHashText = await skipHashLink.locator('..').innerText();
        for (const [name, phrase] of [['1 MiB upload', '1 MiB uploads'], ['4 MiB reply', '4 MiB replies']]) {
          const row = skipHashSource.split('\n').find(line => line.startsWith('| ' + name + ' |'));
          const delta = row.split('|')[4].trim();
          assert.match(delta, /^\+[\d.]+%$/);
          assert(skipHashText.includes(delta.slice(1) + ' for ' + phrase));
        }
        for (const term of ['M1 Pro', 'kept TLS', 'rejected every replay', 'release keeps the fingerprint']) {
          assert(skipHashText.includes(term));
        }
        const fingerprintPolicy = await replayLink.locator('..').innerText();
        for (const term of ['local comparison', 'TLS key exchange', 'certificate signatures', 'Category 3', 'SHA-384']) {
          assert(fingerprintPolicy.includes(term), term);
        }
        const profiling = await page.locator('h3#profile ~ p, .replay-cost p').allInnerTexts();
        for (const term of ['perf', 'sample', 'alloc-relay', 'alloc-exit', 'resident memory',
          'Inside TLS and cryptography', 'SHA-256', 'duplicate frames', '32-byte fingerprint', 'mTLS handshakes',
          '128 contiguous frames', '4 KiB of hashes', 'Where SHA-256 ran', 'Actor commands per call', 'Actor time per call',
          'minimum 256 KiB relay queue', 'Serialized work',
          'smaller windows', 'Start the updated relay first', 'interrupted POST']) {
          assert(profiling.some(text => text.includes(term)), term);
        }
        assert.equal(await page.locator('a[href="' + repository + 'http-load-ec2.md"]').count(), 1);
        assert.equal(await page.locator('a[href="' + repository + 'production-readiness.md#mixed-versions"]').count(), 1);
        assert(await fits(page), 'Profiling instructions overflow at ' + width);
        const serialized = source.split('##### Relay work and memory in the 64-core profiles')[1]
          .split('#####')[0].split('**How much work must run in sequence?**')[1];
        const budget = serialized.split('\n').find(line => line.startsWith('| 4 MiB reply |')).split('|');
        const example = page.locator('a[href="' + repository +
          'production-readiness.md#relay-work-and-memory-in-the-64-core-profiles"]');
        assert(await example.isVisible());
        const projection = await example.locator('..').innerText();
        assert(projection.includes(Math.round(Number(budget[4])) + ' ms of relay command time'));
        assert(projection.includes(Math.round(Number(budget[6])) + ' ms of Redis script time'));
        const profiles = source.split('##### End-to-end CPU and timing on 64 cores')[1].split('#####')[0];
        const sampleRows = profiles.split('| Payload | Calls |')[1].split('\n')
          .filter(line => /^\| \d/.test(line))
          .map(line => line.split('|').slice(1, -1).map(value => value.trim()));
        assert.equal(sampleRows.length, 4);
        const count = value => Number(value.replaceAll(',', ''));
        for (const [label, numerator, denominator, process] of [
          ['4 MiB reply', 3, 2, 'relay'], ['1 MiB upload', 6, 5, 'exit'], ['4 MiB reply', 4, 2, 'relay'],
        ]) {
          const cells = sampleRows.find(row => row[0] === label);
          const percentage = (100 * count(cells[numerator]) / count(cells[denominator])).toFixed(1);
          assert(profiling.some(text => text.includes(percentage + '% of ' + process + ' samples')));
        }
        const paired = source.split('##### Does a faster SHA-256 implementation help HTTP?')[1].split('#####')[0];
        const wins = paired.split('\n').find(row => row.startsWith('| 4 MiB reply |')).split('|').at(-2).trim();
        assert.match(wins, /^\d+ of \d+$/);
        assert(profiling.some(text => text.includes('BLAKE3') && text.includes('SHA-384') &&
          text.includes('AWS-LC') && text.includes(wins + ' paired HTTP trials') && text.includes('RustCrypto')));
        assert.equal(await replayCost.locator('a[href="' + repository +
          'production-readiness.md#does-a-faster-sha-256-implementation-help-http"]').count(), 1);
        const digestLink = replayCost.locator('a[href="' + repository +
          'production-readiness.md#sha-256-and-blake3-over-http"]');
        assert(await digestLink.isVisible());
        const comparisons = source.split('##### SHA-256 and BLAKE3 over HTTP')[1].split('#####')[0]
          .split('\n').filter(row => row.match(/^\| (Linux x86-64|Mac M1 Pro) \| [14] MiB /))
          .map(row => row.split('|').slice(1, -1).map(cell => cell.trim()));
        assert.equal(comparisons.length, 4);
        const verifiedCalls = comparisons.reduce((sum, cells) => sum + Number(cells[6].replaceAll(',', '')), 0);
        assert.equal(await digestLink.innerText(), verifiedCalls.toLocaleString('en-US') + ' verified HTTP calls');
        const digestText = await digestLink.locator('..').innerText();
        for (const [machine, payload, , change] of comparisons) {
          if (payload === '4 MiB reply') {
            const verb = change.startsWith('+') ? 'increased throughput for 4 MiB replies' : 'reduced it';
            assert(digestText.includes(verb + ' by ' + change.slice(1) + ' on ' + (machine === 'Mac M1 Pro' ? 'the M1 Pro' : machine)));
          }
        }
        const replay = source.split('##### Preparing replay fingerprints in the reader')[1].split('#####')[0];
        const beforeAfter = ['Actor', 'Reader'].map(location => replay.split('\n')
          .find(line => line.startsWith(`| 4 MiB reply | ${location} |`)).split('|').map(cell => cell.trim()));
        for (const column of [5, 6]) {
          const [before, after] = beforeAfter.map(cells => cells[column]);
          assert.match(before, /^\d+\.\d+ ms$/);
          assert.match(after, /^\d+\.\d+ ms$/);
          assert(profiling.some(value => value.includes(`${before.split(' ')[0]} to ${after}`)));
        }
        assert.equal(await page.locator('a[href="' + repository +
          'production-readiness.md#preparing-replay-fingerprints-in-the-reader"]').count(), 1);
        await replayCost.locator('summary').press('Enter');
        assert(await replayLink.isHidden());
        assert(await digestLink.isHidden());
        const plan = page.locator('[data-traffic]');
        assert(await plan.isVisible());
        const traffic = key => plan.locator(`[data-${key}]`);
        const tripComparison = traffic('trip-model');
        await tripComparison.locator('summary').press('Enter');
        const tripTotals = () => traffic('trip-time').allInnerTexts();
        assert.deepEqual(await tripTotals(), ['110 ms', '108 ms', '106 ms', '104 ms', '56 ms']);
        await traffic('catalog-delay').selectOption('5');
        await traffic('rtt').fill('10');
        assert.deepEqual(await tripTotals(), ['45 ms', '40 ms', '35 ms', '30 ms', '25 ms']);
        assert.match(await traffic('trip-summary').innerText(), /saves 10 ms.*another 10 ms/);
        for (const bar of await tripComparison.locator('[data-tunnel-trips]').all()) {
          const tunnel = Number(await bar.getAttribute('data-tunnel-trips')) * 10;
          const redis = Number(await bar.getAttribute('data-catalog-trips')) * 5;
          const left = bar.locator('[data-trip-tunnel]');
          const right = bar.locator('[data-trip-redis]');
          const percent = (part, total = 45) => 100 * part / total;
          assert.equal(Number(await left.getAttribute('width')), percent(tunnel));
          assert.equal(Number(await right.getAttribute('x')), percent(tunnel));
          assert.equal(Number(await right.getAttribute('width')), percent(redis));
        }
        await traffic('rtt').fill('0');
        assert(await traffic('trip-results').isHidden());
        await traffic('rtt').fill('50');
        await traffic('catalog-delay').selectOption('0.25');
        assert.deepEqual(await tripTotals(), ['101.25 ms', '101 ms', '100.75 ms', '100.5 ms', '50.75 ms']);
        assert(await fits(page), 'Tunnel timing model overflow at ' + width);
        await traffic('catalog-delay').selectOption('2');
        await tripComparison.locator('summary').press('Enter');
        const results = page.locator('.load-results');
        assert(await results.locator('[data-select-hint]').isVisible());
        const measured = results.locator('[data-result]');
        const original = await measured.allInnerTexts();
        assert.equal(original.length, 4);
        const profileCount = sampleRows.reduce((sum, row) => sum + count(row[1]), 0);
        assert((await results.innerText()).includes(profileCount.toLocaleString('en-US') + ' requests'));
        const selectedProfile = results.locator('[data-breakdown]:visible');
        const routeRows = source.split('#### Where the two CloudFront routes waited')[1].split('### Shared capacity')[0]
          .split('\n').filter(line => /^\| \d/.test(line));
        assert.equal(routeRows.length, 4);
        const delayed = source.split('##### Which delay changes the slowest requests?')[1].split('#####')[0]
          .split('\n').filter(line => /^\| \d/.test(line))
          .map(line => line.split('|').slice(1, -1).map(cell => cell.trim()));
        assert.equal(delayed.length, 8);
        assert.equal(await results.locator('#latency').innerText(), 'Where a request spent time');
        assert.equal(await page.locator('a[href="' + repository + 'http-load.md#isolate-one-delay-at-a-time"]').count(), 1);
        assert((await page.locator('main').innerText()).includes('slowest 5%'));
        const combined = source.split('##### How much CPU work was hashing?')[1].split('#####')[0];
        for (const row of await measured.all()) {
          const id = await row.getAttribute('data-result');
          const select = row.getByRole('button');
          const label = await select.innerText();
          await select.press('Enter');
          assert.equal(await select.getAttribute('aria-pressed'), 'true');
          assert.equal(await traffic('profile').inputValue(), id);
          assert.equal(await selectedProfile.getAttribute('data-breakdown'), id);
          assert((await selectedProfile.innerText()).includes(label));
          const delayReport = selectedProfile.locator('.delay-times');
          const samples = delayed.filter(cells => cells[0] === label);
          assert.deepEqual(samples.map(cells => cells.length), [9, 7]);
          await delayReport.locator('summary').press('Enter');
          assert(await delayReport.locator('.delay-pair').isVisible());
          for (const [i, values] of samples.entries()) {
            assert.deepEqual(await delayReport.locator('dl').nth(i).locator('dd').allInnerTexts(),
              values.slice(1).map(value => value + ' ms'));
          }
          assert((await delayReport.innerText()).includes('10 ms tunnel test with 128 KiB credit'));
          assert((await delayReport.innerText()).includes('forwarder could add delay'));
          assert(await fits(page), 'Slow call comparison overflow at ' + width);
          await delayReport.locator('summary').press('Enter');
          const relayTiming = selectedProfile.locator('.credit-times');
          assert.equal(await relayTiming.count(), id === 'download' ? 1 : 0);
          if (id === 'download') {
            const times = source.split('##### Where did response credit wait inside the relay?')[1].split('#####')[0];
            await relayTiming.locator('summary').press('Enter');
            assert(await relayTiming.locator('.credit-pair').isVisible());
            for (const [column, requests] of [12, 96].entries()) {
              const row = times.split('\n').find(line => line.startsWith(`| Group | ${requests} | 512 | 0 |`));
              const expected = row.split('|').slice(7, 11).map(cell => cell.trim() + ' ms');
              const info = relayTiming.locator('.credit-pair > div').nth(column);
              assert.equal(await info.locator('strong').innerText(), requests + ' calls in flight');
              assert.deepEqual(await info.locator('dd').allInnerTexts(), expected);
            }
            assert(await fits(page), 'Credit timing overflow at ' + width);
            await relayTiming.locator('summary').press('Enter');
          }
          const ramp = selectedProfile.locator('.ramp-times');
          const bulk = id === 'upload' || id === 'download';
          assert.equal(await ramp.count(), bulk ? 1 : 0);
          if (bulk) {
            const rows = source.split('##### When should I stop adding concurrent calls?')[1].split('#####')[0]
              .split('\n').filter(line => line.startsWith(`| Group | ${label} | 10 ms |`));
            assert.equal(rows.length, 1);
            const [limits, rates, p95, grants] = rows[0].split('|').slice(4, 8).map(cell => cell.trim().split(' → '));
            await ramp.locator('summary').press('Enter');
            for (const i of [0, 1]) {
              const col = ramp.locator('.credit-pair > div').nth(i);
              assert.equal(await col.locator('strong').innerText(), limits[i] + ' in flight');
              assert.deepEqual(await col.locator('dd').allInnerTexts(),
                [rates[i].replaceAll(',', '') + ' req/s', p95[i].replaceAll(',', '') + ' ms', grants[i]]);
            }
            assert((await ramp.innerText()).includes('17 downloads failed the byte check'));
            assert(await fits(page), 'Concurrency comparison overflow at ' + width);
            await ramp.locator('summary').press('Enter');
          }
          const routeReport = selectedProfile.locator('.route-times');
          const matches = routeRows.filter(line => line.startsWith(`| ${label} |`));
          assert.equal(matches.length, 1);
          const [, , calls, ...phases] = matches[0].split('|').slice(0, -1).map(cell => cell.trim());
          await routeReport.locator('summary').press('Enter');
          assert(await routeReport.locator('.route-pair').isVisible());
          assert((await routeReport.innerText()).includes(calls + ' verified calls'));
          const routeValues = phases.map(cell => cell.replace(/ ms$/, '').split(' / '));
          assert.equal(routeValues.length, 3);
          for (const index of [0, 1]) {
            assert.deepEqual(await routeReport.locator('dl').nth(index).locator('dd').allInnerTexts(),
              routeValues.map(pair => pair[index] + ' ms'));
          }
          assert(await fits(page), 'Hosted latency comparison overflow at ' + width);
          await routeReport.locator('summary').press('Enter');
          const profileData = profiles.split('\n').filter(line => line.startsWith(`| ${label} |`));
          assert.equal(profileData.length, 3, label);
          const pooled = combined.split('\n').find(line => line.startsWith(`| ${label} |`))
            .split('|').slice(2, 5).map(v => v.trim());
          const note = selectedProfile.locator('[data-sample-breakdown]');
          assert((await note.innerText()).includes(pooled[0] + ' user-space CPU samples'));
          const stages = profileData[0].split('|').slice(2, 8).map(Number);
          const elapsed = 100 * Math.max(...stages.slice(0, 5)) / stages[5];
          const check = selectedProfile.locator('[data-profile-check]');
          assert.equal(await check.locator(':scope > strong').innerText(), {
            small:'Time exit selection', medium:'Check the path to the origin',
            upload:'Time the upload', download:'Check response credit',
          }[id]);
          assert((await check.innerText()).includes(stages[5] > 6
            ? 'exceeded it by ' + (stages[5] - 6).toFixed(3) + ' ms'
            : 'within that budget on average'));
          assert.deepEqual(await note.locator('strong').allInnerTexts(), [
            elapsed.toFixed(1) + '% of elapsed time',
            ...pooled.slice(1).map(cell => (100 * count(cell.split(' ')[0]) / count(pooled[0])).toFixed(2) + '%'),
          ]);
          const columns = selectedProfile.locator('.time-series > div');
          for (const index of [0, 1]) {
            const col = columns.nth(index);
            const values = profileData[index].split('|').slice(2, 8).map(cell => cell.trim());
            const total = values.pop();
            assert.equal(await col.locator('strong').innerText(), total + ' ms');
            assert.deepEqual(await col.locator('dd').allInnerTexts(), values.map(time =>
              (time === '0.000' ? '<0.001' : time) + ' ms'));
            const bars = await col.locator('dl > div').evaluateAll(rows =>
              rows.map(el => parseFloat(getComputedStyle(el).getPropertyValue('--share'))));
            assert.deepEqual(bars, values.map(value => Number((100 * Number(value) / Number(total)).toFixed(3))));
          }
          assert(await fits(page), 'Request breakdown overflow at ' + width);
        }
        await traffic('profile').selectOption('small');
        const experiment = source.split('##### Isolated AWS host')[1].split('#####')[0];
        const capacityRows = experiment.split('| Valid group calls |')[1].split('\n\n')[0]
          .split('\n').filter(line => /^\| \d/.test(line));
        assert.equal(capacityRows.length, 4);
        const responses = capacityRows.reduce((total, row) => total + count(row.split('|').at(-2).trim()), 0);
        assert((await results.innerText()).includes(responses.toLocaleString('en-US') + ' responses'));
        const handovers = source.split('##### Reducing the pause during data rotation')[1].split('#####')[0]
          .split('\n').filter(line => /^\| \d/.test(line)).map(line => line.split('|').slice(2, 4).map(count));
        assert.equal(handovers.length, 3);
        const [before, after] = [0, 1].map(i =>
          handovers.map(row => row[i]).sort((a, b) => a - b)[1].toLocaleString('en-US'));
        const laptop = results.locator('a[href="' + repository +
          'production-readiness.md#reducing-the-pause-during-data-rotation"]');
        assert(await laptop.isVisible());
        assert((await laptop.locator('..').innerText()).includes(`from ${before} to ${after}`));
        for (const row of await measured.all()) {
          const [label, rate, p95] = await row.locator('th, td').allInnerTexts();
          const matches = capacityRows.filter(line => line.startsWith(`| ${label} |`));
          assert.equal(matches.length, 1, label);
          const [, , , a, b, latency] = matches[0].split('|').slice(1, -1).map(cell => cell.trim());
          const slower = Math.min(...[a, b].map(value => Number(value.replaceAll(',', ''))));
          assert(Number.isFinite(slower) && slower > 0, label);
          assert.equal(rate, slower.toLocaleString('en-US', {minimumFractionDigits: 2, maximumFractionDigits: 2}), label);
          assert.equal(p95, latency, label);
        }
        const trafficRequests = [];
        const onTrafficRequest = request => trafficRequests.push(request.resourceType());
        page.on('request', onTrafficRequest);
        const fleetPlan = page.locator('[data-fleet]');
        assert(await fleetPlan.isVisible());
        assert.equal(await page.locator('a[href="' + repository + 'exit-fleets.md"]').count(), 1);
        const guide = await fs.readFile(path.join(__dirname, '..', 'docs', 'exit-fleets.md'), 'utf8');
        const sample = guide.split('### One busy exit among 1,024 online')[1].split('###')[0];
        const fleetRows = sample.split('\n').filter(line => /^\| \d/.test(line))
          .map(line => line.split('|').slice(1, -1).map(cell => cell.trim()));
        assert.equal(fleetRows.length, 4);
        const mixedEvidence = page.locator('[data-mixed-windows]');
        const mixedText = await mixedEvidence.innerText();
        const mixedSource = await fs.readFile(path.join(__dirname, '..', 'docs', 'production-readiness.md'), 'utf8');
        const mixedCase = mixedSource.split('##### What happens when small calls share a busy exit?')[1]
          .split('#####')[0].split('\n').find(line => line.startsWith('| 10 ms | 4 MiB replies |'));
        const [mixedBase, mixed512, mixed1024] = mixedCase.split('|').slice(4, 7)
          .map(cell => cell.trim().split(' / '));
        assert(mixedText.includes(mixedBase[1] + ' to ' + mixed512[1] + ' replies/s'));
        assert(mixedText.includes(mixedBase[0] + ' to ' + mixed512[0] + ' ms'));
        assert(mixedText.includes('1 MiB it reached ' + mixed1024[0] + ' ms'));
        assert.equal(await mixedEvidence.locator('a').getAttribute('href'),
          repository + 'production-readiness.md#what-happens-when-small-calls-share-a-busy-exit');
        const aws = page.locator('[data-fleet-aws]');
        const awsDoc = guide.split('### 20,000 online exits on EC2')[1].split('###')[0];
        const table = heading => awsDoc.split('| ' + heading + ' |')[1].split('\n\n')[0]
          .split('\n').slice(2).map(line => line.split('|').slice(1, -1).map(cell => cell.trim()));
        const direct = table('Pinned exit');
        const pair = table('Active pair');
        const recovery = table('Test forwarder').find(row => row[0].startsWith('TCP_NODELAY'));
        const cutText = await aws.locator('[data-fleet-cut]').innerText();
        assert(cutText.includes('48 concurrent 4 MiB downloads'));
        assert(cutText.includes('1 MiB in ' + recovery[1]));
        assert(cutText.includes('p95 was ' + recovery.at(-1)));
        const selector = aws.locator('[data-fleet-run]');
        const expanded = table('Pair at 48');
        const checkFleetRun = async (name, direct, pair) => {
          assert.equal(await selector.inputValue(), name);
          const sample = aws.locator('[data-fleet-sample]:visible');
          assert.equal(await sample.count(), 1);
          assert.equal(await sample.getAttribute('data-fleet-sample'), name);
          assert((await sample.innerText()).includes(pair[0][6] + ' seconds'));
          assert.equal(direct.length, 4);
          assert.equal(pair.length, name === 'first' ? 4 : 1);
          for (const group of [direct, pair]) {
            const verified = group.reduce((sum, row) => sum + count(row[2]), 0);
            assert((await sample.innerText()).includes(verified.toLocaleString('en-US') + ' calls'));
          }
          const rows = sample.locator('tbody tr');
          assert.equal(await rows.count(), 4);
          for (let i = 0; i < 4; i++) {
            const row = rows.nth(i);
            if (!pair[i]) {
              assert.equal(await row.locator('th').innerText(), direct[i][0]);
              assert.equal(await row.locator('strong').innerText(), direct[i][3]);
              assert.equal(await row.locator('span').innerText(), direct[i][5] + ' ms');
              assert.equal(await row.locator('td').last().innerText(), 'Not run');
              assert.equal(await row.locator('[data-route-rate="pair"]').count(), 0);
              continue;
            }
            assert.equal(direct[i][0], pair[i][0]);
            assert.equal(await row.locator('th').innerText(), direct[i][0]);
            const slower = Math.min(count(pair[i][3]), count(pair[i][4]))
              .toLocaleString('en-US', {minimumFractionDigits: 2, maximumFractionDigits: 2});
            assert.deepEqual(await row.locator('strong').allInnerTexts(), [direct[i][3], slower]);
            assert.deepEqual(await row.locator('span').allInnerTexts(),
              [direct[i][5] + ' ms', pair[i][5] + ' ms']);
          }
          assert(await fits(page), 'Fleet measurement overflow at ' + width);
        };
        await checkFleetRun('first', direct, pair);
        assert.equal(await aws.locator('a').getAttribute('href'),
          repository + 'exit-fleets.md#20000-online-exits-on-ec2');
        const evidenceText = aws.locator('[data-fleet-match]');
        const current = aws.locator('[data-route-rate][aria-current]');
        assert.equal(await current.count(), 4);
        assert.match(await evidenceText.innerText(), /Exit A averaged at least 1,000 requests\/s for 2 of the 4/);
        const fleetEvidence = page.locator('[data-fleet-measured]');
        const laptopRates = await fleetEvidence.innerText();
        assert(laptopRates.includes('25,000 exits registered and 1,024 online'));
        assert(laptopRates.includes(fleetRows[0][3] + ' requests/s with 256 B replies'));
        assert(laptopRates.includes(fleetRows[3][3] + '/s with 4 MiB replies'));
        assert(laptopRates.includes('260 of 335 full seconds'));
        assert(sample.replace(/\s+/g, ' ').includes('260 of 335 full seconds'));
        const good = fleetRows.reduce((sum, row) => sum + count(row[2]), 0);
        assert(laptopRates.includes(good.toLocaleString('en-US') + ' responses matched'));
        assert.deepEqual(fleetRows.map(row => count(row[3]) >= 1000), [true, false, false, false]);
        assert.equal(await fleetEvidence.locator('a').getAttribute('href'),
          repository + 'exit-fleets.md#one-busy-exit-among-1024-online');
        const model = name => fleetPlan.locator('[data-' + name + ']');
        assert.equal(await model('steady').innerText(), '40,000');
        assert.equal(await model('rotations').innerText(), '66.67');
        assert.equal(await model('renewals').innerText(), '2,000');
        assert.equal(await model('rechecks').innerText(), '5,000');
        assert.match(await model('owners').innerText(), /1,250 owners/);
        const loadSplit = async (route, a, b, idle) => {
          await model('route').selectOption(route);
          assert.equal(await model('fleet-a').evaluate(el => el.value), a);
          assert.equal(await model('fleet-b').evaluate(el => el.value), b);
          assert((await model('outcome').innerText()).includes(idle));
          assert(await fits(page), 'Fleet layout overflow at ' + width);
        };
        await loadSplit('id', 1000, 0, '19,999');
        await loadSplit('pair', 500, 500, '19,998');
        assert.equal(await model('overlap').innerText(), '40,008');
        await model('service-rate').fill('2000');
        await loadSplit('pair', 1000, 1000, '19,998');
        assert.equal(await model('load-a').innerText(), '1,000 req/s');
        const met = pair.filter(r => Math.min(count(r[3]), count(r[4])) >= 1000).length;
        assert((await evidenceText.innerText()).includes('The slower member averaged at least 1,000 requests/s for ' + met + ' of the 4'));
        assert.equal(await aws.locator('[data-route-rate="pair"][aria-current]').count(), 4);
        await selector.selectOption('more');
        await checkFleetRun('more', table('Pinned at 24'), expanded);
        const partial = await aws.locator('[data-fleet-sample="more"]').innerText();
        assert.match(partial, /40,015 slots, including reserved replacements/);
        assert.match(partial, /peak number of open connections is unknown/);
        await aws.screenshot({path:path.join(shots, 'agentuplink-fleet-more-' + width + '.png')});
        assert.match(await evidenceText.innerText(), /only the small workload.*missed your target of 1,000/);
        assert.equal(await current.count(), 1);
        await loadSplit('id', 2000, 0, '19,999');
        assert.equal(await aws.locator('[data-route-rate="id"][aria-current]').count(), 4);
        await loadSplit('pair', 1000, 1000, '19,998');
        await page.evaluate(() => window.dispatchEvent(new Event('pageshow')));
        assert.equal(await selector.inputValue(), 'more');
        assert.equal(await current.count(), 1);
        await selector.selectOption('first');
        await checkFleetRun('first', direct, pair);
        await aws.screenshot({path:path.join(shots, 'agentuplink-fleet-evidence-' + width + '.png')});
        assert.equal(await model('fleet-a').evaluate(el => el.max), 2000);
        await fleetPlan.screenshot({path:path.join(shots, 'agentuplink-fleet-' + width + '.png')});
        await loadSplit('survivor', 0, 2000, '19,999');
        assert.equal(await current.count(), 0);
        assert.match(await evidenceText.innerText(), /Measure failover separately/);
        assert.equal(await model('load-b').innerText(), '2,000 req/s');
        await model('service-rate').fill('3');
        await loadSplit('pair', 1.5, 1.5, '19,998');
        assert.equal(await model('fleet-b').evaluate(el => el.max), 3);
        for (const field of ['service-rate', 'owner-limit']) {
          for (const value of ['', '0', '1.5', field === 'service-rate' ? '100001' : '65']) {
            await model(field).fill(value);
            assert(await model('fleet-invalid').isVisible());
            assert(await model('fleet-result').isHidden());
            assert(await evidenceText.isHidden());
            assert.equal(await current.count(), 0);
          }
          await model(field).fill(field === 'service-rate' ? '100000' : '64');
          assert(await model('fleet-result').isVisible());
        }
        await loadSplit('id', 100000, 0, '19,999');
        assert.match(await model('owners').innerText(), /313 owners/);
        await model('owner-limit').fill('1');
        assert.match(await model('owners').innerText(), /20,000 owners/);
        await model('owner-limit').fill('16');
        await model('service-rate').fill('1000');
        await loadSplit('pair', 500, 500, '19,998');
        await model('online').fill('1');
        assert(await model('fleet-invalid').isVisible());
        assert(await model('fleet-result').isHidden());
        await loadSplit('survivor', 0, 1000, 'total 0.');
        assert.match(await model('owners').innerText(), /1 owner in this tenant/);
        assert.equal(await model('overlap').innerText(), '3');
        assert.equal(await model('rechecks').innerText(), '1');
        for (const [count, checks] of [[63, '63'], [65, '64'], [257, '65']]) {
          await model('online').fill(String(count));
          assert.equal(await model('rechecks').innerText(), checks);
        }
        await model('route').selectOption('id');
        await model('online').fill('25000');
        assert.equal(await model('steady').innerText(), '50,000');
        assert.equal(await current.count(), 0);
        assert.match(await evidenceText.innerText(), /apply to 20,000 online exits/);
        assert.equal(await model('overlap').innerText(), '50,008');
        assert.equal(await model('rechecks').innerText(), '6,250');
        assert.match(await model('owners').innerText(), /1,563 owners/);
        await model('online').fill('25001');
        assert(await model('fleet-invalid').isVisible());
        await model('online').fill('20000');
        await loadSplit('id', 1000, 0, '19,999');
        assert.equal(await traffic('total').innerText(), '2,000 req/s');
        assert.match(await traffic('failover').innerText(), /2,000 req\/s/);
        const perRoundTrip = {
          medium: '800 replies/s per exit',
          upload: '160 uploads/s per exit',
          download: '12.5 replies/s per exit',
        };
        for (const [profile, up, down, flight, credit, relayHash, exitHash] of [
          ['small', '0 bit/s', '2.05 Mbit/s', 'send 12.5 KiB in replies', '', '500 KiB/s'],
          ['medium', '524.29 Mbit/s', '524.29 Mbit/s', 'receive 3.13 MiB and send 3.13 MiB', '2.5 MiB', '125 MiB/s', '62.5 MiB/s'],
          ['upload', '8.39 Gbit/s', '2.05 Mbit/s', 'receive 50 MiB and send 12.5 KiB', '8 MiB', '500 KiB/s', '1,000 MiB/s'],
          ['download', '0 bit/s', '33.55 Gbit/s', 'send 200 MiB in replies', '2.5 MiB', '8,000 MiB/s'],
        ]) {
          await traffic('profile').selectOption(profile);
          assert.equal(await traffic('up').innerText(), up);
          assert.equal(await traffic('down').innerText(), down);
          assert((await traffic('flight').innerText()).includes(flight));
          const crossings = await traffic('crossings').innerText();
          assert(crossings.includes('100 ms across two equal round trips'));
          assert(crossings.includes('100 requests in flight'));
          assert((await traffic('stream-limit').innerText()).includes('640 requests/s per exit'));
          const timeBudget = await traffic('time-budget').innerText();
          assert(timeBudget.includes('allows 6 ms per call'));
          assert(timeBudget.includes('at most 60 requests/s per exit'));
          const model = traffic('window-model');
          assert.equal(await model.isVisible(), profile === 'upload' || profile === 'download');
          if (await model.isVisible()) {
            if (!(await model.evaluate(element => element.open))) await model.locator('summary').click();
            const upload = profile === 'upload';
            assert((await traffic('window-direction').innerText()).includes(upload ? 'relay to exit' : 'exit to relay'));
            assert.deepEqual(await traffic('window-count').allInnerTexts(), upload
              ? ['8 blocks', '2 blocks', '1 block'] : ['32 blocks', '8 blocks', '4 blocks']);
            assert.deepEqual(await traffic('window-time').allInnerTexts(), upload
              ? ['350 ms', '50 ms', '0 ms'] : ['1,550 ms', '350 ms', '150 ms']);
            assert.deepEqual(await model.locator('.credit-track').evaluateAll(rows => rows.map(r => r.childElementCount)),
              upload ? [8, 2, 1] : [32, 8, 4]);
            assert.equal(await model.locator('a[href="/docs/configure"]').count(), 1);
          }
          assert.equal(await traffic('credit').isVisible(), Boolean(credit));
          const larger = {medium:'1,280 replies/s', upload:'400 uploads/s', download:'100 replies/s'}[profile];
          assert.equal(await traffic('larger-credit').isVisible(), Boolean(larger));
          if (larger) {
            const message = await traffic('larger-credit').innerText();
            assert(message.includes('20 MiB shared per direction'));
            assert(message.includes(larger + ' per exit'));
            assert.equal(message.includes('64 active streams can carry only 4 MiB'), profile === 'medium');
          }
          if (credit) {
            const message = await traffic('credit').innerText();
            assert(message.includes(credit));
            assert(message.includes(perRoundTrip[profile]), profile);
          }
          const replayText = await traffic('replay').innerText();
          assert(replayText.includes(`relay would hash ${relayHash} of replies`));
          assert.equal(replayText.includes('of uploads'), Boolean(exitHash));
          if (exitHash) assert(replayText.includes(`Each exit would hash ${exitHash}`));
          assert.equal(await results.locator('[aria-current=true]').getAttribute('data-result'), profile);
          assert.equal(await selectedProfile.getAttribute('data-breakdown'), profile);
          assert(await fits(page), 'Bandwidth estimate overflow at ' + width);
        }
        await traffic('rtt').fill('0');
        assert(await traffic('invalid').isVisible());
        await traffic('rtt').fill('2001');
        assert(await traffic('estimate').isHidden());
        await traffic('rtt').fill('2');
        assert((await traffic('time-budget').innerText()).includes('leaves up to 2 ms'));
        await traffic('rtt').fill('3');
        assert((await traffic('time-budget').innerText()).includes('use the entire budget'));
        await traffic('rtt').fill('5');
        assert((await traffic('time-budget').innerText()).includes('at most 600 requests/s per exit'));
        assert.deepEqual(await traffic('window-time').allInnerTexts(), ['155 ms', '35 ms', '15 ms']);
        await traffic('rps').fill('125');
        assert((await traffic('time-budget').innerText()).includes('leaves up to 38 ms'));
        assert((await traffic('replay').innerText()).includes('1,000 MiB/s of replies'));
        assert((await traffic('flight').innerText()).includes('send 2.5 MiB in replies'));
        assert((await traffic('crossings').innerText()).includes('2 requests in flight'));
        await traffic('rps').fill('100');
        assert((await traffic('crossings').innerText()).includes('1 request in flight'));
        await traffic('rps').fill('125');
        assert(await traffic('credit').isHidden());
        assert(await traffic('larger-credit').isHidden());
        await traffic('rps').fill('126');
        assert(await traffic('credit').isVisible());
        assert((await traffic('credit').innerText()).includes('125 replies/s per exit'));
        await traffic('profile').selectOption('upload');
        await traffic('rtt').fill('50');
        await traffic('rps').fill('160');
        assert(await traffic('credit').isHidden());
        await traffic('rps').fill('161');
        assert((await traffic('credit').innerText()).includes('160 uploads/s per exit'));
        await traffic('rps').fill('100000');
        await traffic('rtt').fill('2000');
        assert((await traffic('credit').innerText()).includes('4 uploads/s per exit'));
        assert((await traffic('larger-credit').innerText()).includes('10 uploads/s per exit'));
        await traffic('profile').selectOption('small');
        assert(!(await traffic('credit').innerText()).includes('2.5 MiB'));
        assert(await traffic('larger-credit').isHidden());
        assert(await traffic('grants').isHidden());
        await traffic('profile').selectOption('medium');
        await traffic('rps').fill('1000');
        await traffic('rtt').fill('25');
        // 25 calls' worth of bytes move each RTT but 50 grants overlap.
        assert((await traffic('flight').innerText()).includes('send 1.56 MiB'));
        assert(await traffic('credit').isHidden());
        assert(await traffic('grants').isVisible());
        const reserved = await traffic('grants').innerText();
        assert(reserved.includes('Each active stream reserves credit'));
        assert(reserved.includes('50 streams open'));
        assert(reserved.includes('16 KiB of reply credit'));
        assert(reserved.includes('3.13 MiB against a 2.5 MiB pool'));
        assert(reserved.includes('128 KiB each way'));
        await traffic('rtt').fill('5');
        await traffic('rps').fill('1300');
        assert(await traffic('grants').isHidden());
        for (const [rate, ordinary, extended] of [
          [1301, 64, 512], [1401, 32, 256], [1600, 32, 256], [1601, 16, 128],
        ]) {
          await traffic('rps').fill(String(rate));
          const grants = await traffic('grants').innerText();
          assert(grants.includes(ordinary + ' KiB of reply credit'));
          assert(grants.includes(extended + ' KiB each way'));
        }
        await traffic('profile').selectOption('upload');
        assert((await traffic('grants').innerText()).includes('128 KiB of upload credit'));
        await traffic('profile').selectOption('medium');
        await traffic('rtt').fill('50');
        await traffic('rps').fill('800');
        assert(await traffic('credit').isHidden());
        assert(await traffic('larger-credit').isHidden());
        await traffic('rps').fill('801');
        assert((await traffic('larger-credit').innerText()).includes('1,280 replies/s per exit'));
        await traffic('rps').fill('1281');
        assert((await traffic('stream-limit').innerText()).includes('64 active streams'));
        assert((await traffic('grants').innerText()).includes('64 streams open'));
        assert((await traffic('larger-credit').innerText()).includes('1,280 replies/s per exit'));
        await traffic('profile').selectOption('small');
        await traffic('rps').fill('1000');
        await traffic('rtt').fill('32');
        assert(await traffic('stream-limit').isHidden());
        await traffic('rtt').fill('33');
        assert((await traffic('stream-limit').innerText()).includes('64 active streams'));
        assert(await traffic('credit').isHidden());
        await traffic('profile').selectOption('download');
        await traffic('rtt').fill('30');
        assert((await traffic('credit').innerText()).includes('20.83 replies/s per exit'));
        assert((await traffic('larger-credit').innerText()).includes('166.67 replies/s per exit'));
        await traffic('rtt').fill('50');
        await traffic('exits').fill('1');
        assert.match(await traffic('failover').innerText(), /no remaining route/);
        await traffic('exits').fill('4');
        await traffic('rps').fill('2000');
        assert.equal(await traffic('total').innerText(), '8,000 req/s');
        assert((await traffic('credit').innerText()).includes('12.5 replies/s per exit'));
        assert((await traffic('larger-credit').innerText()).includes('100 replies/s per exit'));
        assert.match(await traffic('failover').innerText(), /2,667 req\/s/);
        await traffic('exits').fill('33');
        assert(await traffic('invalid').isVisible());
        assert(await traffic('estimate').isHidden());
        await traffic('exits').fill('32');
        await traffic('rps').fill('100000');
        await traffic('rtt').fill('2000');
        assert((await traffic('flight').innerText()).includes('send 781.25 GiB in replies'));
        assert((await traffic('credit').innerText()).includes('0.31 replies/s per exit'));
        assert((await traffic('crossings').innerText()).includes('400,000 requests in flight'));
        assert.equal(await traffic('total').innerText(), '3,200,000 req/s');
        assert.deepEqual(await measured.allInnerTexts(), original);
        await results.screenshot({ path: path.join(shots, 'agentuplink-results-' + width + '.png') });
        assert(await fits(page), 'Maximum traffic estimate overflow at ' + width);
        await traffic('rps').fill('');
        assert(await traffic('estimate').isHidden());
        await traffic('exits').fill('2');
        await traffic('rps').fill('1000');
        await traffic('rtt').fill('50');
        await traffic('profile').selectOption('small');
        assert(await traffic('invalid').isHidden());
        page.off('request', onTrafficRequest);
        assert.deepEqual(trafficRequests, []);
        await plan.screenshot({ path: path.join(shots, 'agentuplink-traffic-' + width + '.png') });
        // Navigation can prompt a separate favicon fetch in Chrome.
        await plan.locator('a[href="#replay-cost"]').click();
        assert(await replayLink.isVisible(), 'Calculator link opens the SHA-256 explanation');
        assert(await digestLink.isVisible());
        assert.equal(new URL(page.url()).hash, '#replay-cost');
        assert.equal(await traffic('total').innerText(), '2,000 req/s');
        await replayCost.locator('summary').press('Enter');
        assert(await replayLink.isHidden());
        for (const [link, label] of [
          ['aws-http-production.md#pin-one-verified-build', 'Pin a release'],
          ['production-readiness.md#small-aws-http-deployment', 'Review the test results'],
          ['http-load.md#does-another-websocket-help', 'Compare WebSocket counts'],
        ]) {
          const anchor = page.locator(`a[href="${repository}${link}"]`);
          assert((await anchor.innerText()).includes(label));
          const [file, slug] = link.split('#');
          const guide = await fs.readFile(path.join(__dirname, '..', 'docs', file), 'utf8');
          const headings = guide.split('\n').filter(s => s.startsWith('## '));
          assert(headings.some(s => s.slice(3).toLowerCase().replaceAll('?', '').replaceAll(' ', '-') === slug), link);
        }
        const report = page.locator('[data-rollout] output');
        const progress = page.locator('[data-rollout] progress');
        assert.equal(await report.textContent(), '0 of 9 checked');
        await page.locator('[data-envoy]').focus();
        await page.keyboard.press('Space');
        assert.equal(await progress.getAttribute('max'), '11');
        for (const box of await page.locator('[data-check]:visible').all()) await box.check();
        assert.equal(await report.textContent(), 'All checks marked. Review the evidence with your operator.');
        assert(await fits(page), 'AWS checks overflow at ' + width);
        await page.locator('[data-envoy]').uncheck();
        await page.locator('[data-envoy]').check();
        assert.equal(await report.textContent(), '9 of 11 checked');
        await page.locator('[data-clear]').click();
        assert.equal(await report.textContent(), '0 of 11 checked');
        await page.locator('[data-check]').first().check();
        await page.reload({ waitUntil: 'networkidle' });
        assert.equal(await report.textContent(), '0 of 9 checked');
        await page.screenshot({ path: path.join(shots, 'agentuplink-production-' + width + '.png'), fullPage: true });
        console.log('PASS AWS checklist at ' + width);
      }
      if (!only || only === 'http-proxy') {
        await page.goto(url('/docs/http-proxy'), { waitUntil: 'networkidle' });
        await require('./verify-envoy.cjs')(page);
      }
      if (!only || only === 'architecture') {
        await page.goto(url('/docs/architecture'), { waitUntil: 'networkidle' });
        await require('./verify-request-path.cjs')(page);
        await page.goto(url('/docs/tenant-routing'), { waitUntil: 'networkidle' });
        const scenarios = page.locator('#tr-scenario');
        const choices = await scenarios.locator('option').evaluateAll(nodes => nodes.map(n => n.value));
        assert.equal(choices.length, 6);
        for (const key of choices) {
          await scenarios.selectOption(key);
          const shown = page.locator('[data-tr-case]:visible');
          assert.equal(await shown.count(), 1);
          assert.equal(await shown.getAttribute('data-tr-case'), key);
          assert.equal(await page.locator('.tr-path[data-tr-path]').innerText(), await shown.getAttribute('data-tr-path'));
          assert(await fits(page), `tenant scenario ${key} at ${width}`);
        }
      }
      assert.deepEqual(failures, []);
      await context.close();
    }
    if (!only || only === 'production') {
      const { context, page, failures } = await open({ viewport: { width: 320, height: 900 }, javaScriptEnabled: false });
      await page.goto(url('/docs/production#replay-cost'), { waitUntil: 'networkidle' });
      assert(await page.locator('.replay-cost p').first().isVisible(), 'Shared link opens the explanation without JavaScript');
      assert(await page.locator('[data-traffic]').isHidden());
      assert(await page.locator('[data-fleet]').isHidden());
      assert(await page.locator('[data-fleet-run]').isHidden());
      assert.equal(await page.locator('[data-fleet-sample]:visible').count(), 2);
      assert.equal(await page.locator('[data-fleet-aws] tbody tr:visible').count(), 8);
      assert(await page.locator('[data-fleet-match]').isHidden());
      assert.match(await page.locator('h2#fleet + p').innerText(), /40,000 WebSockets/);
      assert.equal(await page.locator('.load-results [data-result]:visible').count(), 4);
      assert.equal(await page.locator('.load-results [data-breakdown]:visible').count(), 4);
      assert.equal(await page.locator('.load-results [data-sample-breakdown]:visible').count(), 4);
      const routeSummaries = page.locator('.load-results .route-times summary');
      assert.equal(await routeSummaries.count(), 4);
      for (const summary of await routeSummaries.all()) await summary.press('Enter');
      assert.equal(await page.locator('.load-results .route-pair:visible').count(), 4);
      const delaySummaries = page.locator('.load-results .delay-times summary');
      assert.equal(await delaySummaries.count(), 4);
      for (const summary of await delaySummaries.all()) await summary.press('Enter');
      assert.equal(await page.locator('.load-results .delay-pair:visible').count(), 4);
      await page.locator('.load-results .credit-times summary').press('Enter');
      assert(await page.locator('.load-results .credit-times .credit-pair').isVisible());
      const rampSummaries = page.locator('.load-results .ramp-times summary');
      assert.equal(await rampSummaries.count(), 2);
      for (const summary of await rampSummaries.all()) await summary.press('Enter');
      assert.equal(await page.locator('.load-results .ramp-times .credit-pair:visible').count(), 2);
      assert(await page.locator('[data-select-hint]').isHidden());
      assert(await fits(page), 'AWS measurements without JavaScript overflow');
      assert.deepEqual(failures, []);
      await context.close();
      console.log('PASS measured AWS rates remain visible without JavaScript at 320px');
    }
    if (only) return;

    // 1. Existing site walk: home, brand lab, every docs page, manual theme control.
    for (const [width, height] of [[1440, 1000], [1920, 1080], [768, 1024], [390, 844], [320, 740]]) {
      const { context, page, failures } = await open({ viewport: { width, height } });
      await page.goto(base, { waitUntil: 'networkidle' });
      await icon(page);
      assert.match(await page.locator('h1').innerText(), /Connect agents\s*to private\s*services\./);
      for (const theme of ['dark', 'light']) {
        await page.getByLabel('Colour theme').selectOption(theme);
        assert.equal(await page.locator('html').getAttribute('data-theme'), theme);
        assert.equal(await background(page), TOKENS[theme]);
        await page.reload();
        assert.equal(await page.locator('html').getAttribute('data-theme'), theme);
      }
      await page.getByLabel('Colour theme').selectOption('system');
      await page.emulateMedia({ colorScheme: 'dark' });
      await page.waitForFunction(() => document.documentElement.dataset.theme === 'dark');
      assert(await fits(page), `home overflows at ${width}`);
      assert(await page.evaluate(() => [...document.querySelectorAll('a[href^="#"]')].every(a => a.hash === '' || a.hash === '#' || document.getElementById(a.hash.slice(1)))));
      assert(await page.locator('.uplink-diagram').isVisible());
      assert.equal(await page.locator('.uplink-diagram title').count(), 1);
      assert.equal(await page.locator('.site-nav a[href="/docs/architecture"]').count(), 1);
      assert.equal(await page.locator('.teaser a[href="/docs/architecture"]').count(), 1);
      await page.screenshot({ path: path.join(shots, `agentuplink-dark-${width}.png`), fullPage: true });
      await page.emulateMedia({ colorScheme: 'light' });
      await page.waitForFunction(() => document.documentElement.dataset.theme === 'light');
      await page.screenshot({ path: path.join(shots, `agentuplink-${width}.png`), fullPage: true });
      await page.emulateMedia({ colorScheme: 'dark' });
      await page.locator('.button').click();
      await page.waitForURL('**/docs/setup');
      await page.goto(url('/brand-lab'), { waitUntil: 'networkidle' });
      await icon(page);
      assert.equal(await page.locator('.option').count(), 20);
      assert.equal(await page.locator('html').getAttribute('data-theme'), 'dark');
      assert(await fits(page), `brand lab overflows at ${width}`);
      await page.screenshot({ path: path.join(shots, `agentuplink-brand-dark-${width}.png`), fullPage: true });
      await page.getByLabel('Colour theme').selectOption('light');
      assert.equal(await page.locator('html').getAttribute('data-theme'), 'light');
      for (const slug of DOCS) {
        const response = await page.goto(url(`/docs/${slug}`), { waitUntil: 'networkidle' });
        await icon(page);
        assert.equal(response.status(), 200);
        assert.equal(await page.locator('h1').count(), 1);
        assert.equal(await page.locator('[aria-current="page"]').count(), 1);
        assert(await fits(page), `/docs/${slug} overflows at ${width}`);
        for (const mode of ['dark', 'light']) {
          await page.getByLabel('Colour theme').selectOption(mode);
          assert.equal(await page.locator('html').getAttribute('data-theme'), mode);
          assert.equal(await background(page), TOKENS[mode]);
        }
        const links = await page.locator('a[href^="/"]').evaluateAll(elements => [...new Set(elements.map(a => a.href))]);
        for (const link of links) assert.equal((await page.request.get(link)).status(), 200, link);
        if (['http-proxy', 'sdks', 'setup', 'join'].includes(slug)) {
          const commands = await page.locator('pre code').filter({ hasText: 'curl -q' }).allTextContents();
          const [caller] = commands;
          assert.match(caller, /--header @- <<HEADERS\nAuthorization: Bearer \$TOKEN\nHEADERS/);
          assert.match(caller, /--proto '=https' --tlsv1\.3 --curves X25519MLKEM768/);
          assert.equal(caller.match(/\$TOKEN/g)?.length, 1, 'caller token only appears on stdin');
          if (slug === 'http-proxy' || slug === 'sdks') {
            const { statusCall, groupCall } = require('./build-curl.cjs');
            assert.deepEqual(commands, slug === 'sdks' ? [statusCall] : [statusCall, groupCall]);
            assert(groupCall.includes('X-Exit-Node-Group-ID:') && !groupCall.includes('X-Exit-Node-ID:'));
          } else {
            assert.match(caller, /--data-binary hello/);
          }
        }
        if (slug === 'sdks') {
          const sdk = await fs.readFile(path.join(__dirname, '..', 'docs', 'sdks.md'), 'utf8');
          const snippet = sdk.split('#### Reuse a connection for repeated HTTP requests')[1].split('```rust\n')[1].split('\n```')[0];
          assert.equal(await page.locator('#reuse + p + pre code').textContent(), snippet);
          assert((await page.locator('#reuse + p + pre + p').innerText()).includes('caller.connect_http2_pool(3).await?'));
          assert((await page.locator('#reuse + p + pre + p + p').innerText()).includes('Http2CallError::Busy'));
          const example = sdk.split('### Reuse Node HTTPS connections')[1].split('```js\n')[1].split('\n```')[0];
          assert.equal(await page.locator('#node-pool + p + pre code').textContent(), example);
          const errors = await page.locator('#node-pool + p + pre + p').innerText();
          assert(errors.includes('POOL_BUSY') && errors.includes('POOL_CLOSED'));
        }
        if (slug === 'setup') {
          const renewal = await page.locator('#renew + ol').innerText();
          for (const required of ['previous_credential', 'credential id', 'overlap_until', 'add-credential', '--dry-run']) {
            assert(renewal.includes(required), `Missing renewal step or field: ${required}`);
          }
          const proxy = await page.locator('tr').filter({ hasText: 'm6-catalog-proxy.toml' }).innerText();
          assert(proxy.includes('http-proxy-v1') && proxy.includes('http:invoke'));
          const change = page.getByRole('cell', { name: 'add-credential', exact: true });
          assert.equal(await change.count(), 1);
          await page.screenshot({ path: path.join(shots, `agentuplink-docs-${width}.png`), fullPage: true });
        }
        if (slug === 'support') assert.equal(await page.locator('a[href="/docs/setup#renew"]').count(), 1);
        if (slug === 'downloads') assert.equal(await page.locator('a[href="/docs/production#build"]').count(), 1);
        if (slug === 'cua') assert((await page.locator('main').innerText()).includes('m6-catalog-cua.toml'));
      }
      assert.deepEqual(failures, []);
      console.log(`PASS ${width}x${height}: homepage, brand lab, ${DOCS.length} docs pages, links, themes, images, layout, console, CSP`);
      await context.close();
    }

    // 2. Automatic theme: no stored preference, with and without JavaScript.
    for (const javaScriptEnabled of [true, false]) {
      for (const route of ['/', '/docs/', '/docs/architecture', '/docs/http-proxy', '/brand-lab']) {
        const { context, page, failures } = await open({ viewport: { width: 1280, height: 900 }, colorScheme: 'light', javaScriptEnabled });
        await page.goto(url(route), { waitUntil: 'networkidle' });
        assert.equal(await background(page), TOKENS.light, `${route} light`);
        await page.emulateMedia({ colorScheme: 'dark' });
        await page.waitForFunction(expected => getComputedStyle(document.body).backgroundColor === expected, TOKENS.dark).catch(() => {});
        assert.equal(await background(page), TOKENS.dark, `${route} dark`);
        assert.equal(await page.locator('html').getAttribute('data-theme'), javaScriptEnabled ? 'dark' : null);
        if (javaScriptEnabled) assert.equal(await page.getByLabel('Colour theme').inputValue(), 'system');
        else assert.equal(await page.getByLabel('Colour theme').count(), 0);
        assert.deepEqual(failures, []);
        await context.close();
      }
      console.log(`PASS automatic theme, JavaScript ${javaScriptEnabled ? 'on' : 'off'}: light and dark follow the emulated OS on 5 pages`);
    }

    // 3. Architecture explainer.
    for (const [width, height] of [[1440, 1000], [768, 1024], [390, 844], [320, 740]]) {
      for (const colorScheme of ['light', 'dark']) {
        const { context, page, failures } = await open({ viewport: { width, height }, colorScheme });
        await page.goto(url('/docs/architecture'), { waitUntil: 'networkidle' });
        const diagram = page.locator('.ax-svg:visible');
        assert.equal(await diagram.count(), 1, 'exactly one diagram layout is shown');
        const node = id => diagram.locator(`[data-node="${id}"]`);
        const count = () => page.locator('.ax-count').innerText();
        const caption = () => page.locator('.ax-caption').innerText();

        // Scenes
        const tabs = page.locator('[data-ax]').getByRole('tab');
        assert.equal(await tabs.count(), 4);
        for (const [index, id] of ['cluster', 'daemon', 'agent', 'embedded'].entries()) {
          await tabs.nth(index).click();
          assert.equal(await tabs.nth(index).getAttribute('aria-selected'), 'true');
          assert.equal(await page.locator('.ax-scene:visible').getAttribute('data-scene'), id);
          assert(page.url().includes(`scene=${id}`));
          assert(await fits(page), `architecture ${id} overflows at ${width}`);
        }

        // Every step of every scene: the accent stroke marks exactly the parts
        // involved in the step, and the diagram does not move between steps.
        const accentReport = () => diagram.evaluate(svg => {
          const probe = document.createElement('span');
          probe.style.color = 'var(--dg-active)';
          svg.parentNode.append(probe);
          const accent = getComputedStyle(probe).color;
          probe.remove();
          const parts = [...svg.querySelectorAll('[data-node], [data-link]:not(.is-off)')];
          const id = part => part.dataset.node || part.dataset.link;
          const stroke = part => getComputedStyle(part.querySelector('rect, .ax-link-line')).stroke;
          return {
            accent: parts.filter(part => stroke(part) === accent).map(id).sort(),
            active: parts.filter(part => part.classList.contains('is-active')).map(id).sort(),
            top: Math.round(svg.getBoundingClientRect().top + scrollY),
            captionAbove: document.querySelector('.ax-caption').getBoundingClientRect().bottom <= svg.getBoundingClientRect().top,
          };
        });
        for (const index of [0, 1, 2]) {
          await tabs.nth(index).click();
          const tops = new Set();
          let checked = 0;
          for (const seq of ['main', 'alt']) {
            const buttons = page.locator(`.ax-scene:visible [data-seq="${seq}"] li:not([hidden]) .ax-step-btn`);
            for (let i = 0; i < await buttons.count(); i++) {
              await buttons.nth(i).click();
              const report = await accentReport();
              assert(report.active.length > 0, 'a step highlights something');
              assert.deepEqual(report.accent, report.active, `accent stroke differs from the active set at scene ${index + 1} ${seq} step ${i + 1}`);
              assert(report.captionAbove, 'caption sits above the diagram');
              tops.add(report.top);
              checked++;
            }
          }
          assert(checked >= 9);
          assert.equal(tops.size, 1, `diagram moved between steps of scene ${index + 1} at ${width}: ${[...tops]}`);
        }

        // Stepping: buttons, arrow keys, the step list, and the live caption.
        await tabs.nth(0).click();
        assert.equal(await count(), 'Step 1 of 9');
        const first = await caption();
        await page.getByRole('button', { name: 'Next', exact: true }).click();
        assert.equal(await count(), 'Step 2 of 9');
        assert.notEqual(await caption(), first);
        assert(page.url().includes('step=2'));
        assert.equal(await node('redis').getAttribute('class').then(value => value.includes('is-active')), true);
        await page.keyboard.press('ArrowRight');
        assert.equal(await count(), 'Step 3 of 9');
        await page.keyboard.press('ArrowLeft');
        assert.equal(await count(), 'Step 2 of 9');
        await page.locator('.ax-scene:visible [data-seq="main"] .ax-step-btn').nth(5).click();
        assert.equal(await count(), 'Step 6 of 9');
        assert.equal(await page.locator('.ax-step-btn[aria-current="step"]').count(), 1);
        assert.equal(await page.locator('.ax-caption').getAttribute('aria-live'), 'polite');
        const play = page.getByRole('button', { name: 'Play', exact: true });
        await play.click();
        assert.equal(await page.getByRole('button', { name: 'Pause', exact: true }).getAttribute('aria-pressed'), 'true');
        await page.getByRole('button', { name: 'Pause', exact: true }).click();

        // Scene 1: choose the entry and owner relays, then stop the owner.
        await page.getByLabel('Request enters at').selectOption('c');
        await page.getByLabel('Device is owned by').selectOption('a');
        assert.equal(await node('relay-c').locator('[data-role-line="1"]').textContent(), 'entry');
        assert.equal(await node('relay-a').locator('[data-role-line="1"]').textContent(), 'owner');
        assert(page.url().includes('in=c') && page.url().includes('own=a'));
        assert.equal(await diagram.locator('[data-link="data-a"]:not(.is-off)').count(), 1);
        assert.equal(await diagram.locator('[data-link="data-b"]:not(.is-off)').count(), 0);
        await page.getByLabel('Request enters at').selectOption('a');
        assert.equal(await node('relay-a').locator('[data-role-line="2"]').textContent(), 'owner');
        assert.equal(await count(), 'Step 6 of 9');
        await page.getByRole('button', { name: 'Stop the owning relay' }).click();
        assert((await node('relay-a').getAttribute('class')).includes('is-down'));
        assert.equal(await count(), 'Step 1 of 7');
        for (let i = 0; i < 4; i++) await page.keyboard.press('ArrowRight');
        assert((await node('relay-b').getAttribute('class')).includes('is-owner'), 'another relay becomes owner');
        await page.keyboard.press('ArrowRight');
        assert((await node('relay-a').getAttribute('class')).includes('is-stale'));
        await page.getByRole('button', { name: 'Restore the cluster' }).click();
        assert.equal(await count(), 'Step 1 of 9');

        // Scene 2: rotation goes two sockets, three, then two again.
        await tabs.nth(1).click();
        assert.equal(await page.getByLabel('Request enters at').isVisible(), false, 'relay choice is hidden outside the routing scenes');
        const sockets = () => diagram.locator('.ax-k-ctl:not(.is-off), .ax-k-data:not(.is-off), .ax-k-cand:not(.is-off)').count();
        await page.locator('.ax-scene:visible [data-seq="main"] .ax-step-btn').nth(4).click();
        assert.equal(await sockets(), 2);
        await page.getByRole('button', { name: 'Rotate now' }).click();
        assert.equal(await sockets(), 3);
        await page.locator('.ax-scene:visible [data-seq="alt"] .ax-step-btn').last().click();
        assert.equal(await sockets(), 2);
        assert(page.url().includes('seq=alt'));

        // Detail panel by keyboard: focus opens, Escape closes, Enter toggles.
        const panel = page.locator('.ax-panel');
        await node('redis').focus();
        await panel.waitFor({ state: 'visible' });
        assert((await panel.innerText()).includes('single authoritative store'));
        assert.equal(await node('redis').getAttribute('aria-expanded'), 'true');
        await page.keyboard.press('Escape');
        await panel.waitFor({ state: 'hidden' });
        assert.equal(await node('redis').getAttribute('aria-expanded'), 'false');
        await page.keyboard.press('Enter');
        await panel.waitFor({ state: 'visible' });
        await page.keyboard.press('Space');
        await panel.waitFor({ state: 'hidden' });
        const link = diagram.locator('[data-link="peer-a-b"]');
        await link.focus();
        assert((await panel.innerText()).includes('Private peer link'));
        await page.getByRole('button', { name: 'Close details' }).click();
        await panel.waitFor({ state: 'hidden' });
        assert.equal(await diagram.locator('[data-part]:not([tabindex="0"])').count(), 0, 'every part is focusable');
        assert.equal(await diagram.locator('[data-part]:not([aria-label])').count(), 0, 'every part is labelled');

        // Real text no smaller than 12 CSS pixels once the diagram is scaled.
        const smallest = await diagram.evaluate(svg => {
          const scale = svg.getBoundingClientRect().width / svg.viewBox.baseVal.width;
          return Math.min(...[...svg.querySelectorAll('text')].map(text => Number.parseFloat(getComputedStyle(text).fontSize) * scale));
        });
        assert(smallest >= 12, `diagram text is ${smallest.toFixed(1)}px at ${width}`);
        assert(await fits(page), `architecture overflows at ${width}`);
        await page.screenshot({ path: path.join(shots, `agentuplink-architecture-${colorScheme}-${width}.png`), fullPage: true });

        // Deep link to a scene and step.
        await page.goto(url('/docs/architecture#scene=agent&step=3'), { waitUntil: 'networkidle' });
        await page.reload({ waitUntil: 'networkidle' });
        assert.equal(await tabs.nth(2).getAttribute('aria-selected'), 'true');
        assert.equal(await count(), 'Step 3 of 9');
        assert((await caption()).includes('Route to the owner'));
        assert((await diagram.locator('[data-link="peer-a-b"]').getAttribute('class')).includes('is-active'));
        assert.equal(await diagram.locator('.ax-packet').count(), 1);
        await page.evaluate(() => { location.hash = 'scene=daemon&seq=alt&step=2'; });
        await page.waitForFunction(() => document.querySelector('.ax-count').textContent === 'Step 2 of 6');
        assert.deepEqual(failures, []);
        await context.close();
      }
      console.log(`PASS architecture ${width}x${height}: scenes, stepping, relay choice, failure, rotation, panel keyboard, text size, hash, light and dark`);
    }

    // 3b. Native and embedded pairings on the architecture page.
    for (const [width, height] of [[1440, 1000], [768, 1024], [390, 844], [320, 740]]) {
      for (const colorScheme of ['light', 'dark']) {
        const { context, page, failures } = await open({ viewport: { width, height }, colorScheme });
        page.on('requestfailed', request => {
          if (request.resourceType() === 'stylesheet') {
            failures.push(`Stylesheet ${new URL(request.url()).pathname} failed at ${width}px (${colorScheme}): ${request.failure()?.errorText}`);
          }
        });
        await page.goto(url('/docs/architecture'), { waitUntil: 'networkidle' });
        const section = page.locator('#native-and-embedded');
        const diagram = section.locator('.dx-svg:visible');
        assert.deepEqual(failures, []);
        assert.equal(await diagram.count(), 1, `Expected one pairing diagram at ${width}px (${colorScheme})`);
        const smallest = await diagram.evaluate(svg => {
          const scale = svg.getBoundingClientRect().width / svg.viewBox.baseVal.width;
          return Math.min(...[...svg.querySelectorAll('text')].map(text => Number.parseFloat(getComputedStyle(text).fontSize) * scale));
        });
        assert(smallest >= 12, `pairing diagram text is ${smallest.toFixed(1)}px at ${width}`);
        const inside = await diagram.evaluate(svg => [...svg.querySelectorAll('.dx-node')].every(node => {
          const box = node.querySelector('rect').getBoundingClientRect();
          return [...node.querySelectorAll('text')].every(text => { const t = text.getBoundingClientRect(); return t.left >= box.left && t.right <= box.right; });
        }));
        assert(inside, `a pairing diagram label leaves its box at ${width}`);
        const pressed = () => section.locator('.dx-btn[aria-pressed="true"]').allInnerTexts();
        const shown = () => section.locator('.dx-combo:visible h4').allInnerTexts();
        const active = () => diagram.locator('.is-active').evaluateAll(parts => parts.map(part => part.dataset.dxNode || part.dataset.dxLink).sort());
        // At rest: all four pairings drawn, the shared rule shown, nothing accented.
        assert.deepEqual(await pressed(), ['Show all four']);
        assert.equal(await diagram.locator('[data-dx-link^="dev-"]').count(), 4);
        assert(await section.locator('.dx-rule').isVisible());
        assert.deepEqual(await shown(), []);
        assert.deepEqual(await active(), []);
        assert(await section.getByRole('button', { name: 'Send a request' }).isDisabled());
        // One side chosen: the other defaults to its natural partner.
        await section.getByRole('button', { name: 'Embedded in Node' }).click();
        assert.deepEqual(await pressed(), ['Embedded in Node', 'Embedded in Electron']);
        assert.deepEqual(await shown(), ['Electron client to a relay embedded in Node']);
        assert.deepEqual(await active(), ['caps', 'client-electron', 'consumer', 'dev-node-electron', 'local-electron', 'pub-node', 'relay-node']);
        assert.equal(await diagram.locator('.dx-packet').count(), 3);
        // Every pairing is reachable and names how the device proves its key.
        for (const [relay, client, title, profile] of [
          ['Standalone binary', 'Command-line client', 'Command-line client to a standalone relay', 'device_auth = "mtls"'],
          ['Standalone binary', 'Embedded in Electron', 'Electron client to a standalone relay', 'device_auth = "mtls"'],
          ['Embedded in Node', 'Command-line client', 'Command-line client to a relay embedded in Node', 'device_auth = "key-proof"'],
          ['Embedded in Node', 'Embedded in Electron', 'Electron client to a relay embedded in Node', 'device_auth = "key-proof"'],
        ]) {
          await section.getByRole('button', { name: relay }).click();
          await section.getByRole('button', { name: client }).click();
          assert.deepEqual(await shown(), [title]);
          assert.equal(await section.locator('.dx-combo:visible code').innerText(), profile);
          assert.equal((await active()).length, 7);
          assert(await fits(page), `pairings overflow at ${width}`);
        }
        // The diagram itself is a pointer shortcut to the same choices.
        await diagram.locator('[data-dx-node="relay-standalone"]').click();
        assert.deepEqual(await shown(), ['Electron client to a standalone relay']);
        await section.getByRole('button', { name: 'Show all four' }).click();
        assert.deepEqual(await active(), []);
        assert.equal(await diagram.locator('.dx-packet').count(), 0);
        // The explainer above is untouched by this section's controls.
        assert.equal(await page.locator('.ax-count').innerText(), 'Step 1 of 9');
        await section.screenshot({ path: path.join(shots, `agentuplink-pairings-${colorScheme}-${width}.png`) });
        assert.deepEqual(failures, []);
        await context.close();
      }
      console.log(`PASS pairings ${width}x${height}: rest state, partner default, four pairings, diagram click, text size, light and dark`);
    }
    {
      const { context, page, failures } = await open({ viewport: { width: 1280, height: 900 }, javaScriptEnabled: false });
      await page.goto(url('/docs/architecture'), { waitUntil: 'networkidle' });
      assert.equal(await page.locator('#native-and-embedded .dx-combo:visible').count(), 4);
      assert(await page.locator('#native-and-embedded .dx-rule').isVisible());
      assert.equal(await page.locator('#native-and-embedded .dx-controls:visible').count(), 0);
      assert.deepEqual(failures, []);
      await context.close();
      console.log('PASS pairings without JavaScript: static diagram, the rule and all four pairings as text');
    }
    {
      const { context, page, failures } = await open({ viewport: { width: 1280, height: 900 }, reducedMotion: 'reduce' });
      await page.goto(url('/docs/architecture'), { waitUntil: 'networkidle' });
      await page.locator('#native-and-embedded').getByRole('button', { name: 'Embedded in Node' }).click();
      assert.equal(await page.locator('#native-and-embedded .dx-svg:visible .is-active').count(), 7);
      assert.equal(await page.locator('.dx-packet').count(), 0);
      assert.deepEqual(failures, []);
      await context.close();
      console.log('PASS pairings with reduced motion: highlighted pairing, no packets');
    }

    // 4. Reduced motion: highlights without moving packets.
    {
      const { context, page, failures } = await open({ viewport: { width: 1280, height: 900 }, reducedMotion: 'reduce' });
      await page.goto(url('/docs/architecture#scene=agent&step=3'), { waitUntil: 'networkidle' });
      assert((await page.locator('.ax-svg:visible [data-link="peer-a-b"]').getAttribute('class')).includes('is-active'));
      assert.equal(await page.locator('.ax-packet').count(), 0);
      assert.deepEqual(failures, []);
      await context.close();
      console.log('PASS reduced motion: highlighted end state, no packets');
    }

    // 5. No JavaScript: static diagram and every step of every scene as plain lists.
    for (const width of [1440, 390, 320]) {
      const { context, page, failures } = await open({ viewport: { width, height: 900 }, javaScriptEnabled: false });
      await page.goto(url('/docs/architecture'), { waitUntil: 'networkidle' });
      assert.equal(await page.locator('.ax-svg:visible').count(), 1);
      assert.equal(await page.locator('.ax-tabs, .ax-transport, .ax-panel, [data-ax] [role="tab"]').count(), 0);
      assert.equal(await page.locator('.ax-scene:visible').count(), 4);
      assert.equal(await page.locator('ol.ax-steps:visible').count(), 6);
      const steps = await page.locator('ol.ax-steps > li').count();
      assert.equal(steps, 49);
      assert.equal(await page.locator('ol.ax-steps > li:visible .ax-step-text:visible').count(), steps);
      assert.equal(await page.locator('.ax-parts [data-part-info]').count(), 15);
      assert.equal(await page.locator('.ax-svg:visible [data-link]:not(.is-off)').count(), 14);
      assert(await fits(page), `no-JS architecture overflows at ${width}`);
      assert.deepEqual(failures, []);
      if (width === 1440) await page.screenshot({ path: path.join(shots, 'agentuplink-architecture-nojs.png'), fullPage: true });
      await context.close();
    }
    console.log('PASS no JavaScript: static diagram, 4 scenes, 49 steps and 15 part descriptions visible as plain content');
  } finally {
    if (browser) await browser.close();
    await new Promise(resolve => server.close(resolve));
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
