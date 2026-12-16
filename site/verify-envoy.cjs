// Synthetic browser assertions for the Envoy workload-auth walkthrough.
// The caller owns navigation, browser setup and failure collection.
const assert = require('node:assert/strict');

async function verifyEnvoy(page) {
  const root = page.locator('#envoy');
  assert.equal(await root.count(), 1, 'Envoy walkthrough is missing');
  assert.equal(await root.locator('#hp-envoy-title').innerText(), 'Two bearers, four paths to one fixed vhost');
  assert.equal(await root.locator('input').count(), 0, 'Envoy walkthrough must not collect credentials');
  assert.equal(await root.locator('[data-envoy-node]').count(), 6);
  assert.equal(await root.locator('[data-envoy-path]').count(), 4);
  assert.equal(await root.locator('[data-envoy-leg]').count(), 3);
  assert.equal(await root.locator('.hp-envoy-config pre code').count(), 2);
  assert.equal(await root.locator('.hp-envoy-config').allTextContents().then(cards => cards.filter(text => text.includes('forward_authorization = true')).length), 2);
  assert.equal(await root.locator('a[href="/docs/configure"]').count(), 1);
  assert.equal(await root.locator('a[href*="examples/envoy/README.md"]').count(), 1);
  assert.equal(await root.locator('a[href="/docs#rolling-mtls"]').count(), 1);
  assert.equal(await root.locator('a[href="/docs/tenant-routing"]').count(), 1);

  const text = await root.innerText();
  assert.match(text, /Authorization/);
  assert.match(text, /relay bearer/);
  assert.match(text, /X-Authorization/);
  assert.match(text, /workload OIDC JWT/);
  assert.match(text, /X-Exit-Node-ID/);
  assert.match(text, /X-Exit-Node-Group-ID/);
  assert.match(text, /X-Service-ID/);
  assert.match(text, /exit_node_group_id/);
  assert.match(text, /exit node/i);
  assert.match(text, /tunnel-exit-node/);
  assert.match(text, /upstreams = \["http:\/\/127\.0\.0\.1:10000", "http:\/\/127\.0\.0\.1:10001"\]/);
  assert.match(text, /Real HA on independent hosts needs HTTPS on both upstreams/);
  assert.match(text, /round-robin/);
  assert.match(text, /before HTTP is sent/);
  assert.match(text, /maps X-Authorization to Authorization for Envoy/);
  assert.match(text, /never retried/);
  assert.match(await page.locator('#groups').innerText(), /exit_node_group_id/);
  assert.doesNotMatch(await page.locator('#groups').innerText(), /X-Client-ID|X-Client-Group-ID|client_group_id/);
  assert.match(text, /issuer, signature, audience, expiry and subject policy/);
  assert.doesNotMatch(text, /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/);

  const layout = await page.evaluate(() => {
    const root = document.querySelector('#envoy');
    const visible = element => {
      const style = getComputedStyle(element);
      const rect = element.getBoundingClientRect();
      return style.display !== 'none' && style.visibility !== 'hidden' && rect.width > 0 && rect.height > 0;
    };
    const labels = [...root.querySelectorAll('h2, h3, p, strong, small, dt, dd, code')];
    return {
      rootOverflow: root.scrollWidth > root.clientWidth + 1,
      documentOverflow: document.documentElement.scrollWidth > innerWidth + 1,
      clipped: labels.filter(visible).filter(element => {
        const rect = element.getBoundingClientRect();
        return rect.left < -1 || rect.right > innerWidth + 1;
      }).map(element => element.textContent.trim().slice(0, 80)),
    };
  });
  assert.equal(layout.rootOverflow, false, 'Envoy walkthrough overflows its container');
  assert.equal(layout.documentOverflow, false, 'Envoy walkthrough causes document overflow');
  assert.deepEqual(layout.clipped, [], 'Envoy walkthrough clips a visible label');

  const scenario = root.locator('#hp-envoy-scenario');
  if (!(await scenario.isVisible())) {
    assert.equal(await root.locator('.hp-envoy-outcomes dd').count(), 5, 'No-JavaScript outcome fallback is incomplete');
    assert.equal(await root.locator('[data-envoy-path]').count(), 4, 'No-JavaScript path diagram is incomplete');
    return;
  }

  const status = root.locator('#hp-envoy-status');
  const host = root.locator('[data-envoy-host]');
  const exits = root.locator('#hp-envoy-exit-presence');
  const envoys = root.locator('#hp-envoy-envoy-presence');
  const dispatch = root.locator('#hp-envoy-dispatch');
  const choose = async (value, expectedStatus, expectedHost, stop) => {
    await scenario.selectOption(value);
    assert.match(await status.innerText(), expectedStatus);
    assert.equal(await host.innerText(), expectedHost);
    if (stop) assert.equal(await root.locator('.hp-envoy-node.is-stop').getAttribute('data-envoy-node'), stop);
    else assert.equal(await root.locator('.hp-envoy-node.is-stop').count(), 0);
  };

  await choose('orders', /Orders request accepted/, 'orders.demo.internal', null);
  assert.equal(await root.locator('[data-envoy-node].is-active').count(), 6);
  assert.equal(await root.locator('.hp-envoy-path.is-available').count(), 4);
  await choose('reports', /Reports request accepted/, 'reports.demo.internal', null);
  assert.equal(await root.locator('[data-envoy-node].is-active').count(), 6);
  await exits.selectOption('a-offline');
  assert.equal(await root.locator('.hp-envoy-path.is-available').count(), 2);
  assert.equal(await root.locator('[data-envoy-path^="a-"][data-online="false"]').count(), 2);
  await envoys.selectOption('one-offline');
  assert.equal(await root.locator('.hp-envoy-path.is-available').count(), 1);
  await dispatch.click();
  assert.match(await status.innerText(), /admitted on Exit node B → Envoy 2/);
  assert.match(await status.innerText(), /After admission, there is no retry or replay/);
  await exits.selectOption('both');
  await envoys.selectOption('both');
  assert.equal(await root.locator('.hp-envoy-path.is-available').count(), 4);
  await choose('denied', /never left the relay/, 'orders.demo.internal', 'relay');
  assert.equal(await root.locator('[data-envoy-node].is-active').count(), 2);
  await choose('rejected', /ext_authz rejected/, 'orders.demo.internal', 'envoy');
  assert.equal(await root.locator('[data-envoy-node].is-active').count(), 5);
  assert.equal(await root.locator('[data-envoy-node="backend"].is-active').count(), 0);
  await choose('unavailable', /no healthy backend/, 'orders.demo.internal', 'backend');
  assert.equal(await root.locator('[data-envoy-node].is-active').count(), 5);
  assert.equal(await root.locator('[data-envoy-node="backend"].is-active').count(), 0);
  await scenario.selectOption('orders');
  assert.equal(await root.getAttribute('data-envoy-outcome'), 'orders');
}

module.exports = verifyEnvoy;
module.exports.verifyEnvoy = verifyEnvoy;
