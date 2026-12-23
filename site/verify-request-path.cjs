// Focused Playwright helper for the request-path centerpiece.
// The parent site verifier owns the browser/server lifecycle and calls this
// after opening /docs/architecture. This helper intentionally does not start a
// server or write screenshots so it can be composed with the existing checks.
const assert = require('node:assert/strict');

module.exports = async function verifyRequestPath(page) {
  const root = page.locator('[data-rp]');
  assert.equal(await root.count(), 1, 'request-path root exists exactly once');
  assert.equal(await page.locator('#exit-transports').count(), 1);
  assert.deepEqual(await page.locator('#exit-transports ~ .table-scroll').first().locator('tbody code').allTextContents(),
    ['websocket', 'masque-h2', 'masque', 'auto']);
  for (const href of ['/docs/production#direct-transports', '/docs/configure#cfg-connection']) {
    assert.equal(await page.locator(`a[href="${href}"]`).count(), 1);
  }
  assert.equal(await root.locator('h1#rp-title').count(), 1, 'request-path owns the architecture hero H1');
  assert.equal(await root.locator('.rp-hero-stage').count(), 1, 'request-path drawing is in the hero');
  assert.match(await root.locator('.rp-hero-stage').textContent(), /Desktop/);
  assert.match(await root.locator('.rp-hero-stage').textContent(), /Server rack/);
  assert.match(await root.locator('.rp-crypto-note').innerText(), /X25519MLKEM768/);
  assert.match(await root.locator('.rp-crypto-note').innerText(), /ML-DSA-65/);
  assert.equal(await root.locator('a[href="https://demo.agentuplink.dev/#live"]').count(), 2, 'simulation and live-link boundary are both explicit');

  const protocols = ['HTTP', 'MCP', 'ACP', 'Files', 'Computer use', 'Echo'];
  const tabs = root.getByRole('tab');
  assert.equal(await tabs.count(), protocols.length, 'all protocol tabs are present');
  assert.deepEqual(await tabs.allInnerTexts(), protocols, 'protocol tab labels are stable');

  const endpointByProtocol = {
    HTTP: '/status?detail=1',
    MCP: '/http/mcp',
    ACP: '/http/acp',
    Files: '/fs',
    'Computer use': '/http/computer',
    Echo: '/echo',
  };
  for (const [index, label] of protocols.entries()) {
    const tab = tabs.nth(index);
    await tab.click();
    assert.equal(await tab.getAttribute('aria-selected'), 'true', `${label} is selected`);
    const panel = root.locator('[data-rp-protocol-panel]:visible');
    assert.equal(await panel.count(), 1, `${label} has one visible contract`);
    assert((await panel.textContent()).includes(endpointByProtocol[label]), `${label} endpoint is shown`);
    assert((await panel.textContent()).includes('Grant'), `${label} grant is shown`);
    assert((await panel.textContent()).includes('Terminates at'), `${label} termination is shown`);
    assert((await panel.textContent()).includes('Path'), `${label} path explanation is shown`);
    assert((await panel.textContent()).includes('Tunnel'), `${label} tunnel explanation is shown`);
    if (label === 'HTTP') {
      const text = await panel.innerText();
      assert.match(text, /small-256/);
      assert.match(text, /one round trip/);
      assert.match(text, /within 500 ms/);
      assert.match(text, /after a quiet period/);
      assert.match(text, /fixed-length POST of 1 byte to 64 KiB/);
      assert.match(text, /more round trips for flow control/);
      assert.match(text, /checks the grant, owner and credential in Redis/);
      assert.match(text, /verifies the request before it calls the service/);
      assert.match(text, /private HTTP\/3 forwarding, older peers and larger uploads take two round trips/);
    }
  }

  const steps = root.locator('[data-rp-step]');
  assert.equal(await steps.count(), 8, 'all lifecycle steps are present');
  const next = root.getByRole('button', { name: 'Next request path step' });
  const previous = root.getByRole('button', { name: 'Previous request path step' });
  const play = root.getByRole('button', { name: 'Play request path' });
  assert.equal(await root.locator('[data-rp-step-count]').innerText(), 'Step 1 of 8');
  assert.equal(await previous.isDisabled(), true, 'previous is bounded at the first step');
  await next.click();
  assert.equal(await root.locator('[data-rp-step-count]').innerText(), 'Step 2 of 8');
  assert((await root.locator('[data-rp-inspector-headers]').innerText()).includes('consumed'), 'inspector follows the selected hop');
  assert((await root.locator('[data-rp-wire].is-active').count()) > 0, 'selected step highlights wires');
  await previous.click();
  assert.equal(await root.locator('[data-rp-step-count]').innerText(), 'Step 1 of 8');

  // The diagram is also a keyboard/pointer shortcut for gateway, failover,
  // auth and service dispatch states.
  const diagram = root.locator('.rp-hero-stage .rp-svg:visible').first();
  assert.equal(await diagram.locator('[data-rp-node="desktop"]').count(), 1, 'desktop target is drawn');
  assert.equal(await diagram.locator('[data-rp-node="service"]').getAttribute('aria-label'), 'Company server rack');
  await diagram.locator('[data-rp-node="relay"]').click();
  assert.equal(await root.locator('[data-rp-step-count]').innerText(), 'Step 2 of 8', 'relay click selects authorization');
  assert((await root.locator('[data-rp-wire="auth"].is-active').count()) > 0, 'authorization wire is highlighted');
  await diagram.locator('[data-rp-node="exit-b"]').click();
  assert.equal(await root.locator('[data-rp-step-count]').innerText(), 'Step 4 of 8', 'exit click selects active-active routing');
  assert((await root.locator('[data-rp-wire="active-b"].is-active').count()) > 0, 'failover route is highlighted');
  await diagram.locator('[data-rp-node="service"]').click();
  assert.equal(await root.locator('[data-rp-step-count]').innerText(), 'Step 5 of 8', 'server-rack click selects dispatch');
  await next.click();
  assert.equal(await root.locator('[data-rp-step-count]').innerText(), 'Step 6 of 8');
  assert.match(await root.locator('[data-rp-caption-summary]').innerText(), /WINDOW_UPDATE lets the exit send more/);
  assert.match(await root.locator('[data-rp-inspector-proof]').innerText(), /ACK confirms receipt/);
  assert((await root.locator('[data-rp-wire="response"].is-active').count()) > 0);
  await root.locator('[data-rp-step="6"] .rp-step-button').click();
  assert.equal(await root.locator('[data-rp-step-count]').innerText(), 'Step 7 of 8', 'rotation step remains clickable');
  assert((await root.locator('[data-rp-wire="rotation"].is-active').count()) > 0, 'rotation wire is highlighted');
  const rotation = await root.locator('[data-rp-caption-summary]').innerText();
  assert.match(rotation, /15 seconds early/);
  assert.match(rotation, /31 half-second phase choices/);
  assert.match(rotation, /3 seconds between simultaneous active-active peers/);
  assert.match(rotation, /no fleet-wide guarantee/);
  assert.match(rotation, /temporary third socket carries the replacement/);
  assert.match(rotation, /does not retry a request/);

  await play.click();
  assert.equal(await root.getByRole('button', { name: 'Pause request path' }).getAttribute('aria-pressed'), 'true', 'play enters playback');
  await root.getByRole('button', { name: 'Pause request path' }).click();
  assert.equal(await root.getByRole('button', { name: 'Play request path' }).getAttribute('aria-pressed'), 'false', 'pause stops playback');

  // The wide and narrow SVGs are both in the DOM for responsive continuity,
  // but they must never create a document-wide horizontal scrollbar.
  const overflow = await page.evaluate(() => ({ width: document.documentElement.scrollWidth, viewport: window.innerWidth }));
  assert(overflow.width <= overflow.viewport + 1, `request path does not overflow horizontally (${overflow.width} > ${overflow.viewport})`);

  // Every diagram node remains keyboard reachable and labelled; this is also
  // the contract used by node-click stepping in request-path.js.
  assert.equal(await root.locator('[data-rp-node]:not([tabindex="0"])').count(), 0, 'all diagram nodes are focusable');
  assert.equal(await root.locator('[data-rp-node]:not([aria-label])').count(), 0, 'all diagram nodes are labelled');
  return { protocols, steps: await steps.count(), overflow };
};
