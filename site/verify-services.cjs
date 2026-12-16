// Focused browser verification for the multi-export configuration helper.
// The parent site verifier supplies a Playwright page and owns the local
// static-site server. This module makes no network calls beyond that page.
const assert = require('node:assert/strict');

const SERVICE_KINDS = ['http', 'mcp', 'acp', 'cua', 'files', 'echo'];
const TEST_IDS = {
  http: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
  httpSecond: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
  mcp: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
  mcpSecond: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
  acp: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
  cua: 'ffffffff-ffff-4fff-8fff-ffffffffffff',
  files: '11111111-1111-4111-8111-111111111111',
  echo: '22222222-2222-4222-8222-222222222222',
  changedHttp: '33333333-3333-4333-8333-333333333333',
};

function exportPaths(text) {
  return [...String(text).matchAll(/^\[exports\."([0-9a-f-]+)"\]$/gm)].map(match => match[1]);
}

async function openConfigure(page) {
  const current = page.url();
  const base = process.env.SITE_URL || (current.startsWith('http://') || current.startsWith('https://') ? new URL(current).origin : null);
  const target = base ? new URL('/docs/configure', base).href : '/docs/configure';
  try {
    await page.goto(target, { waitUntil: 'networkidle' });
  } catch (error) {
    if (!base) throw new Error('verify-services requires a page with an HTTP origin, SITE_URL or Playwright baseURL', { cause: error });
    throw error;
  }
  assert.equal(await page.locator('h1').count(), 1);
  const body = await page.locator('body').innerText();
  assert.match(body, /exit node/i);
  assert.match(body, /organization server/i);
  assert.match(body, /wildcard grants/i);
  assert.doesNotMatch(body, /Client group UUID/);
}

async function readPaths(page) {
  return exportPaths(await page.locator('#cfg-client-output').textContent());
}

async function addKind(page, kind, id, name) {
  await page.locator(`#cfg-add-${kind}`).click();
  const matching = page.locator(`.cfg-entry[data-kind="${kind}"]`);
  const card = matching.nth((await matching.count()) - 1);
  await card.waitFor({ state: 'visible' });
  await card.locator('[data-field="id"]').fill(id);
  await card.locator('[data-field="name"]').fill(name);
  return card;
}

async function assertFits(page, width) {
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), true, `configure page overflows at ${width}px`);
  const clipped = await page.evaluate(() => [...document.querySelectorAll('.configure label, .configure h1, .configure h2, .configure h3, .configure p, .configure code')]
    .filter(element => {
      const style = getComputedStyle(element);
      const rect = element.getBoundingClientRect();
      return style.display !== 'none' && style.visibility !== 'hidden' && rect.height > 0 && (rect.left < -1 || rect.right > innerWidth + 1);
    })
    .map(element => element.textContent.trim().slice(0, 80)));
  assert.deepEqual(clipped, [], `configure labels clipped at ${width}px`);
}

/**
 * Verify the live multi-export form using a fresh `/docs/configure` visit.
 * The caller may set a browser viewport before invoking this function. The
 * function checks desktop and bounded 320/390px mobile widths itself, then
 * restores the original viewport when Playwright exposes one.
 */
async function verifyServices(page) {
  const originalViewport = page.viewportSize ? page.viewportSize() : null;
  const widths = [1440, 390, 320];
  for (const width of widths) {
    if (page.setViewportSize) await page.setViewportSize({ width, height: 900 });
    await openConfigure(page);
    assert.equal(await page.locator('#cfg-demo').isChecked(), true);
    assert.equal(await page.locator('#cfg-http-upstream').isDisabled(), true);
    assert.equal(await page.locator('#cfg-echo-enabled').isDisabled(), true);
    for (const kind of SERVICE_KINDS) {
      assert.equal(await page.locator(`#cfg-add-${kind}`).count(), 1, `missing add control for ${kind}`);
      assert.equal(await page.locator(`#cfg-template-${kind}`).count(), 1, `missing template for ${kind}`);
    }
    await page.locator('#cfg-demo').uncheck();

    // Two HTTP and two MCP entries exercise repeated kinds and stable output
    // naming. The remaining four kinds each get one independent entry.
    const cards = [];
    cards.push(await addKind(page, 'http', TEST_IDS.http, 'Hosted HTTP'));
    cards.push(await addKind(page, 'http', TEST_IDS.httpSecond, 'Local HTTP'));
    cards.push(await addKind(page, 'mcp', TEST_IDS.mcp, 'MCP stdio'));
    cards.push(await addKind(page, 'mcp', TEST_IDS.mcpSecond, 'MCP loopback'));
    cards.push(await addKind(page, 'acp', TEST_IDS.acp, 'ACP agent'));
    cards.push(await addKind(page, 'cua', TEST_IDS.cua, 'Disposable VM'));
    cards.push(await addKind(page, 'files', TEST_IDS.files, 'Shared files'));
    cards.push(await addKind(page, 'echo', TEST_IDS.echo, 'Implicit echo'));

    await cards[0].locator('[data-field="upstream"]').fill('https://orders.example.test');
    await cards[0].locator('[data-field="upstreamSecondary"]').fill('https://orders-backup.example.test');
    await cards[0].locator('[data-field="hostHeader"]').fill('orders.demo.internal');
    await cards[0].locator('[data-field="forwardAuthorization"]').check();
    await cards[3].locator('[data-field="transport"]').selectOption('streamable-http');
    await cards[3].locator('[data-field="url"]').fill('http://127.0.0.1:8931/mcp');

    const expectedPaths = [
      '88888888-8888-4888-8888-888888888888',
      TEST_IDS.http,
      TEST_IDS.httpSecond,
      TEST_IDS.mcp,
      TEST_IDS.mcpSecond,
      TEST_IDS.acp,
      TEST_IDS.cua,
      TEST_IDS.files,
      TEST_IDS.echo,
    ];
    assert.deepEqual((await readPaths(page)).sort(), expectedPaths.slice().sort());
    assert.equal(await page.locator('#cfg-owner-output [data-output]').count(), expectedPaths.length * 2);
    assert.match(await page.locator('#cfg-client-output').textContent(), /kind = "streamable-http"/);
    assert.match(await page.locator('#cfg-client-output').textContent(), /profile = "computer-v1"/);
    assert.match(await page.locator('#cfg-client-output').textContent(), /type = "fs"/);

    // An ID change replaces exactly one active export path. Renaming an entry
    // leaves its stable export path untouched.
    const firstHttp = page.locator('.cfg-entry[data-kind="http"]').first();
    await firstHttp.locator('[data-field="id"]').fill(TEST_IDS.changedHttp);
    const afterIdChange = await readPaths(page);
    assert(afterIdChange.includes(TEST_IDS.changedHttp));
    assert(!afterIdChange.includes('88888888-8888-4888-8888-888888888888'));
    const mcpPathBeforeRename = afterIdChange.includes(TEST_IDS.mcpSecond);
    await cards[3].locator('[data-field="name"]').fill('Renamed MCP loopback');
    const afterRename = await readPaths(page);
    assert.equal(afterRename.includes(TEST_IDS.mcpSecond), mcpPathBeforeRename);
    assert.match(await page.locator('#cfg-owner-output').innerText(), /Renamed MCP loopback/);

    // Invalid origin and duplicate ID states disable generated actions and do
    // not emit a partially valid profile.
    await cards[0].locator('[data-field="upstream"]').fill('not-an-origin');
    assert.equal(await page.locator('[data-download="client"]').isDisabled(), true);
    assert.match(await page.locator('#cfg-status').innerText(), /HTTP upstream/i);
    await cards[0].locator('[data-field="upstream"]').fill('https://orders.example.test');
    await cards[1].locator('[data-field="id"]').fill(TEST_IDS.changedHttp);
    assert.equal(await page.locator('[data-download="client"]').isDisabled(), true);
    assert.match(await page.locator('#cfg-status').innerText(), /distinct service UUID/i);
    await cards[1].locator('[data-field="id"]').fill(TEST_IDS.httpSecond);
    assert.equal(await page.locator('[data-download="client"]').isDisabled(), false);

    // Remove several independent cards and prove their paths and owner files
    // disappear while the remaining active paths stay stable.
    await page.locator('.cfg-entry[data-kind="echo"]').last().locator('[data-remove-entry]').click();
    await page.locator('.cfg-entry[data-kind="mcp"]').last().locator('[data-remove-entry]').click();
    const afterRemove = await readPaths(page);
    assert(!afterRemove.includes(TEST_IDS.echo));
    assert(!afterRemove.includes(TEST_IDS.mcpSecond));
    assert(afterRemove.includes(TEST_IDS.mcp));
    assert.equal(await page.locator('#cfg-owner-output [data-output]').count(), afterRemove.length * 2);
    await assertFits(page, width);
  }
  if (originalViewport && page.setViewportSize) await page.setViewportSize(originalViewport);
  return true;
}

module.exports = verifyServices;
module.exports.verifyServices = verifyServices;
module.exports.exportPaths = exportPaths;
