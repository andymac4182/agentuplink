// Browser checks for /docs/t3-connect and its links on the home page.
// Called by verify.cjs; run alone with `SITE_ONLY=t3-connect node site/verify.cjs`.
const assert = require('node:assert/strict');
const path = require('node:path');
const { scenes, comparison } = require('./build-t3-connect.cjs');

module.exports = async ({ open, url, shots, fits, background, tokens }) => {
  // One run reports what is wrong at every size.
  const problems = [];
  for (const [width, height] of [[1440, 1000], [768, 1024], [460, 900], [390, 844], [320, 740]]) {
    for (const colorScheme of ['light', 'dark']) {
      const { context, page, failures } = await open({ viewport: { width, height }, colorScheme });
      try {
        const shot = (name, options = {}) => page.screenshot({ path: path.join(shots, `agentuplink-${name}-${colorScheme}-${width}.png`), fullPage: true, ...options });

        // Home: the section says what stands in for what, and leads to the page.
        await page.goto(url('/'), { waitUntil: 'networkidle' });
        assert(await fits(page), `home overflows at ${width}`);
        const section = page.locator('#t3-connect');
        assert.equal(await section.locator('.boundary-list strong').count(), 3);
        assert.equal(await page.locator('.site-nav a[href="/docs/t3-connect"]').isVisible(), width > 620);
        await section.screenshot({ path: path.join(shots, `agentuplink-home-t3-connect-${colorScheme}-${width}.png`) });
        await section.locator('a[href="/docs/t3-connect"]').click();
        await page.waitForURL('**/docs/t3-connect');
        await page.waitForLoadState('networkidle');

        assert.equal(await background(page), tokens[colorScheme]);
        const diagram = page.locator('.ax-svg:visible');
        assert.equal(await diagram.count(), 1, 'exactly one diagram layout is shown');
        const label = id => diagram.locator(`[data-node="${id}"] .ax-label`).textContent();
        const tabs = page.locator('[data-ax]').getByRole('tab');
        assert.equal(await tabs.count(), scenes.length);

        // Every step names both sides, marks something and leaves the diagram in place.
        for (const [index, scene] of scenes.entries()) {
          const tops = new Set();
          await tabs.nth(index).click();
          for (const seq of ['main', 'alt']) {
            const buttons = page.locator(`.ax-scene:visible [data-seq="${seq}"] .ax-step-btn`);
            assert.equal(await buttons.count(), (scene[seq] || []).length);
            for (let i = 0; i < await buttons.count(); i++) {
              await buttons.nth(i).click();
              const caption = await page.locator('.ax-caption').innerText();
              assert(caption.includes(scene[seq][i].text) && caption.includes(scene[seq][i].theirs), `caption of ${scene.id} ${seq} ${i + 1}`);
              const report = await diagram.evaluate(svg => ({
                active: [...svg.querySelectorAll('.is-active')].map(part => part.dataset.node || part.dataset.link).sort(),
                packets: svg.querySelectorAll('.ax-packet').length,
                top: Math.round(svg.getBoundingClientRect().top + scrollY),
              }));
              const { nodes, links = '', flow = '' } = scene[seq][i];
              const words = value => value.split(' ').filter(Boolean);
              assert.deepEqual(report.active, [...new Set([...words(nodes), ...words(links), ...words(flow).map(hop => hop.replace('<', ''))])].sort());
              assert.equal(report.packets, words(flow).length);
              tops.add(report.top);
            }
          }
          assert.equal(await diagram.locator('.tc-band:visible').count(), scene.id === 'cdn' ? 2 : 0, `CloudFront is drawn in its own view, not in ${scene.id}`);
          assert.equal(tops.size, 1, `diagram moved between steps of ${scene.id} at ${width}: ${[...tops]}`);
          assert(await fits(page), `T3 Connect ${scene.id} overflows at ${width}`);
        }

        // The view behind CloudFront is the last one, and the only one with its bands.
        await shot('t3-connect-cloudfront');
        const wide = () => diagram.evaluate(svg => [...svg.querySelectorAll('.ax-node')].filter(node => node.getClientRects().length).flatMap(node => {
          const box = node.querySelector('rect').getBBox();
          return [...node.querySelectorAll('text')].filter(line => line.getBBox().width > box.width - 4).map(line => line.textContent);
        }));
        for (const choice of ['T3\'s own setup', 'Agent Uplink']) {
          await page.getByRole('button', { name: choice, exact: true }).click();
          assert.deepEqual(await wide(), [], `text wider than its box behind CloudFront at ${width}`);
        }

        // The switch renames the parts and nothing else.
        await tabs.nth(2).click();
        await page.locator('.ax-scene:visible [data-seq="main"] .ax-step-btn').last().click();
        await shot('t3-connect');
        const names = { connector: width >= 1000 ? 't3-connect-connector' : 'Connector', provider: width >= 1000 ? 'Your sign-in provider' : 'Your sign-in' };
        assert.equal(await label('connector'), names.connector);
        const before = await page.locator('.ax-caption').innerText();
        await page.getByRole('button', { name: 'T3\'s own setup', exact: true }).click();
        assert.equal(await label('connector'), 'cloudflared');
        assert.equal(await label('provider'), 'Clerk');
        assert.match(await diagram.locator('[data-node="connector"]').getAttribute('aria-label'), /^cloudflared\./);
        assert.equal(await page.locator('.ax-caption').innerText(), before);

        // Real text no smaller than 12 CSS pixels, inside its own box, with either set of names.
        for (const choice of ['T3\'s own setup', 'Agent Uplink']) {
          await page.getByRole('button', { name: choice, exact: true }).click();
          const text = await diagram.evaluate(svg => {
            const scale = svg.getBoundingClientRect().width / svg.viewBox.baseVal.width;
            return {
              smallest: Math.min(...[...svg.querySelectorAll('text')].map(node => Number.parseFloat(getComputedStyle(node).fontSize) * scale)),
            };
          });
          assert(text.smallest >= 12, `diagram text is ${text.smallest.toFixed(1)}px at ${width}`);
          assert.deepEqual(await wide(), [], `text wider than its box at ${width}`);
          if (choice !== 'Agent Uplink') await page.locator('.ax-figure').screenshot({ path: path.join(shots, `agentuplink-t3-connect-theirs-${colorScheme}-${width}.png`) });
        }

        // A part opens its comparison by keyboard, and Escape closes it.
        const panel = page.locator('.ax-panel');
        for (const id of ['connector', 'provider', 'redis']) {
          await diagram.locator(`[data-node="${id}"]`).focus();
          await panel.waitFor({ state: 'visible' });
          assert.deepEqual(await panel.locator('dt').allTextContents(), ['Agent Uplink', 'T3\'s own setup', 'What differs']);
        }
        await page.keyboard.press('Escape');
        await panel.waitFor({ state: 'hidden' });
        assert.equal(await diagram.locator('[data-part]:not([aria-label])').count(), 0, 'every part is labelled');
        const missing = await page.evaluate(() => [...document.querySelectorAll('.ax-svg [data-part]')].filter(part => !document.querySelector(`[data-part-info="${part.dataset.part}"]`)).map(part => part.dataset.part));
        assert.deepEqual(missing, [], 'every part has its details');

        assert.equal(await page.locator('#compare ~ .table-scroll').first().locator('tbody tr').count(), comparison.length);
        assert(await fits(page), `T3 Connect overflows at ${width}`);

        // A link to a step.
        await page.goto(url('/docs/t3-connect#scene=link&step=4'), { waitUntil: 'networkidle' });
        await page.reload({ waitUntil: 'networkidle' });
        assert((await page.locator('.ax-caption').innerText()).includes('Start the connector'));
        assert.deepEqual(failures, []);
      } catch (error) {
        problems.push(`${width}px ${colorScheme}: ${error.message}`);
      }
      await context.close();
    }
    if (!problems.length) console.log(`PASS T3 Connect at ${width}px: home section, every step, both sets of names, panel, links, light and dark`);
  }

  if (problems.length) throw new Error(problems.join('\n\n'));

  // Without JavaScript: the diagram, every step and the comparison are there.
  for (const width of [1440, 320]) {
    const { context, page, failures } = await open({ viewport: { width, height: 900 }, javaScriptEnabled: false });
    await page.goto(url('/docs/t3-connect'), { waitUntil: 'networkidle' });
    assert.equal(await page.locator('.ax-svg:visible').count(), 1);
    assert.equal(await page.locator('.ax-step-text:visible').count(), scenes.reduce((sum, scene) => sum + scene.main.length + (scene.alt || []).length, 0));
    assert.equal(await page.locator('.tc-switch').count(), 0);
    assert(await fits(page), `T3 Connect without JavaScript overflows at ${width}`);
    assert.deepEqual(failures, []);
    await context.close();
  }
  console.log('PASS T3 Connect without JavaScript');
};
