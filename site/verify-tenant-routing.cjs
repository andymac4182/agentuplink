// Source-level regression checks for the tenant routing page. Browser layout
// and rendered-page checks remain in the site's Playwright verification.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = __dirname;
const builder = require(path.join(root, 'build-tenant-routing.cjs'));
const html = builder.render();
const javascript = fs.readFileSync(path.join(root, 'tenant-routing.js'), 'utf8');
const stylesheet = fs.readFileSync(path.join(root, 'tenant-routing.css'), 'utf8');

assert.equal(typeof builder.render, 'function');
assert.match(html, /X-Exit-Node-ID/);
assert.match(html, /X-Exit-Node-Group-ID/);
assert.match(html, /X-Service-ID/);
assert.match(html, /exit_node_group_id/);
assert.match(html, /tunnel-exit-node/);
assert.match(html, /iss.*aud.*exp.*sub/s);
assert.match(html, /http:invoke/);
assert.match(html, /atomic/i);
assert.match(html, /lease_expires_at/);
assert.match(html, /X-Authorization/);
assert.match(html, /\/docs\/http-proxy#envoy/);
assert.match(html, /\/docs#rolling-mtls/);
assert.match(html, /tenant-beta/);
assert.doesNotMatch(html, /X-Client-ID|X-Client-Group-ID/);
assert.doesNotMatch(html, /X-Tenant-ID[^<]{0,80}trusted/i);
for (const scenario of ['allowed-group', 'direct', 'same-label', 'offline', 'revoked', 'cross-tenant']) {
  assert.match(html, new RegExp('data-tr-case="' + scenario + '"'));
}
assert.match(javascript, /history\.replaceState/);
assert.match(javascript, /never[\s\S]*network request/i);
assert.match(stylesheet, /@container/);
console.log('PASS tenant routing source checks');
