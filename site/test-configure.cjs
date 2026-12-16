// Pure model checks for the browser-only configuration helper.
const assert = require('node:assert/strict');
const model = require('./configure-model.js');
const page = require('./build-configure.cjs').render();

assert.match(page, /id="cfg-key-policy"/);
assert.match(page, /value="prefer-hardware"/);
assert.match(page, /value="require-hardware"/);
assert.match(page, /Secure Enclave|TPM-backed/);

const defaults = model.normalize();
const valid = model.validate(defaults);
assert.equal(valid.ok, true, valid.errors.join('; '));
assert.equal(model.relayUrl(defaults), 'wss://relay.example.test:443/v1/tunnel/control');

const demo = model.serializeClientToml(defaults);
assert.match(demo, /transport = "websocket"/);
assert.match(demo, /device_auth = "mtls"/);
assert.match(demo, /upstream = "http:\/\/127\.0\.0\.1:19485"/);
assert.doesNotMatch(demo, /key_policy/);
assert.doesNotMatch(demo, /client_group_id/);
assert.doesNotMatch(demo, /Authorization|Bearer|BEGIN [A-Z ]+ KEY|password|invite/i);

const demoSnippets = model.provisioningSnippets(defaults);
assert.deepEqual(demoSnippets.map(snippet => snippet.key), ['http']);
assert.match(demoSnippets[0].service, /tenant = "11111111-1111-4111-8111-111111111111"/);
assert.match(demoSnippets[0].service, /device = "33333333-3333-4333-8333-333333333333"/);
assert.match(demoSnippets[0].service, /http_forward_profile = "http-proxy-v1"/);
assert.doesNotMatch(demoSnippets[0].service, /127\.0\.0\.1/);
assert.match(demoSnippets[0].grant, /user = "22222222-2222-4222-8222-222222222222"/);
assert.match(demoSnippets[0].grant, /service = "88888888-8888-4888-8888-888888888888"/);
assert.match(demoSnippets[0].grant, /operations = \["http:invoke"\]/);

const general = model.normalize({
  demo: false,
  keyPolicy: 'prefer-hardware',
  services: {
    http: {
      enabled: true,
      id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      groupId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      upstream: 'https://api.example.test',
    },
    echo: {
      enabled: true,
      id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
      canary: 'test-device',
    },
  },
});
assert.equal(model.validate(general).ok, true);
const generalToml = model.serializeClientToml(general);
assert.match(generalToml, /^key_policy = "prefer-hardware"$/m);
assert.doesNotMatch(generalToml, /#.*key_policy/);
assert.match(generalToml, /type = "echo"/);
assert.match(generalToml, /upstream = "https:\/\/api\.example\.test"/);
const generalSnippets = model.provisioningSnippets(general);
assert.deepEqual(generalSnippets.map(snippet => snippet.key), ['http', 'echo']);
assert.match(generalSnippets[0].service, /client_group_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"/);
assert.match(generalSnippets[1].grant, /echo:invoke/);

const required = model.normalize({ demo: false, keyPolicy: 'require-hardware' });
assert.equal(model.validate(required).ok, true);
assert.match(model.serializeClientToml(required), /^key_policy = "require-hardware"$/m);
assert.equal(model.validate(model.normalize({ keyPolicy: 'hardware' })).ok, false);

const invalidDemo = model.normalize({ demo: true, services: { http: { upstream: 'https://arbitrary.example.test' } } });
assert.equal(model.validate(invalidDemo).ok, false);
assert.throws(() => model.serializeClientToml(invalidDemo), /CloudFront demo origin is fixed/);
assert.equal(model.validate(model.normalize({ demo: false, services: { http: { enabled: false }, echo: { enabled: false } } })).ok, false);
assert.equal(model.validate(model.normalize({ serverHost: 'https://evil.example', demo: false })).ok, false);
assert.equal(model.validate(model.normalize({ services: { http: { groupId: 'not-a-uuid' } } })).ok, false);
assert.equal(model.validate(model.normalize({ services: { http: { upstream: 'http://127.0.0.1:99999' }, echo: { enabled: false } } })).ok, false);
assert.equal(model.validate(model.normalize({ services: { http: { upstream: 'http://api.example.test:0' } } })).ok, false);
assert.equal(model.validate(model.normalize({ clientKey: 'credentials/device\u0001-key.pem' })).ok, false);
assert.equal(model.validate(model.normalize({ serverHost: 'relay example.test', demo: false })).ok, false);
assert.equal(model.validate(model.normalize({ services: { http: { upstream: 'https://api.example.test/\u0001' } } })).ok, false);

console.log('configure model tests: ok');
