import assert from 'node:assert/strict';
import { it } from 'node:test';

import { machinePass, t3Settings } from '../src/index.ts';

it('makes the pass that the relay’s own test reads', () => {
  const pass = machinePass('a-secret-that-both-of-them-have-0', {
    origin: 'https://home.example.com', account: 'acct_ann', machine: 'm1', expiresAt: 1_000_999,
  });
  assert.equal(
    pass,
    'eyJhY2NvdW50IjoiYWNjdF9hbm4iLCJtYWNoaW5lIjoibTEiLCJleHBpcmVzX2F0IjoxMDAwfQ.9BWosM4jTjUWKjwJirg15OIFlyzzbgoZ629Ns9Yh1mw@machine.invalid',
  );
  // T3 Code and the relay take no longer address.
  const longest = machinePass('x'.repeat(64), {
    origin: 'https://home.example.com', account: `acct_${'a'.repeat(43)}`, machine: 'f'.repeat(20), expiresAt: Date.now(),
  });
  assert.ok(longest.length <= 254, String(longest.length));
});

it('derives T3 Code’s settings from a tenant’s address', () => {
  const settings = t3Settings('https://home.example.com:8443');
  assert.equal(settings['T3CODE_CLERK_PUBLISHABLE_KEY'], 'pk_live_aG9tZS5leGFtcGxlLmNvbTo4NDQzJA==');
});
