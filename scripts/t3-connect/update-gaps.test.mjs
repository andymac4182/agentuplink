import assert from "node:assert/strict";
import test from "node:test";

import { longestSilence } from "./update-gaps.mjs";

const gap = (samples) => longestSilence(samples, 8_500, 10_000, 15_000);

test("no answers bound the outage by the entire observation window", () => {
  assert.deepEqual(gap([]), { from: -1.5, to: 5, seconds: 6.5, lowerBound: true });
});

test("a missing recovery or baseline cannot look like zero silence", () => {
  assert.deepEqual(gap([9_750]), { from: -0.25, to: 5, seconds: 5.25, lowerBound: true });
  assert.deepEqual(gap([14_000, 14_500]), { from: -1.5, to: 4, seconds: 5.5, lowerBound: true });
});

test("a success on a window boundary counts as observed", () => {
  assert.deepEqual(gap([8_500, 15_000]), { from: -1.5, to: 5, seconds: 6.5, lowerBound: false });
});

test("a fully observed gap still uses consecutive successes", () => {
  assert.deepEqual(gap([8_750, 9_750, 13_000, 14_500]), { from: -0.25, to: 3, seconds: 3.25, lowerBound: false });
});
