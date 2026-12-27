// Alone in its file, because the timers it replaces are those of the whole process.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { Watches } from '../src/ai.ts';

describe('the watch over long answers of an AI provider', () => {
  it('looks once for all that a machine asks, never twice at a time, and gives up in time', async (t) => {
    // Its own clock, so that a computer that stands still for a moment changes nothing.
    t.mock.timers.enable({ apis: ['setInterval'] });
    let now = 0;
    const pass = async (milliseconds: number): Promise<void> => {
      for (let left = milliseconds; left > 0; left -= 10) {
        now += 10;
        t.mock.timers.tick(10);
        await new Promise(setImmediate);
      }
    };
    const looks = new Watches(50, () => now);
    const cuts: string[] = [];
    let begun = 0;
    let atOnce = 0;
    let most = 0;
    let answer: () => Promise<string | null> = async () => 'key';
    const look = async () => {
      begun += 1;
      atOnce += 1;
      most = Math.max(most, atOnce);
      try {
        return await answer();
      } finally {
        atOnce -= 1;
      }
    };
    const stops = Array.from({ length: 1000 }, (_, at) => looks.add(`machine-${at % 10}`, 'key', look, () => cuts.push(String(at))));
    await pass(500);
    assert.equal(begun, 100, 'ten times for 1,000 answers of 10 machines');
    assert.deepEqual([cuts.length, most <= 10], [0, true]);
    // Those that end leave the others alone.
    stops.slice(500).forEach((stop) => stop());
    // It hangs, which is not an error that anyone could count.
    const { promise, resolve } = Promise.withResolvers<string>();
    most = 0;
    answer = () => promise;
    const from = now;
    while (cuts.length < 500 && now - from < 2000) {
      await pass(10);
    }
    assert.equal(cuts.length, 500);
    assert.ok(now - from >= 4 * 50 && now - from <= 6 * 50, `${now - from} ms`);
    // One is given up after a while, and another begins.
    assert.ok(most > 10 && most <= 30, String(most));
    // What it says in the end changes nothing for those that came since.
    answer = async () => 'key';
    const again = looks.add('machine-1', 'key', look, () => cuts.push('again'));
    resolve('another key');
    await pass(150);
    assert.equal(cuts.length, 500);
    // Another key cuts only those with the old one.
    answer = async () => 'new';
    const fresh = looks.add('machine-1', 'new', look, () => cuts.push('fresh'));
    await pass(150);
    assert.deepEqual(cuts.slice(500), ['again']);
    again();
    fresh();
    begun = 0;
    await pass(150);
    assert.equal(begun, 0, 'nobody is left to look for');
  });
});
