/**
 * The same things as in `states.test.ts`, but between any two steps of a
 * worker that is doing something with the machine.  The worker goes on at
 * once, or only after another one has taken over for minutes.
 */

import assert from 'node:assert/strict';
import { after, describe, it } from 'node:test';

import { MachinesError } from '../src/index.ts';
import { EVENTS, One, SITUATIONS } from './situations.ts';
import { MINUTE, REDIS_URL, SETTINGS, World } from './support.ts';

const events = new Map(Object.values(EVENTS).flatMap((some) => Object.entries(some)));
events.delete('nothing');
let cases = 0;

/** Calls `at` before every step that has to be waited for. */
function between<T extends object>(real: T, at: (name: string) => Promise<void>): T {
  return new Proxy(real, {
    get: (_, name) => {
      const found = Reflect.get(real, name, real) as unknown;
      if (typeof found !== 'function' || name === 'onChange' || name === 'describe') {
        return typeof found === 'function' ? found.bind(real) : found;
      }
      return async (...given: unknown[]): Promise<unknown> => {
        await at(String(name));
        return Reflect.apply(found, real, given) as unknown;
      };
    },
  });
}

/** `false` when the worker has fewer steps than that. */
async function happens(situation: string, name: string, step: number, isSlow: boolean): Promise<boolean> {
  const { reach, settings = {}, describe: description = {} } = SITUATIONS[situation] ?? assert.fail(situation);
  const event = events.get(name) ?? assert.fail(name);
  const w = await World.start();
  const about = `${situation}: ${name}, ${isSlow ? 'and another worker, ' : ''}before step ${step}`;
  try {
    w.provider.description = description;
    w.open();
    await w.manager.changeSettings(w.admin(), { ...SETTINGS, ...settings });
    const one = new One(w);
    await reach(one);
    const { state, dueAt = 0 } = await one.record();
    if (state !== 'deleted') {
      w.now = Math.max(w.now + (state === 'running' ? 16 * MINUTE : 0), dueAt);
      await w.store.beat(w.now);
    }

    let steps = 0;
    let where = '';
    let answer: string | undefined;
    let workUnseen = false;
    const lost: string[] = [];
    const other = w.manager;
    const settle = async (): Promise<void> => {
      w.manager = other;
      for (let gone = 0; gone < 12; gone += 1) {
        await w.after(20_000);
        await w.manager.sweep();
      }
    };
    const at = async (call: string): Promise<void> => {
      steps += 1;
      if (steps !== step) {
        return;
      }
      where = call;
      w.manager = other;
      const before = (await w.store.machine('acme', one.id))?.record;
      const isAsked = before?.claimedUntil !== undefined && w.now < before.claimedUntil;
      const [count, had] = [w.provider.calls.length, one.unsaved ?? 1];
      try {
        await event(one);
        answer = 'ok';
      } catch (error) {
        assert.ok(error instanceof MachinesError, String(error));
        answer = error.code;
      }
      // No provider looks and deletes in one step, so what comes after the look and without a word is not seen,
      // and nothing is once the provider is asked.
      const isLooked = w.provider.calls.slice(0, count).includes('run');
      workUnseen = (one.unsaved ?? 1) > had && (isAsked || (isLooked && name === 'others ran it and left work'));
      if (isSlow) {
        await settle();
      }
    };
    w.provider.meanwhile = (call, id) => {
      const going = call === 'delete' ? w.provider.held.get(id ?? '') : undefined;
      if (going !== undefined) {
        lost.push((one.unsaved ?? 1) > 0 ? 'with work' : 'empty');
      }
    };
    const worker = w.open(between(w.store, at), (driver) => between(driver, at));
    await worker.tick();
    await worker.sweep();
    if (steps < step) {
      return false;
    }
    cases += 1;
    await settle();
    const stored = await w.store.machine('acme', one.id);
    if (stored === null) {
      // It was forgotten a day after it was gone.
      const isKnown = one.held() === undefined || (await w.store.unknown('acme')).length === 1;
      assert.ok(isKnown, `${about} (${where}): it is there and nobody knows`);
      return true;
    }
    const last = stored.record;
    const isUnknown = (await w.store.unknown('acme')).length === 1;
    const there = one.held()?.machine.state;
    const say = `${about} (${where}): ${answer}, then ${last.state}, ${last.reason}`;

    // A machine that is really there is in the list as it is, and none is without a record.
    assert.equal(there, isUnknown ? 'paused' : last.state === 'running' || last.state === 'paused' ? last.state : undefined, `${say}, but ${there} at the provider`);
    // A delete that reaches the provider minutes late cannot be taken back.
    const isLate = isSlow && where === 'delete';
    if (lost.includes('with work') && last.said?.wasTold !== true && !workUnseen && !isLate) {
      assert.fail(`${say}: work went without a word`);
    }
    if (last.state === 'paused' && last.unsaved === 0 && name === 'an agent has stopped') {
      assert.equal(one.unsaved, 0, `${say}: its person is told that it is empty`);
    }
    const isThere = name !== 'it is gone at the provider' && !situation.startsWith('deleted') && !situation.startsWith('failed');
    if (answer === 'ok' && isThere) {
      const wanted: Record<string, string[]> = {
        'pause': ['paused'],
        // It runs, or it had to stop again: for the budget, or because the late worker stopped it.
        'resume': situation.includes('budget') || (isSlow && where === 'pause') ? ['running', 'paused'] : ['running'],
        'extend': situation.startsWith('deleting') || (isSlow && where === 'pause') ? ['running', 'paused'] : ['running'],
        'delete': ['deleted', 'paused'],
        'delete, confirmed': ['deleted'],
        'leave': situation.startsWith('deleting') ? ['deleted'] : ['paused', 'failed', 'deleted'],
      };
      assert.ok(wanted[name]?.includes(last.state) ?? true, say);
    }
    const months = await Promise.all(['2026-12', '2027-01'].map((month) => w.store.bookedMicros('acme', month)));
    const booked = months.reduce((sum, it) => sum + it, 0);
    assert.equal(booked, last.spentMicros + (last.booking?.micros ?? 0), `${say}: the money does not add up`);
    return true;
  } finally {
    await w.stop();
  }
}

/** One of `parts` that run at the same time, since there are thousands of cases. */
export function betweenSteps(part: number, parts: number): void {
  describe(`between two steps, ${part} of ${parts}`, { skip: REDIS_URL === undefined && 'TEST_REDIS_URL is not set', concurrency: 16 }, () => {
    for (const situation of Object.keys(SITUATIONS).filter((_, count) => count % parts === part - 1)) {
      for (const name of events.keys()) {
        for (const isSlow of [false, true]) {
          it(`${situation}: ${name}${isSlow ? ', and another worker' : ''}`, async () => {
            const wrong: string[] = [];
            for (let step = 1; ; step += 1) {
              try {
                if (!(await happens(situation, name, step, isSlow))) {
                  break;
                }
              } catch (error) {
                wrong.push(error instanceof Error ? error.message : String(error));
              }
              assert.ok(step < 200);
            }
            assert.deepEqual(wrong, []);
          });
        }
      }
    }
    after(() => console.log(`${cases} cases`));
  });
}
