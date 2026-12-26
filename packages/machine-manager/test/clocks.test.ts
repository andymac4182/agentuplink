/** Two managers whose clocks differ, and a provider that does things long after it was asked. */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import type { FakeDriver } from '../src/testing/index.ts';
import { MINUTE, REDIS_URL, World } from './support.ts';

const SECOND = 1000;
type Lateness = 'delete' | 'pause';

class Late {
  readonly w: World;
  readonly #call: Lateness;
  #goesOn = (): void => {};
  #slow: Promise<void> = Promise.resolve();
  /** What a look finds. */
  unsaved = 0;
  /** What the second manager let its person see. */
  readonly seen: string[] = [];

  constructor(w: World, call: Lateness) {
    this.w = w;
    this.#call = call;
    w.provider.answer = () => ({ exitCode: 0, output: JSON.stringify({ unsaved: this.unsaved }) });
  }

  /** The first manager asks the provider, which does nothing yet. */
  async asks(ahead = 0): Promise<void> {
    let isAsked = (): void => {};
    const asked = new Promise<void>((resolve) => { isAsked = resolve; });
    const wentOn = new Promise<void>((resolve) => { this.#goesOn = resolve; });
    const first = this.w.open(this.w.store, (driver) => new Proxy(driver, {
      get: (_, name) => {
        const found = (Reflect.get(driver, name, driver) as (...given: unknown[]) => unknown).bind(driver);
        return name !== this.#call ? found : async (id: string): Promise<unknown> => {
          isAsked();
          await wentOn;
          return found(id);
        };
      },
    }) as FakeDriver, ahead);
    this.#slow = first.tick();
    await asked;
  }

  async does(): Promise<void> {
    this.#goesOn();
    await this.#slow;
  }

  /** The second manager works, with its clock `ahead`. */
  async other(id: string, milliseconds: number): Promise<void> {
    for (let gone = 0; gone < milliseconds; gone += 10 * SECOND) {
      await this.w.after(10 * SECOND);
      const { state } = await this.w.one(this.w.person('ann'), id);
      if (this.seen.at(-1) !== state) {
        this.seen.push(state);
      }
    }
  }
}

const held = (w: World) => [...w.provider.held.values()][0] ?? assert.fail('it is gone');

describe('clocks and late answers', { skip: REDIS_URL === undefined && 'TEST_REDIS_URL is not set', concurrency: 8, timeout: 30_000 }, () => {
  for (const ahead of [0, 90 * SECOND, -90 * SECOND, 10 * MINUTE]) {
    it(`a claim holds for a manager whose clock is ${ahead / SECOND} s ahead`, async (t) => {
      const w = await World.start();
      t.after(() => w.stop());
      const ann = w.person('ann');
      const { id } = await w.running(ann);
      // Without a pause first, the claim is all there is.
      w.provider.description = { pause: null };
      const late = new Late(w, 'delete');
      await w.manager.remove(ann, id);
      // The first one's clock is wrong the other way, but not so that it comes too early to see its work.
      w.now += 11 * MINUTE;
      await w.store.beat(w.now);
      held(w).endsAt = w.now + 30 * MINUTE;
      await late.asks(-ahead);
      const asked = w.provider.calls.length;
      w.open(w.store, undefined, ahead);
      await late.other(id, 110 * SECOND);
      assert.deepEqual([late.seen, w.provider.calls.length], [['deleting'], asked]);
      await late.does();
      await late.other(id, 3 * MINUTE);
      assert.deepEqual([late.seen, w.provider.held.size], [['deleting', 'deleted'], 0]);
    });

    it(`nor does it ask for a pause that another one asks for, with a clock ${ahead / SECOND} s ahead`, async (t) => {
      const w = await World.start();
      t.after(() => w.stop());
      const ann = w.person('ann');
      const { id } = await w.running(ann);
      const late = new Late(w, 'pause');
      await w.manager.pause(ann, id);
      w.now += 11 * MINUTE;
      await w.store.beat(w.now);
      held(w).endsAt = w.now + 30 * MINUTE;
      await late.asks(-ahead);
      const asked = w.provider.calls.length;
      w.open(w.store, undefined, ahead);
      await late.other(id, 110 * SECOND);
      assert.deepEqual([late.seen, w.provider.calls.length], [['pausing'], asked]);
      await late.does();
      await late.other(id, 20 * SECOND);
      assert.deepEqual(late.seen, ['pausing', 'paused']);
    });

    it(`nobody is told that a machine is kept that goes three minutes late, with a clock ${ahead / SECOND} s ahead`, async (t) => {
      const w = await World.start();
      t.after(() => w.stop());
      const ann = w.person('ann');
      const { id } = await w.running(ann);
      const late = new Late(w, 'delete');
      await w.manager.remove(ann, id);
      // The first one's clock is wrong the other way, but not so that it comes too early to see its work.
      w.now += 11 * MINUTE;
      await w.store.beat(w.now);
      held(w).endsAt = w.now + 30 * MINUTE;
      await late.asks(-ahead);
      // Nobody can work on it any more, so nothing is on it that nobody saw.
      assert.equal(w.provider.countRunning(), 0);
      late.unsaved = 1;
      w.open(w.store, undefined, ahead);
      await late.other(id, 3 * MINUTE);
      await late.does();
      await w.manager.sweep();
      await late.other(id, MINUTE);
      assert.deepEqual([late.seen, w.provider.held.size], [['deleting', 'deleted'], 0]);
    });
  }

  it('without a pause at the provider, a machine can go after someone was told that it is kept', async (t) => {
    const w = await World.start();
    t.after(() => w.stop());
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    const late = new Late(w, 'delete');
    w.provider.description = { pause: null };
    await w.manager.remove(ann, id);
    await late.asks();
    late.unsaved = 1;
    w.open();
    await late.other(id, 3 * MINUTE);
    await late.does();
    w.now += SECOND;
    await w.manager.sweep();
    await late.other(id, MINUTE);
    const { state, reason } = await w.one(ann, id);
    // It is said as it is.
    assert.deepEqual([late.seen, state, reason], [['deleting', 'paused', 'deleted'], 'deleted', 'removed_at_provider']);
  });

  it('a pause that comes three minutes late stops a machine that its person resumed, and loses nothing', async (t) => {
    const w = await World.start();
    t.after(() => w.stop());
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    const late = new Late(w, 'pause');
    await w.manager.pause(ann, id);
    await late.asks();
    w.open();
    await late.other(id, 130 * SECOND);
    await w.manager.resume(ann, id);
    await late.other(id, 50 * SECOND);
    late.unsaved = 1;
    await late.does();
    w.now += SECOND;
    await w.manager.sweep();
    const { state, reason, unsaved } = await w.one(ann, id);
    assert.deepEqual([late.seen, state, reason, unsaved, w.provider.held.size],
      [['pausing', 'paused', 'running'], 'paused', 'time_ran_out', null, 1]);
    await w.manager.resume(ann, id);
    await w.after(SECOND);
    assert.equal((await w.one(ann, id)).state, 'running');
  });
});
