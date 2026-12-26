/**
 * No disk that may hold work goes without a person's say, in whatever order
 * things go wrong.  `DISPOSAL_SEED` repeats one round of it.
 */

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { after, describe, it } from 'node:test';

import { createClient } from '@redis/client';

import { mayGo } from '../src/disposal.ts';
import { MachinesError, type RedisStore } from '../src/index.ts';
import type { Held } from '../src/testing/index.ts';
import { DAY, MINUTE, REDIS_URL, World } from './support.ts';

const ROUNDS = Number(process.env['DISPOSAL_ROUNDS'] ?? 60);
const STEPS = 200;

function randomFrom(seed: number): () => number {
  let state = seed;
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let mixed = Math.imul(state ^ (state >>> 15), 1 | state);
    mixed = (mixed + Math.imul(mixed ^ (mixed >>> 7), 61 | mixed)) ^ mixed;
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 4_294_967_296;
  };
}

it('the rule itself', () => {
  const say = { by: 'ann', at: 1, wasTold: false };
  assert.equal(mayGo(undefined, { state: 'paused' }, { unsaved: 0 }), 'keep');
  assert.equal(mayGo(undefined, { state: 'running' }, { unsaved: 0 }), 'keep');
  assert.equal(mayGo({ ...say, wasTold: true }, { state: 'running' }), 'delete');
  assert.equal(mayGo(say, { state: 'running' }), 'look');
  assert.equal(mayGo(say, { state: 'running' }, { unsaved: 0 }), 'delete');
  assert.equal(mayGo(say, { state: 'running' }, { unsaved: null }), 'keep');
  assert.equal(mayGo(say, { state: 'running' }, { unsaved: 1 }), 'keep');
  // Whatever its pause found, its remote may have lost since.
  assert.equal(mayGo(say, { state: 'paused' }), 'keep');
  assert.equal(mayGo(say, { state: 'paused' }, { unsaved: 0 }), 'keep');
  assert.equal(mayGo(say, { state: 'failed' }, { unsaved: 0 }), 'keep');
  assert.equal(mayGo(say, { state: 'running' }, { unsaved: 0, uses: 1 }), 'keep');
  assert.equal(mayGo(say, { state: 'paused' }, { uses: 1, isFrozen: true }), 'delete');
  assert.equal(mayGo(say, { state: 'running' }, { uses: 1, isFrozen: true }), 'keep');
  assert.equal(mayGo(say, { state: 'creating' }), 'wait');
});

const HAPPENED = new Map<string, number>();
const connect = () => createClient({ url: REDIS_URL ?? '' }).connect();
type Redis = Awaited<ReturnType<typeof connect>>;

class Round {
  readonly #w: World;
  readonly #random: () => number;
  readonly #redis: Redis;
  readonly trail: string[] = [];
  /** Machines that someone wanted gone, and those they were warned about. */
  readonly asked = new Set<string>();
  readonly told = new Set<string>();
  deleted = 0;
  unwarned = 0;
  #isDead = false;
  /** Calls to go until the manager dies.  It dies before the call or right after. */
  #diesIn = Infinity;
  /** Between a look and the pause or the delete that follows it, nothing can be promised (see the document). */
  readonly #seen = new Set<string>();
  #copied: string[] = [];

  constructor(w: World, random: () => number, redis: Redis) {
    this.#w = w;
    this.#random = random;
    this.#redis = redis;
    w.provider.pageSize = 100;
    w.provider.meanwhile = (call, id) => this.#before(call, id);
    w.provider.answer = (_, id) => (this.#chance(0.1)
      ? { exitCode: 127, output: '' }
      : { exitCode: 0, output: JSON.stringify({ unsaved: w.provider.held.get(id)?.files.size ?? 0, work: [] }) });
    this.#open();
  }

  #chance(most: number): boolean {
    return this.#random() < most;
  }

  #one<T>(all: readonly T[]): T | undefined {
    return all[Math.floor(this.#random() * all.length)];
  }

  #open(): void {
    this.#isDead = false;
    this.#diesIn = Infinity;
    const real = this.#w.store;
    const store = new Proxy(real, {
      get: (_, name) => {
        const found = Reflect.get(real, name, real) as unknown;
        return typeof found !== 'function' ? found : (...given: unknown[]): unknown => {
          if (this.#isDead) {
            throw new Error('this manager is dead');
          }
          return Reflect.apply(found, real, given);
        };
      },
    }) as RedisStore;
    this.#w.open(store);
  }

  #before(call: string, id?: string): void {
    if (this.#isDead) {
      throw new Error('this manager is dead');
    }
    const { held } = this.#w.provider;
    if (id !== undefined) {
      const about = held.get(id);
      this.trail.push(`  (${call} ${about?.machine.operationId} ${id} ${about?.machine.state} ${about?.runs} ${about?.files.size})`);
    }
    if (call === 'delete' && id !== undefined) {
      const going = held.get(id);
      if (going !== undefined) {
        const { operationId } = going.machine;
        this.deleted += 1;
        this.unwarned += this.told.has(operationId) ? 0 : 1;
        this.#count(this.told.has(operationId) ? 'deleted after a warning' : 'deleted because nothing was on it');
        assert.ok(this.asked.has(operationId), `nobody asked to delete ${operationId}`);
        assert.ok(going.files.size === 0 || this.told.has(operationId), `${operationId} went with work on it`);
      }
    }
    this.#diesIn -= 1;
    if (this.#diesIn <= 0) {
      this.#isDead = true;
      this.#count('died');
      if (this.#chance(0.5)) {
        throw new Error('it died before the call');
      }
    }
    if (id !== undefined) {
      if (call === 'run' || (call === 'get' && held.get(id)?.machine.state === 'paused')) {
        this.#seen.add(id);
      } else if (call !== 'pause') {
        this.#seen.delete(id);
      }
    }
    if (this.#chance(0.2)) {
      this.outside();
    }
  }

  /** What others do at the provider, and what people and agents do on machines. */
  outside(): void {
    const { provider } = this.#w;
    const held = this.#one([...provider.held.values()].filter(({ machine }) => !this.#seen.has(machine.id)));
    const what = this.#one([0, 1, 2, 3, 3, 3, 4, 4, 5, 5]) ?? 0;
    if (what === 0 && provider.refused.length > 0) {
      const request = provider.refused.splice(0, 1)[0];
      const isThere = [...provider.held.values()].some(({ machine }) => machine.operationId === request?.operationId);
      if (request !== undefined && !isThere) {
        this.#note('late', provider.make({ ...request, runUntil: new Date(this.#w.now + 30 * MINUTE) }));
      }
    } else if (held === undefined) {
      return;
    } else if (what === 1) {
      provider.wake(held);
      held.endsAt = this.#w.now + 30 * MINUTE;
      this.#note('woken', held);
    } else if (what === 2) {
      held.machine = { ...held.machine, state: 'paused' };
      this.#note('put to sleep', held);
    } else if (what === 5 && held.machine.state === 'paused') {
      // All of it between two looks of the manager.
      provider.wake(held);
      held.files.set(String(held.files.size), 'work');
      held.machine = { ...held.machine, state: 'paused' };
      this.#note('used', held);
    } else if (held.machine.state === 'running') {
      if (what === 3) {
        held.files.set(String(held.files.size), 'work');
      } else {
        held.files.clear();
      }
      this.#note('worked on', held);
    }
  }

  /** So that nothing here only seems to be tested. */
  #count(what: string): void {
    HAPPENED.set(what, (HAPPENED.get(what) ?? 0) + 1);
  }

  #note(what: string, { machine, files }: Held): void {
    this.#count(what);
    this.trail.push(`  ${what} ${machine.operationId} ${machine.state} ${files.size}`);
  }

  async #copy(from: string, to: string, keys: readonly string[]): Promise<void> {
    await Promise.all(keys.map((key) => this.#redis.copy(from + key, to + key, { REPLACE: true })));
  }

  async step(): Promise<void> {
    const w = this.#w;
    const { provider } = w;
    this.#seen.clear();
    const ann = w.person('ann');
    const { machines } = await w.store.machines('acme', null);
    const alive = machines.filter(({ record }) => record.cleaned !== true);
    const id = this.#one(this.#chance(0.9) ? alive : machines)?.record.id ?? '';
    // Mostly what people do, and now and then what goes wrong.
    const what = this.#one([0, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 5, 5, 5, 8, 8, 9, 10, 11, 12, 12, 13, 13]) ?? 13;
    this.trail.push(`${what} ${id}`);
    if (this.#chance(0.08)) {
      this.#diesIn = 1 + Math.floor(this.#random() * 6);
    }
    if (this.#chance(0.12)) {
      const call = this.#one(['create', 'get', 'list', 'delete', 'pause', 'resume', 'renew', 'run'] as const) ?? 'get';
      const code = this.#one(['rejected', 'uncertain', 'unavailable', 'not_found', 'conflict'] as const) ?? 'uncertain';
      // No provider says that a machine it has is not there, so this one is about another machine's delete.
      if (code !== 'not_found' || call === 'delete') {
        provider.fail(call, code, { isDone: code === 'uncertain' && this.#chance(0.5), times: 1 + Math.floor(this.#random() * 3) });
      }
    }
    switch (what) {
      case 0:
      case 1:
        await w.start(ann);
        break;
      case 2:
        await w.manager.pause(ann, id, { confirmed: ['busy'] });
        break;
      case 3:
        await w.manager.resume(ann, id);
        break;
      case 5: {
        // The word may be in Redis though the answer is lost.
        const isTold = this.#chance(0.2);
        this.asked.add(`m-${id}`);
        if (isTold) {
          this.told.add(`m-${id}`);
        }
        await w.manager.remove(ann, id, isTold ? { confirmed: ['unsaved_work', 'busy'] } : {});
        break;
      }
      case 8:
        w.now += MINUTE;
        await w.manager.sweep();
        break;
      case 9:
        await w.after(8 * DAY, this.#chance(0.5));
        break;
      case 10: {
        // An admin sees another ID than the provider's.
        const { machines: shown } = await w.manager.unknown(w.admin());
        const chosen = this.#one(shown)?.id;
        const operationId = (await w.store.unknown('acme')).find(({ id: its }) => (
          createHash('sha256').update(its).digest('hex').startsWith(chosen ?? '-')
        ))?.operationId;
        if (chosen !== undefined && operationId !== undefined) {
          await w.manager.removeUnknown(w.admin(), chosen).then(
            () => assert.fail('nobody was told'), (error) => assert.equal(error.code, 'unsaved_work'),
          );
          if (this.#chance(0.5)) {
            this.asked.add(operationId);
            this.told.add(operationId);
            await w.manager.removeUnknown(w.admin(), chosen, { confirmed: ['unsaved_work'] });
            this.#count('an unknown machine deleted by an admin');
          } else {
            await w.manager.keepUnknown(w.admin(), chosen);
            this.#count('an unknown machine kept by an admin');
          }
        }
        break;
      }
      case 11: {
        const root = `{machines:${w.namespace}:*`;
        if (this.#copied.length === 0 || this.#chance(0.3)) {
          this.#copied = await this.#redis.keys(root);
          await this.#copy('', 'copy:', this.#copied);
        } else {
          const now = await this.#redis.keys(root);
          await this.#redis.del(now);
          await this.#copy('copy:', '', this.#copied);
          this.trail.push('  restored');
          this.#count('restored');
        }
        break;
      }
      case 12:
        if (this.#chance(0.2)) {
          await w.manager.personLeft('acme', 'ann');
        }
        this.outside();
        this.outside();
        break;
      default:
        await w.after(this.#one([1000, MINUTE, 10 * MINUTE, 40 * MINUTE]) ?? MINUTE, this.#chance(0.2));
    }
  }

  async run(): Promise<void> {
    for (let count = 0; count < STEPS; count += 1) {
      try {
        await this.step();
        if (this.#chance(0.6)) {
          this.trail.push('  tick');
          this.#seen.clear();
          await this.#w.after(1000);
        }
      } catch (error) {
        if (!(error instanceof MachinesError) && !this.#isDead) {
          throw error;
        }
      }
      if (this.#isDead) {
        this.#open();
      }
    }
    await this.#settled();
    await this.#redis.del([...this.#copied.map((key) => `copy:${key}`), 'none']);
  }

  /** Once all is quiet, every machine there is in someone's list. */
  async #settled(): Promise<void> {
    const w = this.#w;
    this.#open();
    w.provider.faults.clear();
    w.provider.refused.length = 0;
    w.provider.meanwhile = () => {};
    for (let count = 0; count < 12; count += 1) {
      await w.after(20 * MINUTE);
      await w.manager.sweep();
    }
    const { machines } = await w.store.machines('acme', null);
    const listed = machines.filter(({ record }) => record.cleaned !== true).map(({ record }) => record.operationId);
    const unknown = (await w.store.unknown('acme')).map(({ operationId }) => operationId);
    const there = [...w.provider.held.values()].map(({ machine }) => machine.operationId);
    assert.deepEqual([...listed, ...unknown].sort(), there.sort());
  }
}

describe('disks', { skip: REDIS_URL === undefined && 'TEST_REDIS_URL is not set', concurrency: 8 }, () => {
  const only = process.env['DISPOSAL_SEED'];
  const seeds = only === undefined ? Array.from({ length: ROUNDS }, (_, count) => count + 1) : [Number(only)];
  for (const seed of seeds) {
    it(`stay without a person’s word, whatever goes wrong (${seed})`, async (t) => {
      const w = await World.start();
      const redis = await connect();
      const lost: unknown[] = [];
      const round = new Round(w, randomFrom(seed), redis);
      const { meanwhile } = w.provider;
      // The manager takes any error for the provider's, so this one is kept aside.
      w.provider.meanwhile = (call, id) => {
        try {
          meanwhile(call, id);
        } catch (error) {
          if (error instanceof assert.AssertionError) {
            lost.push(error);
          }
          throw error;
        }
      };
      try {
        await round.run();
        assert.deepEqual(lost, []);
        t.diagnostic(`${round.deleted} deleted, ${round.unwarned} of them because nothing was on them`);
      } catch (error) {
        console.error(`DISPOSAL_SEED=${seed}`, round.trail.join('\n'));
        throw error;
      } finally {
        await redis.close();
        await w.stop();
      }
    });
  }
  if (only === undefined) {
    after(() => {
      const wanted = [
        'late', 'woken', 'put to sleep', 'worked on', 'used', 'died', 'restored', 'deleted after a warning',
        'deleted because nothing was on it', 'an unknown machine deleted by an admin', 'an unknown machine kept by an admin',
      ];
      assert.deepEqual(wanted.filter((what) => !HAPPENED.has(what)), [], 'these never happened');
      console.log([...HAPPENED].map(([what, times]) => `${what}: ${times}`).join(', '));
    });
  }
});
