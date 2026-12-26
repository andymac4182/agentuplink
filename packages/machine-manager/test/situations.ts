/** Every situation that a machine can be in, how it gets there, and what can happen to it then. */

import assert from 'node:assert/strict';

import type { MachineRecord } from '../src/machine.ts';
import { MINUTE, type World } from './support.ts';

/** One machine of Ann's, and what is on it. */
export class One {
  readonly w: World;
  id = '';
  /** What a look finds, or `null` when it fails. */
  unsaved: number | null = 0;

  constructor(w: World) {
    this.w = w;
    w.provider.pageSize = 100;
    w.provider.answer = () => (this.unsaved === null
      ? { exitCode: 1, output: '' } : { exitCode: 0, output: JSON.stringify({ unsaved: this.unsaved, work: [] }) });
  }

  get ann() {
    return this.w.person('ann');
  }

  async record(): Promise<MachineRecord> {
    const stored = await this.w.store.machine('acme', this.id);
    assert.ok(stored !== null);
    return stored.record;
  }

  /** The provider made it, or never let go of it, though it was done with. */
  comesLate(): void {
    const { provider, now } = this.w;
    provider.make({
      operationId: `m-${this.id}`, owner: 'test.acme', image: { kind: 'oci', ref: 'pretend' },
      size: { cpus: 4, memoryGb: 8, diskGb: 20, arch: 'x64' }, boot: '', runUntil: new Date(now + 30 * MINUTE),
    });
  }

  async starts(): Promise<void> {
    ({ id: this.id } = await this.w.start(this.ann));
  }

  async runs(): Promise<void> {
    await this.starts();
    await this.w.manager.tick();
    assert.equal((await this.record()).state, 'running');
  }

  /** Ticks until the worker has written down that it is to be paused, and no further. */
  async untilPausing(): Promise<void> {
    for (let gone = 0; gone < 60 && (await this.record()).state === 'running'; gone += 1) {
      await this.w.after(MINUTE);
    }
    assert.equal((await this.record()).state, 'pausing');
  }

  async pauses(): Promise<void> {
    await this.runs();
    await this.w.manager.pause(this.ann, this.id);
    await this.w.after(1000);
    assert.equal((await this.record()).state, 'paused');
  }

  held() {
    return [...this.w.provider.held.values()][0];
  }
}

/** The settings that a situation needs, and how it comes to be. */
export const SITUATIONS: Record<string, { settings?: object; describe?: object; reach: (one: One) => Promise<void> }> = {
  'creating': { reach: (one) => one.starts() },
  'creating, no answer yet': { reach: async (one) => {
    one.w.provider.fail('create', 'uncertain', { isDone: true });
    await one.starts();
    await one.w.manager.tick();
  } },
  'running': { reach: (one) => one.runs() },
  'running, an agent works': { reach: async (one) => {
    await one.runs();
    await one.w.manager.report('acme', one.id, { busy: true });
  } },
  'pausing, idle': { reach: async (one) => {
    await one.runs();
    await one.untilPausing();
  } },
  'pausing, idle, provider asked': { reach: async (one) => {
    await one.runs();
    await one.untilPausing();
    one.w.provider.fail('pause', 'uncertain', { isDone: true });
    await one.w.after(1000);
  } },
  'pausing, asked': { reach: async (one) => {
    await one.runs();
    await one.w.manager.pause(one.ann, one.id);
  } },
  'pausing, asked, provider asked': { reach: async (one) => {
    await one.runs();
    await one.w.manager.pause(one.ann, one.id);
    one.w.provider.fail('pause', 'uncertain', { isDone: true });
    await one.w.manager.tick();
  } },
  'pausing, budget reached': { settings: { limits: { monthlyUsd: 0.25 }, idleMinutes: 600 }, reach: async (one) => {
    await one.runs();
    await one.untilPausing();
  } },
  'pausing, longest run': { describe: { longestRunSeconds: 3600 }, settings: { idleMinutes: 600 }, reach: async (one) => {
    await one.runs();
    await one.untilPausing();
  } },
  'pausing, its person left': { reach: async (one) => {
    await one.runs();
    await one.w.manager.personLeft('acme', 'ann');
  } },
  'paused, nothing on it': { reach: (one) => one.pauses() },
  'paused, work on it': { reach: async (one) => {
    one.unsaved = 2;
    await one.pauses();
  } },
  'paused, nobody could tell': { reach: async (one) => {
    one.unsaved = null;
    await one.pauses();
  } },
  'resuming': { reach: async (one) => {
    await one.pauses();
    await one.w.manager.resume(one.ann, one.id);
  } },
  'deleting, nothing was on it': { reach: async (one) => {
    await one.runs();
    await one.w.manager.remove(one.ann, one.id);
  } },
  'deleting, nothing was on it, provider asked': { reach: async (one) => {
    await one.runs();
    await one.w.manager.remove(one.ann, one.id);
    one.w.provider.fail('delete', 'unavailable');
    await one.w.manager.tick();
  } },
  'deleting, confirmed': { reach: async (one) => {
    one.unsaved = 2;
    await one.runs();
    await one.w.manager.remove(one.ann, one.id, { confirmed: ['unsaved_work'] });
  } },
  'deleted': { reach: async (one) => {
    await one.runs();
    await one.w.manager.remove(one.ann, one.id, { confirmed: ['unsaved_work'] });
    await one.w.after(1000);
  } },
  'deleted, but there all the same': { reach: async (one) => {
    await one.runs();
    await one.w.manager.remove(one.ann, one.id);
    await one.w.after(1000);
    one.comesLate();
  } },
  'deleted after a warning, but there all the same': { reach: async (one) => {
    one.unsaved = 2;
    await one.runs();
    await one.w.manager.remove(one.ann, one.id, { confirmed: ['unsaved_work'] });
    await one.w.after(1000);
    one.comesLate();
  } },
  'failed': { reach: async (one) => {
    one.w.provider.fail('create', 'rejected');
    await one.starts();
    await one.w.manager.tick();
  } },
  'failed, but made after all': { reach: async (one) => {
    one.w.provider.fail('create', 'rejected');
    await one.starts();
    await one.w.after(1000);
    await one.w.after(1000);
    one.comesLate();
  } },
};

export const EVENTS: Record<string, Record<string, (one: One) => Promise<unknown>>> = {
  'What people do': {
    'pause': (one) => one.w.manager.pause(one.ann, one.id),
    'resume': (one) => one.w.manager.resume(one.ann, one.id),
    'extend': (one) => one.w.manager.extend(one.ann, one.id),
    'delete': (one) => one.w.manager.remove(one.ann, one.id),
    'delete, confirmed': (one) => one.w.manager.remove(one.ann, one.id, { confirmed: ['unsaved_work', 'busy'] }),
    'leave': (one) => one.w.manager.personLeft('acme', 'ann'),
  },
  'What the machine says': {
    'an agent works': (one) => one.w.manager.report('acme', one.id, { busy: true }),
    'an agent has stopped': async (one) => {
      // Work that nobody pushed, unless it stands still already.
      one.unsaved = one.held()?.machine.state === 'paused' ? one.unsaved : 1;
      await one.w.manager.report('acme', one.id, { busy: true });
      await one.w.manager.report('acme', one.id, { busy: false });
    },
    'T3 Code has joined': (one) => one.w.manager.report('acme', one.id, { environmentId: 'env-1' }),
  },
  'What goes on without a word': {
    'nothing': async () => {},
    'the provider stopped it': async (one) => {
      const held = one.held();
      if (held !== undefined) {
        held.machine = { ...held.machine, state: 'paused' };
      }
    },
    'others ran it and left work': async (one) => {
      const held = one.held();
      if (held !== undefined) {
        one.w.provider.wake(held);
        held.runs += 1;
        held.endsAt = one.w.now + 30 * MINUTE;
        one.unsaved = 1;
      }
    },
    'it is gone at the provider': async (one) => one.w.provider.held.clear(),
    'the manager was away for an hour': async (one) => {
      one.w.now += 60 * MINUTE;
      one.w.provider.settle();
      one.w.open();
    },
  },
};

export const said = ({ state, thenResume, uses, usesAt, unsaved, busy }: MachineRecord): string => {
  const used = (uses ?? 0) - (usesAt ?? 0);
  switch (state) {
    case 'pausing':
      return thenResume === true ? 'pausing, then resuming' : 'pausing';
    case 'paused':
      return unsaved === 0 ? 'paused, empty' : unsaved === undefined ? 'paused, unknown' : 'paused, with work';
    case 'deleting':
      return used > 0 ? 'deleting, used' : 'deleting';
    case 'running':
      return busy ? 'running, busy' : 'running';
    default:
      return state;
  }
};
