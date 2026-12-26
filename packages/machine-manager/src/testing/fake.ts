/** A provider that exists only in memory, and fails when it is told to. */

import {
  type CreateRequest, type DriverDescription, DriverError, type DriverErrorCode, type Image, type Machine,
  type MachineDriver, type MachinePage, type Ran, agreed, checkCreate,
} from '../driver.ts';
import { SizeForm, type SizeValues, type Sizing } from '../size.ts';

export interface Held {
  machine: Machine;
  owner: string;
  request: CreateRequest;
  endsAt: number;
  /** Survives a pause. */
  files: Map<string, string>;
  /** How many times it began to run. */
  runs: number;
}

export type Call = 'sizing' | 'create' | 'get' | 'list' | 'delete' | 'pause' | 'resume' | 'renew' | 'run';

interface Fault {
  code: DriverErrorCode;
  /** It is done all the same, and only the answer is lost. */
  isDone: boolean;
}

/** What goes on at the provider, whoever asks and whether anyone does. */
export class FakeProvider {
  readonly held = new Map<string, Held>();
  readonly faults = new Map<Call, Fault[]>();
  readonly calls: Call[] = [];
  now: () => number = Date.now;
  /** The plan's limit. */
  running = Infinity;
  pageSize = 2;
  description: Partial<DriverDescription> = {};
  /** How it lets one say how large a machine is. */
  sizing: (asked: SizeValues, image: Image) => Sizing = (asked) => {
    const form = new SizeForm(asked);
    const cpus = form.number('cpus', { min: 1, max: 32, usual: 4 });
    const memoryGb = form.number('memoryGb', { min: 1, max: 128, unit: 'GB', usual: 8 });
    const diskGb = form.number('diskGb', { min: 1, max: 1000, unit: 'GB', optional: true });
    return form.done({ cpus, memoryGb, diskGb, arch: 'x64' }, cpus * 0.1);
  };
  /** What a program on a machine answers. */
  answer: (command: readonly string[], id: string, as?: string) => Ran = () => ({ exitCode: 127, output: '' });
  /** The same for programs that take their time. */
  answers?: (command: readonly string[], id: string, as?: string) => Promise<Ran>;
  /** Starts that it said no to, or gave no answer to. */
  readonly refused: CreateRequest[] = [];
  /** What else happens there between any two calls. */
  meanwhile: (before: Call, id?: string) => void = () => {};
  /** Holds up the calls of drivers with this key. */
  slow?: { key: string; until: Promise<void> };
  #made = 0;

  fail(call: Call, code: DriverErrorCode, { isDone = false, times = 1 } = {}): void {
    const faults = this.faults.get(call) ?? [];
    this.faults.set(call, [...faults, ...Array.from({ length: times }, () => ({ code, isDone }))]);
  }

  /** What the provider itself does as time goes by. */
  settle(): void {
    for (const held of this.held.values()) {
      if (held.machine.state === 'running' && this.now() >= held.endsAt) {
        held.machine = { ...held.machine, state: 'paused', reason: 'time' };
      }
    }
  }

  /** Anyone with the customer's account may do this too. */
  wake(held: Held): void {
    if (held.machine.state !== 'running') {
      held.machine = { ...held.machine, state: 'running' };
      held.runs += 1;
    }
  }

  countRunning(): number {
    this.settle();
    return [...this.held.values()].filter(({ machine }) => machine.state === 'running').length;
  }

  make(request: CreateRequest): Held {
    this.#made += 1;
    const id = `fake-${this.#made}`;
    const held: Held = {
      machine: {
        id, operationId: request.operationId, state: 'running', createdAt: new Date(this.now()),
        size: this.sizing(request.size, request.image).size,
      },
      owner: request.owner,
      request,
      endsAt: request.runUntil.getTime(),
      files: new Map(),
      runs: 1,
    };
    this.held.set(id, held);
    return held;
  }
}

export class FakeDriver implements MachineDriver {
  readonly #provider: FakeProvider;
  readonly #key: string;

  constructor(provider: FakeProvider, key = 'good') {
    this.#provider = provider;
    this.#key = key;
  }

  describe(): DriverDescription {
    return {
      apiVersion: 1,
      images: ['oci'],
      repeatSafeCreate: 'key',
      findOurs: 'labels',
      longestRunSeconds: null,
      runUntil: 'provider',
      pause: { keeps: 'memory' },
      idleStop: 'none',
      outboundUdp: 'unknown',
      machineIdentity: false,
      runsAsOthers: true,
      limits: {},
      pricesCheckedOn: '2026-12-26',
      ...this.#provider.description,
    };
  }

  async sizing(image: Image, asked: SizeValues): Promise<Sizing> {
    return this.#call('sizing', () => this.#provider.sizing(asked, image));
  }

  async create(request: CreateRequest): Promise<Machine> {
    checkCreate(request);
    agreed(this.#provider.sizing(request.size, request.image));
    this.#provider.refused.push(request);
    const made = await this.#call('create', () => {
      const known = [...this.#provider.held.values()].find((it) => it.request.operationId === request.operationId);
      if (known !== undefined) {
        return this.#shown(known);
      }
      if (request.image.ref === 'no-such-image') {
        throw new DriverError('rejected', 'there is no such image');
      }
      this.#checkRoom();
      return { ...this.#shown(this.#provider.make(request)), isNew: true };
    });
    this.#provider.refused.splice(this.#provider.refused.indexOf(request), 1);
    return made;
  }

  async get(id: string): Promise<Machine> {
    return this.#call('get', () => this.#shown(this.#held(id)), id);
  }

  async list({ owner, cursor }: { owner: string; cursor?: string }): Promise<MachinePage> {
    return this.#call('list', () => {
      const ours = [...this.#provider.held.values()].filter((it) => it.owner === owner);
      const from = cursor === undefined ? 0 : Number(cursor);
      const to = from + this.#provider.pageSize;
      return {
        machines: ours.slice(from, to).map((it) => this.#shown(it)),
        ...(to < ours.length ? { cursor: String(to) } : {}),
      };
    });
  }

  async delete(id: string): Promise<void> {
    return this.#call('delete', () => {
      this.#provider.held.delete(id);
    }, id);
  }

  async pause(id: string): Promise<Machine> {
    return this.#call('pause', () => {
      const held = this.#held(id);
      held.machine = { ...held.machine, state: 'paused' };
      return this.#shown(held);
    }, id);
  }

  async resume(id: string, until: Date): Promise<Machine> {
    return this.#call('resume', () => {
      const held = this.#held(id);
      if (held.machine.state !== 'running') {
        this.#checkRoom();
      }
      this.#provider.wake(held);
      held.endsAt = until.getTime();
      return this.#shown(held);
    }, id);
  }

  async renew(id: string, until: Date): Promise<Machine> {
    return this.#call('renew', () => {
      const held = this.#held(id);
      held.endsAt = until.getTime();
      return this.#shown(held);
    }, id);
  }

  async run(id: string, command: readonly string[], _seconds: number, as?: string): Promise<Ran> {
    const said = await this.#call('run', () => {
      if (this.#held(id).machine.state !== 'running') {
        throw new DriverError('conflict', 'it does not run');
      }
      return this.#provider.answers === undefined ? this.#provider.answer(command, id, as) : null;
    }, id);
    return said ?? await this.#provider.answers?.(command, id, as) ?? { exitCode: 127, output: '' };
  }

  #checkRoom(): void {
    if (this.#provider.countRunning() >= this.#provider.running) {
      throw new DriverError('quota', 'the plan allows no more');
    }
  }

  #held(id: string): Held {
    this.#provider.settle();
    const held = this.#provider.held.get(id);
    if (held === undefined) {
      throw new DriverError('not_found', 'there is no such machine');
    }
    return held;
  }

  #shown(held: Held): Machine {
    this.#provider.settle();
    return { ...held.machine, endsAt: new Date(held.endsAt), generation: `${held.machine.id}.${held.runs}` };
  }

  async #call<T>(name: Call, work: () => T, id?: string): Promise<T> {
    this.#provider.calls.push(name);
    this.#provider.meanwhile(name, id);
    if (this.#provider.slow?.key === this.#key) {
      await this.#provider.slow.until;
    }
    if (!this.#key.startsWith('good')) {
      throw new DriverError('unauthorized', 'the key is refused');
    }
    const fault = this.#provider.faults.get(name)?.shift();
    if (fault !== undefined && !fault.isDone) {
      throw new DriverError(fault.code, 'told to fail');
    }
    const answer = work();
    if (fault !== undefined) {
      throw new DriverError(fault.code, 'told to lose the answer');
    }
    return answer;
  }
}
