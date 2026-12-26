/** Keeps the manager at work, in one process at a time. */

import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';

import type { Log, Manager } from './manager.ts';
import type { RedisStore } from './store.ts';

const LEAD_SECONDS = 15;
const TICK_MS = 500;
const SWEEP_MS = 60_000;

export class Worker {
  readonly #manager: Manager;
  readonly #store: Pick<RedisStore, 'lead' | 'stopLeading'>;
  readonly #log: Log;
  readonly #who = randomUUID();
  readonly #stop = new AbortController();
  #done: Promise<unknown> = Promise.resolve();
  #ledAt = 0;

  constructor(manager: Manager, store: Pick<RedisStore, 'lead' | 'stopLeading'>, log: Log = () => {}) {
    this.#manager = manager;
    this.#store = store;
    this.#log = log;
  }

  start(): void {
    this.#done = Promise.all([
      this.#every(LEAD_SECONDS * 200, async () => {
        const before = Date.now();
        if (await this.#store.lead(this.#who, LEAD_SECONDS)) {
          this.#ledAt = before;
        }
      }, true),
      this.#every(TICK_MS, () => this.#manager.tick()),
      this.#every(SWEEP_MS, () => this.#manager.sweep()),
    ]);
  }

  /** Whether this process works, and not another one. */
  get leads(): boolean {
    return Date.now() - this.#ledAt < LEAD_SECONDS * 1000 * 0.8;
  }

  async stop(): Promise<void> {
    this.#stop.abort();
    await this.#done;
    await this.#store.stopLeading(this.#who).catch(() => {});
  }

  async #every(milliseconds: number, work: () => Promise<void>, always = false): Promise<void> {
    const { signal } = this.#stop;
    while (!signal.aborted) {
      try {
        if (always || this.leads) {
          await work();
        }
      } catch (error) {
        this.#log('worker_failed', { error: error instanceof Error ? error.name : 'unknown' });
      }
      await sleep(milliseconds, undefined, { signal }).catch(() => {});
    }
  }
}
