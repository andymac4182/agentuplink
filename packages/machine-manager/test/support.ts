/** A manager with a pretend provider and a clock that the test moves. */

import { randomBytes } from 'node:crypto';

import { type Caller, type GitHubServer, Manager, type MachineView, type ManagerOptions, RedisStore, Vault } from '../src/index.ts';
import { FakeDriver, FakeProvider } from '../src/testing/index.ts';

export const REDIS_URL = process.env['TEST_REDIS_URL'];

export const SETTINGS = {
  image: { kind: 'oci', ref: 'pretend' },
  sizes: { standard: { values: { cpus: 4, memoryGb: 8, diskGb: 20 } } },
  repositories: ['github.com/example/*'],
};
export const MINUTE = 60_000;
export const DAY = 24 * 60 * MINUTE;

export class World {
  readonly provider = new FakeProvider();
  readonly logs: string[] = [];
  /** What the relay heard of machines that are gone, and whether it answers. */
  readonly ended: string[] = [];
  relayAnswers = true;
  github?: GitHubServer;
  ai: Pick<ManagerOptions, 'ai' | 'aiToken' | 'lookAgainMs'> = {};
  readonly namespace: string;
  readonly vault = new Vault(randomBytes(32));
  readonly store: RedisStore;
  now = Date.UTC(2026, 11, 26, 12);
  manager: Manager;

  private constructor(store: RedisStore, namespace: string) {
    this.store = store;
    this.namespace = namespace;
    this.provider.now = () => this.now;
    this.manager = this.open();
  }

  static async start(settings: object = {}): Promise<World> {
    const namespace = `test-${randomBytes(6).toString('hex')}`;
    const world = new World(await RedisStore.connect(REDIS_URL ?? '', namespace, () => {}), namespace);
    await world.setUp('acme', settings);
    return world;
  }

  /** As after a restart: only Redis remembers. */
  open(store: RedisStore = this.store, wrap: (driver: FakeDriver) => FakeDriver = (it) => it, ahead = 0): Manager {
    this.manager = new Manager({
      // Redis has a clock of its own, and here it is the test's.
      store: new Proxy(store, {
        get: (_, name) => {
          const found = Reflect.get(store, name, store) as unknown;
          return name === 'time' ? async () => this.now : typeof found === 'function' ? found.bind(store) : found;
        },
      }),
      vault: this.vault,
      installation: 'test',
      drivers: { fake: { needsKey: true, open: (key) => wrap(new FakeDriver(this.provider, key)) } },
      boot: ({ id }, git) => JSON.stringify({ machine: id, git }),
      accessTicket: ({ id, user, tenant }, ticket, expiresAt) => JSON.stringify({ id, user, tenant, ticket, expiresAt }),
      ...this.ai,
      ...(this.github === undefined ? {} : { github: this.github }),
      ended: async ({ origin, environmentId }) => {
        if (!this.relayAnswers) {
          throw new Error('the relay does not answer');
        }
        this.ended.push(`${origin} ${environmentId}`);
      },
      now: () => this.now + ahead,
      log: (event, about) => this.logs.push(JSON.stringify({ event, ...about })),
    });
    return this.manager;
  }

  async setUp(tenant: string, settings: object = {}): Promise<void> {
    const admin = this.admin(tenant);
    await this.manager.changeProvider(admin, { driver: 'fake', key: `good-key-of-${tenant}` });
    await this.manager.changeSettings(admin, { ...SETTINGS, ...settings });
  }

  person(user: string, tenant = 'acme'): Caller {
    return { tenant, origin: `https://${tenant}.s1.example.com`, user, admin: false };
  }

  admin(tenant = 'acme'): Caller {
    return { ...this.person('admin', tenant), admin: true };
  }

  #requests = 0;
  async start(caller: Caller, more: object = {}): Promise<MachineView> {
    this.#requests += 1;
    return this.manager.start(caller, {
      requestId: `request-${this.#requests}`, size: 'standard', repository: 'github.com/example/app', ...more,
    });
  }

  /** The manager was at work all the while, unless `isAway`. */
  async after(milliseconds: number, isAway = false): Promise<void> {
    this.now += milliseconds;
    if (!isAway) {
      await this.store.beat(this.now);
    }
    this.provider.settle();
    await this.manager.tick();
  }

  /** Let time go by as it does, with the worker looking all the while. */
  async pass(milliseconds: number, step = MINUTE): Promise<void> {
    for (let gone = 0; gone < milliseconds; gone += step) {
      await this.after(step);
    }
  }

  async one(caller: Caller, id: string): Promise<MachineView> {
    const { machines } = await this.manager.list(caller);
    const found = machines.find((it) => it.id === id);
    if (found === undefined) {
      throw new Error('it is not in the list');
    }
    return found;
  }

  async running(caller: Caller, more: object = {}): Promise<MachineView> {
    const { id } = await this.start(caller, more);
    await this.manager.tick();
    return this.one(caller, id);
  }

  async booked(tenant = 'acme'): Promise<number> {
    const found = await this.manager.customer(this.admin(tenant)) as { bookedThisMonthUsd: number };
    return Math.round(found.bookedThisMonthUsd * 100) / 100;
  }

  async stop(): Promise<void> {
    await this.store.close();
  }
}
