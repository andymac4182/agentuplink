/**
 * The list of machines, in the server's Redis.
 *
 * One script writes a record, its places in the indexes, the money booked for
 * it and the check of every limit, so two requests cannot both take the last
 * place.  A record is written only if nobody wrote it since it was read.
 *
 * Every key of a customer starts with `{machines:<namespace>:<tenant>}:`.
 */

import { setTimeout as sleep } from 'node:timers/promises';

import { type RedisClientType, createClient } from '@redis/client';

import type { CustomerSettings } from './customer.ts';
import type { Size } from './driver.ts';
import { MachinesError } from './errors.ts';
import { type MachineRecord, type Stored, isActive } from './machine.ts';

export interface Provider {
  driver: string;
  /** From `Vault.seal`.  Absent for a driver that needs none. */
  sealedKey?: string;
  /** The end of the key, so that an admin knows which it is. */
  keyHint?: string;
  checkedAt: number;
}

/** The customer's own GitHub App. */
export interface GitHubAccount {
  clientId: string;
  sealedKey: string;
  fingerprint: string;
  slug: string;
  name: string;
  author: { name: string; email: string };
  /** Whether machines may push. */
  write: boolean;
  checkedAt: number;
}

/** A customer's own key at an AI provider. */
export interface AiAccount {
  sealedKey: string;
  keyHint: string;
  /** Which admin gave it. */
  by: string;
  checkedAt: number;
}

export interface Customer {
  settings?: CustomerSettings;
  provider?: Provider;
  github?: GitHubAccount;
  /** By the provider's name. */
  ai?: Record<string, AiAccount>;
}

export interface SaveLimits {
  runningPerUser: number | null;
  running: number | null;
  monthlyMicros: number | null;
}

/** Seconds after the last request of the month. */
const YES_KEPT = 90 * 24 * 60 * 60;
const AI_TOKENS_KEPT = 100 * 24 * 60 * 60;
/** The relay waits longer than this for an answer. */
const CHANGE_WITHIN_MS = 5000;

const CHANGE_CUSTOMER = `
  if (redis.call('GET', KEYS[1]) or '') ~= ARGV[1] then return 0 end
  redis.call('SET', KEYS[1], ARGV[2])
  return 1
`;

export const NO_LIMITS: SaveLimits = { runningPerUser: null, running: null, monthlyMicros: null };

export interface Save {
  record: MachineRecord;
  /** The version it was read at, or 0 for a new one. */
  expected: number;
  limits?: SaveLimits;
  /** Added to what the month has booked.  Negative gives back. */
  booked?: { month: string; micros: number };
}

export type Saved =
  | { outcome: 'saved'; version: number }
  /** Someone else wrote it. */
  | { outcome: 'changed' }
  /** This request made a machine before. */
  | { outcome: 'known'; id: string }
  | { outcome: 'limit'; of: 'user' | 'customer' }
  | { outcome: 'budget' };

export interface Changes {
  machines: Stored[];
  cursor: number;
  /** Something the app has not heard of is gone for good: it reads the list again. */
  reset: boolean;
}

/** A machine at the provider with our label, and no record of it here. */
export interface Unknown {
  /** The provider's own name for it. */
  id: string;
  operationId: string;
  seenAt: number;
  createdAt: number;
  size?: Size;
  /** An admin has seen it and wants to keep it. */
  kept?: boolean;
}

export interface Store {
  customer(tenant: string): Promise<Customer>;
  /** `change` may run again, on what someone else has written meanwhile. */
  changeCustomer(tenant: string, change: (customer: Customer) => Customer): Promise<void>;
  tenants(): Promise<string[]>;

  save(change: Save): Promise<Saved>;
  machine(tenant: string, id: string): Promise<Stored | null>;
  /** A user's machines, or everyone's. */
  machines(tenant: string, user: string | null): Promise<{ machines: Stored[]; cursor: number }>;
  changes(tenant: string, user: string | null, after: number): Promise<Changes>;
  due(tenant: string, now: number, most: number): Promise<string[]>;
  /** How many are kept, whatever their state. */
  count(tenant: string): Promise<number>;
  /** Whether a person said that a command may run on each of their machines, without being asked again. */
  saidYes(tenant: string, user: string, what: string): Promise<boolean>;
  sayYes(tenant: string, user: string, what: string, now: number): Promise<void>;
  /** Without `what`, all that the person ever said yes to. */
  takeBackYes(tenant: string, user: string, what?: string): Promise<void>;
  forget(tenant: string, stored: Stored): Promise<boolean>;
  bookedMicros(tenant: string, month: string): Promise<number>;
  /** What agents took from AI providers that month, weighed: all of the customer's, and one machine's. */
  aiTokens(tenant: string, month: string, id: string): Promise<{ all: number; machine: number }>;
  addAiTokens(tenant: string, month: string, id: string, tokens: number): Promise<void>;

  /** Called after every change to a machine, whichever process made it. */
  onChange(listener: (tenant: string, user: string) => void): void;

  unknown(tenant: string): Promise<Unknown[]>;
  saveUnknown(tenant: string, machine: Unknown): Promise<void>;
  forgetUnknown(tenant: string, id: string): Promise<void>;

  /** The one clock that every process sees alike. */
  time(): Promise<number>;

  /** When a manager last wrote that it is at work. */
  lastBeat(): Promise<number | null>;
  beat(now: number): Promise<void>;
}

/*
 * KEYS: 1 record, 2 versions, 3 everyone's, 4 the user's, 5 active, 6 the
 * user's active, 7 due, 8 request, 9 booked in the month.
 * ARGV: 1 id, 2 expected version, 3 record, 4 active, 5 due or '', 6 most for
 * the user or '', 7 most for the customer or '', 8 micros, 9 most micros or '',
 * 10 the channel, 11 what it hears.
 */
const SAVE = `
local version = tonumber(redis.call('HGET', KEYS[1], 'version') or '0')
if ARGV[2] == '0' then
  local known = redis.call('GET', KEYS[8])
  if known then return {'known', known} end
end
if version ~= tonumber(ARGV[2]) then return {'changed'} end
if ARGV[4] == '1' and redis.call('SISMEMBER', KEYS[5], ARGV[1]) == 0 then
  if ARGV[6] ~= '' and redis.call('SCARD', KEYS[6]) >= tonumber(ARGV[6]) then return {'limit', 'user'} end
  if ARGV[7] ~= '' and redis.call('SCARD', KEYS[5]) >= tonumber(ARGV[7]) then return {'limit', 'customer'} end
end
local micros = tonumber(ARGV[8])
if micros ~= 0 then
  if ARGV[9] ~= '' and micros > 0
    and tonumber(redis.call('GET', KEYS[9]) or '0') + micros > tonumber(ARGV[9]) then return {'budget'} end
  redis.call('INCRBY', KEYS[9], ARGV[8])
end
version = redis.call('INCR', KEYS[2])
redis.call('HSET', KEYS[1], 'version', version, 'record', ARGV[3])
redis.call('ZADD', KEYS[3], version, ARGV[1])
redis.call('ZADD', KEYS[4], version, ARGV[1])
if ARGV[4] == '1' then
  redis.call('SADD', KEYS[5], ARGV[1])
  redis.call('SADD', KEYS[6], ARGV[1])
else
  redis.call('SREM', KEYS[5], ARGV[1])
  redis.call('SREM', KEYS[6], ARGV[1])
end
if ARGV[5] == '' then redis.call('ZREM', KEYS[7], ARGV[1]) else redis.call('ZADD', KEYS[7], ARGV[5], ARGV[1]) end
if ARGV[2] == '0' then redis.call('SET', KEYS[8], ARGV[1]) end
redis.call('PUBLISH', ARGV[10], ARGV[11])
return {'saved', tostring(version)}
`;

/* KEYS as in SAVE but 9: the last version forgotten.  ARGV: 1 id, 2 version, 3 user. */
const FORGET = `
if redis.call('HGET', KEYS[1], 'version') ~= ARGV[2] then return 0 end
redis.call('DEL', KEYS[1], KEYS[8])
redis.call('ZREM', KEYS[3], ARGV[1])
redis.call('ZREM', KEYS[4], ARGV[1])
redis.call('SREM', KEYS[5], ARGV[1])
redis.call('SREM', KEYS[6], ARGV[1])
redis.call('ZREM', KEYS[7], ARGV[1])
for _, whose in ipairs({'all', 'user:' .. ARGV[3]}) do
  if tonumber(redis.call('HGET', KEYS[9], whose) or '0') < tonumber(ARGV[2]) then
    redis.call('HSET', KEYS[9], whose, ARGV[2])
  end
end
return 1
`;

/** So that a long list is not one long command. */
const AT_ONCE = 200;

export class RedisStore implements Store {
  readonly #redis: RedisClientType;
  readonly #hears: RedisClientType;
  readonly #namespace: string;
  readonly #listeners: ((tenant: string, user: string) => void)[] = [];

  private constructor(redis: RedisClientType, hears: RedisClientType, namespace: string) {
    this.#redis = redis;
    this.#hears = hears;
    this.#namespace = namespace;
  }

  static async connect(url: string, namespace: string, onError: (error: Error) => void): Promise<RedisStore> {
    const redis = createClient({ url, disableOfflineQueue: true }) as RedisClientType;
    redis.on('error', onError);
    await redis.connect();
    const hears = redis.duplicate();
    hears.on('error', onError);
    await hears.connect();
    const store = new RedisStore(redis, hears, namespace);
    await hears.subscribe(store.#channel(), (message) => {
      const [tenant = '', user = ''] = JSON.parse(message) as string[];
      store.#listeners.forEach((listener) => listener(tenant, user));
    });
    return store;
  }

  async close(): Promise<void> {
    await this.#hears.close();
    await this.#redis.close();
  }

  /** Whether Redis can be asked now. */
  get isReady(): boolean {
    return this.#redis.isReady;
  }

  onChange(listener: (tenant: string, user: string) => void): void {
    this.#listeners.push(listener);
  }

  #channel(): string {
    return `machines:${this.#namespace}:changed`;
  }

  /**
   * One process works at a time.  `false` while another one does.
   * Called again before `seconds` are over, it goes on being this one.
   */
  async lead(who: string, seconds: number): Promise<boolean> {
    const key = `machines:${this.#namespace}:leader`;
    const reply = await this.#redis.eval(`
      local leader = redis.call('GET', KEYS[1])
      if leader and leader ~= ARGV[1] then return 0 end
      redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
      return 1
    `, { keys: [key], arguments: [who, String(seconds)] });
    return reply === 1;
  }

  async stopLeading(who: string): Promise<void> {
    await this.#redis.eval(
      `if redis.call('GET', KEYS[1]) == ARGV[1] then redis.call('DEL', KEYS[1]) end return 1`,
      { keys: [`machines:${this.#namespace}:leader`], arguments: [who] },
    );
  }

  #key(tenant: string, ...parts: string[]): string {
    return `{machines:${this.#namespace}:${tenant}}:${parts.join(':')}`;
  }

  #tenants(): string {
    return `machines:${this.#namespace}:tenants`;
  }

  async customer(tenant: string): Promise<Customer> {
    const found = await this.#redis.get(this.#key(tenant, 'customer'));
    return found === null ? {} : JSON.parse(found) as Customer;
  }

  async changeCustomer(tenant: string, change: (customer: Customer) => Customer): Promise<void> {
    const key = this.#key(tenant, 'customer');
    // First, so that nobody has settings without a worker that looks after them.
    await this.#redis.sAdd(this.#tenants(), tenant);
    const end = Date.now() + CHANGE_WITHIN_MS;
    for (let tries = 0; ; tries += 1) {
      if (tries > 0) {
        if (Date.now() >= end) {
          throw new MachinesError('unavailable', 'Too much is changing here. Try again.');
        }
        // Else one who always comes second would never get a turn.
        await sleep(Math.random() * Math.min(200, 2 ** tries));
      }
      const found = await this.#redis.get(key);
      const next = JSON.stringify(change(found === null ? {} : JSON.parse(found) as Customer));
      // Whole, so a key that an admin has just taken away does not come back.
      if (await this.#redis.eval(CHANGE_CUSTOMER, { keys: [key], arguments: [found ?? '', next] }) === 1) {
        return;
      }
    }
  }

  async tenants(): Promise<string[]> {
    return this.#redis.sMembers(this.#tenants());
  }

  #keysOf(record: MachineRecord, last: string): string[] {
    const { tenant, id } = record;
    const user = encodeURIComponent(record.user);
    return [
      this.#key(tenant, 'machine', id),
      this.#key(tenant, 'version'),
      this.#key(tenant, 'all'),
      this.#key(tenant, 'user', user),
      this.#key(tenant, 'active'),
      this.#key(tenant, 'active', user),
      this.#key(tenant, 'due'),
      this.#key(tenant, 'request', user, record.requestId),
      last,
    ];
  }

  async save({ record, expected, limits = NO_LIMITS, booked }: Save): Promise<Saved> {
    const most = (value: number | null): string => (value === null ? '' : String(value));
    const reply = await this.#redis.eval(SAVE, {
      keys: this.#keysOf(record, this.#key(record.tenant, 'booked', booked?.month ?? 'none')),
      arguments: [
        record.id,
        String(expected),
        JSON.stringify(record),
        isActive(record.state) ? '1' : '0',
        record.dueAt === undefined ? '' : String(record.dueAt),
        most(limits.runningPerUser),
        most(limits.running),
        String(booked?.micros ?? 0),
        most(limits.monthlyMicros),
        this.#channel(),
        JSON.stringify([record.tenant, record.user]),
      ],
    }) as string[];
    const [outcome, value = ''] = reply;
    switch (outcome) {
      case 'saved':
        return { outcome, version: Number(value) };
      case 'changed':
      case 'budget':
        return { outcome };
      case 'known':
        return { outcome, id: value };
      case 'limit':
        return { outcome, of: value === 'user' ? 'user' : 'customer' };
      default:
        throw new Error('Redis gave an answer that this version does not know');
    }
  }

  async #read(tenant: string, ids: string[]): Promise<Stored[]> {
    const found: Stored[] = [];
    for (let at = 0; at < ids.length; at += AT_ONCE) {
      const part = await Promise.all(ids.slice(at, at + AT_ONCE).map((id) => this.machine(tenant, id)));
      found.push(...part.filter((it) => it !== null));
    }
    return found;
  }

  async machine(tenant: string, id: string): Promise<Stored | null> {
    const [record, version] = await this.#redis.hmGet(this.#key(tenant, 'machine', id), ['record', 'version']);
    return record == null || version == null
      ? null
      : { record: JSON.parse(record) as MachineRecord, version: Number(version) };
  }

  #whose(tenant: string, user: string | null): string {
    return user === null ? this.#key(tenant, 'all') : this.#key(tenant, 'user', encodeURIComponent(user));
  }

  async machines(tenant: string, user: string | null): Promise<{ machines: Stored[]; cursor: number }> {
    // Read first: whatever changes from now on has a higher one.
    const cursor = Number(await this.#redis.get(this.#key(tenant, 'version')) ?? 0);
    const ids = await this.#redis.zRange(this.#whose(tenant, user), 0, -1);
    return { machines: await this.#read(tenant, ids), cursor };
  }

  async changes(tenant: string, user: string | null, after: number): Promise<Changes> {
    const cursor = Number(await this.#redis.get(this.#key(tenant, 'version')) ?? 0);
    const ids = after > cursor ? [] : await this.#redis.zRangeByScore(this.#whose(tenant, user), `(${after}`, '+inf');
    const machines = await this.#read(tenant, ids);
    // Read last: one that was forgotten during these reads is not among them.
    const forgotten = await this.#redis.hGet(
      this.#key(tenant, 'forgotten'),
      user === null ? 'all' : `user:${encodeURIComponent(user)}`,
    );
    return after > cursor || after < Number(forgotten ?? 0)
      ? { machines: [], cursor, reset: true }
      : { machines, cursor, reset: false };
  }

  async due(tenant: string, now: number, most: number): Promise<string[]> {
    return this.#redis.zRangeByScore(this.#key(tenant, 'due'), '-inf', now, { LIMIT: { offset: 0, count: most } });
  }

  async count(tenant: string): Promise<number> {
    return this.#redis.zCard(this.#key(tenant, 'all'));
  }

  async forget(tenant: string, { record, version }: Stored): Promise<boolean> {
    const reply = await this.#redis.eval(FORGET, {
      keys: this.#keysOf(record, this.#key(tenant, 'forgotten')),
      arguments: [record.id, String(version), encodeURIComponent(record.user)],
    });
    return reply === 1;
  }

  async bookedMicros(tenant: string, month: string): Promise<number> {
    return Number(await this.#redis.get(this.#key(tenant, 'booked', month)) ?? 0);
  }

  async aiTokens(tenant: string, month: string, id: string): Promise<{ all: number; machine: number }> {
    const [all, machine] = await this.#redis.hmGet(this.#key(tenant, 'ai-tokens', month), ['all', id]);
    return { all: Number(all ?? 0), machine: Number(machine ?? 0) };
  }

  async addAiTokens(tenant: string, month: string, id: string, tokens: number): Promise<void> {
    const key = this.#key(tenant, 'ai-tokens', month);
    await this.#redis.multi().hIncrBy(key, 'all', tokens).hIncrBy(key, id, tokens).expire(key, AI_TOKENS_KEPT).exec();
  }

  async saidYes(tenant: string, user: string, what: string): Promise<boolean> {
    const said = await this.#redis.hGet(this.#key(tenant, 'setup-yes', user), what);
    return said !== null && said !== undefined;
  }

  async sayYes(tenant: string, user: string, what: string, now: number): Promise<void> {
    const key = this.#key(tenant, 'setup-yes', user);
    await this.#redis.multi().hSet(key, what, String(now)).expire(key, YES_KEPT).exec();
  }

  async takeBackYes(tenant: string, user: string, what?: string): Promise<void> {
    const key = this.#key(tenant, 'setup-yes', user);
    await (what === undefined ? this.#redis.del(key) : this.#redis.hDel(key, what));
  }

  async unknown(tenant: string): Promise<Unknown[]> {
    const found = await this.#redis.hGetAll(this.#key(tenant, 'unknown'));
    return Object.values(found).map((it) => JSON.parse(it) as Unknown);
  }

  async saveUnknown(tenant: string, machine: Unknown): Promise<void> {
    await this.#redis.hSet(this.#key(tenant, 'unknown'), machine.id, JSON.stringify(machine));
  }

  async forgetUnknown(tenant: string, id: string): Promise<void> {
    await this.#redis.hDel(this.#key(tenant, 'unknown'), id);
  }

  async time(): Promise<number> {
    const [seconds, micros] = await this.#redis.sendCommand(['TIME']) as [string, string];
    return Number(seconds) * 1000 + Math.floor(Number(micros) / 1000);
  }

  async lastBeat(): Promise<number | null> {
    const found = await this.#redis.get(`machines:${this.#namespace}:beat`);
    return found === null ? null : Number(found);
  }

  async beat(now: number): Promise<void> {
    await this.#redis.set(`machines:${this.#namespace}:beat`, String(now));
  }
}
