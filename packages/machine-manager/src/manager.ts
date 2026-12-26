/**
 * Decides what happens to each machine.
 *
 * A request only writes down what is wanted.  The worker then asks the
 * provider, and writes down what came of it.  So a request answers at once,
 * and what was begun goes on after a restart.
 */

import { createHash, randomBytes } from 'node:crypto';
import { EventEmitter, once } from 'node:events';
import type { IncomingMessage, ServerResponse } from 'node:http';

import {
  type CustomerSettings, type Limits, type NamedSize, allows, fields, imageOf, settingsOf, sizeValuesOf, startOf, text,
} from './customer.ts';
import {
  type DriverDescription, DriverError, type Image, type Machine, type MachineDriver, listAll,
} from './driver.ts';
import { type Verdict, mayGo } from './disposal.ts';
import { MachinesError } from './errors.ts';
import { type AccessBoot, MACHINE_ACCESS, type GitSaid, gitSaid } from './git.ts';
import { MACHINE_SETUP, SETUP_FOR, type Setup, type SetupSaid, isPlain, yesTo } from './setup.ts';
import { type AppAbout, GitHubApp, GitHubError, type Reach, fingerprintOf, isPrivateKey } from './github.ts';
import {
  type Event, type MachineRecord, type MachineView, type Reason, type Say, type Stored, microsFor, next, usedSince, view,
} from './machine.ts';
import { type AiProvider, AiRefused, Agents, KeyRefused, Watches, answerInFull, anthropic, isTaken, passOn, weigh } from './ai.ts';
import type { Vault } from './secrets.ts';
import { type Size, type SizeValues, type Sizing, sizeValues } from './size.ts';
import { type Findings, LOOK, findingsOf } from './unsaved.ts';
import { type AiAccount, type Customer, type GitHubAccount, NO_LIMITS, type Provider, type Save, type SaveLimits, type Store, type Unknown } from './store.ts';

const SECOND = 1000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

/** A machine that says it is busy says so again within this. */
const BUSY_FOR = 10 * MINUTE;
/** A provider that has no room, or does not answer, gets this long. */
const GIVE_UP_AFTER = 30 * MINUTE;
/**
 * After this long with no manager, or whenever Redis goes back in time, the
 * list may be an older copy, and what a pause found on a machine may be old.
 */
const AWAY = 2 * MINUTE;
const BEAT = 10 * SECOND;
/** How long an app can still learn that a machine is gone. */
const RECORD_KEPT = DAY;
/** For the look for unsaved work: before a pause, and while a person waits. */
const LOOK_SECONDS = 60;
const LOOK_SECONDS_ASKED = 20;
/** What a look found is good for this long from when it began.  An older one is no reason to delete. */
const LOOK_GOOD_FOR = (LOOK_SECONDS + 40) * SECOND;
/** Longer than a provider takes to pause or delete a machine, or to say that it did not. */
const CLAIM_FOR = 2 * MINUTE;
/** How long a machine that was paused to be deleted may go without another look: its remote may change. */
const FROZEN_FOR = HOUR;
const LONGEST_RETRY = 5 * MINUTE;
const ATTEMPTS = 8;
/** GitHub ends a token after an hour.  A machine gets the next one well before. */
const TOKEN_USED_FOR = 40 * MINUTE;
const TICKET_FOR = MINUTE;
const GIT_SECONDS = 30;
const SETUP_TRIES = 4;
const DUE_AT_ONCE = 200;
/** A running machine is looked at no more often than this. */
const SOONEST = 30 * SECOND;

export interface Caller {
  tenant: string;
  /** The tenant's own address, without a slash at its end. */
  origin: string;
  user: string;
  admin: boolean;
}

export interface DriverFactory {
  needsKey: boolean;
  open(key: string | undefined): MachineDriver;
}

export type Log = (event: string, about: Record<string, string | number>) => void;

export interface ManagerOptions {
  store: Store;
  vault: Vault;
  /** Tells the machines of this server from another's at the same provider. */
  installation: string;
  drivers: Record<string, DriverFactory>;
  /** What a machine is given to join with, and to fetch its repository. */
  boot(record: MachineRecord, git: AccessBoot): string;
  /** Signs what a machine can swap for its tokens.  Without it machines only fetch what is public. */
  accessTicket?(record: MachineRecord, ticket: string, expiresAt: number): string;
  /** Signs what a machine shows to ask an AI provider something, while its present run lasts. */
  aiToken?(record: MachineRecord, expiresAt: number): string;
  /** By the names that machines and admins use. */
  ai?: Record<string, AiProvider>;
  github?: GitHubServer;
  /** Tell the relay that a machine which had joined is gone.  Asked again if it fails. */
  ended?(record: MachineRecord): Promise<void>;
  now?: () => number;
  log?: Log;
  /** How far ahead the time is set at which a machine stops by itself. */
  windowMs?: number;
  /** How often an AI request that goes on is checked again. */
  lookAgainMs?: number;
  /** Requests to one customer's provider at the same time. */
  atOnce?: number;
}

/** GitHub itself, or a customer's own server of it. */
export interface GitHubServer {
  /** As in the name of a repository. */
  host: string;
  api: string;
  /** Where git finds it. */
  web: string;
}

const GITHUB: GitHubServer = { host: 'github.com', api: 'https://api.github.com', web: 'https://github.com' };

/** What a machine gets for its ticket. */
export interface MachineAccess {
  git?: {
    token: string;
    expiresAt: number;
    /** Where the machine ends it. */
    api: string;
    author: { name: string; email: string };
  };
  ai?: { token: string; expiresAt: number };
  /** GitHub did not answer, so it is worth asking again. */
  isPart?: true;
}

export interface AiQuestion {
  tenant: string;
  user: string;
  id: string;
  /** Of the token: when the machine was started or resumed. */
  run: number;
  /** Which provider. */
  name: string;
  /** What to ask there, with its query. */
  path: string;
  request: IncomingMessage;
  response: ServerResponse;
}

/** Whether a machine may still use what was handed to it. */
const mayReach = ({ state, cause }: MachineRecord): boolean => state === 'running' && cause !== 'person_left';

interface Account {
  driver: MachineDriver;
  can: DriverDescription;
  provider: Provider;
}

interface Asked {
  /** The version the app last saw.  It is told if there is a newer one. */
  version?: number;
  /** What the person was told about and wants anyway. */
  confirmed?: readonly string[];
}

/** What the vault knows the App's key by, beside the names of providers. */
const GITHUB_KEY = 'github-app';
const aiKey = (name: string): string => `ai:${name}`;
/** Requests of one machine to an AI provider. */
const AI_AT_ONCE = 64;
const FIRST_LOOK_MS = 10 * SECOND;

/** What takes longer counts as failed, whatever comes of it later. */
async function within<T>(milliseconds: number, work: Promise<T>): Promise<T> {
  const late = Promise.withResolvers<never>();
  const timer = setTimeout(() => late.reject(new Error('it took too long')), milliseconds);
  return Promise.race([work, late.promise]).finally(() => clearTimeout(timer));
}

/** What of the settings a provider has to be able to give. */
/** Saved before providers were asked, so nobody knows what a machine costs. */
const isFromBefore = ({ ownSizes, sizes }: Partial<CustomerSettings>): boolean => (
  ownSizes === undefined || Object.values(sizes ?? {}).some(({ usdPerHour }: Partial<NamedSize>) => usdPerHour === undefined)
);

const savedBefore = (): MachinesError => (
  new MachinesError('settings_outdated', 'An admin has to open the settings for cloud machines and save them once more.')
);

const wishes = (settings?: CustomerSettings): string => JSON.stringify([settings?.image, settings?.sizes]);

const monthOf = (now: number): string => new Date(now).toISOString().slice(0, 7);

const REASONS: Partial<Record<DriverError['code'], Reason>> = {
  quota: 'provider_quota',
  no_capacity: 'provider_busy',
  rate_limited: 'provider_busy',
  unauthorized: 'provider_refused',
  rejected: 'provider_refused',
  unsupported: 'provider_refused',
  conflict: 'provider_refused',
};

/** Trying again changes nothing. */
const FINAL: ReadonlySet<DriverError['code']> = new Set(['rejected', 'unauthorized', 'unsupported', 'conflict']);

function driverError(error: unknown): DriverError {
  return error instanceof DriverError ? error : new DriverError('unavailable', 'the provider could not be asked');
}

/** An operation's name holds the ID that its machine has in the list. */
const idOf = (operationId: string): string => operationId.replace(/^m-/u, '');

/** What an admin sees of a machine that the list does not have. */
export interface UnknownView {
  id: string;
  createdAt: string;
  seenAt: string;
  size: Size | null;
  kept: boolean;
}

const unknownView = ({ id, createdAt, seenAt, size, kept }: Unknown): UnknownView => ({
  // A provider's own name can have any form.
  id: createHash('sha256').update(id).digest('hex').slice(0, 20),
  createdAt: new Date(createdAt).toISOString(),
  seenAt: new Date(seenAt).toISOString(),
  size: size ?? null,
  kept: kept === true,
});

/** A record without the fields named. */
function without<K extends keyof MachineRecord>(record: MachineRecord, ...names: K[]): Omit<MachineRecord, K> {
  const copy = { ...record };
  for (const name of names) {
    delete copy[name];
  }
  return copy;
}

export class Manager {
  readonly #options: ManagerOptions;
  readonly #store: Store;
  readonly #now: () => number;
  readonly #ai: Record<string, AiProvider>;
  /** Requests to AI providers that go on, by machine. */
  readonly #agents = new Agents();
  readonly #watches: Watches;
  readonly #asking = new Map<string, number>();
  readonly #log: Log;
  readonly #window: number;
  readonly #changed = new EventEmitter().setMaxListeners(0);
  readonly #accounts = new Map<string, Account>();
  /** Machines the worker is asking a provider about. */
  readonly #working = new Set<string>();
  /** Customers whose turn is not over, so that a slow provider holds up only its own. */
  readonly #turns = new Set<string>();
  readonly #created = new Map<string, number[]>();
  /** The newest that this manager has seen of what managers write while at work. */
  #beatAt = 0;

  constructor(options: ManagerOptions) {
    this.#options = options;
    this.#store = options.store;
    this.#now = options.now ?? Date.now;
    this.#log = options.log ?? (() => {});
    this.#ai = options.ai ?? { anthropic: anthropic() };
    this.#watches = new Watches(options.lookAgainMs);
    this.#window = options.windowMs ?? 30 * MINUTE;
    this.#store.onChange((tenant, user) => {
      this.#changed.emit(tenant);
      this.#changed.emit(`${tenant}\0${user}`);
    });
  }

  // What people ask

  async options(caller: Caller): Promise<unknown> {
    const { settings } = await this.#store.customer(caller.tenant);
    const account = await this.#account(caller.tenant);
    // Else an app could not show an admin where to set them up.
    const isAdmin = caller.admin;
    if (settings === undefined || account === null) {
      return { available: false, isAdmin };
    }
    return {
      available: true,
      isAdmin,
      provider: account.provider.driver,
      pauseKeeps: account.can.pause?.keeps ?? null,
      sizes: isFromBefore(settings) ? [] : Object.entries(settings.sizes).map(([name, { usdPerHour, values: _, ...size }]) => ({
        name, ...size, estimatedUsdPerHour: usdPerHour,
      })),
      ownSizes: !isFromBefore(settings) && settings.ownSizes,
      // Their machines go on, and an app says why there are no new ones.
      ...(isFromBefore(settings) ? { needsSaving: true } : {}),
      pricesCheckedOn: account.can.pricesCheckedOn,
      repositories: settings.repositories,
      limits: settings.limits,
      idleMinutes: settings.idleMinutes,
      keepDays: settings.keepDays,
    };
  }

  /**
   * The provider's own inputs for a size, with the limits and the price that
   * hold for what they are set to.  An app asks again after each change.
   */
  async size(caller: Caller, body: unknown): Promise<unknown> {
    const given = fields(body, 'the request', ['values', 'image']);
    const { settings } = await this.#store.customer(caller.tenant);
    const account = await this.#account(caller.tenant);
    if (given['image'] !== undefined) {
      this.#adminOnly(caller);
    }
    const image = given['image'] === undefined ? settings?.image : imageOf(given['image']);
    if (account === null || image === undefined) {
      throw new MachinesError('not_set_up', 'An admin has to add a provider account and settings first.');
    }
    if (!caller.admin && settings !== undefined && isFromBefore(settings)) {
      throw savedBefore();
    }
    if (!caller.admin && settings?.ownSizes !== true) {
      throw new MachinesError('forbidden', 'An admin has chosen the sizes.');
    }
    const { inputs, changed, size, usdPerHour } = await this.#sizing(
      account.driver, image, sizeValuesOf(given['values'] ?? {}, 'values'),
    );
    return {
      inputs, changed, size,
      estimatedUsdPerHour: usdPerHour,
      pricesCheckedOn: account.can.pricesCheckedOn,
      limitUsdPerHour: settings?.limits.usdPerHour ?? null,
    };
  }

  /** The same request again answers with the machine it made. */
  async start(caller: Caller, body: unknown): Promise<MachineView> {
    const wanted = startOf(body);
    const { settings } = await this.#store.customer(caller.tenant);
    const account = await this.#account(caller.tenant);
    if (settings === undefined || account === null) {
      throw new MachinesError('not_set_up', 'An admin has to add a provider account and settings first.');
    }
    if (!allows(settings, wanted.repository)) {
      throw new MachinesError('repository_not_allowed', 'An admin has to allow this repository first.');
    }
    const { values, usdPerHour, ...size } = await this.#sizeOf(account.driver, settings, wanted.size);
    if (usdPerHour > (settings.limits.usdPerHour ?? Infinity)) {
      throw new MachinesError('limit_reached', 'This size costs more than an admin allows for one machine.', {
        limitUsdPerHour: settings.limits.usdPerHour,
      });
    }
    const now = this.#now();
    const id = randomBytes(10).toString('hex');
    const microsPerHour = Math.ceil(usdPerHour * 1_000_000);
    const record: MachineRecord = {
      id,
      tenant: caller.tenant,
      user: caller.user,
      requestId: wanted.requestId,
      state: 'creating',
      createdAt: now,
      updatedAt: now,
      ...(typeof wanted.size === 'string' ? { sizeName: wanted.size } : {}),
      size,
      sizeValues: values,
      repository: wanted.repository,
      ...(wanted.branch === undefined ? {} : { branch: wanted.branch }),
      ...(wanted.prompt === undefined ? {} : { prompt: wanted.prompt }),
      ...(wanted.startedFrom === undefined ? {} : { startedFrom: wanted.startedFrom }),
      worktrees: settings.worktreesPerMachine,
      origin: caller.origin,
      provider: account.provider.driver,
      operationId: `m-${id}`,
      activeAt: now,
      busy: false,
      microsPerHour,
      spentMicros: 0,
      tries: 0,
      dueAt: now,
    };
    const micros = microsFor(record, this.#window);
    const month = monthOf(now);
    record.booking = { month, micros };
    const saved = await this.#store.save({
      record, expected: 0, limits: this.#limits(settings.limits), booked: { month, micros },
    });
    switch (saved.outcome) {
      case 'saved':
        return view({ record, version: saved.version }, now);
      case 'known': {
        const known = await this.#store.machine(caller.tenant, saved.id);
        if (known === null) {
          throw new MachinesError('changed', 'That machine is gone. Ask again with a new request.');
        }
        return view(known, now);
      }
      default:
        throw this.#refusal(saved, settings.limits);
    }
  }

  async list(caller: Caller, everyone = false): Promise<{ machines: MachineView[]; cursor: number }> {
    const { machines, cursor } = await this.#store.machines(caller.tenant, this.#whose(caller, everyone));
    const now = this.#now();
    return { machines: machines.map((it) => view(it, now, everyone)), cursor };
  }

  /** Waits for a change after `after`, for at most `waitMs`. */
  async changes(
    caller: Caller,
    { after, everyone = false, waitMs = 0, signal }:
    { after: number; everyone?: boolean; waitMs?: number; signal?: AbortSignal },
  ): Promise<{ machines: MachineView[]; cursor: number; reset: boolean }> {
    const whose = this.#whose(caller, everyone);
    const event = whose === null ? caller.tenant : `${caller.tenant}\0${whose}`;
    const ended = AbortSignal.any([AbortSignal.timeout(waitMs), ...(signal === undefined ? [] : [signal])]);
    for (;;) {
      // Listen first, so that nothing falls between the two.
      const told = once(this.#changed, event, { signal: ended }).then(() => true, () => false);
      const found = await this.#store.changes(caller.tenant, whose, after);
      if (found.reset || found.machines.length > 0 || waitMs === 0 || !(await told)) {
        const now = this.#now();
        return { ...found, machines: found.machines.map((it) => view(it, now, everyone)) };
      }
    }
  }

  async pause(caller: Caller, id: string, asked: Asked = {}): Promise<MachineView> {
    const account = await this.#account(caller.tenant);
    return this.#ask(caller, id, asked, ({ record }, now) => {
      if (record.state === 'paused' || record.state === 'pausing') {
        // Their word is the last one: nothing calls it off or resumes it any more.
        const isSettled = record.thenResume !== true
          && (record.state === 'paused' || record.cause === 'asked' || record.cause === 'person_left');
        return isSettled ? null : { record: {
          ...without(record, 'thenResume') as MachineRecord, reason: 'asked',
          ...(record.state === 'paused' ? {} : { cause: 'asked' }),
        } };
      }
      if (account?.can.pause == null) {
        throw new MachinesError('unsupported', 'This provider cannot pause a machine.');
      }
      this.#checkBusy(record, now, asked);
      return { record: this.#pausing(record, 'asked', now) };
    });
  }

  async resume(caller: Caller, id: string, asked: Asked = {}): Promise<MachineView> {
    const { settings } = await this.#store.customer(caller.tenant);
    return this.#ask(caller, id, asked, ({ record }, now) => {
      if (record.state === 'running') {
        // They are told that it runs, so nothing that was asked before may stop it now.
        return { record: this.#scheduled(this.#used(record, now), settings) };
      }
      if (record.state === 'resuming' || record.state === 'creating') {
        return null;
      }
      if (record.state === 'pausing') {
        return { record: this.#calledOff(record, now, settings) };
      }
      return this.#resuming(record, now, settings?.limits);
    });
  }

  /**
   * Someone uses the machine, so it is not idle.  A pause for that reason is
   * called off, or the machine resumes right after it.
   */
  /**
   * What the machine's own person says to what its repository wants to run.  An
   * admin cannot say it for them: it runs beside their sign-ins.
   */
  async answerSetup(caller: Caller, id: string, body: unknown): Promise<MachineView> {
    const given = fields(body, 'the answer', ['command', 'run', 'remember']);
    const command = text(given['command'], 'command', 5000);
    const { run, remember = false } = given;
    if (typeof run !== 'boolean' || typeof remember !== 'boolean') {
      throw new MachinesError('invalid', 'run and remember must be true or false');
    }
    const { settings } = await this.#store.customer(caller.tenant);
    let repository = '';
    const answer = await this.#ask(caller, id, {}, ({ record }, now) => {
      const { setup, git = { tries: 0 } } = record;
      if (record.user !== caller.user) {
        throw new MachinesError('forbidden', 'Only the person of this machine can say that.');
      }
      if (setup === undefined || setup.command !== command) {
        throw new MachinesError('changed', 'The repository wants to run something else now. Look again.');
      }
      if (setup.state === 'unsupported') {
        throw new MachinesError('unsupported', 'This provider cannot run it apart from the machine’s sign-ins.');
      }
      if (record.state === 'deleting' || record.state === 'deleted' || record.state === 'failed') {
        throw new MachinesError('changed', 'This machine is gone.');
      }
      ({ repository } = record);
      const isUnderWay = setup.state === 'approved' || setup.state === 'running';
      if (isUnderWay || (!run && setup.state !== 'asks')) {
        return null;
      }
      const next = { ...record, setup: { state: run ? 'approved' : 'skipped', command } as const, git: { ...git, nextAt: now, plan: (git.plan ?? 0) + 1 } };
      return { record: record.state === 'running' ? this.#scheduled(this.#used(next, now), settings) : next };
    });
    const what = yesTo(repository, command);
    if (!run) {
      await this.#store.takeBackYes(caller.tenant, caller.user, what);
    } else if (remember) {
      await this.#store.sayYes(caller.tenant, caller.user, what, this.#now());
    }
    return answer;
  }

  async extend(caller: Caller, id: string, asked: Asked = {}): Promise<MachineView> {
    const { settings } = await this.#store.customer(caller.tenant);
    let isTooLate = false;
    const answer = await this.#ask(caller, id, asked, ({ record }, now) => {
      isTooLate = false;
      if (record.state === 'running') {
        return { record: this.#scheduled(this.#used(record, now), settings) };
      }
      if (record.state === 'creating' || record.state === 'resuming') {
        // It counts as used from when it runs.
        return null;
      }
      if (record.thenResume === true) {
        return record.state === 'pausing' ? { isNews: false, record: this.#used(record, now) } : null;
      }
      if (record.state === 'pausing' && record.cause === 'idle') {
        return { record: this.#calledOff(record, now, settings) };
      }
      if (record.state === 'deleting' && record.said?.wasTold === false) {
        // It goes only if nobody uses it, so it is kept, unless the provider was asked already.
        isTooLate = record.claimedUntil !== undefined;
        return { isNews: false, record: this.#used(record, now) };
      }
      throw new MachinesError('changed', record.state === 'pausing'
        ? 'This machine is being paused. Resume it to go on.'
        : 'Only a running machine can be kept running.');
    });
    if (isTooLate) {
      throw new MachinesError('changed', 'This machine is being deleted.');
    }
    return answer;
  }

  async remove(caller: Caller, id: string, asked: Asked = {}): Promise<MachineView> {
    const isTold = asked.confirmed?.includes('unsaved_work') === true;
    const before = await this.#store.machine(caller.tenant, id);
    const found = before === null || isTold || !this.#mayTouch(caller, before.record) ? {}
      : await this.#lookNow(before.record);
    return this.#ask(caller, id, asked, ({ record }, now) => {
      if (record.state === 'deleting' && isTold && record.said?.wasTold === false) {
        // Now it goes whatever is on it.
        return { record: { ...record, said: { by: caller.user, at: now, wasTold: true } } };
      }
      if (record.state === 'deleting' || record.state === 'deleted') {
        return null;
      }
      this.#checkBusy(record, now, asked);
      const hasStarted = record.runningSince !== undefined || record.pausedAt !== undefined
        // It joined or has a name there, so it may run, though the provider has not said so yet.
        || record.environmentId !== undefined || record.providerId !== undefined;
      // It was another machine that was looked at, if this one has run or paused since.
      const isSame = before?.record.state === record.state && before.record.pausedAt === record.pausedAt
        // Whoever came to it meanwhile was told that it goes on.
        && before.record.uses === record.uses;
      // What was saved when it paused may be gone from its remote since.
      const isEmpty = isSame && record.state === 'running' && found.unsaved === 0;
      if (hasStarted && !isTold && !isEmpty) {
        throw new MachinesError('unsaved_work', 'This machine may hold work that is nowhere else.', {
          unsaved: (isSame ? found.unsaved : undefined) ?? null, work: (isSame ? found.work : undefined) ?? [],
          ...(record.state === 'paused' && record.pausedAt !== undefined
            ? { asOf: new Date(record.pausedAt).toISOString() } : {}),
        });
      }
      const said: Say = { by: caller.user, at: now, wasTold: isTold };
      // The provider may have made it after all.
      return { record: this.#to(without(record, 'cleaned') as MachineRecord, 'delete', { said, reason: 'asked', dueAt: now }) };
    });
  }

  /** What would be lost with it now, as far as anyone can tell. */
  async #lookNow(record: MachineRecord): Promise<Findings> {
    const driver = (await this.#account(record.tenant))?.driver;
    if (driver === undefined || record.providerId === undefined) {
      return {};
    }
    if (record.state === 'running') {
      return this.#isBusy(record, this.#now()) ? {} : this.#look(record, driver, LOOK_SECONDS_ASKED);
    }
    if (record.state !== 'paused') {
      return {};
    }
    const { unsaved, work } = record;
    const isProved = unsaved !== 0 || await this.#isPausedSince(record, driver);
    return isProved ? { ...(unsaved === undefined ? {} : { unsaved }), ...(work === undefined ? {} : { work }) } : {};
  }

  /** Whether it has not run since the pause that the record speaks of. */
  async #isPausedSince(record: MachineRecord, driver: MachineDriver): Promise<boolean> {
    try {
      const { state, generation } = await driver.get(record.providerId ?? '');
      return state === 'paused' && generation !== undefined && generation === record.generation;
    } catch {
      return false;
    }
  }

  // What the server says

  /** What T3 Code on a machine said: who it is, and whether an agent works. */
  async report(tenant: string, id: string, body: unknown): Promise<void> {
    const { busy, environmentId } = fields(body, 'the report', ['busy', 'environmentId']);
    if (busy !== undefined && typeof busy !== 'boolean') {
      throw new MachinesError('invalid', 'busy must be true or false');
    }
    const joined = environmentId === undefined ? {} : { environmentId: text(environmentId, 'environmentId', 255) };
    const { settings } = await this.#store.customer(tenant);
    await this.#change(tenant, id, ({ record }, now) => {
      const isNews = environmentId !== undefined && record.environmentId !== environmentId;
      // It says so with every step of an agent.
      const isKnown = busy === undefined || (record.busy === busy && (!busy || now - record.activeAt < MINUTE));
      if (!isNews && isKnown) {
        return null;
      }
      const known = { ...record, ...joined };
      if (busy === undefined || isKnown) {
        return { record: known };
      }
      switch (record.state) {
        case 'paused':
          // Sent before the pause or after it, it is about work that the pause did not see.
          return !busy || (!isNews && record.unsaved === undefined) ? (isNews ? { record: known } : null)
            : { record: without(known, 'unsaved', 'work') as MachineRecord };
        case 'deleted':
          // It is there all the same, and has work that nobody was told of.
          return record.said?.wasTold === false && usedSince(record) === 0
            ? { record: { ...this.#used(known, now), activeAt: record.activeAt } } : isNews ? { record: known } : null;
        case 'failed':
          return isNews ? { record: known } : null;
        case 'pausing': {
          // An agent that just stopped was at work until now.
          const isBack = record.cause === 'idle' || (busy && (record.cause === 'budget_reached' || record.cause === 'longest_run'));
          return isBack && (busy || record.claimedUntil === undefined)
            ? { record: this.#calledOff({ ...known, busy }, now, settings) }
            : { record: { ...this.#used(known, now), busy } };
        }
        case 'deleting':
          return { record: { ...this.#used(known, now), busy } };
        default:
          return { record: this.#scheduled({ ...this.#used(known, now), busy }, settings) };
      }
    });
  }

  /** Someone was taken off: nothing of theirs goes on running. */
  async personLeft(tenant: string, user: string): Promise<void> {
    await this.#store.takeBackYes(tenant, user);
    const account = await this.#account(tenant);
    const { machines } = await this.#store.machines(tenant, user);
    for (const { record } of machines) {
      await this.#change(tenant, record.id, ({ record: found }, now) => {
        const isOnItsWay = found.state === 'resuming' || found.state === 'creating';
        if (found.state === 'pausing' || (found.state === 'paused' && found.thenResume === true)) {
          // Nobody is there to come back to it.
          return { record: {
            ...without(found, 'thenResume') as MachineRecord, reason: 'person_left',
            ...(found.state === 'paused' ? {} : { cause: 'person_left' }),
          } };
        }
        if (account?.can.pause == null || (found.state !== 'running' && !isOnItsWay)) {
          return null;
        }
        // One that is on its way is paused once it runs.
        return isOnItsWay
          ? { record: { ...found, reason: 'person_left', cause: 'person_left' } }
          : { record: this.#pausing(found, 'person_left', now) };
      });
    }
  }

  // What admins do

  async customer(caller: Caller): Promise<unknown> {
    this.#adminOnly(caller);
    const { settings, provider, github, ai = {} } = await this.#store.customer(caller.tenant);
    const month = monthOf(this.#now());
    return {
      settings: settings === undefined ? null : await this.#shown(caller.tenant, settings),
      ...(settings !== undefined && isFromBefore(settings) ? { needsSaving: true } : {}),
      provider: provider === undefined ? null : {
        driver: provider.driver,
        keyHint: provider.keyHint ?? null,
        checkedAt: new Date(provider.checkedAt).toISOString(),
      },
      github: github === undefined ? null : {
        app: github.name,
        slug: github.slug,
        clientId: github.clientId,
        keyFingerprint: github.fingerprint,
        write: github.write,
        checkedAt: new Date(github.checkedAt).toISOString(),
      },
      ai: Object.fromEntries(Object.entries(ai).map(([name, { keyHint, by, checkedAt }]) => (
        [name, { keyHint, by, checkedAt: new Date(checkedAt).toISOString() }]
      ))),
      aiTokensThisMonth: (await this.#store.aiTokens(caller.tenant, month, '')).all,
      // An admin has to look at these.
      unknownMachines: (await this.#store.unknown(caller.tenant)).filter(({ kept }) => kept !== true).length,
      bookedThisMonthUsd: (await this.#store.bookedMicros(caller.tenant, month)) / 1_000_000,
      // What an admin can choose from here.
      offers: {
        providers: Object.entries(this.#options.drivers).map(([driver, { needsKey }]) => ({ driver, needsKey })),
        ai: Object.entries(this.#ai).map(([name, { title }]) => ({ name, title })),
      },
    };
  }

  async changeSettings(caller: Caller, body: unknown): Promise<unknown> {
    this.#adminOnly(caller);
    const wanted = settingsOf(body);
    const account = await this.#account(caller.tenant);
    if (account === null && Object.keys(wanted.sizes).length > 0) {
      throw new MachinesError('not_set_up', 'Add a provider account first: it says which sizes there are.');
    }
    const settings: CustomerSettings = {
      ...wanted, sizes: account === null ? {} : await this.#named(account.driver, wanted.image, wanted.sizes),
    };
    await this.#store.changeCustomer(caller.tenant, (customer) => {
      if (customer.provider?.driver !== account?.provider.driver) {
        throw new MachinesError('changed', 'Someone else has just changed the provider. Look again.');
      }
      return { ...customer, settings };
    });
    return this.customer(caller);
  }

  /** The key is tried before it takes over from the one there is. */
  async changeProvider(caller: Caller, body: unknown): Promise<unknown> {
    this.#adminOnly(caller);
    const given = fields(body, 'the provider', ['driver', 'key', 'otherAccount']);
    const name = text(given['driver'], 'driver', 40);
    const factory = Object.hasOwn(this.#options.drivers, name) ? this.#options.drivers[name] : undefined;
    if (factory === undefined) {
      throw new MachinesError('invalid', 'This server has no provider of this name.');
    }
    if (!factory.needsKey && given['key'] !== undefined) {
      throw new MachinesError('invalid', 'This provider takes no key.');
    }
    const key = factory.needsKey ? text(given['key'], 'key', 4096) : undefined;
    const customer = await this.#store.customer(caller.tenant);
    if (customer.provider !== undefined && customer.provider.driver !== name) {
      await this.#noMachines(caller.tenant);
    }
    const driver = factory.open(key);
    let there: Machine[];
    try {
      // Free, and changes nothing.
      there = await listAll(driver, this.#owner(caller.tenant));
    } catch (error) {
      const { code } = driverError(error);
      throw FINAL.has(code)
        ? new MachinesError('provider_refused', 'The provider refused this key.')
        : new MachinesError('provider_unavailable', 'The provider did not answer. The key was not saved.');
    }
    if (given['otherAccount'] !== true) {
      const { machines } = await this.#store.machines(caller.tenant, null);
      const ours = machines.flatMap(({ record }) => (record.cleaned === true ? [] : record.providerId ?? []));
      // Else every machine would count as gone, and leave its person's list.
      if (ours.length > 0 && !there.some(({ id }) => ours.includes(id))) {
        throw new MachinesError('machines_exist', 'This key shows none of the machines there are. Is it from another account?', {
          machines: ours.length,
        });
      }
    }
    const { settings } = customer;
    // Those from before stay as they are until an admin saves them.
    const sizes = settings === undefined || isFromBefore(settings) ? settings?.sizes ?? {} : await this.#named(driver, settings.image, Object.fromEntries(
      Object.entries(settings.sizes).map(([size, { values }]) => [size, values]),
    ));
    const provider: Provider = {
      driver: name,
      checkedAt: this.#now(),
      ...(key === undefined ? {} : {
        sealedKey: this.#options.vault.seal(caller.tenant, name, key),
        keyHint: key.length >= 16 ? key.slice(-4) : '',
      }),
    };
    await this.#store.changeCustomer(caller.tenant, (found) => {
      if (found.provider?.sealedKey !== customer.provider?.sealedKey || found.provider?.driver !== customer.provider?.driver) {
        throw new MachinesError('changed', 'Someone else has just changed the provider. Look again.');
      }
      if (wishes(found.settings) !== wishes(customer.settings)) {
        throw new MachinesError('changed', 'Someone else has just changed the sizes. Look again.');
      }
      return { ...found, provider, ...(found.settings === undefined ? {} : { settings: { ...found.settings, sizes } }) };
    });
    return this.customer(caller);
  }

  /** Machines at the provider that the list does not have. */
  async unknown(caller: Caller): Promise<{ machines: UnknownView[] }> {
    this.#adminOnly(caller);
    const found = await this.#store.unknown(caller.tenant);
    return { machines: found.sort((a, b) => a.createdAt - b.createdAt).map(unknownView) };
  }

  async keepUnknown(caller: Caller, id: string): Promise<UnknownView> {
    const found = await this.#unknownOne(caller, id);
    const kept = { ...found, kept: true };
    await this.#store.saveUnknown(caller.tenant, kept);
    return unknownView(kept);
  }

  /** Nobody can say what is on it, so an admin has to say that it may go. */
  async removeUnknown(caller: Caller, id: string, asked: Asked = {}): Promise<void> {
    const found = await this.#unknownOne(caller, id);
    if (!asked.confirmed?.includes('unsaved_work')) {
      throw new MachinesError('unsaved_work', 'This machine may hold work that is nowhere else.', {
        unsaved: null, work: [],
      });
    }
    const listed = await this.#store.machine(caller.tenant, idOf(found.operationId));
    const account = await this.#account(caller.tenant);
    if (account === null || (listed !== null && listed.record.cleaned !== true)) {
      throw new MachinesError('changed', 'The list has this machine again.');
    }
    try {
      await this.#erase(account.driver, found.id);
    } catch (error) {
      this.#log('provider_error', { tenant: caller.tenant, state: 'unknown', code: driverError(error).code });
      throw new MachinesError('provider_unavailable', 'The provider did not delete it. Try again.');
    }
    await this.#store.forgetUnknown(caller.tenant, found.id);
  }

  async #unknownOne(caller: Caller, id: string): Promise<Unknown> {
    this.#adminOnly(caller);
    const found = (await this.#store.unknown(caller.tenant)).find((it) => unknownView(it).id === id);
    if (found === undefined) {
      throw new MachinesError('not_found', 'There is no such machine.');
    }
    return found;
  }

  async removeProvider(caller: Caller): Promise<void> {
    this.#adminOnly(caller);
    await this.#noMachines(caller.tenant);
    await this.#store.changeCustomer(caller.tenant, ({ provider: _, ...customer }) => customer);
  }

  async #noMachines(tenant: string): Promise<void> {
    const { machines } = await this.#store.machines(tenant, null);
    const left = machines.filter(({ record }) => record.cleaned !== true).length
      + (await this.#store.unknown(tenant)).length;
    if (left > 0) {
      throw new MachinesError('machines_exist', 'Machines of this account still exist.', { machines: left });
    }
  }

  // The worker

  /** Do everything that is due.  Resolves when it has been tried once. */
  async tick(): Promise<void> {
    await this.#checkList();
    await this.#eachTenant('tick', (tenant) => this.#tickOf(tenant));
  }

  /** Believe no look for unsaved work that an older copy of the list may hold. */
  async #checkList(): Promise<void> {
    const now = this.#now();
    const before = await this.#store.lastBeat();
    if (before === null || before < this.#beatAt || now - before > AWAY) {
      for (const tenant of await this.#store.tenants()) {
        const { machines } = await this.#store.machines(tenant, null);
        for (const { record } of machines) {
          if (record.state === 'paused' && record.unsaved === 0) {
            await this.#change(tenant, record.id, ({ record: found }) => (found.state === 'paused'
              ? { record: without(found, 'unsaved', 'work') as MachineRecord }
              : null));
          }
        }
      }
      this.#log('list_may_be_old', { seconds: before === null ? -1 : Math.round((now - before) / SECOND) });
    } else if (now - before < BEAT) {
      this.#beatAt = before;
      return;
    }
    // Written last, so that one that dies on the way starts over.
    await this.#store.beat(now);
    this.#beatAt = now;
  }

  async #eachTenant(name: string, work: (tenant: string) => Promise<void>): Promise<void> {
    await Promise.all((await this.#store.tenants()).map(async (tenant) => {
      const turn = `${name}\0${tenant}`;
      if (this.#turns.has(turn)) {
        return;
      }
      this.#turns.add(turn);
      try {
        await work(tenant);
      } finally {
        this.#turns.delete(turn);
      }
    }));
  }

  async #tickOf(tenant: string): Promise<void> {
    const waiting = (await this.#store.due(tenant, this.#now(), DUE_AT_ONCE))
      .filter((id) => !this.#working.has(`${tenant}\0${id}`));
    if (waiting.length === 0) {
      return;
    }
    let account: Account | null;
    try {
      account = await this.#account(tenant);
    } catch {
      this.#log('account_unusable', { tenant });
      return;
    }
    const work = async (): Promise<void> => {
      for (let id = waiting.shift(); id !== undefined; id = waiting.shift()) {
        const key = `${tenant}\0${id}`;
        if (this.#working.has(key)) {
          continue;
        }
        this.#working.add(key);
        try {
          await this.#act(tenant, id, account);
        } catch (error) {
          this.#log('machine_failed', { tenant, machine: id, error: error instanceof Error ? error.name : 'unknown' });
        } finally {
          this.#working.delete(key);
        }
      }
    };
    await Promise.all(Array.from({ length: this.#options.atOnce ?? 10 }, work));
  }

  async #act(tenant: string, id: string, account: Account | null): Promise<void> {
    const stored = await this.#store.machine(tenant, id);
    const now = this.#now();
    if (stored === null || stored.record.dueAt === undefined || stored.record.dueAt > now) {
      return;
    }
    const { record } = stored;
    if (record.cleaned === true) {
      await (record.told === false ? this.#tellEnded(record) : this.#store.forget(tenant, stored));
      return;
    }
    if (account === null) {
      // Nobody could ask the provider.  An admin hears of it on the page.
      await this.#later(record, new DriverError('unauthorized', 'there is no provider account'));
      return;
    }
    if (record.claimedUntil !== undefined && await this.#store.time() < record.claimedUntil) {
      // Another worker is asking the provider, or died while it did.
      return;
    }
    const { settings } = await this.#store.customer(tenant);
    try {
      switch (record.state) {
        case 'creating':
          await this.#create(record, account, settings);
          break;
        case 'running':
          // Its time comes first: looks that take long would keep it from being renewed.
          await (now >= (record.git?.nextAt ?? Infinity) && now < (record.endsAt ?? Infinity) - this.#window / 2
            ? this.#visit(record, account.driver)
            : this.#keep(record, account, settings));
          break;
        case 'pausing':
          await this.#doPause(record, account, settings);
          break;
        case 'resuming':
          await this.#doResume(record, account, settings);
          break;
        case 'paused':
          await this.#remind(record, settings);
          break;
        case 'deleting':
          await this.#doDelete(record, account, settings);
          break;
        case 'failed':
          await this.#recheck(record, account, settings);
          break;
        case 'deleted':
          break;
      }
    } catch (error) {
      if (error instanceof MachinesError) {
        throw error;
      }
      await this.#later(record, driverError(error));
    }
  }

  async #create(record: MachineRecord, account: Account, settings?: CustomerSettings): Promise<void> {
    const { driver, can } = account;
    if (settings === undefined) {
      throw new DriverError('rejected', 'there are no settings');
    }
    const wait = this.#untilCreate(record.tenant, can.limits.createsPerMinute);
    if (wait > 0) {
      await this.#save(record, { ...record, reason: 'provider_busy', dueAt: this.#now() + wait });
      return;
    }
    let made = (can.repeatSafeCreate === 'none' && record.tries > 0) || record.cause === 'person_left'
      ? await this.#find(record, driver)
      : undefined;
    if (made === undefined && record.cause === 'person_left') {
      // Nobody is there to use it.
      const { record: closed, booked } = this.#closed(record, this.#now());
      await this.#save(record, this.#to(closed, 'start_failed', { tries: 0, dueAt: this.#now() }), booked);
      return;
    }
    const until = this.#now() + this.#window;
    made ??= await driver.create({
      operationId: record.operationId,
      owner: this.#owner(record.tenant),
      image: settings.image,
      // One that a manager from before began to make has no values.
      size: (record as Partial<MachineRecord>).sizeValues
        ?? { cpus: record.size.cpus, memoryGb: record.size.memoryGb },
      boot: this.#options.boot(record, this.#accessBoot(record, await this.#store.customer(record.tenant))),
      runUntil: new Date(until),
    });
    if (made.state === 'creating') {
      const dueAt = this.#now() + 2 * SECOND;
      await this.#save(record, { ...record, providerId: made.id, tries: record.tries + 1, dueAt }, undefined, false);
      return;
    }
    if (made.state === 'paused' && made.isNew !== true) {
      // It ran before, and this manager or one before it never heard so.
      await this.#keepStopped(record, made, settings);
      return;
    }
    if (made.state === 'paused' || made.state === 'failed') {
      const { record: closed, booked } = this.#closed(record, this.#now());
      await this.#save(record, this.#to(closed, 'start_failed', {
        providerId: made.id, reason: 'start_failed', tries: 0,
        detail: made.reason ?? `the machine is ${made.state} right after its start`,
      }), booked);
      return;
    }
    if (made.state !== 'running') {
      throw new DriverError('unavailable', `the machine is ${made.state}`);
    }
    if (made.isNew !== true && driver.renew !== undefined) {
      // Its own time is from when it was first made.
      await driver.renew(made.id, new Date(until));
    }
    await this.#runs(record, 'started', made, until, settings);
  }

  /**
   * A machine that ran without the manager knowing.  Someone may have worked
   * on it, so it is kept like any other that nobody could look at.
   */
  async #keepStopped(
    record: MachineRecord, made: Machine, settings?: CustomerSettings, found: Findings = {},
  ): Promise<void> {
    const now = this.#now();
    const from = Math.min(made.createdAt.getTime(), now);
    const used = microsFor(record, Math.min(now, made.endsAt?.getTime() ?? from + this.#window) - from);
    const reason = record.said !== undefined ? 'unsaved_work'
      : record.state === 'failed' ? 'start_failed' : 'time_ran_out';
    const kept = without(record, 'detail', 'booking', 'unsaved', 'work', 'generation', 'said') as MachineRecord;
    await this.#save(record, this.#to(kept, 'stopped', {
      ...found,
      ...(made.generation === undefined ? {} : { generation: made.generation }),
      providerId: made.id, reason, pausedAt: now, busy: false, tries: 0,
      spentMicros: record.spentMicros + used, dueAt: now + this.#keepFor(settings),
    }), {
      month: record.booking?.month ?? monthOf(now), micros: used - (record.booking?.micros ?? 0),
    });
  }

  async #runs(
    record: MachineRecord, event: Event, made: Machine, until: number, settings?: CustomerSettings,
  ): Promise<void> {
    const now = this.#now();
    // The month may be another one than when it was asked for.
    const booking = record.booking ?? { month: monthOf(now), micros: 0 };
    const micros = microsFor(record, until - now);
    const started = this.#to(without(record, 'detail', 'pausedAt', 'unsaved', 'work', 'generation') as MachineRecord, event, {
      providerId: made.id,
      endsAt: until,
      runningSince: now,
      renewedAt: now,
      activeAt: Math.max(record.activeAt, now),
      booking: { month: booking.month, micros, from: now },
      tries: 0,
      git: { nextAt: now, tries: 0, plan: (record.git?.plan ?? 0) + 1 },
    });
    // Someone left while it was on its way.
    const leaves = record.cause === 'person_left';
    await this.#save(
      record,
      leaves
        ? this.#pausing(started, 'person_left', now)
        : this.#scheduled(without(started, 'reason') as MachineRecord, settings),
      { month: booking.month, micros: micros - booking.micros },
    );
  }

  /** Renew the time of a machine in use, and pause one that is not. */
  async #keep(record: MachineRecord, { driver, can }: Account, settings?: CustomerSettings): Promise<void> {
    const now = this.#now();
    const busy = this.#isBusy(record, now);
    const pause = (reason: Reason, thenResume = false): Promise<void> => this.#save(
      record, { ...this.#pausing(record, reason, now), ...(thenResume ? { thenResume } : {}) },
    );
    const canPause = can.pause !== null && driver.pause !== undefined;
    if (canPause && !busy && now >= record.activeAt + this.#idle(settings)) {
      return pause('idle');
    }
    const end = can.longestRunSeconds === null
      ? Infinity
      : (record.runningSince ?? now) + can.longestRunSeconds * SECOND;
    // A quiet moment in the last stretch, or the last moment there is.
    if (canPause && now >= end - (busy ? this.#window / 6 : this.#window)) {
      return pause('longest_run', true);
    }
    let current = record;
    const month = monthOf(now);
    if (record.booking !== undefined && record.booking.month !== month) {
      const { record: closed, booked } = this.#closed(record, now);
      const rolled = { ...closed, booking: { month, micros: 0, from: now } };
      const version = await this.#saveAt(record, rolled, booked);
      if (version === null) {
        return;
      }
      current = rolled;
    }
    const until = Math.min(now + this.#window, end);
    const from = current.booking?.from ?? now;
    const micros = microsFor(current, until - from);
    const more = micros - (current.booking?.micros ?? 0);
    const most = this.#limits(settings?.limits).monthlyMicros;
    if (canPause && !busy && most !== null && more > 0
      && await this.#store.bookedMicros(record.tenant, month) + more > most) {
      await this.#save(current, this.#pausing(current, 'budget_reached', now));
      return;
    }
    if (driver.renew !== undefined) {
      await driver.renew(current.providerId ?? '', new Date(until));
    }
    await this.#save(current, this.#scheduled({
      ...current, busy: this.#hasAgent(current, now), endsAt: until, renewedAt: now, booking: { month, micros, from }, tries: 0,
    }, settings, canPause), { month, micros: more });
  }

  async #doPause(record: MachineRecord, { driver }: Account, settings?: CustomerSettings): Promise<void> {
    const { uses } = record;
    // An agent that still works would change the answer.
    const found = this.#isBusy(record, this.#now()) ? {} : await this.#look(record, driver, LOOK_SECONDS);
    if (!(await this.#claim(record))) {
      return;
    }
    // The look needed it.  What is kept of the machine's memory holds a token that has ended.
    await this.#endAccess(record, driver);
    const paused = await driver.pause?.(record.providerId ?? '');
    if (paused?.state !== 'paused') {
      throw new DriverError('unavailable', 'the machine has not paused yet');
    }
    await this.#change(record.tenant, record.id, ({ record: now }, at) => {
      if (!this.#isSameJob(now, record)) {
        return null;
      }
      const { record: closed, booked } = this.#closed(now, at);
      const { cause, thenResume } = now;
      return {
        record: this.#to(without(closed, 'detail', 'unsaved', 'work', 'generation', 'git') as MachineRecord, 'paused', {
          // Whoever used it since may have left something on it.
          ...(now.uses === uses ? found : {}),
          ...(cause === undefined ? {} : { reason: cause }),
          pausedAt: at, busy: false, tries: 0, dueAt: thenResume === true ? at : at + this.#keepFor(settings),
          ...(paused.generation === undefined ? {} : { generation: paused.generation }),
        }),
        ...(booked === undefined ? {} : { booked }),
      };
    });
    await this.#resumeAgain(record, settings);
  }

  /** Someone came back while it paused, or it only paused because it may not run for longer. */
  async #resumeAgain({ tenant, id }: MachineRecord, settings?: CustomerSettings): Promise<void> {
    try {
      await this.#change(tenant, id, ({ record }, now) => (record.state === 'paused' && record.thenResume === true
        ? this.#resuming(record, now, record.reason === 'longest_run' ? undefined : settings?.limits)
        : null), settings?.limits);
    } catch (error) {
      if (!(error instanceof MachinesError) || (error.code !== 'limit_reached' && error.code !== 'budget_reached')) {
        throw error;
      }
      const isBudget = error.code === 'budget_reached';
      await this.#change(tenant, id, ({ record }) => (record.state === 'paused' && record.thenResume === true
        ? { record: { ...without(record, 'thenResume') as MachineRecord, ...(isBudget ? { reason: 'budget_reached' } : {}) } }
        : null));
    }
  }

  #isSameJob(a: MachineRecord, b: MachineRecord): boolean {
    return a.state === b.state && a.job === b.job;
  }

  /**
   * The last thing before the provider is asked to pause or delete a machine.
   * `false` when that is no longer wanted, or another worker is at it.
   * `record` is then what the list has now, so the caller sees what it missed.
   */
  async #claim(record: MachineRecord): Promise<boolean> {
    let isMine = false;
    const startedAt = this.#now();
    // Processes may have clocks that differ by more than a claim lasts.
    const time = await this.#store.time();
    const found = await this.#change(record.tenant, record.id, ({ record: it }, now) => {
      isMine = this.#isSameJob(it, record) && !(it.claimedUntil !== undefined && time < it.claimedUntil);
      return isMine ? { isNews: false, record: {
        ...it, claimedUntil: time + CLAIM_FOR,
        // When it is over, someone has to see what came of it.
        ...(it.cleaned === true ? {} : { dueAt: now + CLAIM_FOR }),
      } } : null;
    });
    this.#becomes(record, found.record);
    // A process that slept meanwhile no longer knows what others did.
    return isMine && Math.abs(this.#now() - startedAt) < CLAIM_FOR / 2;
  }

  /** The caller goes on from what the list has. */
  #becomes(record: MachineRecord, found: MachineRecord): void {
    for (const name of Object.keys(record)) {
      delete record[name as keyof MachineRecord];
    }
    Object.assign(record, found);
  }

  /**
   * Pause an empty machine before it is deleted.  A delete can come late, and
   * then nobody has worked on it meanwhile, or was told that it is kept.
   * `used` when someone came to it before that, and `lost` when it is no longer
   * this worker's to do.
   */
  async #freeze(record: MachineRecord, driver: MachineDriver, id: string): Promise<'frozen' | 'used' | 'lost'> {
    const { uses, claimedUntil } = record;
    let paused: Machine | undefined;
    if (driver.describe().pause !== null) {
      try {
        paused = await driver.pause?.(id);
      } catch (error) {
        // One that cannot be paused goes as it is.
        if (!FINAL.has(driverError(error).code)) {
          throw error;
        }
      }
    }
    const startedAt = this.#now();
    const time = await this.#store.time();
    let is: 'frozen' | 'used' | 'lost' = 'lost';
    const found = await this.#change(record.tenant, record.id, ({ record: it }, now) => {
      is = !this.#isSameJob(it, record) || it.claimedUntil !== claimedUntil ? 'lost' : it.uses === uses ? 'frozen' : 'used';
      if (is !== 'frozen') {
        return null;
      }
      const { state, generation } = paused ?? {};
      return { isNews: false, record: {
        ...it, claimedUntil: time + CLAIM_FOR, ...(it.cleaned === true ? {} : { dueAt: now + CLAIM_FOR }),
        ...(state === 'paused' && generation !== undefined ? { frozen: { generation, at: now } } : {}),
      } };
    });
    this.#becomes(record, found.record);
    return Math.abs(this.#now() - startedAt) < CLAIM_FOR / 2 ? is : 'lost';
  }

  /** What would be lost with the machine.  Empty when nobody can tell, and it is then kept. */
  async #look(record: MachineRecord, driver: MachineDriver | undefined, seconds: number): Promise<Findings> {
    if (driver?.run === undefined || record.providerId === undefined) {
      return {};
    }
    try {
      const { exitCode, output } = await driver.run(record.providerId, LOOK, seconds);
      return exitCode === 0 ? findingsOf(output) : {};
    } catch (error) {
      this.#log('look_failed', { tenant: record.tenant, machine: record.id, code: driverError(error).code });
      return {};
    }
  }

  // Its repository

  #accessBoot(record: MachineRecord, customer: Customer): AccessBoot {
    const server = this.#options.github ?? GITHUB;
    const [host, ...path] = record.repository.split('/');
    return {
      origin: record.origin,
      url: `${host === server.host ? server.web : `https://${host}`}/${path.join('/')}`,
      ...(record.branch === undefined ? {} : { branch: record.branch }),
      waits: this.#accessOf(record, customer) !== null,
      ...(this.#hasAi(customer) ? { ai: true } : {}),
    };
  }

  /** The App that opens a machine's repository, if its admin still allows both. */
  #accessOf(record: MachineRecord, { settings, github }: Customer): { github: GitHubAccount; repository: string } | null {
    const { host } = this.#options.github ?? GITHUB;
    const [on, owner, name, ...more] = record.repository.replace(/\.git$/u, '').split('/');
    if (github === undefined || settings === undefined || this.#options.accessTicket === undefined
      || on !== host || owner === undefined || name === undefined || more.length > 0
      || !allows(settings, record.repository)) {
      return null;
    }
    return { github, repository: `${owner}/${name}` };
  }

  #app(tenant: string, { clientId, sealedKey }: Pick<GitHubAccount, 'clientId' | 'sealedKey'>): GitHubApp {
    return new GitHubApp({
      clientId,
      key: this.#options.vault.open(tenant, GITHUB_KEY, sealedKey),
      api: (this.#options.github ?? GITHUB).api,
      now: this.#now,
    });
  }

  /** Ask the machine how far it is, with a ticket if it is time for another token. */
  async #visit(record: MachineRecord, driver: MachineDriver): Promise<void> {
    const now = this.#now();
    const customer = await this.#store.customer(record.tenant);
    const { settings } = customer;
    const access = this.#accessOf(record, customer);
    const { git = { tries: 0 } } = record;
    // One that had a way to an AI provider also has to hear that it is over.
    const needsToken = access !== null || this.#hasAi(customer) || git.ai === true;
    const isTokenDue = needsToken && now >= (git.gotAt ?? -Infinity) + TOKEN_USED_FOR;
    let { plan = 0 } = git;
    let ticket: string | undefined;
    if (driver.run !== undefined && isTokenDue) {
      ticket = randomBytes(16).toString('hex');
      const ticketUntil = now + TICKET_FOR;
      // Written first: the machine shows it while it is still being asked.
      const asks = this.#scheduled({
        ...record, git: { ...git, ticket, ticketUntil, nextAt: ticketUntil, plan: (plan += 1) },
      }, settings);
      if (await this.#saveAt(record, asks, undefined, false) === null) {
        return;
      }
      ticket = this.#options.accessTicket?.(record, ticket, ticketUntil);
    }
    const said = await this.#askGit(record, driver, 'give', ...(ticket === undefined ? [] : [ticket]));
    if (said.isAsleep === true && await this.#hasStopped(record, driver)) {
      return;
    }
    const setup = await this.#setUp(record, driver, said.setup);
    await this.#change(record.tenant, record.id, ({ record: found }, at) => {
      if (found.state !== 'running' || found.git === undefined || (found.git.plan ?? 0) !== plan) {
        return null;
      }
      const { ticket: _, ticketUntil: __, nextAt: ___, ...rest } = found.git;
      // The swap worked, but what came back never reached the machine, or it lost it since.
      const isLost = ticket === undefined ? needsToken && said.hasAccess === false : said.hasAccess !== true;
      if (isLost) {
        delete rest.gotAt;
      }
      const isRight = said.checkout !== undefined && !isLost;
      const tries = isRight ? 0 : rest.tries + 1;
      const again = isRight ? (rest.gotAt ?? at) + TOKEN_USED_FOR : at + Math.min(
        // What is public is there without the App.
        said.checkout === 'ready' ? TOKEN_USED_FOR : LONGEST_RETRY, 5 * SECOND * 2 ** tries,
      );
      const isFetching = said.checkout !== undefined && said.checkout !== 'ready';
      const times = [
        ...(!needsToken && said.checkout !== undefined ? [] : [again]),
        ...(isFetching ? [at + (at - (found.runningSince ?? at) < 2 * MINUTE ? 3 * SECOND : 30 * SECOND)] : []),
        ...this.#setupTimes(setup, at),
      ];
      return {
        isNews: (said.checkout !== undefined && said.checkout !== found.checkout)
          || setup?.state !== found.setup?.state,
        record: this.#scheduled({
          ...(setup?.state === 'running' ? this.#used(found, at) : found),
          ...(setup === undefined ? {} : { setup }),
          ...(said.checkout === undefined ? {} : { checkout: said.checkout }),
          git: {
            ...rest, tries, plan: plan + 1,
            ...(times.length === 0 || driver.run === undefined ? {} : { nextAt: Math.min(...times) }),
          },
        }, settings),
      };
    });
  }

  /**
   * One step of what the repository wants to run.  Each can be done again, so a
   * manager that dies in between leaves the next one to go on from what the
   * machine says.
   */
  async #setUp(record: MachineRecord, driver: MachineDriver, said: SetupSaid): Promise<Setup | undefined> {
    const { setup } = record;
    if (setup === undefined || setup.state === 'asks') {
      const { command } = said;
      if (command === undefined || command === setup?.command) {
        return setup;
      }
      if (driver.describe().runsAsOthers !== true || !isPlain(command)) {
        return { state: 'unsupported', command: isPlain(command) ? command : '' };
      }
      const isKnown = await this.#store.saidYes(record.tenant, record.user, yesTo(record.repository, command));
      return { state: isKnown ? 'approved' : 'asks', command };
    }
    if ((setup.state !== 'approved' && setup.state !== 'running') || record.checkout !== 'ready' || record.providerId === undefined) {
      return setup;
    }
    const { providerId } = record;
    const folder = `/workspace/${record.repository.split('/').at(-1) ?? ''}`;
    const { tries = 0, ...rest } = setup;
    const again: Setup = { ...setup, tries: tries + 1 };
    const asSetup = async (...what: string[]) => (
      driver.run?.(providerId, [...MACHINE_SETUP, ...what], GIT_SECONDS, 'setup')
    );
    try {
      if (setup.state === 'approved' && tries < SETUP_TRIES) {
        const { setup: parked } = await this.#askGit(record, driver, 'park');
        if (parked.phase === 'parked') {
          await asSetup('start', folder, Buffer.from(setup.command).toString('base64'));
        }
        if (parked.phase === 'parked' || parked.phase === 'running') {
          return { ...rest, state: 'running', startedAt: this.#now() };
        }
        return again;
      }
      const isOver = said.phase === 'ended' || this.#now() - (setup.startedAt ?? 0) >= SETUP_FOR
        // It never began: the image has no such user, or an answer was lost.
        || said.phase === 'parked';
      if (setup.state === 'running' && !isOver && said.phase !== 'settled') {
        return setup;
      }
      if (said.phase === 'parked' && tries < SETUP_TRIES) {
        await asSetup('start', folder, Buffer.from(setup.command).toString('base64'));
        return again;
      }
      let ended = said;
      if (said.phase !== 'settled') {
        // Its answer is lost with it.
        await asSetup('end').catch(() => {});
        await asSetup('tidy', folder).catch(() => {});
        ({ setup: ended } = await this.#askGit(record, driver, 'settle'));
      }
      if (ended.phase !== 'settled') {
        // The machine answers, and could not even begin.
        const isHopeless = setup.state === 'approved' && ended.phase === undefined && ended.command !== undefined;
        return isHopeless ? { state: 'failed', command: setup.command, exitCode: null } : again;
      }
      const { exitCode = null } = ended;
      this.#log('setup_ended', { tenant: record.tenant, machine: record.id, exit: exitCode ?? -1 });
      return { command: setup.command, state: exitCode === 0 ? 'done' : 'failed', exitCode };
    } catch (error) {
      this.#log('setup_not_asked', { tenant: record.tenant, machine: record.id, code: driverError(error).code });
      return again;
    }
  }

  #setupTimes(setup: Setup | undefined, now: number): number[] {
    if (setup?.state !== 'approved' && setup?.state !== 'running') {
      return [];
    }
    const { tries = 0, startedAt = now } = setup;
    return [now + (tries > 0 ? Math.min(LONGEST_RETRY, 2 * SECOND * 2 ** Math.min(tries, 10))
      : now - startedAt < MINUTE ? 3 * SECOND : 15 * SECOND)];
  }

  async #askGit(record: MachineRecord, driver: MachineDriver, ...what: string[]): Promise<GitSaid & { isAsleep?: true }> {
    if (driver.run === undefined || record.providerId === undefined) {
      return { setup: {} };
    }
    try {
      const { exitCode, output } = await driver.run(record.providerId, [...MACHINE_ACCESS, ...what], GIT_SECONDS);
      return exitCode === 0 ? gitSaid(output) : { setup: {} };
    } catch (error) {
      const { code } = driverError(error);
      this.#log('git_not_asked', { tenant: record.tenant, machine: record.id, code });
      return { setup: {}, ...(code === 'conflict' ? { isAsleep: true } : {}) };
    }
  }

  /** The machine ends its token at GitHub.  If it cannot, GitHub does within the hour. */
  async #endAccess(record: MachineRecord, driver: MachineDriver): Promise<void> {
    if (this.#now() < (record.git?.gotAt ?? -Infinity) + HOUR) {
      await this.#askGit(record, driver, 'forget');
    }
  }

  /** A machine shows its ticket, by way of the relay.  It is good once. */
  async takeAccess(caller: Pick<Caller, 'tenant' | 'user'>, id: string, shown: string): Promise<MachineAccess> {
    const { tenant } = caller;
    const { record } = await this.#change(tenant, id, ({ record: found }, now) => {
      const { git } = found;
      if (found.user !== caller.user || !mayReach(found) || git?.ticket === undefined
        || git.ticket !== shown || now >= (git.ticketUntil ?? 0)) {
        throw new MachinesError('forbidden', 'This ticket is not good, or not any more.');
      }
      const { ticket: _, ticketUntil: __, ...rest } = git;
      return { isNews: false, record: { ...found, git: rest } };
    });
    const customer = await this.#store.customer(tenant);
    const expiresAt = this.#now() + HOUR;
    const token = this.#hasAi(customer) ? this.#options.aiToken?.(record, expiresAt) : undefined;
    const ai = token === undefined ? {} : { ai: { token, expiresAt } };
    let git: MachineAccess['git'];
    const access = this.#accessOf(record, customer);
    if (access !== null) {
      const { github, repository } = access;
      try {
        git = {
          ...await this.#github(tenant, id, () => this.#app(tenant, github).token(repository, github.write)),
          api: (this.#options.github ?? GITHUB).api,
          author: github.author,
        };
      } catch (error) {
        // An agent can work without it.
        if (!(error instanceof MachinesError) || token === undefined) {
          throw error;
        }
        return { ...ai, isPart: true };
      }
      this.#log('git_access', { tenant, machine: id, repository, write: github.write ? 1 : 0 });
    }
    await this.#change(tenant, id, ({ record: found }, now) => {
      if (found.git === undefined) {
        return null;
      }
      const { ai: _, ...rest } = found.git;
      return { isNews: false, record: { ...found, git: { ...rest, gotAt: now, ...(token === undefined ? {} : { ai: true }) } } };
    });
    return { ...ai, ...(git === undefined ? {} : { git }) };
  }

  // AI providers

  #hasAi({ ai = {} }: Customer): boolean {
    return this.#options.aiToken !== undefined && Object.keys(ai).some((name) => Object.hasOwn(this.#ai, name));
  }

  async changeAiKey(caller: Caller, name: string, body: unknown): Promise<unknown> {
    this.#adminOnly(caller);
    const provider = Object.hasOwn(this.#ai, name) ? this.#ai[name] : undefined;
    if (provider === undefined || this.#options.aiToken === undefined) {
      throw new MachinesError('invalid', 'This server has no AI provider of this name.');
    }
    const key = text(fields(body, 'the AI key', ['key'])['key'], 'key', 512);
    if (!/^[\x21-\x7e]+$/u.test(key)) {
      throw new MachinesError('invalid', 'The key has a character that no key has.');
    }
    const { ai: before = {} } = await this.#store.customer(caller.tenant);
    const isGood = await isTaken(provider, key).catch(() => {
      throw new MachinesError('ai_unavailable', `${provider.title} did not answer. The key was not saved.`);
    });
    if (!isGood) {
      throw new MachinesError('ai_refused', `${provider.title} refused this key.`);
    }
    const account: AiAccount = {
      sealedKey: this.#options.vault.seal(caller.tenant, aiKey(name), key),
      keyHint: key.length >= 16 ? key.slice(-4) : '',
      by: caller.user,
      checkedAt: this.#now(),
    };
    await this.#store.changeCustomer(caller.tenant, (customer) => {
      if (customer.ai?.[name]?.sealedKey !== before[name]?.sealedKey) {
        throw new MachinesError('changed', 'Someone else has just changed this key. Look again.');
      }
      return { ...customer, ai: { ...customer.ai, [name]: account } };
    });
    this.#log('ai_key_changed', { tenant: caller.tenant, provider: name, by: caller.user });
    await this.#tellAll(caller.tenant);
    return this.customer(caller);
  }

  /** Nothing asks with it from here on, and what goes on is cut. */
  async removeAiKey(caller: Caller, name: string): Promise<void> {
    this.#adminOnly(caller);
    await this.#store.changeCustomer(caller.tenant, ({ ai = {}, ...customer }) => {
      const { [name]: _, ...others } = ai;
      return { ...customer, ...(Object.keys(others).length === 0 ? {} : { ai: others }) };
    });
    this.#log('ai_key_removed', { tenant: caller.tenant, provider: name, by: caller.user });
    await this.#tellAll(caller.tenant);
  }

  /** Machines that run hear now what they may reach, and others when they do. */
  async #tellAll(tenant: string): Promise<void> {
    const { settings } = await this.#store.customer(tenant);
    const { machines } = await this.#store.machines(tenant, null);
    for (const { record } of machines.filter((it) => it.record.state === 'running')) {
      await this.#change(tenant, record.id, ({ record: { git, ...found } }, now) => (found.state === 'running' ? {
        isNews: false,
        record: this.#scheduled({
          ...found, git: { tries: 0, nextAt: now, plan: (git?.plan ?? 0) + 1, ...(git?.ai === undefined ? {} : { ai: git.ai }) },
        }, settings),
      } : null)).catch((error: unknown) => {
        // It was forgotten meanwhile.
        if (!(error instanceof MachinesError) || error.code !== 'not_found') {
          throw error;
        }
      });
    }
  }

  /**
   * A machine's agent asks an AI provider something, with a token that the relay
   * has checked.  The customer's key is put to it here, and goes to nobody else.
   * Resolves when the answer has gone out to its end.
   */
  async passToAi({ tenant, user, id, run, name, path, request, response }: AiQuestion): Promise<void> {
    const provider = Object.hasOwn(this.#ai, name) ? this.#ai[name] : undefined;
    if (provider === undefined) {
      throw new MachinesError('not_found', 'There is nothing here.');
    }
    const about = { tenant, machine: id, provider: name };
    const asker = `${tenant} ${id}`;
    const atOnce = this.#asking.get(asker) ?? 0;
    this.#asking.set(asker, atOnce + 1);
    try {
      if (!provider.mayAsk(request.method ?? '', path.replace(/\?.*$/su, ''))) {
        throw new AiRefused('unknown', 'Cloud machines cannot ask this.');
      }
      if (atOnce >= AI_AT_ONCE) {
        throw new AiRefused('busy', 'This machine asks too much at the same time.');
      }
      const right = async (isFirst = false): Promise<string> => {
        const found = await this.#store.machine(tenant, id);
        if (found === null || found.record.user !== user || found.record.runningSince !== run || !mayReach(found.record)) {
          throw new AiRefused('token', 'This machine’s token is not good, or not any more.');
        }
        const { ai = {}, settings } = await this.#store.customer(tenant);
        const account = Object.hasOwn(ai, name) ? ai[name] : undefined;
        if (account === undefined) {
          throw new AiRefused('stopped', `Your team has no ${provider.title} key for cloud machines. An admin has to add one.`);
        }
        // A limit is for the next one.
        if (isFirst) {
          const { all, machine } = await this.#store.aiTokens(tenant, monthOf(this.#now()), id);
          const { monthlyAiTokens = null, monthlyAiTokensPerMachine = null } = settings?.limits ?? {};
          if (all >= (monthlyAiTokens ?? Infinity) || machine >= (monthlyAiTokensPerMachine ?? Infinity)) {
            throw new AiRefused('limit', 'Your team’s limit for AI on cloud machines is reached for this month. An admin can raise it.');
          }
        }
        if (this.#now() - found.record.activeAt >= SOONEST) {
          await this.#asks(tenant, id);
        }
        return account.sealedKey;
      };
      const sealedKey = await within(FIRST_LOOK_MS, right(true));
      const passed = await passOn({
        provider, path, request, response,
        key: this.#options.vault.open(tenant, aiKey(name), sealedKey),
        agent: this.#agents.get(tenant, provider),
        watch: (cut) => this.#watches.add(`${tenant} ${id} ${run} ${name}`, sealedKey, () => right().catch((error: unknown) => {
          if (error instanceof AiRefused) {
            return null;
          }
          throw error;
        }), cut),
      });
      const { tokens, status, isCut, isEstimate } = passed;
      const weight = weigh(tokens);
      if (weight > 0) {
        await this.#store.addAiTokens(tenant, monthOf(this.#now()), id, weight);
      }
      this.#log('ai_asked', { ...about, status, cut: isCut ? 1 : 0, estimate: isEstimate ? 1 : 0, ...tokens });
    } catch (error) {
      const refused = error instanceof AiRefused ? error
        : error instanceof KeyRefused ? new AiRefused('stopped', `${provider.title} does not take your team’s key any more. An admin has to give a new one.`)
          : error instanceof RangeError ? new AiRefused('too_large', 'This request is too large.')
            : new AiRefused('unavailable', `${provider.title} cannot be reached now. Try again.`);
      this.#log('ai_refused', { ...about, kind: refused.kind, ...(error instanceof KeyRefused ? { key: 'refused' } : {}) });
      const { status, body } = provider.error(refused.kind, refused.message);
      await answerInFull(request, response, status, body);
    } finally {
      const left = (this.#asking.get(asker) ?? 1) - 1;
      if (left === 0) {
        this.#asking.delete(asker);
      } else {
        this.#asking.set(asker, left);
      }
    }
  }

  /** An agent that waits for an answer works, though T3 Code may not have said so. */
  async #asks(tenant: string, id: string): Promise<void> {
    const { settings } = await this.#store.customer(tenant);
    await this.#change(tenant, id, ({ record }, now) => (record.state !== 'running' || now - record.activeAt < SOONEST
      ? null : { isNews: false, record: this.#scheduled(this.#used(record, now), settings) }));
  }

  async #github<T>(tenant: string, machine: string, ask: () => Promise<T>): Promise<T> {
    try {
      return await ask();
    } catch (error) {
      if (!(error instanceof GitHubError)) {
        throw error;
      }
      this.#log('github_error', { tenant, machine, code: error.code, said: error.message });
      throw error.code === 'refused'
        ? new MachinesError('github_refused', 'GitHub refused it. Is the App installed on this repository, and the key right?')
        : new MachinesError('github_unavailable', 'GitHub did not answer. Try again.');
    }
  }

  /** An admin's own GitHub App.  It is tried before it takes over from the one there is. */
  async changeGitHub(caller: Caller, body: unknown): Promise<unknown> {
    this.#adminOnly(caller);
    const given = fields(body, 'the GitHub App', ['clientId', 'privateKey', 'write']);
    const clientId = text(given['clientId'], 'clientId', 100);
    const key = text(given['privateKey'], 'privateKey', 16_384);
    const { write = true } = given;
    if (typeof write !== 'boolean') {
      throw new MachinesError('invalid', 'write must be true or false');
    }
    if (!isPrivateKey(key)) {
      throw new MachinesError('invalid', 'privateKey is not the PEM file that GitHub gave');
    }
    const app = new GitHubApp({ clientId, key, api: (this.#options.github ?? GITHUB).api, now: this.#now });
    const customer = await this.#store.customer(caller.tenant);
    const { mayWrite, ...about }: AppAbout = await this.#github(caller.tenant, '', () => app.about());
    if (write && !mayWrite) {
      throw new MachinesError('github_refused', 'The App may only read. Let it write contents, or set write to false.');
    }
    const github: GitHubAccount = {
      ...about, clientId, write,
      sealedKey: this.#options.vault.seal(caller.tenant, GITHUB_KEY, key),
      fingerprint: fingerprintOf(key),
      checkedAt: this.#now(),
    };
    await this.#store.changeCustomer(caller.tenant, (found) => {
      if (found.github?.sealedKey !== customer.github?.sealedKey) {
        throw new MachinesError('changed', 'Someone else has just changed the GitHub App. Look again.');
      }
      return { ...found, github };
    });
    await this.#tellAll(caller.tenant);
    return this.customer(caller);
  }

  /** No machine gets another token.  Those there are end within the hour. */
  async removeGitHub(caller: Caller): Promise<void> {
    this.#adminOnly(caller);
    await this.#store.changeCustomer(caller.tenant, ({ github: _, ...customer }) => customer);
  }

  /** What the App opens, as GitHub says it now. */
  async githubReach(caller: Caller): Promise<{ owners: Reach[] }> {
    this.#adminOnly(caller);
    const { github } = await this.#store.customer(caller.tenant);
    if (github === undefined) {
      throw new MachinesError('not_set_up', 'There is no GitHub App yet.');
    }
    return { owners: await this.#github(caller.tenant, '', () => this.#app(caller.tenant, github).reach()) };
  }

  async #doResume(record: MachineRecord, { driver }: Account, settings?: CustomerSettings): Promise<void> {
    const until = this.#now() + this.#window;
    const resumed = await driver.resume?.(record.providerId ?? '', new Date(until));
    if (resumed?.state !== 'running') {
      throw new DriverError('unavailable', 'the machine has not resumed yet');
    }
    await this.#runs(record, 'resumed', resumed, until, settings);
  }

  /** A machine paused for long stays, and its person is asked about it. */
  async #remind(record: MachineRecord, settings?: CustomerSettings): Promise<void> {
    if (record.thenResume === true) {
      await this.#resumeAgain(record, settings);
      return;
    }
    const asksAt = (record.pausedAt ?? this.#now()) + this.#keepFor(settings);
    await this.#save(record, this.#now() < asksAt
      ? { ...record, dueAt: asksAt }
      : { ...without(record, 'dueAt') as MachineRecord, reason: record.unsaved === 0 ? 'expired' : 'unsaved_work' });
  }

  /** What there is of a start that failed.  Whatever ran is kept. */
  async #recheck(record: MachineRecord, { driver }: Account, settings?: CustomerSettings): Promise<void> {
    const there = await this.#there(record, driver);
    if (there?.state === 'running' || there?.state === 'paused') {
      await this.#keepStopped(record, await this.#halted(driver, there), settings);
      return;
    }
    const now = this.#now();
    await this.#save(record, there === undefined
      ? { ...record, cleaned: true, dueAt: now + RECORD_KEPT }
      : { ...record, providerId: there.id, dueAt: now + HOUR }, undefined, false);
  }

  /** Not done until the provider says that it has no such machine. */
  async #doDelete(record: MachineRecord, { driver }: Account, settings?: CustomerSettings): Promise<void> {
    const there = await this.#there(record, driver);
    if (there !== undefined && !(await this.#destroy(record, driver, there, settings))) {
      return;
    }
    await this.#gone(record, record.reason);
  }

  /** The machine as it is now, asked for once, so that what is decided is about what was seen. */
  async #there(record: MachineRecord, driver: MachineDriver): Promise<Machine | undefined> {
    if (record.providerId === undefined) {
      return this.#find(record, driver);
    }
    try {
      const found = await driver.get(record.providerId);
      return found.state === 'deleted' ? undefined : found;
    } catch (error) {
      if (driverError(error).code === 'not_found') {
        return undefined;
      }
      throw error;
    }
  }

  /** Delete it if it may go, and keep it otherwise.  `true` once it is gone. */
  async #destroy(
    record: MachineRecord, driver: MachineDriver, there: Machine, settings?: CustomerSettings,
  ): Promise<boolean> {
    const { verdict, found } = await this.#judge(record, driver, there);
    switch (verdict) {
      case 'delete':
        await this.#erase(driver, there.id);
        return true;
      case 'keep':
        await this.#keepStopped(record, await this.#halted(driver, there), settings, found);
        return false;
      case 'not_ours':
        return false;
      default:
        throw new DriverError('unavailable', `the machine is ${there.state}`);
    }
  }

  /**
   * What is to be done with it.  To `delete` or `keep` it is then this
   * worker's to do.  `not_ours` when it is no longer anyone's, or another's.
   */
  async #judge(
    record: MachineRecord, driver: MachineDriver, there: Machine,
  ): Promise<{ verdict: Verdict | 'not_ours'; found: Findings }> {
    const { uses, frozen, said } = record;
    const isFrozen = frozen !== undefined && frozen.generation === there.generation
      && this.#now() - frozen.at < FROZEN_FOR;
    const verdict = mayGo(said, there, { uses: usedSince(record), isFrozen });
    if (verdict === 'wait' || said === undefined) {
      return { verdict, found: {} };
    }
    const lookedAt = this.#now();
    const seen = verdict === 'look' ? await this.#look({ ...record, providerId: there.id }, driver, LOOK_SECONDS) : {};
    if (there.state === 'running' && (verdict === 'delete' || seen.unsaved === 0)) {
      // The look needed it.  It ends before the claim, so that whatever is heard meanwhile still counts.
      await this.#endAccess({ ...record, providerId: there.id }, driver);
    }
    if (!(await this.#claim(record))) {
      return { verdict: 'not_ours', found: {} };
    }
    if (verdict !== 'look') {
      return { verdict, found: {} };
    }
    const isFresh = this.#now() - lookedAt < LOOK_GOOD_FOR && record.uses === uses;
    const found = isFresh ? seen : {};
    const now = mayGo(said, there, { unsaved: found.unsaved ?? null, uses: usedSince(record) });
    if (now !== 'delete') {
      return { verdict: now, found };
    }
    const is = await this.#freeze(record, driver, there.id);
    return { verdict: is === 'frozen' ? 'delete' : is === 'used' ? 'keep' : 'not_ours', found: {} };
  }

  async #halted(driver: MachineDriver, there: Machine): Promise<Machine> {
    return there.state === 'running' ? await driver.pause?.(there.id) ?? there : there;
  }

  /** The one call that deletes a disk.  Whoever calls it has a person's word (`mayGo`). */
  async #erase(driver: MachineDriver, id: string): Promise<void> {
    await driver.delete(id);
    if (await this.#exists(driver, id)) {
      throw new DriverError('unavailable', 'the machine is still there');
    }
  }

  async #exists(driver: MachineDriver, id: string): Promise<boolean> {
    try {
      const { state } = await driver.get(id);
      return state !== 'deleted';
    } catch (error) {
      if (driverError(error).code === 'not_found') {
        return false;
      }
      throw error;
    }
  }

  async #find(record: MachineRecord, driver: MachineDriver): Promise<Machine | undefined> {
    const all = await listAll(driver, this.#owner(record.tenant));
    return all.find((it) => it.operationId === record.operationId);
  }

  /** Take the machine off its person's list in T3 Code. */
  async #tellEnded(record: MachineRecord): Promise<void> {
    const now = this.#now();
    const goesAt = record.updatedAt + RECORD_KEPT;
    let told = true;
    try {
      await this.#options.ended?.(record);
    } catch (error) {
      told = false;
      this.#log('not_told', { tenant: record.tenant, machine: record.id, error: error instanceof Error ? error.name : 'unknown' });
    }
    const retryAt = now + Math.min(LONGEST_RETRY, SECOND * 2 ** Math.min(record.tries, 10));
    await this.#save(record, told || now >= goesAt
      ? { ...record, told: true, dueAt: Math.max(goesAt, now) }
      : { ...record, tries: record.tries + 1, dueAt: retryAt }, undefined, false);
  }

  async #gone(record: MachineRecord, reason: Reason | undefined): Promise<void> {
    const now = this.#now();
    const { record: closed, booked } = this.#closed(record, Math.min(now, record.endsAt ?? now));
    // What was asked of it is nobody's business any more.
    const last = without(closed, 'prompt', 'detail', 'reason') as MachineRecord;
    await this.#save(record, this.#to(last, 'gone', {
      ...(reason === undefined ? {} : { reason }), cleaned: true, busy: false, tries: 0,
      ...(record.environmentId === undefined ? { dueAt: now + RECORD_KEPT } : { told: false, dueAt: now }),
    }), booked);
  }

  /** The provider did not do it: again later, or never. */
  async #later(record: MachineRecord, error: DriverError): Promise<void> {
    const now = this.#now();
    this.#log('provider_error', { tenant: record.tenant, machine: record.id, state: record.state, code: error.code });
    const goes = record.state === 'running' || record.state === 'pausing' || record.state === 'resuming';
    if (error.code === 'not_found' && goes) {
      await this.#gone(record, 'removed_at_provider');
      return;
    }
    // Why it goes matters more than why it has not gone yet.
    const reason = (record.state === 'deleting' ? record.reason : undefined)
      ?? REASONS[error.code] ?? 'provider_unavailable';
    // `updatedAt` stays while the reason does, so it says how long it has been so.
    const isSame = record.reason === undefined || record.reason === reason;
    // A place at the provider can be free tomorrow.  Anything else is given up.
    const over = FINAL.has(error.code)
      // Not because no manager was there to ask.
      || (error.code !== 'quota' && isSame && record.tries >= 3 && now - record.updatedAt > GIVE_UP_AFTER);
    const detail = error.message.slice(0, 300);
    if (over && (record.state === 'creating' || record.state === 'resuming')) {
      const { record: closed, booked } = this.#closed(record, now);
      const failed = record.state === 'creating'
        ? this.#to(closed, 'start_failed', { reason, detail, tries: 0, dueAt: now })
        : this.#to(closed, 'resume_failed', { reason, detail, tries: 0, dueAt: now + DAY });
      await this.#save(record, failed, booked);
      return;
    }
    const wait = error.retryAfterSeconds === undefined
      ? Math.min(LONGEST_RETRY, SECOND * 2 ** Math.min(record.tries, 10))
      : error.retryAfterSeconds * SECOND;
    // It may still delete it, so nobody decides anew before that is over.  A pause can be asked for again.
    const { claimedUntil } = record;
    const isHeld = claimedUntil !== undefined && record.state === 'deleting' && record.said?.wasTold === false
      && record.frozen === undefined;
    // Waiting is not a change that apps have to hear of each time.
    await this.#save(record, {
      ...record, reason, detail, tries: record.tries + 1, dueAt: isHeld ? Math.max(record.dueAt ?? now, now + wait) : now + wait,
      ...(claimedUntil === undefined ? {} : { claimedUntil: isHeld ? claimedUntil : 0 }),
    }, undefined, !isSame);
  }

  /** Compare the list with what each provider really has. */
  async sweep(): Promise<void> {
    await this.#eachTenant('sweep', async (tenant) => {
      try {
        const account = await this.#account(tenant);
        if (account !== null) {
          await this.#sweepOf(tenant, account);
        }
      } catch (error) {
        // A list that could not be read says nothing about any machine.
        this.#log('sweep_failed', { tenant, code: driverError(error).code });
      }
    });
  }

  async #sweepOf(tenant: string, { driver }: Account): Promise<void> {
    const startedAt = this.#now();
    const there = await listAll(driver, this.#owner(tenant));
    const { machines } = await this.#store.machines(tenant, null);
    const known = new Map(machines.map((it) => [it.record.operationId, it]));
    const strangers = new Set<string>();
    const seen = new Set((await this.#store.unknown(tenant)).map(({ id }) => id));
    for (const machine of there) {
      const stored = known.get(machine.operationId)
        // It may have been asked for since the list was read.
        ?? await this.#store.machine(tenant, idOf(machine.operationId));
      if (stored === null) {
        strangers.add(machine.id);
        await this.#stranger(tenant, driver, machine, seen.has(machine.id));
        continue;
      }
      const { record, version } = stored;
      if (record.cleaned === true && record.state === 'failed') {
        // The provider made it after all.
        await this.#save(record, { ...without(record, 'cleaned') as MachineRecord, providerId: machine.id, dueAt: startedAt });
      } else if (record.cleaned === true) {
        const is = await this.#there({ ...record, providerId: machine.id }, driver);
        const verdict = is === undefined ? 'not_ours' : (await this.#judge(record, driver, is)).verdict;
        if (verdict === 'delete') {
          await this.#erase(driver, machine.id);
        } else if (verdict !== 'not_ours') {
          if (verdict === 'keep' && record.said !== undefined) {
            // From now on nobody's word counts for it but an admin's.
            await this.#save(record, without(record, 'said') as MachineRecord, undefined, false);
          }
          strangers.add(machine.id);
          await this.#stranger(tenant, driver, machine, seen.has(machine.id));
        } else if (seen.has(machine.id)) {
          strangers.add(machine.id);
        }
      } else if (record.state === 'running' && machine.state === 'paused' && record.updatedAt < startedAt) {
        await this.#stoppedByItself(record);
      } else if (record.state === 'paused' && record.updatedAt < startedAt
        && (machine.state === 'running'
          || (machine.generation !== undefined && machine.generation !== record.generation))) {
        // Whatever it did since, its pause did not see.
        const unknown = without(record, 'unsaved', 'work', 'generation') as MachineRecord;
        const isKnown = record.unsaved === undefined && record.generation === undefined;
        const isStill = isKnown
          ? (await this.#store.machine(tenant, record.id))?.version === version
          : await this.#saveAt(record, unknown) !== null;
        if (isStill && machine.state === 'running') {
          await driver.pause?.(machine.id);
        }
      }
    }
    for (const id of seen) {
      if (!strangers.has(id)) {
        await this.#store.forgetUnknown(tenant, id);
      }
    }
    const listed = new Set(there.map(({ operationId }) => operationId));
    for (const { record } of machines) {
      const should = record.state === 'running' || record.state === 'paused';
      if (should && record.updatedAt < startedAt && !listed.has(record.operationId)
        && record.providerId !== undefined && !(await this.#exists(driver, record.providerId))) {
        await this.#gone(record, 'removed_at_provider');
      }
    }
  }

  /**
   * A machine with our label that the list does not have.  The list may be an
   * empty or an older one, so only an admin decides that it goes.
   */
  async #stranger(tenant: string, driver: MachineDriver, machine: Machine, isKnown: boolean): Promise<void> {
    if (!isKnown) {
      await this.#store.saveUnknown(tenant, {
        id: machine.id,
        operationId: machine.operationId,
        seenAt: this.#now(),
        createdAt: machine.createdAt.getTime(),
        ...(machine.size === undefined ? {} : { size: machine.size }),
      });
      this.#log('unknown_machine', { tenant, provider: machine.id.slice(0, 12) });
    }
    if (machine.state === 'running') {
      await driver.pause?.(machine.id);
    }
  }

  /** Whether it is over with this run, which the next sweep would find out within a minute. */
  async #hasStopped({ tenant, id, providerId, runningSince }: MachineRecord, driver: MachineDriver): Promise<boolean> {
    const before = await this.#store.machine(tenant, id);
    const there = await driver.get(providerId ?? '').catch(() => undefined);
    if (there?.state !== 'paused' || before?.record.state !== 'running' || before.record.runningSince !== runningSince) {
      return false;
    }
    await this.#stoppedByItself(before.record);
    return true;
  }

  async #stoppedByItself(record: MachineRecord): Promise<void> {
    const now = this.#now();
    const { settings } = await this.#store.customer(record.tenant);
    const { record: closed, booked } = this.#closed(record, Math.min(now, record.endsAt ?? now));
    await this.#save(record, this.#to(closed, 'stopped', {
      reason: 'time_ran_out', pausedAt: now, busy: false, dueAt: now + this.#keepFor(settings),
    }), booked);
  }

  // Helpers

  #adminOnly(caller: Caller): void {
    if (!caller.admin) {
      throw new MachinesError('forbidden', 'Only an admin may do this.');
    }
  }

  #whose(caller: Caller, everyone: boolean): string | null {
    if (everyone) {
      this.#adminOnly(caller);
      return null;
    }
    return caller.user;
  }

  #owner(tenant: string): string {
    return `${this.#options.installation}.${tenant}`;
  }

  #idle(settings?: CustomerSettings): number {
    return (settings?.idleMinutes ?? 30) * MINUTE;
  }

  #keepFor(settings?: CustomerSettings): number {
    return (settings?.keepDays ?? 7) * DAY;
  }

  #limits(limits?: Limits): SaveLimits {
    return limits === undefined ? NO_LIMITS : {
      runningPerUser: limits.runningPerUser,
      running: limits.running,
      monthlyMicros: limits.monthlyUsd === null ? null : Math.floor(limits.monthlyUsd * 1_000_000),
    };
  }

  /** One that said it is at work, and has not fallen silent since. */
  #hasAgent({ busy, activeAt }: MachineRecord, now: number): boolean {
    return busy && now - activeAt < BUSY_FOR;
  }

  #isBusy(record: MachineRecord, now: number): boolean {
    return this.#hasAgent(record, now)
      || (record.setup?.state === 'running' && now - (record.setup.startedAt ?? 0) < SETUP_FOR);
  }

  #checkBusy(record: MachineRecord, now: number, asked: Asked): void {
    if (record.state === 'running' && this.#isBusy(record, now) && !asked.confirmed?.includes('busy')) {
      throw new MachinesError('busy', 'An agent is working on this machine.');
    }
  }

  /** When a running machine has to be looked at again. */
  #scheduled(record: MachineRecord, settings?: CustomerSettings, canPause = true): MachineRecord {
    if (record.state !== 'running') {
      return record;
    }
    const now = this.#now();
    const endsAt = record.endsAt ?? now;
    const since = record.renewedAt ?? record.runningSince ?? now;
    const renewAt = [endsAt - this.#window / 2, endsAt - this.#window / 6].find((at) => at > since) ?? endsAt;
    const idleAt = record.activeAt + (this.#isBusy(record, now) ? BUSY_FOR : this.#idle(settings));
    // Never at once: a machine that is always due would keep others from their turn.
    const dueAt = Math.max(canPause ? Math.min(idleAt, renewAt) : renewAt, since + SOONEST);
    return { ...record, dueAt: Math.min(dueAt, record.git?.nextAt ?? Infinity) };
  }

  #to(record: MachineRecord, event: Event, more: Partial<MachineRecord>): MachineRecord {
    const state = next(record.state, event);
    if (state === null) {
      throw new MachinesError('changed', `A machine that is ${record.state} cannot do this.`);
    }
    const isJob = event === 'pause' || event === 'delete';
    return {
      ...without(record, 'job', 'cause', 'claimedUntil', 'frozen', ...(isJob ? ['thenResume' as const] : [])) as MachineRecord,
      usesAt: record.uses ?? 0,
      ...(isJob ? { job: randomBytes(6).toString('hex') } : {}),
      ...more,
      state,
    };
  }

  #pausing(record: MachineRecord, cause: Reason, now: number): MachineRecord {
    return this.#to(record, 'pause', { reason: cause, cause, dueAt: now });
  }

  /** A pause that nobody wants any more.  If the provider was asked already, the machine resumes after it. */
  #calledOff(record: MachineRecord, now: number, settings?: CustomerSettings): MachineRecord {
    return record.claimedUntil !== undefined
      ? { ...this.#used(record, now), thenResume: true }
      : this.#scheduled(this.#to(
        without(record, 'reason', 'detail', 'thenResume') as MachineRecord, 'stay', { activeAt: now, tries: 0 },
      ), settings);
  }

  #used(record: MachineRecord, now: number): MachineRecord {
    return { ...record, activeAt: now, uses: (record.uses ?? 0) + 1 };
  }

  #resuming(record: MachineRecord, now: number, limits?: Limits): Omit<Save, 'expected'> {
    const month = monthOf(now);
    const micros = microsFor(record, this.#window);
    return {
      // It may run even if the provider says no, so what its pause found no longer counts.
      record: this.#to(without(record, 'reason', 'detail', 'unsaved', 'work', 'generation', 'thenResume') as MachineRecord, 'resume', {
        activeAt: now, tries: 0, dueAt: now, booking: { month, micros },
      }),
      limits: this.#limits(limits),
      booked: { month, micros },
    };
  }

  /** The stretch ends: what it used stays booked and the rest goes back. */
  #closed(record: MachineRecord, at: number): { record: MachineRecord; booked?: { month: string; micros: number } } {
    const { booking } = record;
    if (booking === undefined) {
      return { record };
    }
    const used = booking.from === undefined ? 0 : microsFor(record, Math.max(0, at - booking.from));
    return {
      record: {
        ...without(record, 'booking', 'runningSince') as MachineRecord,
        ...(record.runningSince === undefined ? {} : { runningSince: record.runningSince }),
        spentMicros: record.spentMicros + used,
      },
      booked: { month: booking.month, micros: used - booking.micros },
    };
  }

  #refusal(saved: { outcome: 'limit'; of: 'user' | 'customer' } | { outcome: 'budget' } | { outcome: 'changed' }, limits?: Limits): MachinesError {
    switch (saved.outcome) {
      case 'limit': {
        const most = saved.of === 'user' ? limits?.runningPerUser : limits?.running;
        return new MachinesError('limit_reached', saved.of === 'user'
          ? 'You have as many machines running as your admin allows.'
          : 'Your team has as many machines running as your admin allows.', { of: saved.of, limit: most ?? null });
      }
      case 'budget':
        return new MachinesError('budget_reached', 'This month’s spending limit is reached.', {
          limitUsd: limits?.monthlyUsd ?? null,
        });
      case 'changed':
        return new MachinesError('changed', 'Someone just changed this machine.');
    }
  }

  async #sizing(driver: MachineDriver, image: Image, asked: SizeValues): Promise<Sizing> {
    try {
      return await driver.sizing(image, asked);
    } catch (error) {
      throw driverError(error).code === 'unsupported'
        ? new MachinesError('unsupported', 'This provider cannot run this kind of image.')
        : new MachinesError('provider_unavailable', 'The provider did not answer. Try again.');
    }
  }

  /** What the provider would make.  Fails when that is another size than was asked for. */
  async #given(driver: MachineDriver, image: Image, asked: SizeValues): Promise<NamedSize> {
    const { inputs, changed, size, usdPerHour } = await this.#sizing(driver, image, asked);
    if (changed.length > 0) {
      throw new MachinesError('unsupported', `This provider does not have this ${changed.join(' and ')}.`, { inputs: changed });
    }
    return { ...size, values: sizeValues(inputs), usdPerHour };
  }

  async #sizeOf(driver: MachineDriver, settings: CustomerSettings, wanted: string | SizeValues): Promise<NamedSize> {
    if (isFromBefore(settings)) {
      throw savedBefore();
    }
    if (typeof wanted !== 'string') {
      if (!settings.ownSizes) {
        throw new MachinesError('forbidden', 'An admin has chosen the sizes.');
      }
      return this.#given(driver, settings.image, wanted);
    }
    const found = Object.hasOwn(settings.sizes, wanted) ? settings.sizes[wanted] : undefined;
    if (found === undefined) {
      throw new MachinesError('size_gone', 'There is no size of this name any more.');
    }
    return found;
  }

  /**
   * For an admin, who only has to save them.  Those from before get what the
   * provider has that is nearest, or no price when it does not answer.
   */
  async #shown(tenant: string, settings: CustomerSettings): Promise<unknown> {
    if (!isFromBefore(settings)) {
      return settings;
    }
    const driver = await this.#account(tenant).then((account) => account?.driver, () => undefined);
    const sizes: Record<string, unknown> = {};
    for (const [name, { cpus, memoryGb, diskGb, arch }] of Object.entries(settings.sizes)) {
      const values = { cpus, memoryGb, diskGb };
      const found = driver === undefined ? undefined : await this.#sizing(driver, settings.image, values).catch(() => undefined);
      sizes[name] = found === undefined ? { values, cpus, memoryGb, diskGb, arch, usdPerHour: null }
        : { values: sizeValues(found.inputs), ...found.size, usdPerHour: found.usdPerHour };
    }
    // There was no such limit, and people could only choose a name.
    return { ...settings, sizes, ownSizes: false, limits: { ...settings.limits, usdPerHour: settings.limits.usdPerHour ?? null } };
  }

  /** Says now what no machine would get, and not when someone waits for one. */
  async #named(driver: MachineDriver, image: Image, sizes: Record<string, SizeValues>): Promise<CustomerSettings['sizes']> {
    const named: CustomerSettings['sizes'] = {};
    const missing: Record<string, unknown> = {};
    for (const [name, values] of Object.entries(sizes)) {
      try {
        named[name] = await this.#given(driver, image, values);
      } catch (error) {
        if (!(error instanceof MachinesError) || error.details['inputs'] === undefined) {
          throw error;
        }
        missing[name] = error.details['inputs'];
      }
    }
    if (Object.keys(missing).length > 0) {
      const what = Object.entries(missing).map(([name, inputs]) => `${(inputs as string[]).join(' and ')} of ${name}`).join(', ');
      throw new MachinesError('unsupported', `This provider does not have the ${what}. Change or remove it first.`, {
        sizes: missing,
      });
    }
    return named;
  }

  async #account(tenant: string): Promise<Account | null> {
    const { provider } = await this.#store.customer(tenant);
    if (provider === undefined) {
      this.#accounts.delete(tenant);
      return null;
    }
    const known = this.#accounts.get(tenant);
    if (known !== undefined && known.provider.driver === provider.driver
      && known.provider.sealedKey === provider.sealedKey) {
      return known;
    }
    const factory = this.#options.drivers[provider.driver];
    if (factory === undefined) {
      throw new MachinesError('unavailable', 'This server no longer has that provider.');
    }
    const key = provider.sealedKey === undefined
      ? undefined
      : this.#options.vault.open(tenant, provider.driver, provider.sealedKey);
    const driver = factory.open(key);
    const account = { driver, can: driver.describe(), provider };
    this.#accounts.set(tenant, account);
    return account;
  }

  /** How long until the provider takes another machine from this customer. */
  #untilCreate(tenant: string, perMinute: number | undefined): number {
    if (perMinute === undefined) {
      return 0;
    }
    const now = this.#now();
    const made = (this.#created.get(tenant) ?? []).filter((at) => now - at < MINUTE);
    const oldest = made[0];
    if (made.length >= perMinute && oldest !== undefined) {
      return oldest + MINUTE - now;
    }
    this.#created.set(tenant, [...made, now]);
    return 0;
  }

  #mayTouch(caller: Caller, record: MachineRecord): boolean {
    return record.user === caller.user || caller.admin;
  }

  /** What a person asks for, on a machine they may touch. */
  async #ask(
    caller: Caller, id: string, asked: Asked,
    change: (stored: Stored, now: number) => Omit<Save, 'expected'> | null,
  ): Promise<MachineView> {
    const { settings } = await this.#store.customer(caller.tenant);
    const stored = await this.#change(caller.tenant, id, (found, now) => {
      if (asked.version !== undefined && asked.version !== found.version) {
        throw new MachinesError('changed', 'Someone just changed this machine.', {
          machine: view(found, now, found.record.user !== caller.user),
        });
      }
      return change(found, now);
    }, settings?.limits, (found) => this.#mayTouch(caller, found));
    return view(stored, this.#now(), stored.record.user !== caller.user);
  }

  /** Read, decide and write, again if someone else wrote in between. */
  async #change(
    tenant: string, id: string,
    /** `isNews`: whether an app would show it. */
    change: (stored: Stored, now: number) => (Omit<Save, 'expected'> & { isNews?: boolean }) | null,
    limits?: Limits,
    mayTouch: (record: MachineRecord) => boolean = () => true,
  ): Promise<Stored> {
    for (let attempt = 0; attempt < ATTEMPTS; attempt += 1) {
      const stored = await this.#store.machine(tenant, id);
      if (stored === null || !mayTouch(stored.record)) {
        throw new MachinesError('not_found', 'There is no such machine.');
      }
      const now = this.#now();
      const wanted = change(stored, now);
      if (wanted === null) {
        return stored;
      }
      const { isNews = true, ...save } = wanted;
      const record = isNews ? { ...save.record, updatedAt: now } : save.record;
      const saved = await this.#store.save({ ...save, record, expected: stored.version });
      if (saved.outcome === 'saved') {
        return { record, version: saved.version };
      }
      if (saved.outcome !== 'changed') {
        throw saved.outcome === 'known' ? new Error('a known machine cannot be new') : this.#refusal(saved, limits);
      }
    }
    throw new MachinesError('unavailable', 'Too much is happening to this machine. Try again.');
  }

  /**
   * Write what the worker found out about `before`.  If a person changed the
   * machine meanwhile, theirs stands, and the worker looks again.
   */
  async #saveAt(
    before: MachineRecord, after: MachineRecord, booked?: { month: string; micros: number }, isNews = true,
  ): Promise<number | null> {
    const stored = await this.#store.machine(before.tenant, before.id);
    if (stored === null || JSON.stringify(stored.record) !== JSON.stringify(before)) {
      await this.#soon(before.tenant, before.id, after.providerId);
      return null;
    }
    const record = isNews ? { ...after, updatedAt: this.#now() } : after;
    const saved = await this.#store.save({
      record, expected: stored.version, ...(booked === undefined ? {} : { booked }),
    });
    if (saved.outcome !== 'saved') {
      await this.#soon(before.tenant, before.id, after.providerId);
      return null;
    }
    // The caller goes on from what is stored.
    Object.assign(after, record);
    return saved.version;
  }

  async #save(
    before: MachineRecord, after: MachineRecord, booked?: { month: string; micros: number }, isNews = true,
  ): Promise<void> {
    await this.#saveAt(before, after, booked, isNews);
  }

  /** What the provider made must not be lost with the change. */
  async #soon(tenant: string, id: string, providerId: string | undefined): Promise<void> {
    await this.#change(tenant, id, ({ record }, now) => (record.cleaned === true ? null : {
      record: {
        ...record,
        ...(record.providerId === undefined && providerId !== undefined ? { providerId } : {}),
        // Nobody can do anything before the claim is over.
        dueAt: (record.claimedUntil ?? 0) > 0 ? record.dueAt ?? now : Math.min(record.dueAt ?? now, now),
      },
    }));
  }
}
