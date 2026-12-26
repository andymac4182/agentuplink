/** A machine's record, and the only changes its state can make. */

import type { Size, SizeValues } from './size.ts';
import type { Checkout } from './git.ts';
import type { Setup, SetupState } from './setup.ts';

export type State =
  | 'creating' | 'running' | 'pausing' | 'paused' | 'resuming' | 'deleting' | 'deleted' | 'failed';

export type Event =
  | 'started' | 'start_failed'
  | 'pause' | 'stay' | 'paused' | 'stopped'
  | 'resume' | 'resumed' | 'resume_failed'
  | 'delete' | 'gone';

const NEXT: Record<State, Partial<Record<Event, State>>> = {
  creating: { started: 'running', start_failed: 'failed', stopped: 'paused', delete: 'deleting' },
  running: { pause: 'pausing', stopped: 'paused', delete: 'deleting', gone: 'deleted' },
  // Someone came back to it.
  pausing: { stay: 'running', paused: 'paused', stopped: 'paused', delete: 'deleting', gone: 'deleted' },
  paused: { resume: 'resuming', delete: 'deleting', gone: 'deleted' },
  resuming: { resumed: 'running', resume_failed: 'paused', delete: 'deleting', gone: 'deleted' },
  // It may turn out to hold work that nobody was told about.
  deleting: { gone: 'deleted', stopped: 'paused' },
  deleted: {},
  failed: { stopped: 'paused', delete: 'deleting', gone: 'deleted' },
};

/** `null` when the event does not fit the state. */
export function next(state: State, event: Event): State | null {
  return NEXT[state][event] ?? null;
}

/** States in which the provider may be charging for a machine. */
export function isActive(state: State): boolean {
  return state === 'creating' || state === 'running' || state === 'pausing' || state === 'resuming';
}

/** Why a machine is as it is, for the app to put into words. */
export type Reason =
  | 'idle' | 'asked' | 'budget_reached' | 'longest_run' | 'time_ran_out' | 'unsaved_work' | 'removed_at_provider'
  | 'provider_quota' | 'provider_busy' | 'provider_refused' | 'provider_unavailable' | 'start_failed' | 'expired'
  | 'person_left';

export interface Booking {
  /** The month the money counts in, as `2026-12`. */
  month: string;
  /** Booked for the open stretch, in millionths of a dollar. */
  micros: number;
  /** When the stretch began.  Absent until the machine has started. */
  from?: number;
}

/** A person's word that a machine goes (see `mayGo`). */
export interface Say {
  by: string;
  at: number;
  /** That work goes with it, or that nobody can tell. */
  wasTold: boolean;
}

/** A running machine's way to its repository and to AI providers.  It never holds a token. */
export interface GitAccess {
  /** When the machine is asked again.  Absent: it needs nothing more. */
  nextAt?: number;
  /** Grows whenever someone decides anew when that is.  A look that began before does not have the last word. */
  plan?: number;
  tries: number;
  /** What the machine can swap for a token, once, until `ticketUntil`. */
  ticket?: string;
  ticketUntil?: number;
  /** When it last got its tokens. */
  gotAt?: number;
  /** One of them is for AI providers. */
  ai?: true;
}

/** Times are milliseconds since 1970. */
export interface MachineRecord {
  id: string;
  tenant: string;
  user: string;
  requestId: string;
  state: State;
  reason?: Reason;
  /** The provider's own words, for an admin. */
  detail?: string;
  createdAt: number;
  updatedAt: number;

  /** Absent when its person said the size themselves. */
  sizeName?: string;
  size: Size;
  /** What the provider's inputs were set to. */
  sizeValues: SizeValues;
  repository: string;
  branch?: string;
  worktrees: number;
  /** How far the machine is with its repository.  Absent: it never said. */
  checkout?: Checkout;
  git?: GitAccess;
  /** What its repository wants to run on it first. */
  setup?: Setup;
  /** Its customer's own address, which it joins at. */
  origin: string;
  /** What T3 Code calls itself on it.  Absent until it has joined. */
  environmentId?: string;
  prompt?: string;
  startedFrom?: string;

  provider: string;
  providerId?: string;
  operationId: string;
  endsAt?: number;
  runningSince?: number;
  /** When its time was last renewed.  What is due next counts from here, not from what people do. */
  renewedAt?: number;
  /** When the machine last said that an agent works, or someone used it. */
  activeAt: number;
  busy: boolean;
  pausedAt?: number;
  /** The provider's word for the run that this pause ended. */
  generation?: string;
  /** Files and commits that are nowhere else, as of the pause.  Absent when nobody could tell. */
  unsaved?: number;
  /** The same in words, as the machine put them. */
  work?: string[];

  microsPerHour: number;
  /** Of the stretches that ended. */
  spentMicros: number;
  booking?: Booking;

  /** Someone said that it goes.  Nothing else deletes a disk. */
  said?: Say;
  /** Resume as soon as it has paused. */
  thenResume?: boolean;
  /** The one pause or delete that is under way, by a name of its own. */
  job?: string;
  /** Why it is paused, or will be as soon as it runs, whatever has kept it since. */
  cause?: Reason;
  /** How often someone used the machine, or an agent worked on it, ever. */
  uses?: number;
  /** `uses` as it was when this state began, or for a delete when the look at it did. */
  usesAt?: number;
  /**
   * The provider is being asked to pause or delete it, or was.  Until then, by
   * the clock of Redis, no other worker does anything to it.
   */
  claimedUntil?: number;
  /** Nothing was on it, and it was paused right then so that nothing can come.  `generation` is of that pause. */
  frozen?: { generation: string; at: number };
  /** The provider has nothing of it any more. */
  cleaned?: boolean;
  /** The relay knows that it is gone, or did not want to hear it. */
  told?: boolean;
  tries: number;
  /** When the worker looks at it again.  Absent: never by itself. */
  dueAt?: number;
}

export interface Stored {
  record: MachineRecord;
  /** Grows with every change in its tenant. */
  version: number;
}

/** What an app sees. */
export interface MachineView {
  id: string;
  version: number;
  state: State;
  reason?: Reason;
  user?: string;
  size: Size & { name?: string };
  repository: string;
  branch?: string;
  /** `ready` once the repository is on the machine. */
  checkout?: Checkout;
  /** What the repository wants to run before anyone works on it.  It waits while `asks`. */
  setup?: { state: SetupState; command: string; exitCode?: number | null };
  /** For an admin: when it last got access to the repository. */
  gitAccessAt?: string;
  worktrees: { used: number; free: number };
  startedFrom?: string;
  /** The environment to open.  Absent until the machine has joined. */
  environmentId?: string;
  createdAt: string;
  updatedAt: string;
  endsAt?: string;
  pausedAt?: string;
  busy: boolean;
  unsaved: number | null;
  work: string[];
  estimatedCostUsd: number;
}

/** How often it was used since the state it is in began. */
export function usedSince({ uses = 0, usesAt = 0 }: MachineRecord): number {
  return uses - usesAt;
}

export function costMicros(record: MachineRecord, now: number): number {
  const from = record.booking?.from;
  return record.spentMicros + (from === undefined ? 0 : microsFor(record, Math.max(0, now - from)));
}

export function microsFor(record: MachineRecord, milliseconds: number): number {
  return Math.ceil((record.microsPerHour * milliseconds) / 3_600_000);
}

const iso = (time: number): string => new Date(time).toISOString();

export function view({ record, version }: Stored, now: number, forAdmin = false): MachineView {
  return {
    id: record.id,
    version,
    state: record.state,
    ...(record.reason === undefined ? {} : { reason: record.reason }),
    ...(forAdmin ? { user: record.user } : {}),
    size: { ...(record.sizeName === undefined ? {} : { name: record.sizeName }), ...record.size },
    repository: record.repository,
    ...(record.branch === undefined ? {} : { branch: record.branch }),
    ...(record.checkout === undefined ? {} : { checkout: record.checkout }),
    ...(record.setup === undefined ? {} : { setup: {
      state: record.setup.state, command: record.setup.command,
      ...(record.setup.exitCode === undefined ? {} : { exitCode: record.setup.exitCode }),
    } }),
    ...(forAdmin && record.git?.gotAt !== undefined ? { gitAccessAt: iso(record.git.gotAt) } : {}),
    worktrees: { used: 1, free: record.worktrees - 1 },
    ...(record.startedFrom === undefined ? {} : { startedFrom: record.startedFrom }),
    ...(record.environmentId === undefined ? {} : { environmentId: record.environmentId }),
    createdAt: iso(record.createdAt),
    updatedAt: iso(record.updatedAt),
    ...(record.endsAt === undefined || !isActive(record.state) ? {} : { endsAt: iso(record.endsAt) }),
    ...(record.pausedAt === undefined ? {} : { pausedAt: iso(record.pausedAt) }),
    busy: record.busy,
    unsaved: record.unsaved ?? null,
    work: record.work ?? [],
    estimatedCostUsd: Math.round(costMicros(record, now) / 10_000) / 100,
  };
}
