/**
 * What a provider of machines has to do.
 *
 * Five calls are required.  The rest are abilities that `describe` states, and
 * the manager uses only the ones that are there.
 */

import type { Size, SizeValues, Sizing } from './size.ts';

export type MachineState =
  | 'creating' | 'running' | 'pausing' | 'paused' | 'resuming' | 'deleting' | 'deleted' | 'failed' | 'unknown';

export interface Image {
  kind: 'oci' | 'template' | 'vm' | 'snapshot';
  ref: string;
}

export interface CreateRequest {
  /** Also used in the machine's name.  The same one never makes two machines. */
  operationId: string;
  /** This installation and customer, so that `list` finds only theirs. */
  owner: string;
  image: Image;
  /** As {@link MachineDriver.sizing} gave them, or some of them. */
  size: SizeValues;
  region?: string;
  /** What the machine needs to join, at most {@link MAX_BOOT_BYTES}. */
  boot: string;
  /** The machine stops by itself then, if the manager is gone. */
  runUntil: Date;
}

export interface Machine {
  id: string;
  operationId: string;
  state: MachineState;
  reason?: string;
  createdAt: Date;
  endsAt?: Date;
  /**
   * Of a paused machine: a value that no other run has, of this machine or any
   * other that had its operation.  `get` and `pause`
   * give it, and a list may leave it out.  Without one, a pause that found
   * nothing unsaved proves nothing later on.
   */
  generation?: string;
  /** What it was made with, where the provider still says so. */
  size?: Size;
  /** From `create`: this very call started it, so nobody can have worked on it yet. */
  isNew?: boolean;
}

export interface MachinePage {
  machines: Machine[];
  cursor?: string;
}

export interface DriverDescription {
  apiVersion: 1;
  images: Image['kind'][];
  /** `none`: the manager looks before it tries again. */
  repeatSafeCreate: 'key' | 'name' | 'none';
  findOurs: 'labels' | 'name_prefix' | 'own_records';
  /** `null`: no limit.  A pause starts it again. */
  longestRunSeconds: number | null;
  /** Who enforces `runUntil`. */
  runUntil: 'provider' | 'machine' | 'manager';
  pause: null | { keeps: 'memory' | 'disk'; maxMemoryGb?: number };
  idleStop: 'none' | 'can_turn_off' | 'always';
  outboundUdp: 'yes' | 'no' | 'unknown';
  machineIdentity: boolean;
  /** `run` can be another user of the image, who is given nothing of `boot`. */
  runsAsOthers: boolean;
  limits: { running?: number; createsPerMinute?: number };
  /** The day someone read the prices that `sizing` tells. */
  pricesCheckedOn: string;
}

export interface MachineDriver {
  describe(): DriverDescription;
  /**
   * How a person says how large a machine of this image is, and what `asked`
   * comes to.  The first time that is nothing, and each input has the usual
   * value.  Fails with `unsupported` when the provider has no use for the image.
   */
  sizing(image: Image, asked: SizeValues): Promise<Sizing>;
  /**
   * Fails with `unsupported` when `sizing` would change the size, so nobody
   * gets another one than they asked for without a word.
   */
  create(request: CreateRequest): Promise<Machine>;
  /** Never wakes a machine.  Fails with `not_found` when there is none. */
  get(id: string): Promise<Machine>;
  /** Fails when the provider does.  An empty answer means there are none. */
  list(query: { owner: string; cursor?: string }): Promise<MachinePage>;
  /**
   * One that is gone already counts as done.  It answers or gives up within a
   * minute, like `pause`: after two, another worker takes over.
   */
  delete(id: string): Promise<void>;

  pause?(id: string): Promise<Machine>;
  resume?(id: string, until: Date): Promise<Machine>;
  renew?(id: string, until: Date): Promise<Machine>;
  /**
   * Runs a program on a running machine, as whoever its agents run as unless
   * `as` says who.  It answers `conflict` for one that does not run.
   */
  run?(id: string, command: readonly string[], seconds: number, as?: string): Promise<Ran>;
}

export interface Ran {
  exitCode: number;
  /** What it printed, at most {@link MAX_OUTPUT_BYTES}. */
  output: string;
}

export type DriverErrorCode =
  | 'rejected' | 'unauthorized' | 'quota' | 'no_capacity' | 'rate_limited' | 'not_found' | 'conflict'
  | 'unsupported' | 'unavailable'
  /** The answer was lost, so it may have worked. */
  | 'uncertain';

export class DriverError extends Error {
  readonly code: DriverErrorCode;
  readonly retryAfterSeconds: number | undefined;

  constructor(code: DriverErrorCode, message: string, retryAfterSeconds?: number) {
    super(message);
    this.name = 'DriverError';
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

/** A machine that prints more than this gets an error for an answer. */
export const MAX_OUTPUT_BYTES = 64 * 1024;

/** AWS Lambda MicroVMs take no more. */
export const MAX_BOOT_BYTES = 4096;

const OPERATION = /^[a-z0-9][a-z0-9-]{0,47}$/u;

/** Checks that hold for every provider. */
export function checkCreate(request: CreateRequest): void {
  if (!OPERATION.test(request.operationId)) {
    throw new DriverError('rejected', 'operationId must be at most 48 lower-case letters, digits and hyphens');
  }
  if (Buffer.byteLength(request.boot) > MAX_BOOT_BYTES) {
    throw new DriverError('rejected', `boot is over ${MAX_BOOT_BYTES} bytes`);
  }
}

/** What a driver makes, once nothing about it has to change. */
export function agreed({ changed, size }: Sizing): Size {
  if (changed.length > 0) {
    throw new DriverError('unsupported', `The provider does not have this ${changed.join(' and ')}`);
  }
  return size;
}

/** Every machine of an owner, whatever the page size of the provider. */
export async function listAll(driver: MachineDriver, owner: string): Promise<Machine[]> {
  const machines: Machine[] = [];
  let cursor: string | undefined;
  do {
    const page = await driver.list(cursor === undefined ? { owner } : { owner, cursor });
    machines.push(...page.machines);
    if (page.cursor !== undefined && page.cursor === cursor) {
      throw new DriverError('unavailable', 'the provider repeats a page');
    }
    cursor = page.cursor;
  } while (cursor !== undefined);
  return machines;
}
