/** What an admin of a customer decides, and what is refused. */

import type { Image, Size } from './driver.ts';
import { MachinesError } from './errors.ts';

/** `null`: no limit of ours.  The provider's own plan still has one. */
export interface Limits {
  runningPerUser: number | null;
  running: number | null;
  monthlyUsd: number | null;
  /** In tokens of input, as `weigh` counts them (ai.ts). */
  monthlyAiTokens: number | null;
  monthlyAiTokensPerMachine: number | null;
}

export interface CustomerSettings {
  sizes: Record<string, Size>;
  image: Image;
  /** `github.com/owner/name`, or `github.com/owner/*`.  None allows none. */
  repositories: string[];
  worktreesPerMachine: number;
  limits: Limits;
  idleMinutes: number;
  keepDays: number;
}

export const DEFAULTS: Omit<CustomerSettings, 'image'> = {
  sizes: { standard: { cpus: 4, memoryGb: 8, diskGb: null, arch: 'x64' } },
  repositories: [],
  worktreesPerMachine: 1,
  limits: {
    runningPerUser: null, running: null, monthlyUsd: null, monthlyAiTokens: null, monthlyAiTokensPerMachine: null,
  },
  idleMinutes: 30,
  keepDays: 7,
};

const NAME = /^[a-z0-9][a-z0-9-]{0,31}$/u;
const REPOSITORY = /^[a-z0-9.-]+(\/[A-Za-z0-9._-]+)+$/u;
const PATTERN = /^[a-z0-9.-]+(\/[A-Za-z0-9._-]+)*\/([A-Za-z0-9._-]+|\*)$/u;
// What git itself refuses, and anything that could be taken for an option.
const BRANCH = /^(?!-)(?!.*(\.\.|@\{|\/\/|\.lock(\/|$)))[^\s~^:?*[\\\x00-\x1f\x7f]{1,200}(?<![./])$/u;

type Fields = Record<string, unknown>;

function bad(message: string): MachinesError {
  return new MachinesError('invalid', message);
}

export function fields(value: unknown, what: string, known: readonly string[]): Fields {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw bad(`${what} must be an object`);
  }
  const unknown = Object.keys(value).find((key) => !known.includes(key));
  if (unknown !== undefined) {
    throw bad(`${what} has no ${JSON.stringify(unknown.slice(0, 40))}`);
  }
  return value as Fields;
}

export function whole(value: unknown, what: string, least: number, most: number): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < least || value > most) {
    throw bad(`${what} must be a whole number from ${least} to ${most}`);
  }
  return value;
}

export function text(value: unknown, what: string, most: number): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > most) {
    throw bad(`${what} must be 1 to ${most} characters`);
  }
  return value;
}

function limit(value: unknown, what: string): number | null {
  return value === undefined || value === null ? null : whole(value, what, 0, 1_000_000);
}

function amount(value: unknown, what: string): number | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > 1_000_000_000) {
    throw bad(`${what} must be an amount of dollars`);
  }
  return value;
}

function sizeOf(value: unknown, name: string): Size {
  const given = fields(value, `size ${name}`, ['cpus', 'memoryGb', 'diskGb', 'arch']);
  const arch = given['arch'] ?? 'x64';
  if (arch !== 'x64' && arch !== 'arm64') {
    throw bad(`arch of size ${name} must be x64 or arm64`);
  }
  return {
    cpus: whole(given['cpus'], `cpus of size ${name}`, 1, 256),
    memoryGb: whole(given['memoryGb'], `memoryGb of size ${name}`, 1, 2048),
    diskGb: (given['diskGb'] ?? null) === null ? null : whole(given['diskGb'], `diskGb of size ${name}`, 1, 16_384),
    arch,
  };
}

export function settingsOf(value: unknown): CustomerSettings {
  const given = fields(value, 'settings', [
    'sizes', 'image', 'repositories', 'worktreesPerMachine', 'limits', 'idleMinutes', 'keepDays',
  ]);
  const image = fields(given['image'], 'image', ['kind', 'ref']);
  const kind = image['kind'];
  if (kind !== 'oci' && kind !== 'template' && kind !== 'vm' && kind !== 'snapshot') {
    throw bad('kind of image must be oci, template, vm or snapshot');
  }
  const sizes = Object.entries(fields(given['sizes'] ?? DEFAULTS.sizes, 'sizes', Object.keys(
    (given['sizes'] ?? DEFAULTS.sizes) as object,
  )));
  if (sizes.length === 0 || sizes.length > 32) {
    throw bad('there must be 1 to 32 sizes');
  }
  const repositories = given['repositories'] ?? [];
  if (!Array.isArray(repositories) || repositories.length > 1000) {
    throw bad('repositories must be a list of at most 1000');
  }
  const limits = fields(given['limits'] ?? {}, 'limits', [
    'runningPerUser', 'running', 'monthlyUsd', 'monthlyAiTokens', 'monthlyAiTokensPerMachine',
  ]);
  return {
    sizes: Object.fromEntries(sizes.map(([name, size]) => {
      if (!NAME.test(name)) {
        throw bad('a size has a name of at most 32 lower-case letters, digits and hyphens');
      }
      return [name, sizeOf(size, name)];
    })),
    image: { kind, ref: text(image['ref'], 'ref of image', 512) },
    repositories: repositories.map((it: unknown) => {
      if (typeof it !== 'string' || it.length > 300 || !PATTERN.test(it)) {
        throw bad('a repository is written as github.com/owner/name or github.com/owner/*');
      }
      return it;
    }),
    worktreesPerMachine: whole(given['worktreesPerMachine'] ?? 1, 'worktreesPerMachine', 1, 4),
    limits: {
      runningPerUser: limit(limits['runningPerUser'], 'runningPerUser'),
      running: limit(limits['running'], 'running'),
      monthlyUsd: amount(limits['monthlyUsd'], 'monthlyUsd'),
      monthlyAiTokens: amount(limits['monthlyAiTokens'], 'monthlyAiTokens'),
      monthlyAiTokensPerMachine: amount(limits['monthlyAiTokensPerMachine'], 'monthlyAiTokensPerMachine'),
    },
    idleMinutes: whole(given['idleMinutes'] ?? DEFAULTS.idleMinutes, 'idleMinutes', 5, 1440),
    keepDays: whole(given['keepDays'] ?? DEFAULTS.keepDays, 'keepDays', 1, 365),
  };
}

export function allows(settings: CustomerSettings, repository: string): boolean {
  const wanted = repository.toLowerCase();
  return settings.repositories.some((pattern) => {
    const allowed = pattern.toLowerCase();
    return allowed.endsWith('/*')
      ? wanted.startsWith(allowed.slice(0, -1)) && !wanted.slice(allowed.length - 1).includes('/')
      : wanted === allowed;
  });
}

export interface StartRequest {
  requestId: string;
  size: string;
  repository: string;
  branch?: string;
  prompt?: string;
  startedFrom?: string;
}

export function startOf(value: unknown): StartRequest {
  const given = fields(value, 'the request', ['requestId', 'size', 'repository', 'branch', 'prompt', 'startedFrom']);
  const repository = text(given['repository'], 'repository', 300);
  if (!REPOSITORY.test(repository) || repository.includes('..')) {
    throw bad('repository is written as github.com/owner/name');
  }
  const requestId = text(given['requestId'], 'requestId', 64);
  if (!/^[A-Za-z0-9_-]+$/u.test(requestId)) {
    throw bad('requestId must be letters, digits, hyphens and underscores');
  }
  const branch = given['branch'];
  if (branch !== undefined && (typeof branch !== 'string' || !BRANCH.test(branch))) {
    throw bad('branch is not a name that git takes');
  }
  return {
    requestId,
    size: text(given['size'], 'size', 32),
    repository,
    ...(branch === undefined ? {} : { branch }),
    ...(given['prompt'] === undefined ? {} : { prompt: text(given['prompt'], 'prompt', 100_000) }),
    ...(given['startedFrom'] === undefined ? {} : { startedFrom: text(given['startedFrom'], 'startedFrom', 80) }),
  };
}
