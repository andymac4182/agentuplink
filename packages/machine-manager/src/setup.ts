/**
 * What a repository wants to run on a new machine before anyone works on it, as
 * its `t3.json` says.  It is anybody's program until its person has read it and
 * said yes, and it runs as a user of its own, who can read no token.
 */

import { createHash } from 'node:crypto';

/** Where a machine image has the part that runs as that user (machine/setup.mjs). */
export const MACHINE_SETUP: readonly string[] = ['node', '/opt/agentuplink/setup.mjs'];

/** The machine ends it after half an hour by itself. */
export const SETUP_FOR = 32 * 60 * 1000;
const LONGEST_COMMAND = 2000;
// It could look like another command than it is: other controls, and what turns or hides text.
const DECEIVES = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]|[\u{e0000}-\u{e0fff}]/u;

/**
 * `asks`: its person has not said anything yet.  `unsupported`: the provider has
 * no other user for it, or nobody could tell what it says.
 */
export type SetupState = 'asks' | 'approved' | 'running' | 'done' | 'failed' | 'skipped' | 'unsupported';

export interface Setup {
  state: SetupState;
  /** Exactly what its person sees, and what runs. */
  command: string;
  /** Since when it runs. */
  startedAt?: number;
  /** `null`: it was cut off. */
  exitCode?: number | null;
  tries?: number;
}

/** What the machine says of it.  `phase` is absent until it was begun. */
export interface SetupSaid {
  command?: string;
  phase?: 'parked' | 'running' | 'ended' | 'settled';
  exitCode?: number | null;
}

const PHASES: readonly unknown[] = ['parked', 'running', 'ended', 'settled'] satisfies SetupSaid['phase'][];

export function setupSaid(value: unknown): SetupSaid {
  const { command, phase, exitCode } = (typeof value === 'object' && value !== null ? value : {}) as Record<string, unknown>;
  return {
    ...(typeof command === 'string' && command.trim() !== '' ? { command } : {}),
    ...(PHASES.includes(phase) ? { phase: phase as NonNullable<SetupSaid['phase']> } : {}),
    ...(exitCode === null || Number.isInteger(exitCode) ? { exitCode: exitCode as number | null } : {}),
  };
}

/** Whether a person can be shown all of it, as it is. */
export function isPlain(command: string): boolean {
  return command.length <= LONGEST_COMMAND && command.isWellFormed() && !DECEIVES.test(command);
}

/** A person's yes counts for this command of this repository. */
export function yesTo(repository: string, command: string): string {
  return createHash('sha256').update(`${repository.toLowerCase()}\n${command}`).digest('base64url');
}
