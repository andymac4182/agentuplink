/**
 * Whether a machine's disk may be deleted.  This is the only place that says
 * so, and `docs/cloud-machines.md` lists the same conditions.
 *
 * 1. A person said that this machine goes: its owner, or an admin.  Time, a
 *    failed start, a missing record and someone's leaving are no reasons.
 * 2. Either they were told what goes with it, or that nobody can tell.  Then
 *    it goes, whatever it does by now.
 * 3. Or it ran, and they were told that nothing would be lost.  Then it is
 *    looked at once more, and goes only if that is still so and nobody used it.
 * 4. Such a machine is paused first (`frozen`).  As long as it has not run
 *    since, nothing can have come, and whoever looks next may go on with it.
 *
 * What a pause found is no such look: a branch that had the work then may be
 * gone from its remote since, and the machine has the only copy.  So nobody
 * deletes a paused machine without being told.
 */

import type { Machine } from './driver.ts';
import type { Say } from './machine.ts';

/** `look` and ask again with what it found, `wait` until it is known what it is, or `keep` it. */
export type Verdict = 'delete' | 'look' | 'wait' | 'keep';

export interface Known {
  /** What a look at it just now found, or `null` when nobody could tell. */
  unsaved?: number | null;
  /** How often it was used since they said so. */
  uses?: number;
  /** It was empty when it was paused for this, and has not run since. */
  isFrozen?: boolean;
}

export function mayGo(
  say: Say | undefined, { state }: Pick<Machine, 'state'>, { unsaved, uses = 0, isFrozen = false }: Known = {},
): Verdict {
  if (say === undefined) {
    return 'keep';
  }
  if (say.wasTold) {
    return 'delete';
  }
  switch (state) {
    case 'running':
      return uses > 0 ? 'keep' : unsaved === undefined ? 'look' : unsaved === 0 ? 'delete' : 'keep';
    case 'deleting':
    case 'deleted':
      return 'delete';
    case 'creating':
    case 'pausing':
    case 'resuming':
    case 'unknown':
      return 'wait';
    case 'paused':
      return isFrozen ? 'delete' : 'keep';
    case 'failed':
      return 'keep';
  }
}
