/**
 * Whether a machine's disk may be deleted.  This is the only place that says
 * so, and `docs/cloud-machines.md` lists the same conditions.
 *
 * 1. A person said that this machine goes: its owner, or an admin.  Time, a
 *    failed start, a missing record and someone's leaving are no reasons.
 * 2. Either they were told what goes with it, or that nobody can tell.  Then
 *    it goes, whatever it does by now.
 * 3. Or they were told that nothing would be lost.  Then it has to be so when
 *    it goes: a running machine is looked at again, and a paused one has not
 *    run since the pause that found nothing.  Anything else keeps it.
 */

import type { Machine } from './driver.ts';
import type { Say } from './machine.ts';

/** `look` and ask again with what it found, `wait` until it is known what it is, or `keep` it. */
export type Verdict = 'delete' | 'look' | 'wait' | 'keep';

/** `unsaved`: what a look at it just now found, or `null` when nobody could tell. */
export function mayGo(
  say: Say | undefined, there: Pick<Machine, 'state' | 'generation'>, unsaved?: number | null,
): Verdict {
  if (say === undefined) {
    return 'keep';
  }
  if (say.wasTold) {
    return 'delete';
  }
  switch (there.state) {
    case 'running':
      return unsaved === undefined ? 'look' : unsaved === 0 ? 'delete' : 'keep';
    case 'paused':
      return say.generation !== undefined && say.generation === there.generation ? 'delete' : 'keep';
    case 'deleting':
    case 'deleted':
      return 'delete';
    case 'creating':
    case 'pausing':
    case 'resuming':
    case 'unknown':
      return 'wait';
    case 'failed':
      return 'keep';
  }
}
