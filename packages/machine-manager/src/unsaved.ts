/** Asks a machine what would be lost with it, and does not trust the answer's form. */

import { readFileSync } from 'node:fs';

export interface Findings {
  unsaved?: number;
  work?: string[];
}

const MOST_LINES = 10;
const LONGEST_LINE = 200;

/** The program goes along with the call, so a machine image needs only `node` and `git`. */
export const LOOK: readonly string[] = [
  'node', '--input-type=module', '--eval',
  readFileSync(new URL('../machine/unsaved.mjs', import.meta.url), 'utf8'),
  '--', '/workspace',
];

/** Anything but a plain answer is none. */
export function findingsOf(output: string): Findings {
  let said: unknown;
  try {
    said = JSON.parse(output);
  } catch {
    return {};
  }
  if (typeof said !== 'object' || said === null) {
    return {};
  }
  const { unsaved, work } = said as Record<string, unknown>;
  const lines = (Array.isArray(work) ? work : [])
    .filter((line) => typeof line === 'string')
    .slice(0, MOST_LINES)
    // File and folder names are the agent's to choose, and an app shows them.
    .map((line) => line.replace(/[\p{C}\p{Zl}\p{Zp}]/gu, ' ').slice(0, LONGEST_LINE));
  return {
    ...(Number.isSafeInteger(unsaved) && Number(unsaved) >= 0 ? { unsaved: Number(unsaved) } : {}),
    ...(lines.length === 0 ? {} : { work: lines }),
  };
}
