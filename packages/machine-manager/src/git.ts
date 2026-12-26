/** What the manager and a machine say to each other about its repository (machine/access.mjs). */

import { type SetupSaid, setupSaid } from './setup.ts';

/** Where a machine image has it. */
export const MACHINE_ACCESS: readonly string[] = ['node', '/opt/agentuplink/access.mjs'];

/** `no_access`: there is no such repository for this customer's GitHub App. */
export type Checkout = 'waiting' | 'ready' | 'no_access' | 'failed';

/** What a machine needs to know to fetch its repository, and to use its customer's AI key. */
export interface AccessBoot {
  origin: string;
  url: string;
  branch?: string;
  /** A token is on its way, so there is no point in trying before. */
  waits: boolean;
  /** So is one for an AI provider. */
  ai?: true;
}

export interface GitSaid {
  checkout?: Checkout;
  /** Whether the ticket was good for a token. */
  hasAccess?: boolean;
  setup: SetupSaid;
}

const CHECKOUTS: readonly unknown[] = ['waiting', 'ready', 'no_access', 'failed'] satisfies Checkout[];

/** Anything but a plain answer is none. */
export function gitSaid(output: string): GitSaid {
  let said: unknown;
  try {
    said = JSON.parse(output);
  } catch {
    return { setup: {} };
  }
  const { checkout, hasAccess, setup } = (typeof said === 'object' && said !== null ? said : {}) as Record<string, unknown>;
  return {
    ...(CHECKOUTS.includes(checkout) ? { checkout: checkout as Checkout } : {}),
    ...(typeof hasAccess === 'boolean' ? { hasAccess } : {}),
    setup: setupSaid(setup),
  };
}
