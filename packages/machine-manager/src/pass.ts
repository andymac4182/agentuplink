/**
 * What a machine is given to join its person's account, once.
 *
 * The relay knows a pass by the secret that it shares with the manager, so
 * nobody has to ask it for one (crates/tunnel-public/src/machines.rs).  It has
 * the form of an email address: `t3 connect --for` takes it as it is.
 */

import { createHmac } from 'node:crypto';

export interface PassFor {
  /** The tenant's own address, without a slash at its end. */
  origin: string;
  account: string;
  machine: string;
  /** Milliseconds since 1970. */
  expiresAt: number;
}

export function machinePass(secret: string, { origin, account, machine, expiresAt }: PassFor): string {
  const payload = Buffer.from(JSON.stringify({ account, machine, expires_at: Math.floor(expiresAt / 1000) }))
    .toString('base64url');
  const signature = createHmac('sha256', secret)
    .update(`agentuplink-machine-pass-v1\n${origin}\n${payload}`)
    .digest('base64url');
  return `${payload}.${signature}@machine.invalid`;
}

/** T3 Code's settings for a tenant, as `tunnel-relay public add` prints them. */
export function t3Settings(origin: string): Record<string, string> {
  const { host } = new URL(origin);
  return {
    T3CODE_RELAY_URL: origin,
    T3CODE_HOSTED_APP_URL: origin,
    T3CODE_CLERK_PUBLISHABLE_KEY: `pk_live_${Buffer.from(`${host}$`).toString('base64')}`,
    T3CODE_CLERK_CLI_OAUTH_CLIENT_ID: 't3-code-cli',
  };
}
