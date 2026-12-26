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
  const signed = sign(secret, 'agentuplink-machine-pass-v1', origin, {
    account, machine, expires_at: Math.floor(expiresAt / 1000),
  });
  return `${signed}@machine.invalid`;
}

/** What a machine swaps for its tokens, once. */
export function accessTicket(secret: string, { origin, account, machine, expiresAt }: PassFor, ticket: string): string {
  return sign(secret, 'agentuplink-machine-access-v1', origin, {
    account, machine, ticket, expires_at: Math.ceil(expiresAt / 1000),
  });
}

/** What a machine shows with each request to an AI provider, while the run lasts that began at `run`. */
export function aiToken(secret: string, { origin, account, machine, expiresAt }: PassFor, run: number): string {
  return sign(secret, 'agentuplink-machine-ai-v1', origin, {
    account, machine, run, expires_at: Math.floor(expiresAt / 1000),
  });
}

function sign(secret: string, purpose: string, origin: string, what: object): string {
  const payload = Buffer.from(JSON.stringify(what)).toString('base64url');
  const signature = createHmac('sha256', secret).update(`${purpose}\n${origin}\n${payload}`).digest('base64url');
  return `${payload}.${signature}`;
}

const ANSWER_WITHIN_MS = 10_000;

/** Tell the relay, at the customer's own address, that a machine is gone. */
export async function tellEnded(
  secret: string,
  { origin, account, machine, environment }: Omit<PassFor, 'expiresAt'> & { environment: string },
  send: (url: string, request: RequestInit) => Promise<{ status: number }> = fetch,
): Promise<void> {
  const ended = sign(secret, 'agentuplink-machine-ended-v1', origin, {
    account, machine, environment, expires_at: Math.floor(Date.now() / 1000) + 60,
  });
  const { status } = await send(`${origin}/v1/machine-ended`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ ended }),
    redirect: 'error',
    signal: AbortSignal.timeout(ANSWER_WITHIN_MS),
  });
  if (status !== 204) {
    throw new Error(`the relay answered ${status}`);
  }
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
