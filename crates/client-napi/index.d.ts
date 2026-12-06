export interface ClientOptions {
  /** The client profile in the TOML `tunnel-client` reads. Its `[credentials]` paths are not read. */
  profileToml: string
  /** Device certificate chain, PEM. */
  certificatePem: string
  /** Device private key, PEM. Held in memory only. */
  privateKeyPem: string
  /** The CA the relay's TLS certificate chains to, PEM. */
  serverCaPem: string
  /** `false` switches the profile's `[reconnect]` table off. */
  reconnect?: boolean
}

/** One supervisor event: identifiers, phases, counters and codes only. */
export type ClientEvent =
  | { type: 'ready'; sessionId: string; epoch: number; generation: number; failurePolicy: string }
  | { type: 'status'; phase: string; sessionId: string | null; epoch: number | null; generation: number | null; connectionId: string | null; candidateGeneration: number | null; rotationId: string | null; streams: number }
  | { type: 'disconnected'; attempt: number; sessions: number; sessionId: string | null; readyMs: number | null; code: string; message: string }
  | { type: 'backoff'; attempt: number; sessions: number; code: string; message: string; delayMs: number }
  | { type: 'reconnecting'; attempt: number; sessions: number }
  | { type: 'reconnected'; attempt: number; sessions: number; sessionId: string | null }
  | { type: 'children_unreaped'; unreaped: number; boundMs: number }
  | { type: 'stopped'; failurePolicy: string; request: string }
  | { type: 'renewal_recovered'; recovery: string }
  | { type: 'ipc_unavailable'; code: string; message: string }

export class Client {
  /** Ask the client to stop in order. A second call abandons the drain. */
  stop(): void
  /** Resolves when the client stopped in order; rejects with `CODE: message` on a terminal cause. */
  wait(): Promise<void>
  /** The supervisor status snapshot as JSON, or null before it exists. */
  status(): string | null
}

/**
 * Start the supervised client.
 *
 * `onEvent` should not throw. If it does -- or returns a promise that
 * rejects -- the client keeps running and the error is emitted as a process
 * warning (`process.on('warning', ...)`) with `name`
 * `ClientEventHandlerWarning`, `code` `CLIENT_EVENT_HANDLER_THREW` and the
 * thrown value as `cause`.
 */
export function startClient(options: ClientOptions, onEvent?: (event: ClientEvent) => void | Promise<void>): Client
