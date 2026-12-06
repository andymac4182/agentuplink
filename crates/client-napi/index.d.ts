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

/**
 * The cause codes a rejection of `wait()` or a throw of `startClient` carries
 * as `code`: the vocabulary of the `tunnel-client` executable's exit causes.
 * The list names the ones an embedded client can meet; treat any other
 * string as terminal too.
 */
export type ClientCauseCode =
  | 'INVALID_CONFIG'
  | 'CONFIG_ERROR'
  | 'CREDENTIAL_ERROR'
  | 'AUTHORIZATION_STALE'
  | 'TRANSPORT_ERROR'
  | 'SESSION_CLOSED'
  | 'DEADLINE_EXCEEDED'
  | 'OWNER_BUSY'
  | 'RESOURCE_EXHAUSTED'
  | 'CANCELLED'
  | 'PROTOCOL_ERROR'
  | 'RELAY_UNTRUSTED'
  | 'TLS_VERSION_UNSUPPORTED'
  | 'SUPERVISOR_FAILED'
  | (string & {})

/** What `wait()` rejects with and `startClient` throws: `message` is `CODE: message` for `wait()`. */
export interface ClientError extends Error {
  code: ClientCauseCode
}

export class Client {
  /** Ask the client to stop in order. A second call abandons the drain. */
  stop(): void
  /**
   * Resolves when the client has stopped because `stop()` was called -- with
   * a live session, during a connect attempt or while waiting to reconnect;
   * a final `stopped` event is delivered first. Rejects with a `ClientError`
   * when a terminal cause ended it: read `error.code`, do not parse the
   * message. A second `stop()` that abandons the drain rejects `CANCELLED`.
   */
  wait(): Promise<void>
  /**
   * The supervisor status snapshot as JSON, or null before it exists. Its
   * `events_dropped` counts the events not delivered to `onEvent` because
   * the JavaScript thread was not taking them.
   */
  status(): string | null
}

/**
 * The most supervisor events held in native memory while the JavaScript
 * thread is busy. Past it events are dropped and counted (`events_dropped`
 * in `status()`): `status` events first, then the oldest, so the newest --
 * the client's last state -- are delivered when the thread is free again.
 * The supervisor never waits for JavaScript.
 */
export const EVENT_QUEUE_CAPACITY: number

/**
 * Start the supervised client. It runs until `stop()` or a terminal cause,
 * whether or not the returned `Client` is kept: garbage-collecting it does
 * not stop the device (and, with no reference, nothing can stop it but the
 * process ending).
 *
 * `onEvent` should not throw. If it does -- or returns a promise that
 * rejects -- the client keeps running and the error is emitted as a process
 * warning (`process.on('warning', ...)`) with `name`
 * `ClientEventHandlerWarning`, `code` `CLIENT_EVENT_HANDLER_THREW` and the
 * thrown value as `cause`.
 *
 * Throws a `ClientError` (`INVALID_CONFIG`, `CREDENTIAL_ERROR`) when the
 * options are refused.
 */
export function startClient(options: ClientOptions, onEvent?: (event: ClientEvent) => void | Promise<void>): Client
