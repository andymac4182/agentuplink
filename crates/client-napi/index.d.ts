export interface ClientOptions {
  /**
   * The client profile in the TOML `tunnel-exit-node` reads. Its `[credentials]`
   * paths are ignored. File-based `[viewer_mtls]` and `gateway_credential_file`
   * are refused at startup and preflight.
   */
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

/** A fresh in-memory device private key and the signed PKCS#10 request for it. */
export interface DeviceCsr {
  /** Private-key PEM. Keep it in the host's protected credential store. */
  privateKeyPem: string
  /** PKCS#10 certificate signing request PEM for the matching key. */
  csrPem: string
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
 * as `code`: the vocabulary of the `tunnel-exit-node` executable's exit causes.
 * The list names the ones an embedded client can meet; treat any other
 * string as terminal too.
 */
export type ClientCauseCode =
  | 'INVALID_CONFIG'
  | 'CONFIG_ERROR'
  | 'CREDENTIAL_ERROR'
  | 'CREDENTIAL_PREFLIGHT_FAILED'
  | 'CERTIFICATE_INVALID'
  | 'CERTIFICATE_KEY_MISMATCH'
  | 'CERTIFICATE_NOT_YET_VALID'
  | 'CERTIFICATE_EXPIRED'
  | 'SERVER_CA_INVALID'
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

/**
 * A running supervised client. Single-use: once it has ended -- stopped,
 * aborted or ended by a terminal cause -- it stays ended, its methods do
 * nothing, and `startClient` starts another.
 */
/**
 * The handle returned by {@link startClient}. This is a type-only view: the
 * package intentionally has no `Client` runtime export. Import it with
 * `import type { Client } ...`; use `startClient` to obtain a handle.
 */
export interface Client {
  /**
   * Ask the client to stop in order. Idempotent: every call is the same
   * request and returns the same promise, which resolves once the client has
   * ended and never rejects (how it ended is `wait()`'s to say). Two
   * handlers reacting to the same quit are one ordered stop.
   */
  stop(): Promise<void>
  /**
   * Stop without waiting for what an ordered stop waits for. A connect
   * attempt in flight, or a live session's drain, is abandoned: `wait()`
   * rejects `CANCELLED` and no `stopped` event is delivered. If the client
   * was only waiting to reconnect there is nothing to abandon and this is
   * `stop()`. Idempotent, valid after `stop()`; returns the promise
   * `stop()` returns.
   */
  abort(): Promise<void>
  /**
   * End the wait before the next connect attempt, if the client is in one
   * (`state` is `backoff`). In any other state it does nothing and is not
   * remembered; it changes no retry counter. Call it when the system
   * resumes from sleep or the network comes back: the wait is timed by a
   * clock that may not advance while the machine sleeps.
   */
  reconnectNow(): void
  /**
   * Resolves when the client has stopped because `stop()` was called -- with
   * a live session, during a connect attempt or while waiting to reconnect.
   * Rejects with a `ClientError` when a terminal cause ended it: read
   * `error.code`, do not parse the message. `abort()` that abandoned
   * something rejects `CANCELLED`.
   *
   * Ordering: every event has been passed to `onEvent` before this settles
   * and none is passed after. For an ordered stop the last of them is the
   * `stopped` event, which is never dropped, however full the event queues
   * are. (If `onEvent` is `async`, it has been called, not awaited.)
   */
  wait(): Promise<void>
  /**
   * The supervisor status snapshot as JSON, or null before it exists; after
   * the end, the last snapshot published. Its `events_dropped` counts the
   * events not delivered to `onEvent` because the JavaScript thread was not
   * taking them, and `socket_receive_timeouts` the sockets the client gave
   * up because the relay's keepalive stopped arriving.
   */
  status(): string | null
  /**
   * Synchronously check a prospective in-memory credential pair and server
   * trust for this profile without connecting or changing the running client.
   * Throws on failure. The relay checks enrollment, trust and revocation
   * when the replacement connects.
   */
  preflightCredentials(options: ClientOptions): void
}

/**
 * The most supervisor events held in native memory while the JavaScript
 * thread is busy. Past it events are dropped and counted (`events_dropped`
 * in `status()`): `status` events first, then the oldest, so the newest --
 * the client's last state -- are delivered when the thread is free again.
 * The final `stopped` event has a slot of its own and is never dropped.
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
 * Throws a `ClientError` when the options are refused, before anything
 * runs: `INVALID_CONFIG` for an `options` that is not an object, a required
 * option that is missing, empty, not a string or longer than 1 048 576
 * characters, a `reconnect` that is not a boolean, an `onEvent` that is not
 * a function, a key that is not an option (a typo is refused, not ignored)
 * or a profile the client refuses; `CREDENTIAL_ERROR` for PEM text that is
 * not a usable credential. The message names the key and never quotes its
 * value.
 */
export function startClient(options: ClientOptions, onEvent?: (event: ClientEvent) => void | Promise<void>): Client

/**
 * Generate a fresh device key and CSR synchronously, entirely in memory.
 * `deviceId` must be a canonical or hyphen-less UUID. The native operation
 * does not write files or emit events. Throws `ClientError` with
 * `INVALID_CONFIG` for an invalid ID or `CREDENTIAL_ERROR` if key/CSR
 * generation fails.
 */
export function createDeviceCsr(deviceId: string): DeviceCsr

/**
 * This package's version.  The native library's is checked against it when
 * the package is required: that throws an `Error` with `code`
 * `ADDON_VERSION_MISMATCH` when they differ, and `UNSUPPORTED_PLATFORM` when
 * the package has no library for this platform (Linux needs glibc 2.28 or
 * later).
 */
export const version: string
