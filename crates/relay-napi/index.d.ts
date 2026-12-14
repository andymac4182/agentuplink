import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Http2ServerRequest, Http2ServerResponse } from 'node:http2'
import type { Duplex } from 'node:stream'

/** How a relay stopped. */
export type Stopped =
  /** `shutdown()` was called; `error` is set if the shutdown failed. */
  | { reason: 'shutdown'; error?: string }
  /** The relay stopped itself because one of its tasks failed. */
  | { reason: 'failed'; error: string }

/** A successor peer identity that was staged: public facts only. */
export interface StagedPeerKey {
  /** The staged identity's SPKI SHA-256, which the membership publisher must approve. */
  spkiSha256: string
  /** Seconds a signed membership record must have approved it before the relay switches to it. */
  convergenceHoldSeconds: number
}

/** Existing identifiers must come from the authenticated operator's records. */
export interface DeviceCredentialUpdate {
  tenantId: string
  ownerUserId: string
  deviceId: string
  previousCredentialId: string
  /** Fresh UUID. Supply and persist it before calling to allow recovery after a crash. */
  credentialId: string
  /** Leaf first, signed by the configured device CA. No private keys. */
  certificatePem: string
  /** RFC 3339 deadline within 24 hours and within both certificates' validity. */
  overlapUntil: string
}

export type DeviceCredentialLookup = Pick<DeviceCredentialUpdate,
  'tenantId' | 'deviceId' | 'ownerUserId' | 'certificatePem'> & { credentialId: string }

export interface DeviceCredentialReceipt {
  credentialId: string
  spkiSha256: string
  expiresAt: string
  overlapUntil: string
}

export type DeviceCredentialErrorCode = 'INVALID_CREDENTIAL' | 'CREDENTIAL_CONFLICT'
  | 'CREDENTIAL_BUSY' | 'RELAY_STOPPED' | 'CREDENTIAL_OUTCOME_UNKNOWN' | 'CREDENTIAL_UNAVAILABLE'

/**
 * JavaScript input checks can fail before a valid public ID is available.
 * Native refusals, including invalid certificates, preserve the submitted ID.
 * Use EmbeddedRelay.isDeviceCredentialError to narrow an unknown rejection.
 */
export type DeviceCredentialError =
  | (Error & { readonly code: 'INVALID_CREDENTIAL'; readonly credentialId?: string })
  | (Error & {
      readonly code: Exclude<DeviceCredentialErrorCode, 'INVALID_CREDENTIAL'>
      readonly credentialId: string
    })

/** What `EmbeddedRelay.start` rejects with: an `Error` carrying one of these as `code`. */
export type StartErrorCode =
  /** Cluster membership is not ready. Normal for up to about 20 s after a restart: retry. */
  | 'MEMBERSHIP_NOT_READY'
  /** Redis could not be reached, refused the connection, or holds no provisioned catalog for the namespace. */
  | 'CATALOG_UNAVAILABLE'
  /** The configuration file could not be read, or its document was refused. Retrying changes nothing. */
  | 'CONFIG_ERROR'
  /** Anything else: a file the configuration names, the peer port, the authority's refusal. */
  | 'START_FAILED'

/** Changes to the headers the relay is given for one request or upgrade. */
export interface ForwardOptions {
  /**
   * Headers to set. Each replaces every header the request carried under
   * that name, whatever its case; an array sets the header once per value.
   */
  headers?: Record<string, string | readonly string[]>
  /** Names of headers to leave out, matched without regard to case. */
  removeHeaders?: readonly string[]
}

/**
 * A cluster relay with no public listener, served by this process.
 *
 * The native library is a file inside this package (the prebuilt one for
 * this platform); nothing else (no environment variable, no option) names a
 * library to load.  Requiring the package throws an `Error` with `code`
 * `UNSUPPORTED_PLATFORM` when it has no library for this platform (Linux
 * needs glibc 2.28 or later), and `ADDON_VERSION_MISMATCH` when the library
 * found was built as another version than the package's.
 */
export class EmbeddedRelay {
  /** Instances are created by `EmbeddedRelay.start`; direct construction is not supported. */
  private constructor()
  static isDeviceCredentialError(error: unknown): error is DeviceCredentialError
  /**
   * Start from a relay ServeConfig file that has an `[embedded]` table.
   *
   * Rejects with an `Error` whose `code` is a {@link StartErrorCode} and
   * whose message is `CODE: reason`. Decide on the code, not the message:
   * `MEMBERSHIP_NOT_READY` is the refusal every restart meets until the
   * membership authority's next round and is retried; the others are not
   * cured by retrying at once.
   */
  static start(configPath: string): Promise<EmbeddedRelay>
  /**
   * The path prefix the relay is mounted under: `[embedded].path_prefix` of
   * the configuration it started from, or `''` when it has none. It never
   * ends with `/`. Hand `pathPrefix` and everything under `pathPrefix + '/'`
   * to the handlers.
   */
  readonly pathPrefix: string
  /**
   * The one path family outside the prefix that is the relay's: the RFC 9728
   * protected-resource metadata of its http-forward (MCP, ACP) resources,
   * `/.well-known/oauth-protected-resource` followed by `pathPrefix`. Hand
   * everything under `wellKnownPath + '/'` to `handleRequest` without your
   * own authentication; it is public metadata.
   */
  readonly wellKnownPath: string
  /**
   * Whether the relay's own `GET <prefix>/readyz` would answer `200` now:
   * the same decision, read from the same state, without a request. For a
   * health route of your own that also reflects your server's state.
   * Resolves `false` once the relay is stopping or has stopped; never
   * rejects.
   */
  ready(): Promise<boolean>
  /**
   * Forward one plain request to the relay and write its response.
   *
   * Never rejects or throws for anything the client sent: the promise
   * resolves when the exchange is over, however it ended.  A request the
   * relay cannot represent is answered 400 (431 for more than 100 headers),
   * one over the relay's connection limit or to a relay that is stopping or
   * has stopped 503, a relay failure before the head 502.  An answer the
   * relay gives before reading the body is written whole and the rest of the
   * body is discarded.
   *
   * Call it before anything reads the request body: a body already read to
   * its end is forwarded as empty.  Hop-by-hop headers are not forwarded in
   * either direction.
   *
   * The relay is told the HTTP version the request arrived in
   * (`req.httpVersion`).  A request of Node's `http2` compatibility API is
   * passed as HTTP/2, which the `acp-http-v1` profile requires: over
   * HTTP/1.1 an ACP request is answered `501 HTTP_UNSUPPORTED_FEATURE`.
   *
   * `options` changes the headers the relay is given and nothing else; `req`
   * is not modified. Use it to replace the caller's own credentials with the
   * consumer token: `{ headers: { authorization: 'Bearer ...' },
   * removeHeaders: ['cookie'] }`. (Edits to `req.headers` are not seen: the
   * relay is given `req.rawHeaders`.) Options that are not valid (an unknown
   * key, a name that is not a header name, a value that is not a string or
   * holds a line break) throw a `TypeError` with `code` `INVALID_OPTIONS`
   * before anything is forwarded; the message never includes a value.
   */
  handleRequest(
    req: IncomingMessage | Http2ServerRequest,
    res: ServerResponse | Http2ServerResponse,
    options?: ForwardOptions,
  ): Promise<void>
  /**
   * Hand an `upgrade` event to the relay.  One request is served per socket.
   *
   * Never rejects or throws for anything the client sent: the promise
   * resolves when the socket is finished.  An upgrade over the connection
   * limit, or to a relay that is stopping or has stopped, is answered 503
   * with `Retry-After` and closed.  When the relay ends the stream the
   * socket is closed too, after at most a 2 s grace for a silent peer.
   *
   * `options` is as for `handleRequest`: the changes are made in the request
   * head the relay is given.
   */
  handleUpgrade(req: IncomingMessage, socket: Duplex, head: Buffer, options?: ForwardOptions): Promise<void>
  /**
   * Shut the relay down in order.  Safe to call more than once and after the
   * relay stopped: every call gets the same answer.  Rejects if the shutdown
   * failed, and if the relay had already stopped itself, with the reason.
   * From the call on, requests and upgrades are answered 503, and what is
   * still in flight when the relay has stopped is cut. New credential
   * operations fail immediately. Shutdown waits for pending credential
   * operations, including any uncertain write result.
   */
  shutdown(): Promise<void>
  /**
   * The relay's metrics in the Prometheus text format (version 0.0.4): what
   * `tunnel-relay serve` answers `GET /metrics` with on its private
   * `metrics_bind` listener, from the same counters.  Aggregates and fixed
   * labels only; at most 1 MiB.
   *
   * It has no authentication: serve it on a private route of your own and
   * never on a public one.  One scrape runs at a time.  Rejects while
   * another scrape is running, when the relay does not answer within 2 s,
   * and once the relay is stopping or has stopped.
   */
  metrics(): Promise<string>
  /**
   * Register a fresh public key for an existing device and shorten its old
   * credential's lifetime atomically. Invoke only from a trusted host after
   * authorizing the operator. Never expose this directly as a public route.
   * On `CREDENTIAL_OUTCOME_UNKNOWN`, reconcile `error.credentialId` before
   * retrying. A JavaScript validation error may omit the ID. Four reads
   * and writes combined may be in flight per relay. Further calls reject
   * with `CREDENTIAL_BUSY`.
   */
  addDeviceCredential(input: DeviceCredentialUpdate): Promise<DeviceCredentialReceipt>
  /**
   * Trusted host lookup. A failed lookup rejects and must never be treated as
   * false. Preflight `INVALID_CREDENTIAL` has no ID; a post-dispatch
   * rejection carries the input ID in `DeviceCredentialError.credentialId`.
   */
  isDeviceCredentialActive(input: DeviceCredentialLookup): Promise<boolean>
  /**
   * Stage the successor peer identity the configuration names
   * (`cluster.peer_tls_next_cert_chain`, `cluster.peer_tls_next_private_key`):
   * what `tunnel-relay serve` does on `SIGHUP`.  The files are read at the
   * call.  Staging serves nothing: the relay switches once a signed
   * membership record has approved the staged key for the convergence hold.
   *
   * Rejects with the reason when nothing was staged (nothing configured, a
   * file that cannot be read, an identity that is refused, a rotation
   * already in progress, a stopped relay).  Call it from an operator's
   * trigger, never from a public route.
   */
  reloadPeerKeys(): Promise<StagedPeerKey>
  /**
   * Resolves when the relay has stopped, for any reason; never rejects.  A
   * relay that stopped itself does not come back: exit and start a new one.
   */
  readonly stopped: Promise<Stopped>
}

/** Relay logs to stderr as JSON lines, filtered by `RUST_LOG`. */
export function initLogging(): void

/** This package's version; the native library's is checked against it at load. */
export const version: string
