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
  /** Start from a relay ServeConfig file that has an `[embedded]` table. */
  static start(configPath: string): Promise<EmbeddedRelay>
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
   */
  handleRequest(req: IncomingMessage | Http2ServerRequest, res: ServerResponse | Http2ServerResponse): Promise<void>
  /**
   * Hand an `upgrade` event to the relay.  One request is served per socket.
   *
   * Never rejects or throws for anything the client sent: the promise
   * resolves when the socket is finished.  An upgrade over the connection
   * limit, or to a relay that is stopping or has stopped, is answered 503
   * with `Retry-After` and closed.  When the relay ends the stream the
   * socket is closed too, after at most a 2 s grace for a silent peer.
   */
  handleUpgrade(req: IncomingMessage, socket: Duplex, head: Buffer): Promise<void>
  /**
   * Shut the relay down in order.  Safe to call more than once and after the
   * relay stopped: every call gets the same answer.  Rejects if the shutdown
   * failed, and if the relay had already stopped itself, with the reason.
   * From the call on, requests and upgrades are answered 503, and what is
   * still in flight when the relay has stopped is cut.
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
