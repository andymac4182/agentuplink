import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Duplex } from 'node:stream'

/** How a relay stopped. */
export type Stopped =
  /** `shutdown()` was called; `error` is set if the shutdown failed. */
  | { reason: 'shutdown'; error?: string }
  /** The relay stopped itself because one of its tasks failed. */
  | { reason: 'failed'; error: string }

/**
 * A cluster relay with no public listener, served by this process.
 *
 * The addon is the `relay-napi.node` file beside `index.js`; nothing else
 * (no environment variable, no option) names a library to load.
 */
export class EmbeddedRelay {
  /** Start from a relay ServeConfig file that has an `[embedded]` table. */
  static start(configPath: string): Promise<EmbeddedRelay>
  /**
   * Forward one plain request to the relay and write its response.
   *
   * Never rejects or throws for anything the client sent: the promise
   * resolves when the exchange is over, however it ended.  A request the
   * relay cannot represent is answered 400, a relay that is stopping or has
   * stopped 503, a relay failure before the head 502.  An answer the relay
   * gives before reading the body is written whole and the rest of the body
   * is discarded.
   */
  handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void>
  /**
   * Hand an `upgrade` event to the relay.  One request is served per socket.
   *
   * Never rejects or throws for anything the client sent: the promise
   * resolves when the socket is finished.  An upgrade over the connection
   * limit, or to a relay that is stopping or has stopped, is answered 503
   * with `Retry-After` and closed.
   */
  handleUpgrade(req: IncomingMessage, socket: Duplex, head: Buffer): Promise<void>
  /**
   * Shut the relay down in order.  Safe to call more than once and after the
   * relay stopped: every call gets the same answer.  Rejects if the shutdown
   * failed, and if the relay had already stopped itself, with the reason.
   * From the call on, requests and upgrades are answered 503.
   */
  shutdown(): Promise<void>
  /**
   * Resolves when the relay has stopped, for any reason; never rejects.  A
   * relay that stopped itself does not come back: exit and start a new one.
   */
  readonly stopped: Promise<Stopped>
}

/** Relay logs to stderr as JSON lines, filtered by `RUST_LOG`. */
export function initLogging(): void
