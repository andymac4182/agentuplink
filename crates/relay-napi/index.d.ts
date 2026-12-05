import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Duplex } from 'node:stream'

/** A cluster relay with no public listener, served by this process. */
export class EmbeddedRelay {
  /** Start from a relay ServeConfig file that has an `[embedded]` table. */
  static start(configPath: string): Promise<EmbeddedRelay>
  /** Forward one plain request to the relay and write its response. */
  handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void>
  /** Hand an `upgrade` event to the relay. */
  handleUpgrade(req: IncomingMessage, socket: Duplex, head: Buffer): Promise<void>
  /** Shut the relay down in order. */
  shutdown(): Promise<void>
}

/** Relay logs to stderr as JSON lines, filtered by `RUST_LOG`. */
export function initLogging(): void
