import { decodeExact } from '../src/ninep/codec.ts';
import { MESSAGE_TYPES } from '../src/ninep/constants.ts';

/**
 * Gate 6 loses the reply path at the boundary of the consumer session. The
 * real socket stays open long enough to observe the outcome independently.
 * Destroying it with queued writes can reset an unfinished provider before
 * it has a completed exchange to report. Retain only tags and byte counts.
 */
export class LostWriteReplies {
  private readonly pending = new Map<number, number>();
  private received = 0;
  private failed = false;
  private closeSocket: (() => void) | undefined;
  private notify: (() => void) | undefined;

  get closing(): boolean {
    return this.closeSocket !== undefined;
  }

  observe(bytes: Uint8Array): void {
    if (bytes[4] !== MESSAGE_TYPES.Twrite) return;
    const message = decodeExact(bytes);
    if (message.kind !== 'Twrite' || this.closing || this.pending.has(message.tag)) {
      throw new Error('unexpected gate write');
    }
    this.pending.set(message.tag, message.data.length);
  }

  deferClose(close: () => void): boolean {
    if (this.pending.size === 0) return false;
    this.closeSocket ??= close;
    return true;
  }

  discard(bytes: Uint8Array): boolean {
    if (!this.closing) return false;
    try {
      const reply = decodeExact(bytes);
      if (reply.kind === 'Rwrite' && this.pending.get(reply.tag) === reply.count) {
        this.pending.delete(reply.tag);
        this.received++;
      } else {
        this.failed = true;
      }
    } catch {
      this.failed = true;
    }
    if (this.failed || this.pending.size === 0) this.notify?.();
    return true;
  }

  disconnected(): void {
    this.failed = true;
    this.notify?.();
  }

  async drain(timeoutMs: number): Promise<number> {
    if (this.closing && !this.failed && this.pending.size > 0) {
      await new Promise<void>((resolve) => {
        const timer = setTimeout(() => this.disconnected(), timeoutMs);
        this.notify = () => {
          clearTimeout(timer);
          this.notify = undefined;
          resolve();
        };
      });
    }
    if (!this.closing || this.failed || this.pending.size !== 0) {
      throw new Error('incomplete gate write replies');
    }
    return this.received;
  }

  release(): void {
    const close = this.closeSocket;
    this.closeSocket = undefined;
    close?.();
  }
}
