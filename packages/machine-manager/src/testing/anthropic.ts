/**
 * As much of Anthropic's API as Claude Code and the manager use, on this
 * computer.  It answers what it was told to, and nothing is ever charged.
 */

import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { type IncomingMessage, type Server, type ServerResponse, createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';

/** What the model says, or the tool that it wants to use. */
export type Said = string | { tool: string; input: object };

export interface Asked {
  method: string;
  path: string;
  headers: IncomingMessage['headers'];
  body: Record<string, unknown>;
  /** Of what arrived, as it arrived. */
  sha256: string;
  /** The answer went out to its end. */
  isDone: boolean;
  /** Whoever asked left before that. */
  isLeft: boolean;
}

const USAGE = { input_tokens: 100, cache_creation_input_tokens: 20, cache_read_input_tokens: 1000 };

export class PretendAnthropic {
  /** The keys that work. */
  readonly keys = new Set<string>();
  readonly asked: Asked[] = [];
  /** What to say to a request with these messages. */
  says: (body: Record<string, unknown>) => Said | Promise<Said> = () => 'Done.';
  /** Between two parts of an answer. */
  pauseMs = 0;
  /** After this part of an answer nothing comes for a long time. */
  stopsAfter: string | undefined;
  /** Instead of an answer. */
  fails: { status: number; type: string; headers?: Record<string, string> } | undefined;
  readonly #server: Server;

  private constructor() {
    this.#server = createServer((request, response) => {
      this.#answer(request, response).catch(() => response.destroy());
    });
  }

  static async start(host = '127.0.0.1'): Promise<PretendAnthropic> {
    const it = new PretendAnthropic();
    it.#server.listen(0, host);
    await once(it.#server, 'listening');
    return it;
  }

  get server(): string {
    const { address, port } = this.#server.address() as AddressInfo;
    return `http://${address}:${port}`;
  }

  stop(): void {
    this.#server.close();
    this.#server.closeAllConnections();
  }

  async #answer(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const parts: Buffer[] = [];
    for await (const part of request as AsyncIterable<Buffer>) {
      parts.push(part);
    }
    const raw = Buffer.concat(parts);
    const { pathname } = new URL(request.url ?? '/', this.server);
    const asked: Asked = {
      method: request.method ?? '',
      path: request.url ?? '',
      headers: request.headers,
      body: raw.length === 0 ? {} : JSON.parse(raw.toString('utf8')) as Record<string, unknown>,
      sha256: createHash('sha256').update(raw).digest('hex'),
      isDone: false,
      isLeft: false,
    };
    this.asked.push(asked);
    response.on('close', () => { asked.isLeft = !asked.isDone; });
    response.setHeader('request-id', `req_${this.asked.length}`);
    const fail = (status: number, type: string, headers: Record<string, string> = {}): void => {
      asked.isDone = true;
      response.writeHead(status, { 'content-type': 'application/json', ...headers });
      response.end(JSON.stringify({ type: 'error', error: { type, message: type } }));
    };
    const send = (body: object): void => {
      asked.isDone = true;
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify(body));
    };
    const key = request.headers['x-api-key'];
    if (typeof key !== 'string' || !this.keys.has(key) || request.headers.authorization !== undefined) {
      return fail(401, 'authentication_error');
    }
    if (this.fails !== undefined) {
      return fail(this.fails.status, this.fails.type, this.fails.headers);
    }
    switch (`${request.method} ${pathname}`) {
      case 'GET /v1/models':
        return send({ data: [{ type: 'model', id: 'claude-pretend', display_name: 'Pretend' }], has_more: false });
      case 'POST /v1/messages/count_tokens':
        return send({ input_tokens: 100 });
      case 'POST /v1/messages':
        break;
      default:
        return fail(404, 'not_found_error');
    }

    const said = await this.says(asked.body);
    const isTool = typeof said !== 'string';
    const message = {
      id: `msg_${this.asked.length}`, type: 'message', role: 'assistant', model: asked.body['model'],
    };
    const block = isTool
      ? { type: 'tool_use', id: `toolu_${this.asked.length}`, name: said.tool, input: said.input }
      : { type: 'text', text: said };
    const stop = isTool ? 'tool_use' : 'end_turn';
    if (asked.body['stream'] !== true) {
      return send({
        ...message, content: [block], stop_reason: stop, stop_sequence: null, usage: { ...USAGE, output_tokens: 10 },
      });
    }
    response.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
    const events: [string, object][] = [
      ['message_start', {
        message: { ...message, content: [], stop_reason: null, stop_sequence: null, usage: { ...USAGE, output_tokens: 1 } },
      }],
      ['content_block_start', {
        index: 0, content_block: isTool ? { ...block, input: {} } : { type: 'text', text: '' },
      }],
      ['ping', {}],
      ['content_block_delta', {
        index: 0,
        delta: isTool
          ? { type: 'input_json_delta', partial_json: JSON.stringify(said.input) }
          : { type: 'text_delta', text: said },
      }],
      ['content_block_stop', { index: 0 }],
      ['message_delta', { delta: { stop_reason: stop, stop_sequence: null }, usage: { output_tokens: 10 } }],
      ['message_stop', {}],
    ];
    for (const [type, more] of events) {
      if (response.destroyed) {
        return;
      }
      response.write(`event: ${type}\ndata: ${JSON.stringify({ type, ...more })}\n\n`);
      const pauseMs = type === this.stopsAfter ? 10_000 : this.pauseMs;
      if (pauseMs > 0) {
        await sleep(pauseMs, undefined, { ref: false });
      }
    }
    asked.isDone = true;
    response.end();
  }
}
