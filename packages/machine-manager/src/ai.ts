/**
 * An agent's request to an AI provider, on its way from a machine.
 *
 * The machine shows a token of its own, and the customer's key is put in its
 * place here, so no machine ever has the key.  The answer goes back as it
 * comes.  Neither is written down: only how many tokens it took.
 */

import { type ClientRequest, type IncomingMessage, type OutgoingHttpHeaders, request as plain } from 'node:http';
import { request as secure } from 'node:https';
import type { ServerResponse } from 'node:http';
import { StringDecoder } from 'node:string_decoder';

const SECOND = 1000;
/** As much as Anthropic takes. */
const MAX_BODY = 32 * 1024 * 1024;
/** How often a request that goes on is held against the machine's record. */
const LOOK_AGAIN_MS = 5 * SECOND;
/** A short outage ends no answer, but a key that was taken away does not outlive a long one. */
const UNKNOWN_AT_MOST = 6;
/** Without a byte.  Anthropic sends one every few seconds while it thinks. */
const SILENT_MS = 10 * 60 * SECOND;
/** Of one event, or an answer in one piece, that is read for its token counts. */
const MAX_READ = 4 * 1024 * 1024;

/** As the provider reports them. */
export interface Tokens {
  input: number;
  output: number;
  cacheRead: number;
  /** Kept for five minutes, and for an hour. */
  cacheWrite: number;
  cacheWriteLong: number;
}

export interface AiProvider {
  /** As people know it. */
  title: string;
  /** Where it is, without a slash at its end. */
  server: string;
  mayAsk(method: string, path: string): boolean;
  /** Something to ask that costs nothing, to see whether a key is taken. */
  free: string;
  /** How it takes a customer's key. */
  credentials(key: string): Record<string, string>;
  /** What a part of an answer says about tokens.  The last word on each counts. */
  tokensIn(part: unknown): Partial<Tokens>;
  /** An error as its own clients read it. */
  error(kind: Refusal, message: string): { status: number; body: unknown };
}

/** `token`: another one may do.  `stopped`: nothing will, until a person does something. */
export type Refusal = 'token' | 'stopped' | 'limit' | 'busy' | 'unknown' | 'too_large' | 'unavailable';

const ANTHROPIC_ERRORS = {
  token: [401, 'authentication_error'],
  stopped: [403, 'permission_error'],
  limit: [403, 'permission_error'],
  busy: [429, 'rate_limit_error'],
  unknown: [404, 'not_found_error'],
  too_large: [413, 'request_too_large'],
  unavailable: [503, 'overloaded_error'],
} as const satisfies Record<Refusal, readonly [number, string]>;

const ANTHROPIC_MAY = new Set(['POST /v1/messages', 'POST /v1/messages/count_tokens', 'GET /v1/models']);

function numbers(from: unknown): Record<string, number> {
  const all = typeof from === 'object' && from !== null ? Object.entries(from) : [];
  return Object.fromEntries(all.filter((it): it is [string, number] => (
    typeof it[1] === 'number' && Number.isFinite(it[1]) && it[1] >= 0
  )));
}

export function anthropic(server = 'https://api.anthropic.com'): AiProvider {
  return {
    title: 'Anthropic',
    server,
    mayAsk: (method, path) => ANTHROPIC_MAY.has(`${method} ${path}`),
    free: '/v1/models?limit=1',
    credentials: (key) => ({ 'x-api-key': key, 'anthropic-version': '2023-06-01' }),
    tokensIn: (part) => {
      const { message, usage = (message as { usage?: unknown } | undefined)?.usage } = part as {
        message?: unknown; usage?: unknown;
      };
      const said = numbers(usage);
      const kept = numbers((usage as { cache_creation?: unknown } | undefined)?.cache_creation);
      const written = said['cache_creation_input_tokens'];
      const long = kept['ephemeral_1h_input_tokens'] ?? 0;
      return {
        ...(said['input_tokens'] === undefined ? {} : { input: said['input_tokens'] }),
        ...(said['output_tokens'] === undefined ? {} : { output: said['output_tokens'] }),
        ...(said['cache_read_input_tokens'] === undefined ? {} : { cacheRead: said['cache_read_input_tokens'] }),
        ...(written === undefined ? {} : { cacheWrite: Math.max(0, written - long), cacheWriteLong: long }),
      };
    },
    error: (kind, message) => {
      const [status, type] = ANTHROPIC_ERRORS[kind];
      return { status, body: { type: 'error', error: { type, message } } };
    },
  };
}

/**
 * About what tokens cost beside each other, in tokens of input: as the prices
 * of Anthropic's models are, with the dearest of their prices for reading from
 * the cache.  No amount of money, and it does not know one model from another.
 */
export function weigh({ input, output, cacheRead, cacheWrite, cacheWriteLong }: Tokens): number {
  return Math.ceil(input + 5 * output + 0.1 * cacheRead + 1.25 * cacheWrite + 2 * cacheWriteLong);
}

/** Reads token counts out of an answer that goes by, and keeps nothing else of it. */
class Counter {
  readonly #provider: AiProvider;
  readonly #isStream: boolean;
  readonly #text = new StringDecoder('utf8');
  #rest = '';
  #isTooLong = false;
  #tokens: Partial<Tokens> = {};

  constructor(provider: AiProvider, isStream: boolean) {
    this.#provider = provider;
    this.#isStream = isStream;
  }

  read(part: Buffer): void {
    const text = this.#text.write(part);
    if (!this.#isStream) {
      this.#keep(text);
      return;
    }
    const lines = text.split('\n');
    lines.forEach((line, at) => {
      this.#keep(line);
      if (at < lines.length - 1) {
        this.#line();
      }
    });
  }

  end(): Tokens {
    this.#line();
    return { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, cacheWriteLong: 0, ...this.#tokens };
  }

  #keep(text: string): void {
    this.#isTooLong ||= this.#rest.length + text.length > MAX_READ;
    this.#rest = this.#isTooLong ? '' : this.#rest + text;
  }

  #line(): void {
    const json = this.#isStream ? /^data: ?(.*)$/su.exec(this.#rest)?.[1] : this.#rest;
    this.#rest = '';
    this.#isTooLong = false;
    if (json === undefined || !json.includes('"usage"')) {
      return;
    }
    try {
      Object.assign(this.#tokens, this.#provider.tokensIn(JSON.parse(json)));
    } catch {
      // What is no JSON says nothing.
    }
  }
}

/** Whether the provider takes a key, without anything that it charges for. */
export async function isTaken(provider: AiProvider, key: string): Promise<boolean> {
  const response = await fetch(`${provider.server}${provider.free}`, {
    headers: provider.credentials(key), redirect: 'error', signal: AbortSignal.timeout(10 * SECOND),
  });
  await response.body?.cancel();
  if (response.status !== 401 && response.status !== 403 && !response.ok) {
    throw new Error(`the AI provider answered ${response.status}`);
  }
  return response.ok;
}

export interface Passing {
  provider: AiProvider;
  /** With its query. */
  path: string;
  key: string;
  request: IncomingMessage;
  response: ServerResponse;
  /** Whether the machine may still ask with this key. */
  isStillGood(): Promise<boolean>;
  lookAgainMs?: number;
}

export interface Passed {
  status: number;
  tokens: Tokens;
  /** The machine or its customer lost their right to it before the answer was over. */
  isCut: boolean;
}

/** Said to the machine in the provider's own way. */
export class AiRefused extends Error {
  readonly kind: Refusal;

  constructor(kind: Refusal, message: string) {
    super(message);
    this.name = 'AiRefused';
    this.kind = kind;
  }
}

/** The provider does not take the customer's key. */
export class KeyRefused extends Error {}

/**
 * Answers without the provider.  The question is read to its end first, as far
 * as it comes: whoever still sends one does not listen.
 */
export async function answerInFull(
  request: IncomingMessage, response: ServerResponse, status: number, body: unknown,
): Promise<void> {
  if (response.headersSent || response.destroyed) {
    response.destroy();
    return;
  }
  if (!request.readableEnded && !request.destroyed) {
    await new Promise<void>((resolve) => {
      const enough = setTimeout(resolve, 10 * SECOND);
      for (const event of ['end', 'close', 'error']) {
        request.once(event, () => {
          clearTimeout(enough);
          resolve();
        });
      }
      request.resume();
    });
  }
  response.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  response.end(JSON.stringify(body));
}

const TO_PROVIDER = /^(?:accept|content-type|content-length|user-agent|anthropic-.*|x-claude-code-.*)$/u;
/** Not whose account the key is of. */
const TO_MACHINE = /^(?:content-type|content-length|retry-after|x-should-retry|request-id|anthropic-(?!organization-id).*)$/u;

const chosen = (headers: IncomingMessage['headers'], names: RegExp): OutgoingHttpHeaders => (
  Object.fromEntries(Object.entries(headers).filter(([name]) => names.test(name)))
);

/**
 * Resolves once there is nothing more to come.  Rejects only if nothing was
 * answered yet, so that the caller can.
 */
export async function passOn(
  { provider, path, key, request, response, isStillGood, lookAgainMs = LOOK_AGAIN_MS }: Passing,
): Promise<Passed> {
  const { protocol, hostname, port } = new URL(provider.server);
  const ask = protocol === 'https:' ? secure : plain;
  let upstream: ClientRequest | undefined;
  let answer: IncomingMessage | undefined;
  let isCut = false;
  const stop = (): void => {
    upstream?.destroy();
    answer?.destroy();
  };
  let unknown = 0;
  const looks = setInterval(() => {
    void isStillGood().then((isGood) => {
      unknown = 0;
      return isGood;
    }, () => {
      unknown += 1;
      return unknown < UNKNOWN_AT_MOST;
    }).then((isGood) => {
      if (!isGood && !isCut) {
        isCut = true;
        stop();
        response.destroy();
      }
    });
  }, lookAgainMs);
  response.once('close', stop);
  try {
    answer = await new Promise<IncomingMessage>((resolve, reject) => {
      upstream = ask({
        protocol, hostname, port, path,
        method: request.method,
        headers: {
          ...provider.credentials(key),
          ...chosen(request.headers, TO_PROVIDER),
          // Read here for its token counts, so not packed.
          'accept-encoding': 'identity',
        },
        timeout: SILENT_MS,
      }, resolve);
      upstream.on('error', reject);
      upstream.once('timeout', () => upstream?.destroy(new Error('silent')));
      let size = 0;
      request.on('data', (part: Buffer) => {
        size += part.length;
        if (size > MAX_BODY) {
          upstream?.destroy(new RangeError('too large'));
        }
      });
      request.once('error', reject);
      request.pipe(upstream);
    });
    const status = answer.statusCode ?? 502;
    if (status === 401) {
      throw new KeyRefused();
    }
    if (status >= 300 && status < 400) {
      // The key goes nowhere else.
      throw new Error(`the AI provider answered ${status}`);
    }
    const counter = new Counter(provider, answer.headers['content-type']?.startsWith('text/event-stream') ?? false);
    response.writeHead(status, chosen(answer.headers, TO_MACHINE));
    try {
      for await (const part of answer as AsyncIterable<Buffer>) {
        counter.read(part);
        if (!response.write(part) && !response.destroyed) {
          await new Promise<void>((resolve) => {
            response.once('drain', resolve);
            response.once('close', resolve);
          });
        }
      }
      response.end();
    } catch {
      // Half an answer must not look like a whole one.
      response.destroy();
    }
    return { status, tokens: counter.end(), isCut };
  } catch (error) {
    if (isCut) {
      return { status: 0, tokens: new Counter(provider, false).end(), isCut };
    }
    throw error;
  } finally {
    clearInterval(looks);
    response.off('close', stop);
    stop();
  }
}
