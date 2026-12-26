/**
 * An agent's request to an AI provider, on its way from a machine.
 *
 * The machine shows a token of its own, and the customer's key is put in its
 * place here, so no machine ever has the key.  The answer goes back as it
 * comes.  Neither is written down: only how many tokens it took.
 */

import {
  type ClientRequest, type IncomingMessage, type OutgoingHttpHeaders, Agent as PlainAgent, type ServerResponse, request as plain,
} from 'node:http';
import { Agent as SecureAgent, request as secure } from 'node:https';
import { StringDecoder } from 'node:string_decoder';

const SECOND = 1000;
/** As much as Anthropic takes. */
const MAX_BODY = 32 * 1024 * 1024;
/** How often a request that goes on is held against the machine's record. */
const LOOK_AGAIN_MS = 5 * SECOND;
/** A short outage ends no answer, but a key that was taken away does not outlive a long one. */
const UNKNOWN_FOR_LOOKS = 6;
/** Without a byte.  Anthropic sends one every few seconds while it thinks. */
const SILENT_MS = 10 * 60 * SECOND;
/** Of one event, and of an answer in one piece, that is kept until its token counts are there. */
const MAX_EVENT = 64 * 1024;
const MAX_ANSWER = 1024 * 1024;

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
  /** Whether a question at this path is paid for. */
  costs(path: string): boolean;
  /** Characters that the model wrote in this event of a stream. */
  writtenIn(part: object): number;
  /** Whether the counts in this one are the final ones. */
  isLast(part: object): boolean;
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
export type Refusal = 'token' | 'stopped' | 'limit' | 'busy' | 'unknown' | 'unclear' | 'too_large' | 'unavailable';

const ANTHROPIC_ERRORS = {
  token: [401, 'authentication_error'],
  stopped: [403, 'permission_error'],
  limit: [403, 'permission_error'],
  busy: [429, 'rate_limit_error'],
  unknown: [404, 'not_found_error'],
  unclear: [400, 'invalid_request_error'],
  too_large: [413, 'request_too_large'],
  unavailable: [503, 'overloaded_error'],
} as const satisfies Record<Refusal, readonly [number, string]>;

/** Of what the model writes: text, the input of a tool, and its thinking where that shows. */
const ANTHROPIC_WRITES = ['text', 'partial_json', 'thinking'] as const;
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
    costs: (path) => path === '/v1/messages',
    writtenIn: (part) => {
      const { delta = {} } = part as { delta?: Record<string, unknown> };
      return ANTHROPIC_WRITES.reduce((sum, name) => {
        const written = delta[name];
        return sum + (typeof written === 'string' ? written.length : 0);
      }, 0);
    },
    isLast: (part) => typeof (part as { delta?: { stop_reason?: unknown } }).delta?.stop_reason === 'string'
      || (part as { type?: unknown }).type === 'message',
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

const MOST_AGENTS = 1000;
const NONE: Tokens = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, cacheWriteLong: 0 };
const CHARACTERS_A_TOKEN = 3;
/** Thinking does not always show, and takes time all the same. */
const TOKENS_A_SECOND = 60;

/** Reads token counts out of an answer that goes by, and keeps nothing else of it. */
class Counter {
  readonly #provider: AiProvider;
  readonly #isStream: boolean;
  readonly #text = new StringDecoder('utf8');
  #rest = '';
  #isTooLong = false;
  #tokens: Partial<Tokens> = {};
  /** Characters that the model wrote, of a stream. */
  #written = 0;
  /** The provider said how much it was in the end. */
  isWhole = false;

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
    return { ...NONE, ...this.#tokens };
  }

  /**
   * For an answer whose end nobody waited for, where the provider would have
   * said how much it was.  Too much sooner than too little: else whoever leaves
   * just before the end would work for nothing.
   */
  estimate(sentBytes: number, seconds: number): Tokens {
    const said = this.end();
    return {
      ...said,
      ...(this.#tokens.input === undefined ? { input: Math.ceil(sentBytes / CHARACTERS_A_TOKEN) } : {}),
      output: Math.max(said.output, Math.ceil(this.#written / CHARACTERS_A_TOKEN), Math.ceil(seconds * TOKENS_A_SECOND)),
    };
  }

  #keep(text: string): void {
    this.#isTooLong ||= this.#rest.length + text.length > (this.#isStream ? MAX_EVENT : MAX_ANSWER);
    if (this.#isTooLong) {
      this.#written += this.#rest.length + text.length;
      this.#rest = '';
    } else {
      this.#rest += text;
    }
  }

  #line(): void {
    const json = this.#isStream ? /^data: ?(.*)$/su.exec(this.#rest)?.[1] : this.#rest;
    this.#rest = '';
    this.#isTooLong = false;
    if (json === undefined) {
      return;
    }
    try {
      const part = JSON.parse(json) as object;
      if (json.includes('"usage"')) {
        Object.assign(this.#tokens, this.#provider.tokensIn(part));
        this.isWhole ||= this.#provider.isLast(part);
      } else {
        this.#written += this.#provider.writtenIn(part);
      }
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
  /** Its connections are of this customer alone. */
  agent: PlainAgent;
  request: IncomingMessage;
  response: ServerResponse;
  /** Has `cut` called once the machine may no longer ask with this key.  What it returns ends that. */
  watch(cut: () => void): () => void;
}

export interface Passed {
  status: number;
  tokens: Tokens;
  /** The machine or its customer lost their right to it before the answer was over. */
  isCut: boolean;
  /** `tokens` is a guess: it was over before the provider said how much it was. */
  isEstimate: boolean;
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

const TO_PROVIDER = /^(?:accept|content-type|user-agent|anthropic-.*|x-claude-code-.*)$/u;
/** Not whose account the key is of. */
const TO_MACHINE = /^(?:content-type|content-length|retry-after|x-should-retry|request-id|anthropic-(?!organization-id).*)$/u;

const chosen = (headers: IncomingMessage['headers'], names: RegExp): OutgoingHttpHeaders => (
  Object.fromEntries(Object.entries(headers).filter(([name]) => names.test(name)))
);

interface Watched {
  /** The key it asks with. */
  right: string;
  cut: () => void;
}

/** One look for all that a machine asks at the moment, and one at a time. */
export class Watches {
  readonly #of = new Map<string, { all: Set<Watched>; timer: NodeJS.Timeout; knownAt: number; lookingSince?: number | undefined }>();
  readonly #everyMs: number;
  readonly #now: () => number;

  constructor(everyMs = LOOK_AGAIN_MS, now = () => performance.now()) {
    this.#everyMs = everyMs;
    this.#now = now;
  }

  /**
   * `look` says which key the machine may ask with now.  `cut` is called when
   * that is another one or none, and when nobody could say for half a minute,
   * be it that looks fail or that they never end.
   */
  add(id: string, right: string, look: () => Promise<string | null>, cut: () => void): () => void {
    const watched = { right, cut };
    const now = this.#now();
    const found = this.#of.get(id);
    const it = found ?? {
      all: new Set<Watched>(), knownAt: now, timer: setInterval(() => this.#look(id, look), this.#everyMs),
    };
    // Whoever begins was let in just now.
    it.knownAt = now;
    it.all.add(watched);
    this.#of.set(id, it);
    return () => {
      it.all.delete(watched);
      if (it.all.size === 0 && this.#of.get(id) === it) {
        this.#end(id);
      }
    };
  }

  #end(id: string): void {
    clearInterval(this.#of.get(id)?.timer);
    this.#of.delete(id);
  }

  #look(id: string, look: () => Promise<string | null>): void {
    const it = this.#of.get(id);
    if (it === undefined) {
      return;
    }
    const began = this.#now();
    if (began + this.#everyMs > it.knownAt + UNKNOWN_FOR_LOOKS * this.#everyMs) {
      this.#end(id);
      it.all.forEach(({ cut }) => cut());
      return;
    }
    if (it.lookingSince !== undefined && began < it.lookingSince + 2 * this.#everyMs) {
      return;
    }
    it.lookingSince = began;
    look().then((right) => {
      // What comes after it was given up says nothing.
      if (this.#of.get(id) !== it || it.lookingSince !== began) {
        return;
      }
      it.knownAt = Math.max(it.knownAt, began);
      for (const one of [...it.all].filter((other) => other.right !== right)) {
        it.all.delete(one);
        one.cut();
      }
    }, () => {}).finally(() => {
      if (it.lookingSince === began) {
        it.lookingSince = undefined;
      }
    });
  }
}

/** Connections to a provider that no other customer's requests go over. */
export class Agents {
  readonly #of = new Map<string, PlainAgent>();

  get(tenant: string, { server }: AiProvider): PlainAgent {
    const name = `${tenant} ${server}`;
    const agent = this.#of.get(name)
      ?? new (server.startsWith('https:') ? SecureAgent : PlainAgent)({ keepAlive: true, timeout: SILENT_MS });
    if (this.#of.size > MOST_AGENTS) {
      for (const [other, { sockets, freeSockets }] of this.#of) {
        if (Object.keys(sockets).length + Object.keys(freeSockets).length === 0) {
          this.#of.delete(other);
        }
      }
    }
    this.#of.set(name, agent);
    return agent;
  }

  close(): void {
    this.#of.forEach((it) => it.destroy());
    this.#of.clear();
  }
}

/**
 * How long the question is: `null` when that shows only at its end, and
 * `undefined` when there is none.  Only a POST has one: Node would send what
 * comes with a GET without a word on where it ends.
 */
function sizeOf({ method, headers }: IncomingMessage): number | null | undefined {
  const { 'content-length': length, 'transfer-encoding': coding } = headers;
  if (method !== 'POST') {
    if (coding !== undefined || (length !== undefined && length !== '0')) {
      throw new AiRefused('unclear', 'There can be nothing in this request.');
    }
    return undefined;
  }
  if (coding !== undefined || length === undefined) {
    if (coding?.toLowerCase() !== 'chunked' || length !== undefined) {
      throw new AiRefused('unclear', 'It is not clear how long this request is.');
    }
    return null;
  }
  if (!/^\d{1,10}$/u.test(length)) {
    throw new AiRefused('unclear', 'It is not clear how long this request is.');
  }
  return Number(length);
}

/**
 * Resolves once there is nothing more to come.  Rejects only if nothing was
 * answered yet, so that the caller can.
 */
export async function passOn(
  { provider, path, key, agent, request, response, watch }: Passing,
): Promise<Passed> {
  const size = sizeOf(request);
  const { protocol, hostname, port } = new URL(provider.server);
  const ask = protocol === 'https:' ? secure : plain;
  let upstream: ClientRequest | undefined;
  let answer: IncomingMessage | undefined;
  let counter: Counter | undefined;
  let isCut = false;
  let sent = 0;
  const began = Date.now();
  /** What it comes to once the machine has gone, or the answer broke off. */
  const partly = (status: number): Passed => {
    // The provider does not begin before it has the whole question.
    const isPaid = provider.costs(path.replace(/\?.*$/su, '')) && request.complete;
    const seconds = (Date.now() - began) / SECOND;
    return {
      status, isCut, isEstimate: isPaid,
      tokens: isPaid ? (counter ?? new Counter(provider, false)).estimate(sent, seconds) : NONE,
    };
  };
  const stop = (): void => {
    upstream?.destroy();
    answer?.destroy();
  };
  if (response.destroyed) {
    // It left while its right to ask was looked up, and nothing would say so again.
    return { status: 0, isCut, isEstimate: false, tokens: NONE };
  }
  const unwatch = watch(() => {
    isCut = true;
    stop();
    response.destroy();
  });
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
          // Said by us and not by the machine, so that nothing after it can pass for another request.
          ...(size === null ? { 'transfer-encoding': 'chunked' } : size === undefined ? {} : { 'content-length': size }),
        },
        agent,
        timeout: SILENT_MS,
      }, resolve);
      upstream.on('error', reject);
      upstream.once('timeout', () => upstream?.destroy(new Error('silent')));
      if (size === undefined) {
        upstream.end();
        return;
      }
      request.on('data', (part: Buffer) => {
        sent += part.length;
        if (sent > MAX_BODY) {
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
    counter = new Counter(provider, answer.headers['content-type']?.startsWith('text/event-stream') ?? false);
    response.writeHead(status, chosen(answer.headers, TO_MACHINE));
    try {
      for await (const part of answer as AsyncIterable<Buffer>) {
        counter.read(part);
        if (!response.write(part) && !response.destroyed) {
          await new Promise<void>((resolve) => {
            const goOn = (): void => {
              response.off('drain', goOn);
              response.off('close', goOn);
              resolve();
            };
            response.on('drain', goOn);
            response.on('close', goOn);
          });
        }
      }
      response.end();
    } catch {
      // Half an answer must not look like a whole one.
      response.destroy();
    }
    const tokens = counter.end();
    return counter.isWhole || status !== 200 ? { status, tokens, isCut, isEstimate: false } : partly(status);
  } catch (error) {
    if (isCut || response.destroyed) {
      return partly(0);
    }
    throw error;
  } finally {
    unwatch();
    response.off('close', stop);
    stop();
  }
}
