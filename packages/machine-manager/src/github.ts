/**
 * A customer's own GitHub App: which repositories it reaches, and a token for
 * one of them.
 *
 * Its private key opens every repository that the App is installed on, so it
 * stays sealed here.  A machine only ever gets a token of its own repository,
 * which GitHub ends after an hour.
 */

import { createPrivateKey, createPublicKey, createHash, createSign } from 'node:crypto';

const ANSWER_WITHIN_MS = 10_000;
const API_VERSION = '2026-03-10';
/** GitHub takes no more than ten minutes, and its clock may differ. */
const PROOF_SECONDS = 9 * 60;
const MOST_INSTALLATIONS = 100;
const PAGE = 100;

/** `refused`: GitHub knows the App no more, or not this repository.  Trying again changes nothing. */
export class GitHubError extends Error {
  readonly code: 'refused' | 'unavailable';

  constructor(code: 'refused' | 'unavailable', message: string) {
    super(message);
    this.name = 'GitHubError';
    this.code = code;
  }
}

/** What there is of the App besides its key. */
export interface AppAbout {
  slug: string;
  name: string;
  /** Whose name its commits have: the App's own account on GitHub. */
  author: { name: string; email: string };
  mayWrite: boolean;
}

export interface GitToken {
  token: string;
  /** Milliseconds since 1970. */
  expiresAt: number;
}

export interface Reach {
  owner: string;
  /** `null` when it is every repository of the owner, now and later. */
  repositories: string[] | null;
  /** Repositories beyond those listed. */
  more: number;
}

interface Installation {
  id: number;
  account: { login: string } | null;
  repository_selection: string;
  suspended_at?: string | null;
}

const base64 = (value: object): string => Buffer.from(JSON.stringify(value)).toString('base64url');

/** Whether this is an RSA key at all, before GitHub is asked. */
export function isPrivateKey(pem: string): boolean {
  try {
    return createPrivateKey(pem).asymmetricKeyType === 'rsa';
  } catch {
    return false;
  }
}

/** As GitHub shows it beside the key, so that an admin can tell which one is here. */
export function fingerprintOf(pem: string): string {
  const key = createPublicKey(createPrivateKey(pem)).export({ type: 'spki', format: 'der' });
  return `SHA256:${createHash('sha256').update(key).digest('base64')}`;
}

export class GitHubApp {
  readonly #clientId: string;
  readonly #key: string;
  readonly #api: string;
  readonly #now: () => number;

  constructor({ clientId, key, api, now = Date.now }: {
    clientId: string; key: string; api: string; now?: () => number;
  }) {
    this.#clientId = clientId;
    this.#key = key;
    this.#api = api;
    this.#now = now;
  }

  async about(): Promise<AppAbout> {
    const app = await this.#ask('GET', '/app') as {
      slug: string; name: string; permissions: Record<string, string>;
    };
    if (app.permissions['contents'] === undefined) {
      throw new GitHubError('refused', 'the App may not read the contents of repositories');
    }
    const login = `${app.slug}[bot]`;
    const bot = await this.#ask('GET', `/users/${encodeURIComponent(login)}`) as { id: number };
    return {
      slug: app.slug,
      name: app.name,
      author: { name: login, email: `${bot.id}+${login}@users.noreply.github.com` },
      mayWrite: app.permissions['contents'] === 'write',
    };
  }

  /** For `repository` alone, written as owner/name. */
  async token(repository: string, mayWrite: boolean): Promise<GitToken> {
    const { id } = await this.#ask('GET', `/repos/${repository}/installation`) as Installation;
    const access = mayWrite ? 'write' : 'read';
    const made = await this.#ask('POST', `/app/installations/${id}/access_tokens`, {
      repositories: [repository.split('/')[1]],
      permissions: { contents: access, metadata: 'read' },
    }) as { token: string; expires_at: string; repositories?: { full_name: string }[] };
    // Never more than was asked for, whatever GitHub makes of the request.
    const [only, ...others] = made.repositories ?? [];
    if (only?.full_name.toLowerCase() !== repository.toLowerCase() || others.length > 0) {
      throw new GitHubError('refused', 'the token is for something else than was asked for');
    }
    return { token: made.token, expiresAt: Date.parse(made.expires_at) };
  }

  /** What the App can reach, for its admin. */
  async reach(): Promise<Reach[]> {
    const all = await this.#ask('GET', `/app/installations?per_page=${MOST_INSTALLATIONS}`) as Installation[];
    const found: Reach[] = [];
    for (const { id, account, repository_selection: chosen, suspended_at: suspended } of all) {
      const owner = account?.login ?? '';
      if (suspended != null) {
        continue;
      }
      if (chosen === 'all') {
        found.push({ owner, repositories: null, more: 0 });
        continue;
      }
      const { token } = await this.#ask('POST', `/app/installations/${id}/access_tokens`, {
        permissions: { metadata: 'read' },
      }) as { token: string };
      const { total_count: total, repositories } = await this.#ask(
        'GET', `/installation/repositories?per_page=${PAGE}`, undefined, token,
      ) as { total_count: number; repositories: { full_name: string }[] };
      await this.#ask('DELETE', '/installation/token', undefined, token);
      const names = repositories.map(({ full_name: name }) => name).sort();
      found.push({ owner, repositories: names, more: total - names.length });
    }
    return found;
  }

  #proof(): string {
    const now = Math.floor(this.#now() / 1000);
    const said = `${base64({ alg: 'RS256', typ: 'JWT' })}.${base64({
      iat: now - 60, exp: now + PROOF_SECONDS, iss: this.#clientId,
    })}`;
    return `${said}.${createSign('RSA-SHA256').update(said).sign(this.#key, 'base64url')}`;
  }

  async #ask(method: string, path: string, body?: object, token = this.#proof()): Promise<unknown> {
    let response: Response;
    let text: string;
    try {
      response = await fetch(this.#api + path, {
        method,
        headers: {
          accept: 'application/vnd.github+json',
          authorization: `Bearer ${token}`,
          'user-agent': 'agentuplink',
          'x-github-api-version': API_VERSION,
          ...(body === undefined ? {} : { 'content-type': 'application/json' }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        redirect: 'error',
        signal: AbortSignal.timeout(ANSWER_WITHIN_MS),
      });
      text = await response.text();
    } catch {
      throw new GitHubError('unavailable', 'GitHub did not answer');
    }
    if (response.ok) {
      return text === '' ? null : JSON.parse(text);
    }
    // Too many requests come as 403 too, and those pass.
    const isBusy = response.status === 429 || response.status >= 500
      || (response.status === 403 && (response.headers.get('x-ratelimit-remaining') === '0'
        || response.headers.has('retry-after')));
    // Its words may hold anything, so only the number goes on.
    throw new GitHubError(isBusy ? 'unavailable' : 'refused', `GitHub answered ${response.status}`);
  }
}
