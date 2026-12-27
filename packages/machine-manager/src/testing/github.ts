/**
 * As much of GitHub as a machine and the manager use, on this computer: an App,
 * its installations and tokens, and repositories that git fetches and pushes to.
 */

import { execFileSync, spawn } from 'node:child_process';
import { createPublicKey, createVerify, generateKeyPairSync, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { type IncomingMessage, type Server, type ServerResponse, createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

interface Issued {
  installation: number;
  repositories: string[];
  permissions: Record<string, string>;
  endsAt: number;
}

export class PretendGitHub {
  readonly directory = mkdtempSync(join(tmpdir(), 'pretend-github-'));
  readonly clientId = 'Iv23pretend';
  readonly privateKey: string;
  readonly #publicKey: string;
  readonly #server: Server;
  readonly tokens = new Map<string, Issued>();
  /** Every token there ever was, and those that a machine ended. */
  readonly issued: string[] = [];
  readonly ended: string[] = [];
  /** Repositories the App is installed on. */
  readonly installed = new Set<string>();
  readonly isPublic = new Set<string>();
  permissions: Record<string, string> = { contents: 'write', metadata: 'read' };
  isDown = false;
  now: () => number = Date.now;

  private constructor() {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    this.privateKey = privateKey.export({ type: 'pkcs1', format: 'pem' }) as string;
    this.#publicKey = publicKey.export({ type: 'spki', format: 'pem' }) as string;
    this.#server = createServer((request, response) => {
      this.#answer(request, response).catch((error: unknown) => {
        response.writeHead(500).end(String(error));
      });
    });
  }

  /** `host`: an address of this computer. */
  static async start(host = '127.0.0.1'): Promise<PretendGitHub> {
    const made = new PretendGitHub();
    made.#server.listen(0, host);
    await once(made.#server, 'listening');
    return made;
  }

  get url(): string {
    const { address, port } = this.#server.address() as AddressInfo;
    return `http://${address}:${port}`;
  }

  /** As `ManagerOptions.github` takes it. */
  get server(): { host: string; api: string; web: string } {
    return { host: 'github.com', api: this.url, web: this.url };
  }

  /** With one commit on `main`, and one more on each branch. */
  /** What each new repository has in it. */
  files: Record<string, string> = {};

  add(repository: string, ...branches: string[]): void {
    const bare = join(this.directory, `${repository}.git`);
    const work = mkdtempSync(join(this.directory, 'work-'));
    const git = (...options: string[]): void => {
      execFileSync('git', ['-c', 'user.name=Ann', '-c', 'user.email=ann@example.com', '-C', work, ...options], {
        stdio: 'ignore',
      });
    };
    execFileSync('git', ['init', '-q', '--bare', '-b', 'main', bare]);
    execFileSync('git', ['-C', bare, 'config', 'http.receivepack', 'true']);
    git('init', '-q', '-b', 'main');
    for (const [name, content] of Object.entries(this.files)) {
      mkdirSync(join(work, name, '..'), { recursive: true });
      writeFileSync(join(work, name), content);
    }
    git('add', '--all', '--force');
    git('commit', '-q', '--allow-empty', '-m', 'first');
    git('push', '-q', bare, 'main');
    for (const branch of branches) {
      git('switch', '-q', '-c', branch, 'main');
      git('commit', '-q', '--allow-empty', '-m', branch);
      git('push', '-q', bare, branch);
    }
    rmSync(work, { recursive: true });
  }

  /** The last commit of a branch: who made it and what it says. */
  last(repository: string, branch: string): string {
    return execFileSync('git', [
      '-C', join(this.directory, `${repository}.git`), 'log', '-1', '--format=%an <%ae> %s', branch,
    ], { encoding: 'utf8' }).trim();
  }

  async stop(): Promise<void> {
    this.#server.closeAllConnections();
    this.#server.close();
    rmSync(this.directory, { recursive: true, force: true });
  }

  #isApp(request: IncomingMessage): boolean {
    const [head = '', body = '', signature = ''] = (request.headers.authorization ?? '').replace('Bearer ', '').split('.');
    if (signature === '' || !createVerify('RSA-SHA256').update(`${head}.${body}`)
      .verify(createPublicKey(this.#publicKey), signature, 'base64url')) {
      return false;
    }
    const { iss, iat, exp } = JSON.parse(Buffer.from(body, 'base64url').toString()) as Record<string, number | string>;
    const now = this.now() / 1000;
    return iss === this.clientId && Number(iat) <= now && Number(exp) > now && Number(exp) - now <= 600;
  }

  #token(shown: string): Issued | undefined {
    const found = this.tokens.get(shown);
    return found !== undefined && this.now() < found.endsAt ? found : undefined;
  }

  async #answer(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const { method = 'GET' } = request;
    const url = new URL(request.url ?? '/', this.url);
    const path = decodeURIComponent(url.pathname);
    const say = (status: number, body?: unknown): void => {
      response.writeHead(status, { 'content-type': 'application/json' });
      response.end(body === undefined ? undefined : JSON.stringify(body));
    };
    if (this.isDown) {
      say(503, {});
      return;
    }
    if (/\.git\/|\/info\/refs|\/git-(upload|receive)-pack$/u.test(path)) {
      this.#git(request, response, url);
      return;
    }
    const parts: Buffer[] = [];
    for await (const part of request as AsyncIterable<Buffer>) {
      parts.push(part);
    }
    const body = parts.length === 0 ? {} : JSON.parse(Buffer.concat(parts).toString()) as Record<string, unknown>;
    const bearer = (request.headers.authorization ?? '').replace('Bearer ', '');
    if (path === '/installation/token' && method === 'DELETE') {
      if (this.#token(bearer) === undefined) {
        say(401, {});
        return;
      }
      this.tokens.delete(bearer);
      this.ended.push(bearer);
      say(204);
      return;
    }
    const issued = this.#token(bearer);
    if (path === '/installation/repositories' && issued !== undefined) {
      say(200, { total_count: this.installed.size, repositories: [...this.installed].map((it) => ({ full_name: it })) });
      return;
    }
    if (!this.#isApp(request)) {
      say(401, {});
      return;
    }
    const installation = { id: 7, account: { login: 'example' }, repository_selection: 'selected', suspended_at: null };
    const [, owner, name] = /^\/repos\/([^/]+)\/([^/]+)\/installation$/u.exec(path) ?? [];
    if (path === '/app') {
      say(200, { slug: 'our-machines', name: 'Our machines', permissions: this.permissions });
    } else if (path === '/users/our-machines[bot]') {
      say(200, { id: 42 });
    } else if (path === '/app/installations') {
      say(200, [installation]);
    } else if (name !== undefined) {
      const isThere = this.installed.has(`${owner}/${name}`);
      say(isThere ? 200 : 404, isThere ? installation : {});
    } else if (path === '/app/installations/7/access_tokens') {
      const chosen = (body['repositories'] as string[] | undefined)?.map((it) => `example/${it}`) ?? [...this.installed];
      const permissions = body['permissions'] as Record<string, string>;
      if (chosen.some((it) => !this.installed.has(it))
        || (permissions['contents'] === 'write' && this.permissions['contents'] !== 'write')) {
        say(422, {});
        return;
      }
      // As the new ones are: long, and with dots.
      const token = `ghs_7_${randomBytes(150).toString('base64url')}.${randomBytes(30).toString('base64url')}`;
      const endsAt = this.now() + 3_600_000;
      this.tokens.set(token, { installation: 7, repositories: chosen, permissions, endsAt });
      this.issued.push(token);
      say(201, {
        token, expires_at: new Date(endsAt).toISOString(), permissions, repositories: chosen.map((it) => ({ full_name: it })),
      });
    } else {
      say(404, {});
    }
  }

  #git(request: IncomingMessage, response: ServerResponse, url: URL): void {
    const [, repository = '', rest = ''] = /^\/([^/]+\/[^/]+?)(?:\.git)?(\/.*)$/u.exec(url.pathname) ?? [];
    const isPush = rest.includes('receive-pack') || url.search.includes('receive-pack');
    const [user, password = ''] = Buffer.from((request.headers.authorization ?? '').replace('Basic ', ''), 'base64')
      .toString().split(':');
    const found = user === 'x-access-token' ? this.#token(password) : undefined;
    const mayRead = found?.repositories.includes(repository) === true;
    if (!mayRead && (isPush || !this.isPublic.has(repository))) {
      response.writeHead(401, { 'www-authenticate': 'Basic realm="GitHub"' }).end();
      return;
    }
    if (isPush && found?.permissions['contents'] !== 'write') {
      response.writeHead(403).end();
      return;
    }
    const child = spawn('git', ['http-backend'], {
      stdio: ['pipe', 'pipe', 'ignore'],
      env: {
        ...process.env,
        GIT_PROJECT_ROOT: this.directory,
        GIT_HTTP_EXPORT_ALL: '1',
        PATH_INFO: `/${repository}.git${rest}`,
        QUERY_STRING: url.search.slice(1),
        REQUEST_METHOD: request.method,
        CONTENT_TYPE: request.headers['content-type'] ?? '',
        ...(request.headers['content-encoding'] === undefined ? {} : {
          HTTP_CONTENT_ENCODING: String(request.headers['content-encoding']),
        }),
        ...(request.headers['git-protocol'] === undefined ? {} : { GIT_PROTOCOL: String(request.headers['git-protocol']) }),
      },
    });
    request.pipe(child.stdin);
    const parts: Buffer[] = [];
    child.stdout.on('data', (part: Buffer) => parts.push(part));
    child.on('close', () => {
      const all = Buffer.concat(parts);
      const end = all.indexOf('\r\n\r\n');
      const headers = Object.fromEntries(all.subarray(0, end).toString().split('\r\n').map((line) => {
        const at = line.indexOf(':');
        return [line.slice(0, at).toLowerCase(), line.slice(at + 1).trim()];
      }));
      const { status, ...others } = headers;
      response.writeHead(Number.parseInt(status ?? '200', 10), others).end(all.subarray(end + 4));
    });
  }
}
