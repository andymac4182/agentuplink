/**
 * Machines as containers of the Docker on this computer, for tests.
 *
 * It speaks to Docker's own socket.  ComputeSDK's adapter for Docker can
 * neither pause nor save, and reports a failed listing as an empty one.
 *
 * A container is weaker than a virtual machine: it shares this computer's
 * kernel, and Docker does not hold it to a disk size.
 */

import { request as httpRequest } from 'node:http';

import {
  type CreateRequest, type DriverDescription, DriverError, type Image, MAX_OUTPUT_BYTES, type Machine,
  type MachineDriver, type MachinePage, type MachineState, type Ran, agreed, checkCreate,
} from '../driver.ts';
import { type Size, SizeForm, type SizeValues, type Sizing } from '../size.ts';

const API = '/v1.44';
const OWNER = 'dev.agentuplink.owner';
const OPERATION = 'dev.agentuplink.operation';
const SIZE = 'dev.agentuplink.size';
const NAME = 'agentuplink-machine-';
const ENDS_AT = '.agentuplink-ends-at';

/**
 * Runs what the image would have run, and ends it when its time is up.  The
 * manager keeps moving that time, so this only acts when the manager is gone.
 */
const GUARD = `
"$@" &
child=$!
while kill -0 "$child" 2>/dev/null; do
  end=$(cat /${ENDS_AT} 2>/dev/null || echo 0)
  if [ "$(date +%s)" -ge "$end" ]; then
    kill -TERM "$child" 2>/dev/null
    sleep 2
    exit 0
  fi
  sleep 1
done
wait "$child"
`;

export interface DockerOptions {
  socketPath?: string;
  /** Docker's own network when not given. */
  network?: string;
  timeoutMs?: number;
}

interface Inspected {
  Id: string;
  Created: string;
  State: { Status: string; ExitCode: number; StartedAt: string; FinishedAt: string };
  Config: { Labels: Record<string, string> | null };
}

interface Stats {
  cpu_stats?: { cpu_usage?: { total_usage?: number } };
}

interface Listed {
  Id: string;
  Created: number;
  State: string;
  Labels: Record<string, string>;
}

interface Reply {
  status: number;
  body: string;
  raw: Buffer;
}

/** A container from before the label has none. */
const sizeOf = (labels: Record<string, string>): { size?: Size } => (
  labels[SIZE] === undefined ? {} : { size: JSON.parse(labels[SIZE]) as Size }
);

/** Docker sends a program's output in pieces, each after eight bytes that end with its length. */
function unframed(raw: Buffer): string {
  const parts: Buffer[] = [];
  for (let at = 0; at + 8 <= raw.length;) {
    const end = at + 8 + raw.readUInt32BE(at + 4);
    parts.push(raw.subarray(at + 8, end));
    at = end;
  }
  return Buffer.concat(parts).toString('utf8');
}

function stateOf(status: string): MachineState {
  switch (status) {
    case 'created':
      return 'creating';
    case 'running':
    case 'restarting':
      return 'running';
    // It keeps its disk either way.
    case 'paused':
    case 'exited':
      return 'paused';
    case 'removing':
      return 'deleting';
    case 'dead':
      return 'failed';
    default:
      return 'unknown';
  }
}

interface Info {
  Architecture: string;
  NCPU: number;
  MemTotal: number;
  Driver: string;
  DriverStatus?: [string, string][] | null;
}

function messageOf(body: string): string {
  try {
    const { message } = JSON.parse(body) as { message?: unknown };
    return typeof message === 'string' ? message : 'no reason given';
  } catch {
    return 'no reason given';
  }
}

/** A tar with one small file, which is how Docker takes a file. */
function tar(name: string, content: string): Buffer {
  const header = Buffer.alloc(512);
  header.write(name, 0);
  header.write('0000644\0', 100);
  header.write('0000000\0', 108);
  header.write('0000000\0', 116);
  header.write(`${Buffer.byteLength(content).toString(8).padStart(11, '0')}\0`, 124);
  header.write('00000000000\0', 136);
  header.write('        ', 148);
  header.write('0', 156);
  header.write('ustar\u000000', 257);
  const sum = header.reduce((total, byte) => total + byte, 0);
  header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148);
  const body = Buffer.alloc(512);
  body.write(content);
  return Buffer.concat([header, body, Buffer.alloc(1024)]);
}

export class DockerDriver implements MachineDriver {
  readonly #socketPath: string;
  readonly #network: string | undefined;
  readonly #timeoutMs: number;

  constructor(options: DockerOptions = {}) {
    this.#socketPath = options.socketPath ?? '/var/run/docker.sock';
    this.#network = options.network;
    this.#timeoutMs = options.timeoutMs ?? 30_000;
  }

  describe(): DriverDescription {
    return {
      apiVersion: 1,
      images: ['oci'],
      repeatSafeCreate: 'name',
      findOurs: 'labels',
      longestRunSeconds: null,
      runUntil: 'machine',
      pause: { keeps: 'memory' },
      idleStop: 'none',
      outboundUdp: 'yes',
      machineIdentity: false,
      runsAsOthers: true,
      limits: {},
      pricesCheckedOn: '2026-12-26',
    };
  }

  async sizing(image: Image, asked: SizeValues): Promise<Sizing> {
    if (image.kind !== 'oci') {
      throw new DriverError('unsupported', 'Docker runs only images of its own kind');
    }
    const reply = await this.#call('GET', '/info');
    if (reply.status !== 200) {
      throw this.#failure(reply);
    }
    const { Architecture, NCPU, MemTotal, Driver, DriverStatus } = JSON.parse(reply.body) as Info;
    // Some of the other ways to store files take a size and then do not hold to it.
    const isDiskHeld = ['btrfs', 'zfs', 'devicemapper'].includes(Driver)
      || (Driver === 'overlay2' && (DriverStatus ?? []).some(([name, value]) => name === 'Backing Filesystem' && value === 'xfs'));
    const form = new SizeForm(asked);
    const cpus = form.number('cpus', { min: 1, max: NCPU, usual: 4 });
    const memoryGb = form.number('memoryGb', { min: 1, max: MemTotal / 1024 ** 3, unit: 'GB', usual: 8 });
    const diskGb = isDiskHeld ? form.number('diskGb', { min: 5, max: 1024, unit: 'GB', optional: true }) : null;
    return form.done({ cpus, memoryGb, diskGb, arch: /^(?:aarch64|arm64)/u.test(Architecture) ? 'arm64' : 'x64' }, 0);
  }

  async create(request: CreateRequest): Promise<Machine> {
    checkCreate(request);
    const size = agreed(await this.sizing(request.image, request.size));
    const command = await this.#commandOf(request.image.ref);
    const memory = Math.round(size.memoryGb * 1024 ** 3);
    const made = await this.#call('POST', `/containers/create?name=${NAME}${request.operationId}`, {
      Image: request.image.ref,
      Entrypoint: ['/bin/sh', '-c', GUARD, 'machine'],
      Cmd: command,
      Env: [`AGENTUPLINK_BOOT=${request.boot}`],
      Labels: {
        [OWNER]: request.owner, [OPERATION]: request.operationId, [SIZE]: JSON.stringify(size),
      },
      HostConfig: {
        Init: true,
        NanoCpus: Math.round(size.cpus * 1e9),
        Memory: memory,
        MemorySwap: memory,
        PidsLimit: 4096,
        SecurityOpt: ['no-new-privileges:true'],
        ...(size.diskGb === null ? {} : { StorageOpt: { size: `${size.diskGb}G` } }),
        ...(this.#network === undefined ? {} : { NetworkMode: this.#network }),
      },
    });
    if (made.status !== 201 && made.status !== 409) {
      throw this.#failure(made);
    }
    // A name that is taken is this same request, made before.
    const found = await this.#inspect(NAME + request.operationId);
    if (found.Config.Labels?.[OWNER] !== request.owner) {
      throw new DriverError('conflict', 'another owner has a machine of this name');
    }
    if (found.State.Status !== 'created') {
      return this.#machine(found);
    }
    return { ...(await this.#start(found.Id, request.runUntil)), isNew: true };
  }

  async get(id: string): Promise<Machine> {
    const found = await this.#inspect(id);
    const generation = await this.#generation(found);
    return { ...this.#machine(found), ...(generation === undefined ? {} : { generation }) };
  }

  async list(query: { owner: string; cursor?: string }): Promise<MachinePage> {
    const filters = encodeURIComponent(JSON.stringify({ label: [`${OWNER}=${query.owner}`] }));
    const reply = await this.#call('GET', `/containers/json?all=1&filters=${filters}`);
    if (reply.status !== 200) {
      throw this.#failure(reply);
    }
    return {
      machines: (JSON.parse(reply.body) as Listed[]).map((it) => ({
        id: it.Id,
        operationId: it.Labels[OPERATION] ?? '',
        state: stateOf(it.State),
        createdAt: new Date(it.Created * 1000),
        ...sizeOf(it.Labels),
      })),
    };
  }

  async delete(id: string): Promise<void> {
    try {
      await this.#inspect(id);
    } catch (error) {
      if (error instanceof DriverError && error.code === 'not_found') {
        return;
      }
      throw error;
    }
    const reply = await this.#call('DELETE', `/containers/${id}?force=1&v=1`);
    if (reply.status !== 204 && reply.status !== 404) {
      throw this.#failure(reply);
    }
  }

  async pause(id: string): Promise<Machine> {
    const found = await this.#inspect(id);
    if (stateOf(found.State.Status) === 'running') {
      const reply = await this.#call('POST', `/containers/${found.Id}/pause`);
      // Something else paused or ended it in between.
      if (reply.status !== 204 && reply.status !== 409) {
        throw this.#failure(reply);
      }
    }
    return this.get(found.Id);
  }

  async resume(id: string, until: Date): Promise<Machine> {
    const found = await this.#inspect(id);
    if (found.State.Status !== 'paused') {
      return this.#start(found.Id, until);
    }
    // First the time: the machine looks at it as soon as it is awake.
    await this.#setEnd(found.Id, until);
    const reply = await this.#call('POST', `/containers/${found.Id}/unpause`);
    if (reply.status !== 204 && reply.status !== 409) {
      throw this.#failure(reply);
    }
    return { ...(await this.get(found.Id)), endsAt: until };
  }

  async renew(id: string, until: Date): Promise<Machine> {
    const found = await this.#inspect(id);
    await this.#setEnd(found.Id, until);
    return { ...this.#machine(found), endsAt: until };
  }

  async run(id: string, command: readonly string[], seconds: number, as?: string): Promise<Ran> {
    const found = await this.#inspect(id);
    const made = await this.#call('POST', `/containers/${found.Id}/exec`, {
      AttachStdout: true, Cmd: ['timeout', '-s', 'KILL', String(seconds), ...command],
      // Every program that Docker starts has the container's environment.
      ...(as === undefined ? {} : { User: as, Env: ['AGENTUPLINK_BOOT='] }),
    });
    if (made.status !== 201) {
      throw this.#failure(made);
    }
    const { Id } = JSON.parse(made.body) as { Id: string };
    const ran = await this.#call('POST', `/exec/${Id}/start`, { Detach: false, Tty: false }, (seconds + 5) * 1000);
    if (ran.status !== 200) {
      throw this.#failure(ran);
    }
    const ended = await this.#call('GET', `/exec/${Id}/json`);
    if (ended.status !== 200) {
      throw this.#failure(ended);
    }
    const { ExitCode } = JSON.parse(ended.body) as { ExitCode: number | null };
    return { exitCode: ExitCode ?? -1, output: unframed(ran.raw) };
  }

  async #start(id: string, until: Date): Promise<Machine> {
    await this.#setEnd(id, until);
    const reply = await this.#call('POST', `/containers/${id}/start`);
    // 304: it runs already.
    if (reply.status !== 204 && reply.status !== 304) {
      throw this.#failure(reply);
    }
    return { ...(await this.get(id)), endsAt: until };
  }

  async #setEnd(id: string, until: Date): Promise<void> {
    const seconds = Math.ceil(until.getTime() / 1000);
    const reply = await this.#call('PUT', `/containers/${id}/archive?path=/`, tar(ENDS_AT, `${seconds}\n`));
    if (reply.status !== 200) {
      throw this.#failure(reply);
    }
  }

  async #commandOf(image: string): Promise<string[]> {
    const reply = await this.#call('GET', `/images/${encodeURIComponent(image)}/json`);
    if (reply.status === 404) {
      throw new DriverError('rejected', 'this computer has no such image');
    }
    if (reply.status !== 200) {
      throw this.#failure(reply);
    }
    const { Config } = JSON.parse(reply.body) as { Config: { Entrypoint?: string[] | null; Cmd?: string[] | null } };
    const command = [...(Config.Entrypoint ?? []), ...(Config.Cmd ?? [])];
    if (command.length === 0) {
      throw new DriverError('rejected', 'the image runs nothing');
    }
    return command;
  }

  /** A paused container uses no processor time, so any that it used says that it ran. */
  async #generation({ Id, State }: Inspected): Promise<string | undefined> {
    if (State.Status === 'exited') {
      return `${State.StartedAt} ${State.FinishedAt}`;
    }
    if (State.Status !== 'paused') {
      return undefined;
    }
    const reply = await this.#call('GET', `/containers/${Id}/stats?stream=false&one-shot=true`);
    if (reply.status !== 200) {
      return undefined;
    }
    const used = (JSON.parse(reply.body) as Stats).cpu_stats?.cpu_usage?.total_usage;
    return used === undefined || used === 0 ? undefined : `${State.StartedAt} ${used}`;
  }

  /** Only a machine of ours, so that no mistake reaches another container. */
  async #inspect(id: string): Promise<Inspected> {
    const reply = await this.#call('GET', `/containers/${encodeURIComponent(id)}/json`);
    if (reply.status !== 200) {
      throw this.#failure(reply);
    }
    const found = JSON.parse(reply.body) as Inspected;
    if (found.Config.Labels?.[OPERATION] === undefined) {
      throw new DriverError('not_found', 'no machine of ours has this ID');
    }
    return found;
  }

  #machine(found: Inspected): Machine {
    const state = stateOf(found.State.Status);
    return {
      id: found.Id,
      operationId: found.Config.Labels?.[OPERATION] ?? '',
      state,
      createdAt: new Date(found.Created),
      ...sizeOf(found.Config.Labels ?? {}),
      ...(found.State.Status === 'exited' ? { reason: `stopped with code ${found.State.ExitCode}` } : {}),
    };
  }

  #failure(reply: Reply): DriverError {
    const message = `Docker: ${messageOf(reply.body)}`;
    if (reply.status === 404) {
      return new DriverError('not_found', message);
    }
    if (reply.status === 409) {
      return new DriverError('conflict', message);
    }
    return new DriverError(reply.status === 400 ? 'rejected' : 'unavailable', message);
  }

  #call(method: string, path: string, body?: object | Buffer, longestMs?: number): Promise<Reply> {
    const payload = body === undefined ? undefined : Buffer.isBuffer(body) ? body : Buffer.from(JSON.stringify(body));
    return new Promise((resolve, reject) => {
      let sent = false;
      const fail = (message: string): void => {
        const lost = sent && method !== 'GET';
        reject(new DriverError(lost ? 'uncertain' : 'unavailable', `Docker: ${message}`));
      };
      const request = httpRequest(
        {
          agent: false,
          socketPath: this.#socketPath,
          method,
          path: API + path,
          timeout: longestMs ?? this.#timeoutMs,
          headers: payload === undefined ? {} : {
            'content-type': Buffer.isBuffer(body) ? 'application/x-tar' : 'application/json',
            'content-length': payload.length,
          },
        },
        (response) => {
          const parts: Buffer[] = [];
          let size = 0;
          response.on('data', (part: Buffer) => {
            size += part.length;
            if (longestMs !== undefined && size > MAX_OUTPUT_BYTES) {
              request.destroy(new Error('the program printed too much'));
              return;
            }
            parts.push(part);
          });
          response.on('error', () => fail('the answer was cut off'));
          response.on('end', () => {
            const raw = Buffer.concat(parts);
            resolve({ status: response.statusCode ?? 0, body: raw.toString('utf8'), raw });
          });
        },
      );
      request.on('socket', (socket) => {
        // One that was used before is connected already.
        sent = !socket.connecting;
        socket.once('connect', () => { sent = true; });
      });
      request.on('timeout', () => request.destroy(new Error('no answer in time')));
      request.on('error', (error) => fail(error.message));
      request.end(payload);
    });
  }
}
