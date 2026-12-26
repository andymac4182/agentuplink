/** Real containers, when `MACHINES_TEST_DOCKER=1`. */

import { execFile } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { type Socket, createConnection, createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after } from 'node:test';
import { promisify } from 'node:util';

import { DockerDriver } from '../src/index.ts';
import { driverContract } from '../src/testing/index.ts';
import { DOCKER_TESTS, IMAGE, buildImage } from './image.ts';

const run = promisify(execFile);
const DOCKER = '/var/run/docker.sock';

if (DOCKER_TESTS) {
  const directory = mkdtempSync(join(tmpdir(), 'machines-'));
  const through = join(directory, 'docker.sock');
  let losing = false;
  // Leads to Docker, and can lose the answer to one request.
  const proxy = createServer((client: Socket) => {
    const docker = createConnection(DOCKER);
    let lost = false;
    client.on('data', (data) => {
      if (losing && /^POST \S+\/start /u.test(data.toString('latin1'))) {
        losing = false;
        lost = true;
      }
      docker.write(data);
    });
    docker.on('data', (data) => (lost ? client.destroy() : client.write(data)));
    client.on('close', () => docker.destroy());
    docker.on('close', () => client.destroy());
    client.on('error', () => docker.destroy());
    docker.on('error', () => client.destroy());
  }).listen(through);
  after(() => {
    proxy.close();
    rmSync(directory, { recursive: true, force: true });
  });

  driverContract('Docker', async () => {
    // It has to run something that goes on.
    buildImage();
    return {
      open: () => new DockerDriver({ socketPath: through }),
      image: { kind: 'oci', ref: IMAGE },
      size: { cpus: 1, memoryGb: 1, diskGb: null, arch: 'x64' },
      otherUser: 'nobody',
      patience: 10,
      work: {
        leave: async (id) => {
          await run('docker', ['exec', id, 'sh', '-c', 'echo done > /work']);
        },
        isThere: async (id) => (await run('docker', ['exec', id, 'cat', '/work'])).stdout === 'done\n',
      },
      loseNextAnswer: () => { losing = true; },
      errors: {
        rejected: (request) => new DockerDriver().create({ ...request, image: { kind: 'oci', ref: 'no-such-image-here' } }),
        unsupported: (request) => new DockerDriver().create({ ...request, image: { kind: 'vm', ref: 'any' } }),
        unavailable: (request) => new DockerDriver({ socketPath: join(directory, 'none.sock') }).create(request),
        conflict: async (request) => {
          await new DockerDriver().create(request);
          return new DockerDriver().create({ ...request, owner: 'someone-else' });
        },
      },
    };
  });
}
