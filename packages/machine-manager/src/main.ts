#!/usr/bin/env node
/**
 * `agentuplink-machines`: the machine manager beside a relay.
 *
 * Every setting is in the environment.  Secrets are named by file, so that they
 * show in no list of processes.
 */

import { readFileSync } from 'node:fs';
import { once } from 'node:events';

import { DockerDriver } from './drivers/docker.ts';
import { serve } from './http.ts';
import { type DriverFactory, type Log, Manager } from './manager.ts';
import { accessTicket, aiToken, machinePass, t3Settings, tellEnded } from './pass.ts';
import { Vault } from './secrets.ts';
import { RedisStore } from './store.ts';
import { Worker } from './worker.ts';

function setting(name: string, otherwise?: string): string {
  const value = process.env[name] ?? otherwise;
  if (value === undefined || value === '') {
    throw new Error(`${name} is not set`);
  }
  return value;
}

/** How long a new machine has to join. */
const PASS_MS = 60 * 60 * 1000;

const log: Log = (event, about) => {
  process.stdout.write(`${JSON.stringify({ at: new Date().toISOString(), event, ...about })}\n`);
};

async function main(): Promise<void> {
  const namespace = setting('MACHINES_NAMESPACE');
  const listen = new URL(`tcp://${setting('MACHINES_LISTEN', '127.0.0.1:7460')}`);
  const secret = readFileSync(setting('MACHINES_RELAY_SECRET_FILE'), 'utf8').trim();
  const vault = new Vault(Buffer.from(readFileSync(setting('MACHINES_VAULT_KEY_FILE'), 'utf8').trim(), 'base64'));

  const drivers: Record<string, DriverFactory> = {};
  // Whoever may start a container here can reach this computer, so it is off
  // unless it is asked for.
  if (process.env['MACHINES_DOCKER'] === '1') {
    const socketPath = setting('MACHINES_DOCKER_SOCKET', '/var/run/docker.sock');
    const network = process.env['MACHINES_DOCKER_NETWORK'];
    drivers['docker'] = {
      needsKey: false,
      open: () => new DockerDriver(network === undefined ? { socketPath } : { socketPath, network }),
    };
  }

  const store = await RedisStore.connect(setting('MACHINES_REDIS_URL'), namespace, () => log('redis_error', {}));
  const manager = new Manager({
    store,
    vault,
    installation: namespace,
    drivers,
    log,
    boot: ({ id, origin, user }, git) => JSON.stringify({
      join: machinePass(secret, { origin, account: user, machine: id, expiresAt: Date.now() + PASS_MS }),
      env: t3Settings(origin),
      git,
    }),
    accessTicket: ({ id, origin, user }, ticket, expiresAt) => accessTicket(
      secret, { origin, account: user, machine: id, expiresAt }, ticket,
    ),
    aiToken: ({ id, origin, user, runningSince = 0 }, expiresAt) => aiToken(
      secret, { origin, account: user, machine: id, expiresAt }, runningSince,
    ),
    ended: ({ id, origin, user, environmentId = '' }) => tellEnded(secret, {
      origin, account: user, machine: id, environment: environmentId,
    }),
  });
  const worker = new Worker(manager, store, log);
  worker.start();
  const server = serve({ manager, secret, ready: () => store.isReady, log });
  server.listen(Number(listen.port), listen.hostname.replace(/^\[|\]$/gu, ''));
  await once(server, 'listening');
  log('started', { address: listen.host });

  await Promise.race([once(process, 'SIGTERM'), once(process, 'SIGINT')]);
  server.close();
  server.closeAllConnections();
  await worker.stop();
  await store.close();
  log('stopped', {});
}

await main();
