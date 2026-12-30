/**
 * C252: exercise npm's actual consumer resolver with a packed local client.
 * This explicit gate needs registry access; offline unit/peer tests do not.
 * No package scripts execute and no consumer installs node_modules.
 */
import { strict as assert } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

interface Lock {
  packages: Record<string, { version?: string }>;
}

const source = fileURLToPath(new URL('..', import.meta.url));
const npm = process.env.npm_execpath;
assert.ok(npm, 'invoke this gate through npm run test:consumer-overrides');
const parent = process.env.TUNNEL_CONSUMER_GATE_DIR ?? tmpdir();
const work = mkdtempSync(join(parent, 'agentuplink-consumer-overrides-'));
const keep = process.env.TUNNEL_CONSUMER_GATE_KEEP === '1';
// just-bash 3.6.4 removed minimatch from its dependency graph. Keep this
// resolver-only regression fixture on the prior graph so the gate continues
// to prove that a package's root override cannot protect a consumer; the
// legacy peer is intentionally installed with --legacy-peer-deps.
const legacyJustBash = '3.4.2';

function command(args: string[], cwd: string): string {
  // Inherit proxies, CA trust, authentication and runtime guards unchanged.
  return execFileSync(process.execPath, [npm!, ...args], {
    cwd, encoding: 'utf8', timeout: 60_000, maxBuffer: 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function digest(path: string): string {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

try {
  const manifest = JSON.parse(readFileSync(join(source, 'package.json'), 'utf8'));
  assert.deepEqual(manifest.overrides['just-bash'], { minimatch: '11.0.25' });
  assert.equal(manifest.peerDependencies['just-bash'], '3.6.4');
  assert.equal(manifest.peerDependencies['bash-tool'], '1.3.19');
  assert.equal(manifest.peerDependencies.zod, '4.6.7');
  assert.deepEqual(manifest.overrides['bash-tool@1.3.19'], { zod: '4.6.7' });
  const packed: { filename: string }[] = JSON.parse(command([
    'pack', '--ignore-scripts', '--json', '--pack-destination', work,
  ], source));
  assert.equal(packed.length, 1);
  const item = packed[0];
  assert.ok(item);
  const archive = resolve(work, item.filename);
  assert.equal(archive, join(work, 'agent-tunnel-client-0.0.0.tgz'));
  function resolveConsumer(rootOverride: boolean, legacy: boolean) {
    const peers = manifest.peerDependencies;
    const name = ['consumer', legacy ? 'legacy' : 'current', rootOverride ? 'fixed' : 'control'].join('-');
    const consumer = join(work, name);
    mkdirSync(consumer);
    writeFileSync(join(consumer, 'package.json'), JSON.stringify({
      name, version: '0.0.0', private: true,
      dependencies: {
        '@agent-tunnel/client': `file:${archive}`,
        'just-bash': legacy ? legacyJustBash : peers['just-bash'],
        'bash-tool': peers['bash-tool'],
        zod: peers.zod,
        ...(!legacy ? { ai: peers.ai } : {}),
      },
      ...(rootOverride ? { overrides: {
        'just-bash': manifest.overrides['just-bash'],
        'bash-tool@1.3.19': manifest.overrides['bash-tool@1.3.19'],
      } } : {}),
    }, null, 2) + '\n');
    command([
      'install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund',
      ...(legacy ? ['--legacy-peer-deps'] : ['--no-legacy-peer-deps']),
    ], consumer);
    const lockPath = join(consumer, 'package-lock.json');
    const lock: Lock = JSON.parse(readFileSync(lockPath, 'utf8'));
    const packages = lock.packages;
    assert.equal(packages['node_modules/just-bash']?.version, legacy ? legacyJustBash : peers['just-bash']);
    if (!legacy) assert.equal(packages['node_modules/ai']?.version, peers.ai);
    assert.equal(packages['node_modules/bash-tool']?.version, peers['bash-tool']);
    assert.equal(packages['node_modules/zod']?.version, peers.zod);
    const nested = packages['node_modules/bash-tool/node_modules/zod'];
    if (rootOverride) assert.equal(nested, undefined);
    else assert.match(nested?.version ?? '', /^3\./u, 'a direct Zod pin alone must expose the nested 3.x control');
    return { packages, bashToolZod: nested?.version ?? peers.zod, lockSha256: digest(lockPath) };
  }

  const observations = [];
  const currentPeers = [];
  for (const rootOverride of [false, true]) {
    const lock = resolveConsumer(rootOverride, true);
    const matcher = lock.packages['node_modules/just-bash/node_modules/minimatch']
      ?? lock.packages['node_modules/minimatch'];
    assert.ok(matcher?.version);
    if (rootOverride) assert.equal(matcher.version, '11.0.25');
    else assert.match(matcher.version, /^10\./u, 'the packaged override must not masquerade as consumer protection');
    observations.push({
      rootOverride, matcher: matcher.version, bashToolZod: lock.bashToolZod, lockSha256: lock.lockSha256,
    });
    const { bashToolZod, lockSha256 } = resolveConsumer(rootOverride, false);
    currentPeers.push({ rootOverride, bashToolZod, lockSha256 });
  }
  process.stdout.write(JSON.stringify({
    gate: 'consumer-root-overrides', passed: true,
    archiveSha256: digest(archive), observations, currentPeers,
    ...(keep ? { artifacts: work } : {}),
  }) + '\n');
} finally {
  if (!keep) rmSync(work, { recursive: true, force: true });
}
