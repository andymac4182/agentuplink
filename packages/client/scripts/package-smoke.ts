/**
 * Check the package a Node/Electron application actually installs.
 *
 * This deliberately packs and installs into a fresh consumer. Importing the
 * workspace's `src/` tree would miss both the npm `exports` map and Node's
 * dependency rule that rejects TypeScript source below `node_modules`.
 */

import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

interface ExportConditions {
  types?: string;
  import?: string;
  default?: string;
}

interface PackageManifest {
  private?: boolean;
  exports?: Record<string, string | ExportConditions>;
}

interface PackedFile {
  path: string;
}

const root = fileURLToPath(new URL('..', import.meta.url));
const manifest = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as PackageManifest;
const exported = manifest.exports ?? {};
const expectedSubpaths = ['.', './ninep', './files-sdk', './mastra', './just-bash', './ai-sdk'];

function fail(message: string): never {
  throw new Error(`package smoke: ${message}`);
}

function targetFor(value: string | ExportConditions): string {
  if (typeof value === 'string') return value;
  const target = value.import ?? value.default;
  if (target === undefined) fail('an export has no runtime target');
  return target;
}

function declarationFor(value: string | ExportConditions): string {
  if (typeof value === 'string') return value.replace(/\.js$/u, '.d.ts');
  if (value.types === undefined) fail('an export has no declaration target');
  return value.types;
}

function run(command: string, args: string[], cwd: string): string {
  return execFileSync(command, args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

function declarationFiles(directory: string): string[] {
  const files: string[] = [];
  for (const name of readdirSync(directory)) {
    const path = join(directory, name);
    if (statSync(path).isDirectory()) {
      files.push(...declarationFiles(path));
    } else if (name.endsWith('.d.ts')) {
      files.push(path);
    }
  }
  return files;
}

function assertDistTargets(): void {
  if (!existsSync(join(root, 'dist'))) {
    fail('dist is missing; run npm run build first');
  }
  for (const subpath of expectedSubpaths) {
    const value = exported[subpath];
    if (value === undefined) fail(`missing export ${subpath}`);
    const runtime = targetFor(value);
    const declarations = declarationFor(value);
    if (!runtime.endsWith('.js')) fail(`${subpath} runtime target is not JavaScript`);
    if (!declarations.endsWith('.d.ts')) fail(`${subpath} declaration target is not .d.ts`);
    if (!existsSync(join(root, runtime))) fail(`${subpath} runtime target is missing: ${runtime}`);
    if (!existsSync(join(root, declarations))) fail(`${subpath} declaration target is missing: ${declarations}`);
  }
}

function assertDeclarationSpecifiers(): void {
  for (const path of declarationFiles(join(root, 'dist'))) {
    const source = readFileSync(path, 'utf8');
    if (/from\s+["']\.\.?\/[^"']+\.ts["']/u.test(source)) {
      fail(`declaration retains a source .ts import: ${path}`);
    }
    for (const specifier of source.matchAll(/from\s+["'](\.\.?\/[^"']+\.js)["']/gu)) {
      const relative = specifier[1];
      if (relative === undefined || !existsSync(join(dirname(path), relative))) {
        fail(`declaration points at a missing sibling: ${path} -> ${relative ?? '(unknown)'}`);
      }
    }
  }
}

function assertArchive(files: PackedFile[]): void {
  const paths = files.map((file) => file.path);
  if (paths.some((path) => path !== 'README.md' && path !== 'package.json' && !path.startsWith('dist/'))) {
    fail('archive contains a file outside README, manifest, or dist');
  }
  if (paths.some((path) => path.startsWith('src/'))) fail('archive contains workspace source');
  if (paths.some((path) => path.includes('node_modules/') || path === 'package-lock.json')) {
    fail('archive contains development files');
  }
  for (const subpath of expectedSubpaths) {
    const value = exported[subpath];
    if (value === undefined) fail(`missing export ${subpath}`);
    const runtime = targetFor(value).replace(/^\.\//u, '');
    const declarations = declarationFor(value).replace(/^\.\//u, '');
    if (!paths.includes(runtime)) fail(`archive omits ${runtime}`);
    if (!paths.includes(declarations)) fail(`archive omits ${declarations}`);
  }
}

function main(): void {
  assertDistTargets();
  assertDeclarationSpecifiers();
  if (manifest.private !== true) fail('package must remain private and unpublished');

  const scratch = mkdtempSync(join(tmpdir(), 'agent-tunnel-client-package-'));
  try {
    const packed = JSON.parse(run('npm', ['pack', '--json', '--pack-destination', scratch], root)) as [{ filename: string; files: PackedFile[] }];
    const archive = packed[0];
    if (archive === undefined) fail('npm pack returned no archive');
    assertArchive(archive.files);

    const consumer = join(scratch, 'consumer');
    mkdirSync(consumer);
    writeFileSync(join(consumer, 'package.json'), JSON.stringify({
      name: 'agent-tunnel-client-package-smoke',
      private: true,
      type: 'module',
    }));
    // The real package has optional framework peers. `--omit=peer` keeps this
    // installation focused on the zero-runtime-dependency client and proves
    // that importing its adapter subpaths does not load those frameworks.
    run('npm', [
      'install',
      '--package-lock-only',
      '--offline',
      '--ignore-scripts',
      '--no-audit',
      '--no-fund',
      '--omit=peer',
      join(scratch, archive.filename),
    ], consumer);

    run('npm', ['ci', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', '--omit=peer'], consumer);
    const installed = resolve(consumer, 'node_modules/@agent-tunnel/client');
    if (!existsSync(join(installed, 'package.json'))) fail('npm ci did not create the package');
    const importScript = [
      'const names = ["@agent-tunnel/client", "@agent-tunnel/client/ninep", "@agent-tunnel/client/files-sdk", "@agent-tunnel/client/mastra", "@agent-tunnel/client/just-bash", "@agent-tunnel/client/ai-sdk"];',
      'for (const name of names) { const module = await import(name); if (Object.keys(module).length === 0) throw new Error(`empty export: ${name}`); }',
    ].join('\n');
    run(process.execPath, ['--input-type=module', '--eval', importScript], consumer);

    // Resolve the installed package's declarations from outside the workspace.
    // Adapter declarations intentionally refer to optional peer packages, so
    // this consumer supplies empty ambient stubs and skips checking those
    // upstream declarations; the package's own strict typecheck covers their
    // exact pinned contracts. Relative declarations are still fully resolved.
    const typeConsumer = join(consumer, 'consumer-types.ts');
    const peerStubs = join(consumer, 'peer-stubs.d.ts');
    writeFileSync(typeConsumer, [
      "import { connectFilesystem } from '@agent-tunnel/client';",
      "import { decodeExact } from '@agent-tunnel/client/ninep';",
      "import { createFilesAdapter } from '@agent-tunnel/client/files-sdk';",
      "import { TunnelMastraFilesystem } from '@agent-tunnel/client/mastra';",
      "import { TunnelJustBashFilesystem } from '@agent-tunnel/client/just-bash';",
      "import { createFilesApi, createFilesystemTools, createFilesSdkAiTools, createTunnelBashTool } from '@agent-tunnel/client/ai-sdk';",
      'void connectFilesystem; void decodeExact; void createFilesAdapter; void TunnelMastraFilesystem;',
      'void TunnelJustBashFilesystem; void createFilesApi; void createFilesystemTools; void createFilesSdkAiTools; void createTunnelBashTool;',
    ].join('\n'));
    writeFileSync(peerStubs, [
      "declare module 'files-sdk' {}",
      "declare module 'files-sdk/ai-sdk' {}",
      "declare module '@mastra/core/workspace' {}",
      "declare module 'just-bash' {}",
      "declare module 'bash-tool' {}",
      "declare module 'ai' {}",
      "declare module '@ai-sdk/provider' {}",
    ].join('\n'));
    const tsc = join(root, 'node_modules', 'typescript', 'bin', 'tsc');
    run(process.execPath, [
      tsc,
      '--noEmit',
      '--strict',
      '--skipLibCheck',
      '--module',
      'NodeNext',
      '--moduleResolution',
      'NodeNext',
      '--target',
      'ES2023',
      typeConsumer,
      peerStubs,
    ], consumer);
    console.log(`package smoke: clean archive installed and imported (${archive.filename})`);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

main();
