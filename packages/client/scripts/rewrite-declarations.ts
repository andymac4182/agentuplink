/**
 * TypeScript rewrites `.ts` extensions in emitted JavaScript, but keeps them
 * in declaration imports. The published archive contains no `.ts` files, so
 * declarations must point at the compiled `.js` siblings too.
 */

import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dist = fileURLToPath(new URL('../dist/', import.meta.url));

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

for (const path of declarationFiles(dist)) {
  const source = readFileSync(path, 'utf8');
  const rewritten = source.replace(
    /((?:from|import\s*\()\s*["'])(\.\.?\/[^"']+)\.ts(["'])/gu,
    '$1$2.js$3',
  );
  if (rewritten !== source) {
    writeFileSync(path, rewritten);
  }
}
