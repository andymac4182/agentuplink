/** What the tests with real containers run. */

import { execFileSync } from 'node:child_process';

export const DOCKER_TESTS = process.env['MACHINES_TEST_DOCKER'] === '1';
export const IMAGE = 'agentuplink-machines-test';

export function buildImage(): void {
  execFileSync('docker', ['build', '-q', '-t', IMAGE, '-'], {
    input: 'FROM busybox:1.37\nCMD ["sleep", "100000"]\n', stdio: ['pipe', 'ignore', 'inherit'],
  });
}
