import { DriverError, type Ran } from '../src/index.ts';

/** Enough of a shell for the tests that every driver has to pass. */
export function pretendShell([program, , script = '', , first]: readonly string[]): Ran {
  if (program === 'sleep') {
    return { exitCode: 137, output: '' };
  }
  if (script.startsWith('head')) {
    throw new DriverError('unavailable', 'the program printed too much');
  }
  return { exitCode: 3, output: `${first}\n` };
}
