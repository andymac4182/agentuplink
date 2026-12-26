import { DriverError } from '../src/index.ts';
import { FakeDriver, FakeProvider, driverContract } from '../src/testing/index.ts';

driverContract('a pretend provider', async () => {
  const provider = new FakeProvider();
  // Enough of a shell for the shared test.
  provider.answer = ([program, , script = '', , first]) => {
    if (program === 'sleep') {
      return { exitCode: 137, output: '' };
    }
    if (script.startsWith('head')) {
      throw new DriverError('unavailable', 'the program printed too much');
    }
    return { exitCode: 3, output: `${first}\n` };
  };
  return {
    open: () => new FakeDriver(provider),
    image: { kind: 'oci', ref: 'pretend' },
    size: { cpus: 1, memoryGb: 1, diskGb: 1, arch: 'x64' },
    patience: 1,
    work: {
      leave: async (id) => { provider.held.get(id)?.files.set('work', 'done'); },
      isThere: async (id) => provider.held.get(id)?.files.get('work') === 'done',
    },
    loseNextAnswer: () => provider.fail('create', 'uncertain', { isDone: true }),
    errors: {
      unauthorized: (request) => new FakeDriver(provider, 'bad').create(request),
      rejected: (request) => new FakeDriver(provider).create({ ...request, image: { kind: 'oci', ref: 'no-such-image' } }),
      unavailable: (request) => {
        provider.fail('create', 'unavailable');
        return new FakeDriver(provider).create(request);
      },
      quota: async (request) => {
        provider.running = 0;
        try {
          return await new FakeDriver(provider).create(request);
        } finally {
          provider.running = Infinity;
        }
      },
    },
  };
});
