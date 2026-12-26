/** Providers that let one say in quite different ways how large a machine is, and one app for all. */

import assert from 'node:assert/strict';
import { type TestContext, describe, it } from 'node:test';

import {
  type Caller, type CustomerSettings, type Image, MachinesError, SizeForm, type SizeInput, type SizeValues, type Sizing, sizeValues,
} from '../src/index.ts';
import { FakeDriver, FakeProvider, driverContract } from '../src/testing/index.ts';
import { pretendShell } from './shell.ts';
import { REDIS_URL, SETTINGS, World } from './support.ts';

/** As their documents had it on December 26, 2026.  None of them was asked. */
const LIKE: Record<string, { sizing: (asked: SizeValues, image: Image) => Sizing; small: SizeValues }> = {
  // Processors, one or an even number, and 2 GB for each. The disk is what it is.
  'Vercel Sandbox': {
    small: { size: '1' },
    sizing: (asked) => {
      const form = new SizeForm(asked);
      const cpus = Number(form.choice('size', {
        options: [1, 2, 4, 6, 8].map((it) => ({ value: String(it), label: `${it} vCPU, ${it * 2} GB` })), usual: '2',
      }));
      return form.done({ cpus, memoryGb: cpus * 2, diskGb: 64, arch: 'x64' }, cpus * 0.17);
    },
  },
  // Each for itself.
  Daytona: {
    small: { cpus: 1, memoryGb: 1, diskGb: 1 },
    sizing: (asked) => {
      const form = new SizeForm(asked);
      const cpus = form.number('cpus', { min: 1, max: 4, usual: 1 });
      const memoryGb = form.number('memoryGb', { min: 1, max: 8, unit: 'GB', usual: 1 });
      const diskGb = form.number('diskGb', { min: 1, max: 10, unit: 'GB', usual: 3 });
      return form.done({ cpus, memoryGb, diskGb, arch: 'x64' }, cpus * 0.05 + memoryGb * 0.016);
    },
  },
  // Memory within a ratio of the processors, and the ratio goes by their kind.
  'Fly Machines': {
    small: { kind: 'shared', cpus: '1', memoryGb: 0.25 },
    sizing: (asked) => {
      const form = new SizeForm(asked);
      const kind = form.choice('kind', {
        label: 'Kind of CPU', options: [{ value: 'shared', label: 'Shared' }, { value: 'performance', label: 'Performance' }],
      });
      const cpus = Number(form.choice('cpus', { options: ['1', '2', '4', '8'].map((it) => ({ value: it, label: it })), usual: '2' }));
      const [least, most] = kind === 'shared' ? [0.25, 2] : [2, 8];
      const memoryGb = form.number('memoryGb', { min: cpus * least, max: cpus * most, step: least, unit: 'GB', usual: cpus * 2 });
      return form.done({ cpus, memoryGb, diskGb: null, arch: 'x64' }, cpus * (kind === 'shared' ? 0.003 : 0.04) + memoryGb * 0.007);
    },
  },
  // Set when its template was built, so there is nothing to say.
  'an E2B template': {
    small: {},
    sizing: (asked, { ref }) => {
      const large = ref.endsWith('-large');
      return new SizeForm(asked).done({ cpus: large ? 8 : 2, memoryGb: large ? 8 : 4, diskGb: null, arch: 'x64' }, large ? 0.5 : 0.17);
    },
  },
  // A list of names.
  'a list of servers': {
    small: { size: 'a1.small' },
    sizing: (asked) => {
      const list = { 'a1.small': [2, 4], 'a1.large': [8, 16], 'm1.huge': [16, 128] } as const;
      const form = new SizeForm(asked);
      const size = form.choice('size', {
        options: Object.entries(list).map(([value, [cpus, memory]]) => ({ value, label: `${value}: ${cpus} vCPU, ${memory} GB` })),
      });
      const [cpus, memoryGb] = list[size as keyof typeof list];
      const arch = size.startsWith('a1') ? 'arm64' : 'x64';
      const diskGb = form.number('diskGb', { min: 10, max: 500, step: 10, unit: 'GB', usual: 40 });
      return form.done({ cpus, memoryGb, diskGb, arch }, cpus * 0.03);
    },
  },
};

for (const [name, { sizing, small }] of Object.entries(LIKE)) {
  driverContract(`one that sizes like ${name}`, async () => {
    const provider = new FakeProvider();
    provider.sizing = sizing;
    provider.answer = pretendShell;
    return { open: () => new FakeDriver(provider), image: { kind: 'oci', ref: 'pretend' }, size: small, patience: 1 };
  });
}

interface Answer { inputs: SizeInput[]; changed: string[]; size: object; estimatedUsdPerHour: number; limitUsdPerHour: number | null }

const refused = (code: string, details: object = {}) => (error: unknown): boolean => {
  assert.ok(error instanceof MachinesError);
  assert.deepEqual([error.code, error.details], [code, details]);
  return true;
};

describe('how large a machine is', { skip: REDIS_URL === undefined && 'TEST_REDIS_URL is not set', timeout: 30_000 }, () => {
  const begin = async (t: TestContext, like: string, settings: object = { sizes: {} }) => {
    const w = await World.start({ sizes: {} });
    t.after(() => w.stop());
    w.provider.sizing = LIKE[like]?.sizing ?? w.provider.sizing;
    await w.manager.changeSettings(w.admin(), { ...SETTINGS, ...settings });
    const size = async (values: object, caller: Caller = w.person('ann')) => await w.manager.size(caller, { values }) as Answer;
    return { w, size, ann: w.person('ann') };
  };

  it('is said with the provider\'s own inputs, whose limits follow what was said before', async (t) => {
    const { w, size, ann } = await begin(t, 'Fly Machines');
    const first = await size({});
    assert.deepEqual(first.inputs.map(({ id, kind }) => [id, kind]), [['kind', 'choice'], ['cpus', 'choice'], ['memoryGb', 'number']]);
    assert.deepEqual([first.changed, sizeValues(first.inputs)], [[], { kind: 'shared', cpus: '2', memoryGb: 4 }]);
    // The memory no longer fits, and becomes the nearest that does.
    const next = await size({ ...sizeValues(first.inputs), kind: 'performance', cpus: '8' });
    assert.deepEqual([next.changed, next.inputs.at(-1)], [['memoryGb'], {
      id: 'memoryGb', label: 'Memory', kind: 'number', min: 16, max: 64, step: 2, unit: 'GB', optional: false, value: 16,
    }]);
    const values = sizeValues(next.inputs);
    const { id } = await w.start(ann, { size: values });
    await w.after(1000);
    const machine = await w.one(ann, id);
    assert.deepEqual([machine.state, machine.size], ['running', { cpus: 8, memoryGb: 16, diskGb: null, arch: 'x64' }]);
    assert.deepEqual([...w.provider.held.values()].map(({ request }) => request.size), [values]);
    assert.equal((await w.store.machine('acme', id))?.record.microsPerHour, Math.ceil(next.estimatedUsdPerHour * 1e6));
  });

  it('is never another than was asked for', async (t) => {
    const { w, ann } = await begin(t, 'Vercel Sandbox');
    await assert.rejects(w.start(ann, { size: { size: '3' } }), refused('unsupported', { inputs: ['size'] }));
    await assert.rejects(w.start(ann, { size: { size: '2', memoryGb: 9 } }), refused('unsupported', { inputs: ['memoryGb'] }));
    for (const size of [{ size: {} }, { size: 'x'.repeat(101) }, { 'a b': 1 }, { cpus: NaN }, [], null, 7, { __proto__x: 1 }]) {
      await assert.rejects(w.start(ann, { size }), refused('invalid'), JSON.stringify(size));
    }
    // What was left out is what the provider usually gives.
    const { size } = await w.start(ann, { size: {} });
    assert.deepEqual(size, { cpus: 2, memoryGb: 4, diskGb: 64, arch: 'x64' });
    assert.equal(w.provider.held.size, 0);
  });

  it('can be left to an admin, who names some, and holds everyone to a price', async (t) => {
    const { w, size, ann } = await begin(t, 'Daytona', {
      sizes: { usual: { values: { cpus: 2, memoryGb: 4 } } }, limits: { usdPerHour: 0.2 },
    });
    await assert.rejects(size({}), refused('forbidden'));
    await assert.rejects(w.start(ann, { size: { cpus: 1 } }), refused('forbidden'));
    const options = await w.manager.options(ann) as { ownSizes: boolean; sizes: object[] };
    assert.deepEqual([options.ownSizes, options.sizes], [false, [
      { name: 'usual', cpus: 2, memoryGb: 4, diskGb: 3, arch: 'x64', estimatedUsdPerHour: 2 * 0.05 + 4 * 0.016 },
    ]]);
    assert.deepEqual((await w.start(ann, { size: 'usual' })).size, { name: 'usual', cpus: 2, memoryGb: 4, diskGb: 3, arch: 'x64' });
    // An admin can always look, also for an image that nobody uses yet.
    assert.equal((await size({ cpus: 4 }, w.admin())).limitUsdPerHour, 0.2);
    await w.manager.size(w.admin(), { image: { kind: 'oci', ref: 'another' } });
    await assert.rejects(w.manager.size(ann, { image: { kind: 'oci', ref: 'another' } }), refused('forbidden'));

    await w.manager.changeSettings(w.admin(), {
      ...SETTINGS, sizes: { usual: { values: { cpus: 2, memoryGb: 4 } } }, ownSizes: true, limits: { usdPerHour: 0.2 },
    });
    assert.equal((await w.start(ann, { size: { cpus: 1, memoryGb: 1 } })).state, 'creating');
    await assert.rejects(w.start(ann, { size: { cpus: 4, memoryGb: 8 } }), refused('limit_reached', { limitUsdPerHour: 0.2 }));
    await assert.rejects(
      w.manager.changeSettings(w.admin(), { ...SETTINGS, sizes: {}, ownSizes: false }), refused('invalid'),
    );
  });

  it('goes with the image where the provider sets it there', async (t) => {
    const { w, size, ann } = await begin(t, 'an E2B template', { sizes: {}, image: { kind: 'oci', ref: 'team-large' } });
    const { inputs, size: large } = await size({});
    assert.deepEqual([inputs, large], [[], { cpus: 8, memoryGb: 8, diskGb: null, arch: 'x64' }]);
    assert.deepEqual((await w.start(ann, { size: {} })).size, large);
  });

  it('is asked for in vain while the provider does not answer, and named sizes go on', async (t) => {
    const { w, size, ann } = await begin(t, 'Daytona', { sizes: { usual: { values: {} } }, ownSizes: true });
    w.provider.fail('sizing', 'unavailable', { times: 2 });
    await assert.rejects(size({}), refused('provider_unavailable'));
    await assert.rejects(w.start(ann, { size: { cpus: 1 } }), refused('provider_unavailable'));
    w.provider.fail('sizing', 'unavailable', { times: 9 });
    assert.equal((await w.start(ann, { size: 'usual' })).state, 'creating');
  });

  it('takes parts of a processor as people write them', () => {
    for (const step of [0.1, 0.05, 0.125]) {
      for (let at = 0; 0.1 + at * step <= 4; at += 1) {
        const cpus = Number((0.1 + at * step).toFixed(3));
        const form = new SizeForm({ cpus });
        assert.equal(form.number('cpus', { min: 0.1, max: 4, step, usual: 1 }), cpus);
        assert.deepEqual(form.done({ cpus, memoryGb: 1, diskGb: null, arch: 'x64' }, 0).changed, []);
      }
    }
  });

  it('is not started for a price that nobody knows, and an admin only has to save the settings from before', async (t) => {
    const { w, size, ann } = await begin(t, 'Daytona');
    const mine = await w.start(ann, { size: {} });
    await w.after(1000);
    // As the first version kept them, which asked no provider.
    await w.store.changeCustomer('acme', (found) => {
      const { limits: { usdPerHour: _, ...limits }, ownSizes: __, ...rest } = found.settings ?? assert.fail();
      return {
        ...found, settings: { ...rest, limits, sizes: { standard: { cpus: 4, memoryGb: 8, diskGb: 20, arch: 'x64' } } },
      } as unknown as typeof found;
    });
    for (const wanted of ['standard', 'other', {}, { cpus: 1 }]) {
      await assert.rejects(w.start(ann, { size: wanted }), refused('settings_outdated'));
    }
    await assert.rejects(size({}), refused('settings_outdated'));
    // Apps can say why, and their machines go on.
    const options = await w.manager.options(ann) as Record<string, unknown>;
    assert.deepEqual([options['available'], options['needsSaving'], options['sizes'], options['ownSizes']], [true, true, [], false]);
    assert.equal((await w.one(ann, mine.id)).state, 'running');
    await w.manager.pause(ann, mine.id);

    // Another key does not make them new, and does not stop at them.
    await w.manager.changeProvider(w.admin(), { driver: 'fake', key: 'good' });
    w.provider.fail('sizing', 'unavailable');
    type Shown = { needsSaving?: boolean; settings: CustomerSettings };
    const unknown = await w.manager.customer(w.admin()) as Shown;
    assert.deepEqual([unknown.needsSaving, unknown.settings.sizes['standard']?.usdPerHour], [true, null]);
    // It shows what the provider has that is nearest: this one has disks of at most 10 GB.
    const { needsSaving, settings } = await w.manager.customer(w.admin()) as Shown;
    assert.deepEqual([needsSaving, settings.ownSizes, settings.limits.usdPerHour, settings.sizes], [true, false, null, { standard: {
      values: { cpus: 4, memoryGb: 8, diskGb: 10 }, cpus: 4, memoryGb: 8, diskGb: 10, arch: 'x64', usdPerHour: 4 * 0.05 + 8 * 0.016,
    } }]);
    await w.manager.changeSettings(w.admin(), settings);
    assert.equal((await w.manager.customer(w.admin()) as Shown).needsSaving, undefined);
    assert.equal((await w.start(ann, { size: 'standard' })).state, 'creating');
    await assert.rejects(w.start(ann, { size: 'other' }), refused('size_gone'));
  });
});
