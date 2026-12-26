/**
 * What every driver has to pass before an admin sees its provider.
 *
 * The same tests run against a pretend provider, which costs nothing, and
 * against the real one.
 */

import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { after, before, describe, it } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';

import {
  type CreateRequest, DriverError, type DriverErrorCode, type Image, type Machine, type MachineDriver, listAll,
} from '../driver.ts';
import { type SizeInput, type SizeValues, sizeValues } from '../size.ts';

export interface DriverSetup {
  /** As after a restart of the manager: it knows nothing of the one before. */
  open(): MachineDriver;
  image: Image;
  /** What to set the provider's inputs to, for a small machine. */
  size: SizeValues;
  /** Of the image, beside whoever its agents run as. */
  otherUser?: string;
  /** Seconds within which the provider does what it says. */
  patience: number;
  /** Leave work on a machine, and look for it. */
  work?: { leave(id: string): Promise<void>; isThere(id: string): Promise<boolean> };
  /** Ways to meet an error, by its code. */
  errors?: Partial<Record<DriverErrorCode, (request: CreateRequest) => Promise<unknown>>>;
  /** The next `create` works, and its answer is lost. */
  loseNextAnswer?(): void;
}

const inSeconds = (seconds: number): Date => new Date(Date.now() + seconds * 1000);

export function driverContract(name: string, prepare: () => Promise<DriverSetup>): void {
  describe(`the driver for ${name}`, { concurrency: false }, () => {
    const run = randomBytes(4).toString('hex');
    const owner = `test-${run}`;
    let setup: DriverSetup;
    let driver: MachineDriver;
    let count = 0;

    const request = (more: Partial<CreateRequest> = {}): CreateRequest => {
      count += 1;
      return {
        operationId: `t-${run}-${count}`, owner, image: setup.image, size: setup.size,
        boot: JSON.stringify({ secret: `boot-${run}` }), runUntil: inSeconds(600), ...more,
      };
    };
    const until = async (id: string, state: Machine['state']): Promise<Machine> => {
      for (let waited = 0; ; waited += 0.2) {
        const found = await driver.get(id);
        if (found.state === state) {
          return found;
        }
        assert.ok(waited < setup.patience, `${found.state} and not ${state}`);
        await sleep(200);
      }
    };
    const fails = (code: DriverErrorCode) => (error: unknown): boolean => {
      assert.ok(error instanceof DriverError, String(error));
      assert.equal(error.code, code);
      assert.ok(!error.message.includes(`boot-${run}`), 'an error shows what the machine was given');
      return true;
    };

    before(async () => {
      setup = await prepare();
      driver = setup.open();
    });

    after(async () => {
      for (const { id } of await listAll(driver, owner)) {
        await driver.delete(id);
      }
      assert.deepEqual(await listAll(driver, owner), [], 'something is left at the provider');
    });

    it('describes itself', () => {
      const can = driver.describe();
      assert.equal(can.apiVersion, 1);
      assert.ok(can.images.includes(setup.image.kind));
      assert.match(can.pricesCheckedOn, /^\d{4}-\d\d-\d\d$/u);
      assert.equal(can.pause !== null, driver.pause !== undefined && driver.resume !== undefined);
    });

    it('says how large a machine can be, in a way that an app can show', async () => {
      const { image } = setup;
      const seen = new Set<string>();
      /** What it answers for these, once that holds for any app. */
      const ask = async (values: SizeValues): Promise<SizeInput[]> => {
        const { inputs, changed, size, usdPerHour } = await driver.sizing(image, values);
        const about = JSON.stringify({ values, inputs });
        assert.equal(new Set(inputs.map(({ id }) => id)).size, inputs.length, about);
        for (const input of inputs) {
          assert.match(input.id, /^[a-z][A-Za-z0-9]{0,31}$/u);
          assert.notEqual(input.label, '');
          if (input.kind === 'choice') {
            assert.ok(input.options.length > 0 && input.options.some(({ value }) => value === input.value), about);
          } else if (input.value !== null || !input.optional) {
            const { min, max, step, value } = input;
            assert.ok(value !== null && step > 0 && value >= min && value <= max, about);
            assert.ok(Math.abs((value - min) / step - Math.round((value - min) / step)) < 1e-6, about);
          }
        }
        assert.ok(size.cpus > 0 && size.memoryGb > 0 && size.diskGb !== 0 && usdPerHour >= 0, about);
        // It keeps to its word, and says what it had to change.
        const settled = sizeValues(inputs);
        assert.deepEqual(changed.toSorted(), Object.keys(values).filter((id) => values[id] !== null && values[id] !== settled[id]).toSorted(), about);
        const again = await driver.sizing(image, settled);
        assert.deepEqual({ ...again, changed: [] }, { inputs, changed: [], size, usdPerHour }, about);
        assert.deepEqual(again.changed, [], about);
        return inputs;
      };
      /** Every end of every input, with every end of those before it. */
      const walk = async (inputs: SizeInput[], at: number): Promise<void> => {
        const input = inputs[at];
        if (input === undefined || seen.size > 200) {
          return;
        }
        const ends = input.kind === 'choice'
          ? input.options.map(({ value }) => value)
          : [input.min, input.max, ...(input.optional ? [null] : [])];
        for (const end of ends) {
          const values = { ...sizeValues(inputs), [input.id]: end };
          const next = await ask(values);
          assert.deepEqual(next.slice(0, at), inputs.slice(0, at), 'an input changes one before it');
          assert.equal(next[at]?.value, end);
          seen.add(JSON.stringify(sizeValues(next)));
          await walk(next, at + 1);
        }
      };
      await walk(await ask({}), 0);
      await ask({ nothing: 'like this', cpus: 1e9, memoryGb: -1, size: 'none' });
      await ask({ cpus: 'many', memoryGb: null, size: 7 });
    });

    it('makes no other size than was asked for', async () => {
      const odd = { ...setup.size, nothing: 'like this' };
      assert.deepEqual((await driver.sizing(setup.image, odd)).changed, ['nothing']);
      const wanted = request({ size: odd });
      await assert.rejects(driver.create(wanted), fails('unsupported'));
      assert.ok(!(await listAll(driver, owner)).some((it) => it.operationId === wanted.operationId));
    });

    it('makes one machine for the same request', async () => {
      const wanted = request();
      const first = await driver.create(wanted);
      await until(first.id, 'running');
      const [again, afterRestart] = await Promise.all([driver.create(wanted), setup.open().create(wanted)]);
      assert.equal(again.id, first.id);
      assert.equal(afterRestart.id, first.id);
      const ours = await listAll(driver, owner);
      assert.equal(ours.filter((it) => it.operationId === wanted.operationId).length, 1);
    });

    it('finds a machine whose answer was lost', async (t) => {
      if (setup.loseNextAnswer === undefined) {
        t.skip('this provider answers');
        return;
      }
      const wanted = request();
      setup.loseNextAnswer();
      await assert.rejects(driver.create(wanted), fails('uncertain'));
      const found = (await listAll(driver, owner)).filter((it) => it.operationId === wanted.operationId);
      assert.equal(found.length, 1);
      assert.equal((await driver.create(wanted)).id, found[0]?.id);
    });

    it('finds every machine of ours after a restart, and nobody else’s', async () => {
      const [one, two, three] = await Promise.all([
        driver.create(request()), driver.create(request()), driver.create(request({ owner: `${owner}-other` })),
      ]);
      const found = (await listAll(setup.open(), owner)).map(({ id }) => id);
      assert.ok(found.includes(one.id) && found.includes(two.id));
      assert.ok(!found.includes(three.id));
      await driver.delete(three.id);
    });

    it('deletes twice, and one that someone else deleted', async () => {
      const { id } = await driver.create(request());
      await driver.delete(id);
      await driver.delete(id);
      await assert.rejects(driver.get(id), fails('not_found'));
      assert.ok(!(await listAll(driver, owner)).some((it) => it.id === id));
    });

    it('pauses with the work on it, and resumes', async (t) => {
      if (driver.describe().pause === null) {
        t.skip('this provider cannot pause');
        return;
      }
      const { id } = await driver.create(request());
      await until(id, 'running');
      await setup.work?.leave(id);
      await driver.pause?.(id);
      await until(id, 'paused');
      // Neither wakes it.
      await driver.get(id);
      await listAll(driver, owner);
      const paused = await driver.get(id);
      assert.equal(paused.state, 'paused');
      assert.equal((await driver.pause?.(id))?.generation, paused.generation);
      await driver.resume?.(id, inSeconds(600));
      await until(id, 'running');
      if (setup.work !== undefined) {
        assert.ok(await setup.work.isThere(id), 'the work is gone');
      }
      await driver.resume?.(id, inSeconds(600));
      assert.equal((await driver.get(id)).state, 'running');
      if (paused.generation !== undefined) {
        await driver.pause?.(id);
        await until(id, 'paused');
        assert.notEqual((await driver.get(id)).generation, paused.generation, 'nobody could tell that it ran');
      }
    });

    it('runs one as another user, who hears nothing of what the machine was given', async (t) => {
      const { otherUser } = setup;
      if (!driver.describe().runsAsOthers || otherUser === undefined) {
        t.skip('this provider or image has no other user');
        return;
      }
      const { id } = await driver.create(request());
      await until(id, 'running');
      const look = 'id -un; env; cat /proc/self/environ /proc/$PPID/environ /proc/1/environ 2>/dev/null | tr "\\0" "\\n"';
      const said = await driver.run?.(id, ['sh', '-c', look], 20, otherUser);
      assert.equal(said?.output.split('\n')[0], otherUser);
      assert.ok(!said.output.includes(`boot-${run}`));
      await assert.rejects(async () => {
        const { exitCode } = await driver.run?.(id, ['true'], 20, 'nobody-has-this-name') ?? { exitCode: 0 };
        assert.equal(exitCode, 0);
      });
    });

    it('runs a program on a machine', async (t) => {
      const run = driver.run?.bind(driver);
      if (run === undefined) {
        t.skip('this provider runs nothing');
        return;
      }
      const { id } = await driver.create(request());
      await until(id, 'running');
      const said = await run(id, ['sh', '-c', 'echo "$1"; echo no >&2; exit 3', 'sh', 'it’s “here”; $HOME'], 20);
      assert.deepEqual(said, { exitCode: 3, output: 'it’s “here”; $HOME\n' });
      const startedAt = Date.now();
      const stopped = await run(id, ['sleep', '60'], 1).catch(() => ({ exitCode: -1 }));
      assert.notEqual(stopped.exitCode, 0);
      assert.ok(Date.now() - startedAt < 15_000, 'it was not stopped in time');
      await assert.rejects(run(id, ['sh', '-c', 'head -c 200000 /dev/zero | tr "\\0" x'], 20), DriverError);
      await driver.pause?.(id);
      if (driver.pause !== undefined) {
        await until(id, 'paused');
        await assert.rejects(run(id, ['true'], 5), fails('conflict'));
      }
      await assert.rejects(run(`none-${id}`, ['true'], 5), fails('not_found'));
    });

    it('stops a machine whose time ran out, with no manager', async (t) => {
      if (driver.describe().runUntil === 'manager') {
        t.skip('only the manager stops these');
        return;
      }
      const wanted = request({ runUntil: inSeconds(3) });
      const short = await driver.create(wanted);
      const renewed = await driver.create(request({ runUntil: inSeconds(3) }));
      await until(renewed.id, 'running');
      await driver.renew?.(renewed.id, inSeconds(600));
      await setup.work?.leave(short.id);
      const deadline = Date.now() + (3 + setup.patience) * 1000;
      for (let state = 'running'; state === 'running';) {
        assert.ok(Date.now() < deadline, 'it still runs');
        await sleep(300);
        ({ state } = await driver.get(short.id));
      }
      if (driver.renew !== undefined) {
        assert.equal((await driver.get(renewed.id)).state, 'running');
      }
      // Its request again must not pass for a start that failed, or what is on it would go.
      const again = await driver.create(wanted);
      assert.equal(again.id, short.id);
      assert.notEqual(again.isNew, true);
      if (driver.describe().pause !== null) {
        await driver.resume?.(short.id, inSeconds(600));
        await until(short.id, 'running');
        assert.ok(setup.work === undefined || await setup.work.isThere(short.id), 'the work is gone');
      }
    });

    it('says what went wrong', async () => {
      await assert.rejects(driver.get(`none-${run}`), fails('not_found'));
      await assert.rejects(driver.create(request({ boot: 'x'.repeat(5000) })), fails('rejected'));
      await assert.rejects(driver.create(request({ operationId: '../etc' })), fails('rejected'));
      for (const [code, meet] of Object.entries(setup.errors ?? {})) {
        await assert.rejects(meet(request()), fails(code as DriverErrorCode), code);
      }
    });
  });
}
