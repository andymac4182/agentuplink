/** Needs `TEST_REDIS_URL`: every rule here holds in Redis or not at all. */

import assert from 'node:assert/strict';
import { type TestContext, describe, it } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';

import { createClient } from '@redis/client';

import { type CustomerSettings, MachinesError, type MachinesErrorCode, RedisStore, SizeForm } from '../src/index.ts';
import type { Customer } from '../src/store.ts';
import { DAY, MINUTE, REDIS_URL, SETTINGS, World } from './support.ts';

const refused = (code: MachinesErrorCode, details: object = {}) => (error: unknown): boolean => {
  assert.ok(error instanceof MachinesError, String(error));
  assert.equal(error.code, code);
  for (const [name, value] of Object.entries(details)) {
    assert.deepEqual(error.details[name], value);
  }
  return true;
};

/** What a look for unsaved work answers, by the machine's own ID. */
/** Resolves when the other half of it is called. */
function gate(): [Promise<void>, () => void] {
  let open = (): void => {};
  return [new Promise<void>((resolve) => { open = resolve; }), () => open()];
}

function finds(w: World, unsaved: (id: string) => number | null, ...work: string[]): void {
  w.provider.answer = (_, id) => {
    const operationId = w.provider.held.get(id)?.machine.operationId ?? '';
    return { exitCode: 0, output: JSON.stringify({ unsaved: unsaved(operationId.replace(/^m-/u, '')), work }) };
  };
}

async function world(t: TestContext, settings: object = {}): Promise<World> {
  const made = await World.start(settings);
  t.after(() => made.stop());
  return made;
}

describe('the manager', { skip: REDIS_URL === undefined && 'TEST_REDIS_URL is not set', concurrency: 4 }, () => {
  it('starts a machine, pauses it when idle and resumes it', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const asked = await w.start(ann, { branch: 'fix/login', prompt: 'Fix the login', startedFrom: 'Phone' });
    assert.equal(asked.state, 'creating');
    await w.manager.tick();
    const { id, state } = await w.one(ann, asked.id);
    assert.equal(state, 'running');
    await w.pass(29 * MINUTE);
    assert.equal((await w.one(ann, id)).state, 'running');
    await w.pass(3 * MINUTE);
    const paused = await w.one(ann, id);
    assert.deepEqual([paused.state, paused.reason], ['paused', 'idle']);
    assert.equal(w.provider.countRunning(), 0);

    await w.manager.resume(ann, id);
    await w.manager.tick();
    assert.equal((await w.one(ann, id)).state, 'running');
    assert.equal(w.provider.countRunning(), 1);
  });

  it('keeps a busy machine running, and pauses one that stopped saying so', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    for (let minutes = 0; minutes < 120; minutes += 5) {
      await w.manager.report('acme', id, { busy: true });
      await w.pass(5 * MINUTE);
    }
    assert.equal((await w.one(ann, id)).state, 'running');
    await w.pass(41 * MINUTE);
    assert.equal((await w.one(ann, id)).state, 'paused');
  });

  it('answers the same request with the same machine', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const body = { requestId: 'again', size: 'standard', repository: 'github.com/example/app' };
    const all = await Promise.all(Array.from({ length: 20 }, () => w.manager.start(ann, body)));
    assert.equal(new Set(all.map(({ id }) => id)).size, 1);
    await w.manager.tick();
    assert.equal(w.provider.held.size, 1);
    // Somebody else's request of the same name is another one.
    const other = await w.manager.start(w.person('bob'), body);
    assert.notEqual(other.id, all[0]?.id);
  });

  it('shows and gives nobody another person’s machine', async (t) => {
    const w = await world(t);
    await w.setUp('other');
    const { id } = await w.running(w.person('ann'));
    for (const stranger of [w.person('bob'), w.person('ann', 'other'), w.admin('other')]) {
      assert.deepEqual((await w.manager.list(stranger)).machines, []);
      for (const ask of ['pause', 'resume', 'extend', 'remove'] as const) {
        await assert.rejects(w.manager[ask](stranger, id, { confirmed: ['unsaved_work'] }), refused('not_found'));
      }
    }
    await assert.rejects(w.manager.report('other', id, { busy: true }), refused('not_found'));
    await assert.rejects(w.manager.list(w.person('bob'), true), refused('forbidden'));

    const [seen] = (await w.manager.list(w.admin(), true)).machines;
    assert.deepEqual([seen?.id, seen?.user], [id, 'ann']);
    await w.manager.pause(w.admin(), id);
    await w.manager.tick();
    assert.equal((await w.one(w.person('ann'), id)).state, 'paused');
  });

  it('has no limit of its own', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    await Promise.all(Array.from({ length: 300 }, () => w.start(ann)));
    await w.pass(3 * MINUTE);
    assert.equal(w.provider.countRunning(), 300);
    const { machines } = await w.manager.list(ann);
    assert.ok(machines.length === 300 && machines.every(({ state }) => state === 'running'));
  });

  it('never goes over a limit that an admin set', async (t) => {
    const w = await world(t, { limits: { runningPerUser: 5, running: 8 } });
    const outcomes = await Promise.allSettled(['ann', 'bob'].flatMap(
      (user) => Array.from({ length: 20 }, () => w.start(w.person(user))),
    ));
    assert.equal(outcomes.filter(({ status }) => status === 'fulfilled').length, 8);
    for (const it of outcomes) {
      assert.ok(it.status === 'fulfilled' || refused('limit_reached')(it.reason));
    }
    await w.manager.tick();
    const counts = await Promise.all(['ann', 'bob'].map(
      async (user) => (await w.manager.list(w.person(user))).machines.length,
    ));
    assert.ok(Math.max(...counts) <= 5);
    // A paused one makes room, and needs room to come back.
    const [first] = (await w.manager.list(w.person('ann'))).machines;
    assert.ok(first);
    await w.manager.pause(w.person('ann'), first.id);
    await w.manager.tick();
    await w.start(w.person('ann'));
    await assert.rejects(w.manager.resume(w.person('ann'), first.id), refused('limit_reached'));
  });

  it('queues what the provider’s plan does not allow, and says so', async (t) => {
    const w = await world(t);
    w.provider.running = 3;
    const ann = w.person('ann');
    await Promise.all(Array.from({ length: 5 }, () => w.start(ann)));
    await w.pass(2 * MINUTE);
    const waiting = (await w.manager.list(ann)).machines.filter(({ state }) => state === 'creating');
    assert.equal(waiting.length, 2);
    assert.ok(waiting.every(({ reason }) => reason === 'provider_quota'));
    // The three others pause, and an hour later the two still get their turn.
    await w.pass(60 * MINUTE);
    const states = (await w.manager.list(ann)).machines.map(({ state }) => state);
    assert.ok(!states.includes('creating') && !states.includes('failed'), String(states));
  });

  it('books money ahead, gives back what was not used and stops at the limit', async (t) => {
    // 4 CPUs cost $0.40 an hour here, so each start books $0.20.
    const w = await world(t, { limits: { monthlyUsd: 1 } });
    const ann = w.person('ann');
    const outcomes = await Promise.allSettled(Array.from({ length: 12 }, () => w.start(ann)));
    assert.equal(outcomes.filter(({ status }) => status === 'fulfilled').length, 5);
    assert.ok(outcomes.every((it) => it.status === 'fulfilled' || refused('budget_reached')(it.reason)));
    assert.equal(await w.booked(), 1);
    await w.manager.tick();
    await w.after(15 * MINUTE);
    for (const { id } of (await w.manager.list(ann)).machines) {
      await w.manager.pause(ann, id);
    }
    await w.manager.tick();
    assert.equal(await w.booked(), 0.5);
    await w.running(ann);
    assert.equal(await w.booked(), 0.7);
    const { machines } = await w.manager.list(ann);
    assert.equal(Math.round(machines.reduce((sum, it) => sum + it.estimatedCostUsd, 0) * 100) / 100, 0.5);
  });

  it('counts a stretch over midnight on the 31st in both months', async (t) => {
    const w = await world(t);
    w.now = Date.UTC(2026, 11, 31, 23, 30);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    for (let minutes = 0; minutes < 60; minutes += 5) {
      await w.manager.report('acme', id, { busy: true });
      await w.pass(5 * MINUTE);
    }
    await w.manager.pause(ann, id, { confirmed: ['busy'] });
    await w.manager.tick();
    const [december, january] = await Promise.all(['2026-12', '2027-01'].map((it) => w.store.bookedMicros('acme', it)));
    assert.ok(Math.abs(((december ?? 0) + (january ?? 0)) / 1e6 - 0.4) < 0.001);
    assert.ok((january ?? 0) > 100_000, String(january));
  });

  it('asks before it deletes work or stops an agent', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    // It runs no program, so nobody can tell.
    await assert.rejects(w.manager.remove(ann, id), refused('unsaved_work', { unsaved: null, work: [] }));
    finds(w, () => 3, 'app: 3 files\nnot \u202ecommitted');
    await assert.rejects(
      w.manager.remove(ann, id), refused('unsaved_work', { unsaved: 3, work: ['app: 3 files not  committed'] }),
    );
    await w.manager.report('acme', id, { busy: true });
    await assert.rejects(w.manager.remove(ann, id), refused('busy'));
    await assert.rejects(w.manager.pause(ann, id), refused('busy'));
    await assert.rejects(w.manager.remove(ann, id, { confirmed: ['busy'] }), refused('unsaved_work', { unsaved: null }));
    await w.manager.remove(ann, id, { confirmed: ['busy', 'unsaved_work'] });
    await w.manager.tick();
    assert.equal(w.provider.held.size, 0);
    assert.equal((await w.one(ann, id)).state, 'deleted');
    await assert.rejects(w.manager.resume(ann, id), refused('changed'));
  });

  it('asks about a paused machine after a week, and never deletes it by itself', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const [saved, unknown] = [await w.running(ann), await w.running(ann)];
    finds(w, (id) => (id === saved.id ? 0 : null));
    await w.pass(35 * MINUTE);
    await w.after(6 * DAY);
    assert.equal(w.provider.held.size, 2);
    assert.equal((await w.one(ann, saved.id)).reason, 'idle');
    await w.after(1.1 * DAY);
    await w.after(100 * DAY);
    await w.manager.sweep();
    assert.ok(!w.provider.calls.includes('delete'));
    const [one, other] = [await w.one(ann, saved.id), await w.one(ann, unknown.id)];
    assert.deepEqual([one.state, one.reason, other.state, other.reason], ['paused', 'expired', 'paused', 'unsaved_work']);
    // Its branch may be gone from the remote since, so its person is told so first.
    const asOf = one.pausedAt;
    await assert.rejects(w.manager.remove(ann, saved.id), refused('unsaved_work', { unsaved: 0, asOf }));
    await w.manager.remove(ann, saved.id, { confirmed: ['unsaved_work'] });
    await w.manager.tick();
    assert.deepEqual([...w.provider.held.values()].map(({ machine }) => machine.operationId), [`m-${unknown.id}`]);
  });

  it('looks for unsaved work before a pause, and again after the machine ran', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    finds(w, () => 2, 'app: 2 commits not pushed');
    await w.manager.pause(ann, id);
    await w.manager.tick();
    const paused = await w.one(ann, id);
    assert.deepEqual([paused.state, paused.unsaved, paused.work], ['paused', 2, ['app: 2 commits not pushed']]);
    // A paused machine cannot be asked, and nothing on it changes.
    finds(w, () => 0);
    await assert.rejects(w.manager.remove(ann, id), refused('unsaved_work', { unsaved: 2 }));

    await w.manager.resume(ann, id);
    await w.manager.tick();
    const resumed = await w.one(ann, id);
    assert.deepEqual([resumed.state, resumed.unsaved, resumed.work], ['running', null, []]);
    await w.manager.remove(ann, id);
    await w.manager.tick();
    assert.equal((await w.one(ann, id)).state, 'deleted');
  });

  it('pauses all the same when the look fails, and keeps the machine', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const machines = [await w.running(ann), await w.running(ann), await w.running(ann)];
    const answers = ['{"unsaved":"0"}', '[]', '{"unsaved":0}'];
    w.provider.answer = (_, id) => ({
      exitCode: id === 'fake-3' ? 1 : 0, output: answers[Number(id.slice('fake-'.length)) - 1] ?? '',
    });
    for (const { id } of machines) {
      await w.manager.pause(ann, id);
    }
    await w.manager.tick();
    for (const { id } of machines) {
      const { state, unsaved } = await w.one(ann, id);
      assert.deepEqual([state, unsaved], ['paused', null]);
    }
    await w.after(8 * DAY);
    await w.manager.tick();
    assert.equal(w.provider.held.size, 3);
  });

  it('does not believe a look while an agent works', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    finds(w, () => 0);
    await w.manager.report('acme', id, { busy: true });
    await w.manager.pause(ann, id, { confirmed: ['busy'] });
    await w.manager.tick();
    const { state, unsaved } = await w.one(ann, id);
    assert.deepEqual([state, unsaved], ['paused', null]);
  });

  it('asks no machine for someone who may not delete it', async (t) => {
    const w = await world(t);
    const { id } = await w.running(w.person('ann'));
    await assert.rejects(w.manager.remove(w.person('bob'), id), refused('not_found'));
    assert.ok(!w.provider.calls.includes('run'));
  });

  it('does not start twice when an answer is lost or the manager dies', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    w.provider.fail('create', 'uncertain', { isDone: true });
    const { id } = await w.start(ann);
    await w.manager.tick();
    assert.equal((await w.one(ann, id)).state, 'creating');
    w.open();
    await w.after(MINUTE);
    assert.equal((await w.one(ann, id)).state, 'running');
    assert.equal(w.provider.held.size, 1);
  });

  it('looks before it tries again where a provider cannot tell', async (t) => {
    const w = await world(t);
    w.provider.description = { repeatSafeCreate: 'none' };
    w.open();
    const ann = w.person('ann');
    w.provider.fail('create', 'uncertain', { isDone: true });
    await w.start(ann);
    await w.manager.tick();
    await w.after(MINUTE);
    assert.equal(w.provider.calls.filter((it) => it === 'create').length, 1);
    assert.equal(w.provider.countRunning(), 1);
  });

  it('gives up on a start and gives the money back, but keeps a machine that ran', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    w.provider.fail('create', 'rejected');
    const one = await w.start(ann);
    await w.pass(MINUTE);
    const failed = await w.one(ann, one.id);
    assert.deepEqual([failed.state, failed.reason], ['failed', 'provider_refused']);

    w.provider.fail('create', 'uncertain', { isDone: true });
    w.provider.fail('create', 'unavailable', { times: 100 });
    const two = await w.start(ann);
    await w.pass(45 * MINUTE);
    // It had started, so nobody can say what is on it.
    const kept = await w.one(ann, two.id);
    assert.deepEqual([kept.state, kept.reason, kept.unsaved], ['paused', 'start_failed', null]);
    assert.deepEqual([w.provider.held.size, w.provider.countRunning()], [1, 0]);
    assert.equal(await w.booked(), 0.2);
  });

  it('keeps a machine that ran and stopped while no manager was there', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    // The provider started it, and the manager died before it wrote that down.
    w.provider.fail('create', 'uncertain', { isDone: true });
    const { id } = await w.start(ann);
    await w.manager.tick();
    w.now += 3 * 60 * MINUTE;
    w.provider.settle();
    w.open();
    await w.manager.tick();
    const found = await w.one(ann, id);
    assert.deepEqual([found.state, found.reason, found.unsaved], ['paused', 'time_ran_out', null]);
    assert.equal(w.provider.held.size, 1);
    assert.equal(await w.booked(), 0.2);
    await assert.rejects(w.manager.remove(ann, id), refused('unsaved_work', { unsaved: null }));
    await w.after(8 * DAY);
    await w.manager.tick();
    assert.equal(w.provider.held.size, 1);

    await w.manager.resume(ann, id);
    await w.manager.tick();
    assert.equal((await w.one(ann, id)).state, 'running');
  });

  it('gives a machine it finds running the whole time', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    w.provider.fail('create', 'uncertain', { isDone: true });
    const { id } = await w.start(ann);
    await w.manager.tick();
    w.now += 25 * MINUTE;
    await w.open().tick();
    await w.manager.report('acme', id, { busy: true });
    w.now += 9 * MINUTE;
    assert.equal(w.provider.countRunning(), 1);
  });

  it('keeps a machine that the provider makes after the start was given up', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    w.provider.fail('create', 'rejected');
    const { id } = await w.start(ann);
    await w.pass(MINUTE);
    assert.equal((await w.one(ann, id)).state, 'failed');
    w.provider.make({
      operationId: `m-${id}`, owner: 'test.acme', image: { kind: 'oci', ref: 'x' },
      size: { cpus: 1, memoryGb: 1, diskGb: 1, arch: 'x64' }, boot: '', runUntil: new Date(w.now + 30 * MINUTE),
    });
    await w.manager.sweep();
    await w.manager.tick();
    assert.deepEqual([(await w.one(ann, id)).state, w.provider.held.size, w.provider.countRunning()], ['paused', 1, 0]);
  });

  it('looks once at what a failed start left, and keeps what comes in between', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    w.provider.fail('create', 'rejected');
    const { id } = await w.start(ann);
    let lists = 0;
    w.provider.meanwhile = (call) => {
      lists += call === 'list' ? 1 : 0;
      if (lists === 2) {
        w.provider.refused.splice(0).forEach((request) => w.provider.make(request));
      }
    };
    for (let count = 0; count < 5; count += 1) {
      await w.after(2 * DAY);
      await w.manager.sweep();
    }
    assert.ok(!w.provider.calls.includes('delete'));
    assert.deepEqual([w.provider.held.size, w.provider.countRunning()], [1, 0]);
    // Its record was forgotten by then, or it was found in time.
    const listed = (await w.manager.list(ann)).machines.filter((it) => it.id === id && it.state === 'paused').length;
    assert.equal(listed + (await w.manager.unknown(w.admin())).machines.length, 1);
  });

  it('looks again right before a delete, and keeps what it finds', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    finds(w, () => 0);
    // Its time ran out before it was deleted, so nobody can look again.
    await w.manager.remove(ann, id);
    const [held] = [...w.provider.held.values()];
    assert.ok(held !== undefined);
    held.machine = { ...held.machine, state: 'paused' };
    await w.manager.tick();
    const kept = await w.one(ann, id);
    assert.deepEqual([kept.state, kept.reason, kept.unsaved], ['paused', 'unsaved_work', null]);
    await assert.rejects(w.manager.remove(ann, id), refused('unsaved_work', { unsaved: null }));

    await w.manager.resume(ann, id);
    await w.manager.tick();
    await w.manager.remove(ann, id);
    finds(w, () => 2, 'app: 2 files');
    await w.manager.tick();
    const [still] = (await w.manager.list(ann)).machines;
    assert.deepEqual([still?.state, still?.unsaved, still?.work], ['paused', 2, ['app: 2 files']]);

    // An agent begins while the machine is looked at.
    await w.manager.resume(ann, id);
    await w.manager.tick();
    finds(w, () => 0);
    await w.manager.remove(ann, id);
    w.provider.answers = async () => {
      await w.manager.report('acme', id, { busy: true });
      return { exitCode: 0, output: '{"unsaved":0}' };
    };
    await w.pass(MINUTE, 1000);
    assert.deepEqual([(await w.one(ann, id)).state, w.provider.held.size], ['paused', 1]);
    await w.manager.remove(ann, id, { confirmed: ['unsaved_work'] });
    await w.pass(MINUTE, 1000);
    assert.equal(w.provider.held.size, 0);
  });

  it('does not pause a machine that someone came back to', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    let looks = 0;
    w.provider.answers = async ([, first]) => {
      if (first !== '--input-type=module') {
        return { exitCode: 127, output: '' };
      }
      looks += 1;
      if (looks === 1) {
        assert.equal((await w.manager.extend(ann, id)).state, 'running');
      }
      return { exitCode: 0, output: '{"unsaved":0}' };
    };
    await w.pass(32 * MINUTE);
    const stayed = await w.one(ann, id);
    assert.deepEqual([looks, stayed.state, stayed.reason, w.provider.countRunning()], [1, 'running', undefined, 1]);

    // A person's own word stands, and what was found no longer counts.
    await w.manager.pause(ann, id, { confirmed: ['busy'] });
    looks = 0;
    w.now += 11 * MINUTE;
    await w.pass(MINUTE, 1000);
    const paused = await w.one(ann, id);
    assert.deepEqual([looks, paused.state, paused.unsaved], [1, 'paused', null]);
  });

  it('keeps a machine that an agent began on after its owner said it may go', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    finds(w, () => 0);
    await w.manager.remove(ann, id);
    await w.manager.report('acme', id, { busy: true });
    await w.pass(MINUTE, 1000);
    const { state, reason, unsaved } = await w.one(ann, id);
    assert.deepEqual([w.provider.held.size, state, reason, unsaved], [1, 'paused', 'unsaved_work', null]);
  });

  it('keeps a machine that someone came back to during the first look', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    let looks = 0;
    let answer = '';
    w.provider.answers = async ([, first]) => {
      if (first !== '--input-type=module') {
        return { exitCode: 127, output: '' };
      }
      looks += 1;
      if (looks === 1) {
        answer = (await w.manager.extend(ann, id)).state;
      }
      return { exitCode: 0, output: '{"unsaved":0}' };
    };
    await assert.rejects(w.manager.remove(ann, id), { code: 'unsaved_work' });
    await w.pass(MINUTE, 1000);
    assert.deepEqual([looks, answer, (await w.one(ann, id)).state, w.provider.countRunning()], [1, 'running', 'running', 1]);
    // Asked again, nobody comes.
    await w.manager.remove(ann, id);
    await w.pass(MINUTE, 1000);
    assert.equal(w.provider.held.size, 0);
  });

  it('still pauses the machine of someone who left when the provider failed meanwhile', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    await w.manager.pause(ann, id);
    await w.after(1000);
    await w.manager.resume(ann, id);
    await w.manager.personLeft('acme', 'ann');
    w.provider.fail('resume', 'unavailable');
    await w.after(1000);
    assert.equal((await w.one(ann, id)).reason, 'provider_unavailable');
    await w.pass(MINUTE, 1000);
    const { state, reason } = await w.one(ann, id);
    assert.deepEqual([state, reason, w.provider.countRunning()], ['paused', 'person_left', 0]);
  });

  it('calls off a pause that waits when someone comes back, and resumes after one that has begun', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    finds(w, () => 0);
    const untilPausing = async (): Promise<void> => {
      while ((await w.one(ann, id)).state === 'running') {
        await w.after(MINUTE);
      }
    };
    for (const back of [() => w.manager.extend(ann, id), () => w.manager.report('acme', id, { busy: true })]) {
      await untilPausing();
      await back();
      assert.equal((await w.one(ann, id)).state, 'running');
      await w.pass(MINUTE, 1000);
      assert.deepEqual([(await w.one(ann, id)).state, w.provider.calls.includes('pause')], ['running', false]);
      await w.manager.report('acme', id, { busy: false });
    }

    // The provider has been asked, and says nothing yet.
    await untilPausing();
    w.provider.fail('pause', 'uncertain', { isDone: true });
    await w.after(1000);
    assert.equal((await w.manager.extend(ann, id)).state, 'pausing');
    await w.pass(MINUTE, 1000);
    const { state, reason } = await w.one(ann, id);
    assert.deepEqual([state, reason, w.provider.countRunning()], ['running', undefined, 1]);

    // Nobody but a person calls off what a person asked for, and with `resume`.
    await w.manager.pause(ann, id);
    await assert.rejects(w.manager.extend(ann, id), { code: 'changed' });
    await w.manager.report('acme', id, { busy: true });
    await w.pass(MINUTE, 1000);
    assert.equal((await w.one(ann, id)).state, 'paused');
  });

  it('does not let a worker delete a machine that its successor kept', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    finds(w, () => 0);
    await w.manager.remove(ann, id);
    const [began, begins] = gate();
    const [wentOn, goesOn] = gate();
    let looks = 0;
    w.provider.answers = async () => {
      looks += 1;
      if (looks > 1) {
        return { exitCode: 0, output: '{"unsaved":1,"work":["one file"]}' };
      }
      begins();
      await wentOn;
      return { exitCode: 0, output: '{"unsaved":0}' };
    };
    const slow = w.manager.tick();
    await began;
    // Someone writes a file, and another process takes over.
    w.now += MINUTE;
    w.open();
    await w.manager.tick();
    assert.equal((await w.one(ann, id)).state, 'paused');
    goesOn();
    await slow;
    const { state, work } = await w.one(ann, id);
    assert.deepEqual([looks, state, work, w.provider.held.size], [2, 'paused', ['one file'], 1]);
  });

  it('leaves a machine alone while another worker asks the provider to delete it', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    finds(w, () => 0);
    await w.manager.remove(ann, id);
    const second = w.manager;
    const [asked, asks] = gate();
    const [wentOn, goesOn] = gate();
    const first = w.open(w.store, (driver) => new Proxy(driver, {
      get: (_, name) => (name !== 'delete' ? (Reflect.get(driver, name, driver) as (...given: unknown[]) => unknown).bind(driver)
        : async (its: string) => {
          asks();
          await wentOn;
          return driver.delete(its);
        }),
    }));
    // Both look at the same time, and the second one's answer comes once the first one has asked.
    const [bothLook, look] = gate();
    let looks = 0;
    w.provider.answers = async () => {
      looks += 1;
      if (looks === 2) {
        look();
        await asked;
        return { exitCode: 0, output: '{"unsaved":1}' };
      }
      await bothLook;
      return { exitCode: 0, output: '{"unsaved":0}' };
    };
    const slow = first.tick();
    while (looks === 0) {
      await new Promise((resolve) => setTimeout(resolve, 1));
    }
    await second.tick();
    // It is not told that it is kept, though that worker would keep it.  The first one paused it.
    const pauses = w.provider.calls.filter((call) => call === 'pause').length;
    assert.deepEqual([(await w.one(ann, id)).state, pauses], ['deleting', 1]);
    goesOn();
    await slow;
    assert.deepEqual([(await w.one(ann, id)).state, w.provider.held.size], ['deleted', 0]);
  });

  it('waits for a delete that may still happen before it decides anew', async (t) => {
    const w = await world(t);
    // Else it is paused first, and there is nothing to decide.
    w.provider.description = { pause: null };
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    finds(w, () => 0);
    await w.manager.remove(ann, id);
    w.provider.fail('delete', 'uncertain');
    await w.after(1000);
    finds(w, () => 1);
    await w.pass(MINUTE, 1000);
    // Its person is not told that it is kept, for it may yet go.
    assert.deepEqual([(await w.one(ann, id)).state, w.provider.calls.includes('pause')], ['deleting', false]);
    await w.pass(2 * MINUTE, 1000);
    const { state, unsaved } = await w.one(ann, id);
    assert.deepEqual([state, unsaved, w.provider.held.size], ['paused', 1, 1]);
  });

  it('does not pause a machine that was resumed while the sweep read the list', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    await w.manager.pause(ann, id);
    await w.after(1000);
    const [held] = [...w.provider.held.values()];
    assert.ok(held !== undefined);
    const wakes = (): void => {
      w.provider.wake(held);
      held.endsAt = w.now + 30 * MINUTE;
    };
    wakes();
    w.now += 1000;
    await w.manager.sweep();
    assert.deepEqual([(await w.one(ann, id)).state, w.provider.countRunning()], ['paused', 0]);
    // Others wake it again, and its person comes back right after the list was read.
    wakes();
    w.now += 1000;
    const { manager, store } = w;
    let isRead = false;
    await w.open(new Proxy(store, {
      get: (_, name) => {
        const found = Reflect.get(store, name, store) as unknown;
        return typeof found !== 'function' ? found : async (...given: unknown[]): Promise<unknown> => {
          if (name === 'unknown' && !isRead) {
            isRead = true;
            await manager.resume(ann, id);
            await manager.tick();
          }
          return Reflect.apply(found, store, given) as unknown;
        };
      },
    })).sweep();
    assert.deepEqual([isRead, (await w.one(ann, id)).state, w.provider.countRunning()], [true, 'running', 1]);
  });

  it('believes no look that is too old by the time it is used', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    finds(w, () => 0);
    await w.manager.remove(ann, id);
    w.provider.answers = async () => {
      w.now += 5 * MINUTE;
      return { exitCode: 0, output: '{"unsaved":0}' };
    };
    await w.after(1000);
    const { state, unsaved } = await w.one(ann, id);
    assert.deepEqual([state, unsaved, w.provider.held.size], ['paused', null, 1]);
  });

  it('renews in time however often someone uses a machine', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    // Two leases of 30 minutes, from every offset that a renewal could fall into.
    for (let gone = 0; gone < 3600; gone += 10) {
      await w.after(10_000);
      const [held] = [...w.provider.held.values()];
      assert.ok(held !== undefined && held.endsAt - w.now > 13 * MINUTE, `${gone} s: ${(held?.endsAt ?? 0) - w.now} ms left`);
      await w.manager.extend(ann, id);
    }
    assert.equal((await w.one(ann, id)).state, 'running');
  });

  it('no longer believes a look once the machine may have run again', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const paused = async (): Promise<string> => {
      const { id } = await w.running(ann);
      finds(w, () => 0);
      await w.manager.pause(ann, id);
      await w.manager.tick();
      assert.equal((await w.one(ann, id)).unsaved, 0);
      return id;
    };
    const [unsure, woken] = [await paused(), await paused()];

    // It resumes, its answer is lost, and the next answers are a no.
    w.provider.fail('resume', 'uncertain', { isDone: true });
    w.provider.fail('resume', 'rejected');
    await w.manager.resume(ann, unsure);
    await w.manager.tick();
    await w.pass(MINUTE);
    const back = await w.one(ann, unsure);
    assert.deepEqual([back.state, back.unsaved], ['paused', null]);

    // Someone woke the other at the provider.
    const held = [...w.provider.held.values()].find(({ machine }) => machine.operationId === `m-${woken}`);
    assert.ok(held !== undefined);
    held.machine = { ...held.machine, state: 'running' };
    held.endsAt = w.now + DAY;
    w.now += MINUTE;
    await w.manager.sweep();
    assert.equal((await w.one(ann, woken)).unsaved, null);
    assert.equal(w.provider.countRunning(), 0);
    await w.after(8 * DAY);
    await w.manager.tick();
    assert.equal(w.provider.held.size, 2);
  });

  it('gives everyone a turn while hundreds of machines have gone quiet', async (t) => {
    const w = await world(t, { idleMinutes: 60 });
    await w.setUp('other');
    const ann = w.person('ann');
    const quiet = 210;
    await Promise.all(Array.from({ length: quiet }, () => w.start(ann)));
    await w.pass(2 * MINUTE);
    assert.equal(w.provider.countRunning(), quiet);
    for (const { id } of (await w.manager.list(ann)).machines) {
      await w.manager.report('acme', id, { busy: true });
    }
    // Their agents never say that they stopped.
    await w.pass(12 * MINUTE);
    assert.equal((await w.store.due('acme', w.now, 1000)).length, 0);
    const calls = w.provider.calls.length;
    const [mine, theirs] = [await w.start(ann), await w.start(w.person('bob', 'other'))];
    await w.manager.tick();
    assert.equal((await w.one(ann, mine.id)).state, 'running');
    assert.equal((await w.one(w.person('bob', 'other'), theirs.id)).state, 'running');
    assert.equal(w.provider.calls.length - calls, 2);
  });

  it('is not done with a delete until the machine is gone', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    w.provider.fail('delete', 'unavailable', { times: 3 });
    await w.manager.remove(ann, id, { confirmed: ['unsaved_work'] });
    await w.manager.tick();
    assert.equal((await w.one(ann, id)).state, 'deleting');
    await w.pass(3 * MINUTE);
    assert.deepEqual([(await w.one(ann, id)).state, w.provider.held.size], ['deleted', 0]);
  });

  it('lets a delete stand that comes while the machine starts', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.start(ann);
    await Promise.all([w.manager.tick(), w.manager.remove(ann, id)]);
    await w.pass(2 * MINUTE);
    assert.deepEqual([(await w.one(ann, id)).state, w.provider.held.size], ['deleted', 0]);
    assert.equal(await w.booked(), 0);
  });

  it('notices what happened behind its back', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const [gone, stopped] = [await w.running(ann), await w.running(ann)];
    const at = (id: string): string => {
      const found = [...w.provider.held].find(([, { machine }]) => machine.operationId === `m-${id}`);
      return found?.[0] ?? '';
    };
    w.provider.held.delete(at(gone.id));
    await w.after(MINUTE);
    // A list that fails says nothing about any machine.
    w.provider.fail('list', 'unavailable');
    await w.manager.sweep();
    assert.equal((await w.one(ann, gone.id)).state, 'running');
    await w.manager.sweep();
    assert.equal((await w.one(ann, gone.id)).reason, 'removed_at_provider');
    assert.equal((await w.one(ann, stopped.id)).state, 'running');

    // The manager was away, and the machine's time ran out.
    w.now += 2 * 60 * MINUTE;
    w.provider.settle();
    await w.open().sweep();
    const found = await w.one(ann, stopped.id);
    assert.deepEqual([found.state, found.reason], ['paused', 'time_ran_out']);
    assert.ok(found.estimatedCostUsd <= 0.21, 'the time after it stopped was counted');
  });

  it('pauses a machine that nobody knows, and never deletes it by itself', async (t) => {
    const w = await world(t);
    const request = {
      operationId: 'm-unknown', owner: 'test.acme', image: { kind: 'oci' as const, ref: 'x' },
      size: { cpus: 1, memoryGb: 1, diskGb: 1, arch: 'x64' as const }, boot: '', runUntil: new Date(w.now + 9 * DAY),
    };
    w.provider.make(request);
    w.provider.make({ ...request, operationId: 'theirs', owner: 'someone' });
    await w.manager.sweep();
    assert.deepEqual([w.provider.held.size, w.provider.countRunning()], [2, 1]);
    w.now += 30 * DAY;
    await w.manager.sweep();
    assert.equal(w.provider.held.size, 2);
    const admin = w.admin();
    const [found] = (await w.manager.unknown(admin)).machines;
    assert.ok(found !== undefined);
    assert.deepEqual([found.size?.cpus, found.kept], [1, false]);
    await assert.rejects(w.manager.unknown(w.person('ann')), refused('forbidden'));
    await assert.rejects(w.manager.removeUnknown(admin, found.id), refused('unsaved_work', { unsaved: null }));
    await assert.rejects(w.manager.removeProvider(admin), refused('machines_exist'));
    assert.equal((await w.manager.keepUnknown(admin, found.id)).kept, true);
    await w.manager.sweep();
    assert.equal((await w.manager.unknown(admin)).machines[0]?.kept, true);
    await w.manager.removeUnknown(admin, found.id, { confirmed: ['unsaved_work'] });
    assert.deepEqual([...w.provider.held.values()].map(({ owner }) => owner), ['someone']);
    assert.deepEqual((await w.manager.unknown(admin)).machines, []);
  });

  it('deletes nothing when it is given an empty Redis', async (t) => {
    const w = await world(t);
    const people = ['ann', 'bob', 'cat'].map((name) => w.person(name));
    for (let count = 0; count < 20; count += 1) {
      await w.running(people[count % 3] ?? w.admin());
    }
    const startedAt = new Date(w.now).toISOString();
    const right = w.store;
    const wrong = await RedisStore.connect(REDIS_URL ?? '', `${w.namespace}-wrong`, () => {});
    t.after(() => wrong.close());
    w.open(wrong);
    await w.setUp('acme');
    for (let day = 0; day < 10; day += 1) {
      await w.after(DAY);
      await w.manager.sweep();
    }
    assert.deepEqual([w.provider.held.size, w.provider.countRunning()], [20, 0]);
    assert.ok(!w.provider.calls.includes('delete'));
    const { machines } = await w.manager.unknown(w.admin());
    assert.equal(machines.length, 20);
    assert.ok(machines.every(({ createdAt, size }) => createdAt === startedAt && size?.memoryGb === 8));
    const { unknownMachines } = await w.manager.customer(w.admin()) as { unknownMachines: number };
    assert.equal(unknownMachines, 20);

    // With the right one again, everybody has their machines back.
    await w.open(right).sweep();
    const { machines: back } = await w.manager.list(w.admin(), true);
    assert.equal(back.filter(({ state }) => state === 'paused').length, 20);
    assert.deepEqual((await w.manager.unknown(w.admin())).machines, []);
  });

  it('believes no look that an older copy of the list holds', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    finds(w, () => 0);
    await w.manager.pause(ann, id);
    await w.after(MINUTE);
    assert.equal((await w.one(ann, id)).unsaved, 0);
    const redis = createClient({ url: REDIS_URL ?? '' });
    await redis.connect();
    t.after(() => redis.close());
    const keys = await redis.keys(`*machines:${w.namespace}:*`);
    await Promise.all(keys.map((key) => redis.copy(key, `copy:${key}`)));

    // Someone works on it after the copy was made.
    await w.manager.resume(ann, id);
    await w.after(MINUTE);
    finds(w, () => 3);
    await w.manager.pause(ann, id);
    await w.after(MINUTE);
    assert.equal((await w.one(ann, id)).unsaved, 3);

    await Promise.all(keys.map((key) => redis.copy(`copy:${key}`, key, { REPLACE: true })));
    await redis.del(keys.map((key) => `copy:${key}`));
    await w.manager.tick();
    assert.equal((await w.one(ann, id)).unsaved, null);
    await w.after(8 * DAY);
    await w.manager.tick();
    assert.equal(w.provider.held.size, 1);
  });

  it('does not take the key of another account for the end of every machine', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    const there = [...w.provider.held];
    w.provider.held.clear();
    const change = { driver: 'fake', key: 'good-key-of-another-account' };
    await assert.rejects(w.manager.changeProvider(w.admin(), change), refused('machines_exist', { machines: 1 }));

    // An admin insists, and sees the mistake later.
    await w.manager.changeProvider(w.admin(), { ...change, otherAccount: true });
    w.now += MINUTE;
    await w.manager.sweep();
    assert.equal((await w.one(ann, id)).reason, 'removed_at_provider');
    there.forEach(([name, held]) => w.provider.held.set(name, held));
    await w.after(2 * DAY);
    await w.manager.sweep();
    assert.deepEqual([w.provider.held.size, (await w.manager.unknown(w.admin())).machines.length], [1, 1]);
  });

  it('pauses and resumes before the longest run ends', async (t) => {
    const w = await world(t);
    w.provider.description = { longestRunSeconds: 3 * 3600 };
    w.open();
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    for (let minutes = 0; minutes < 8 * 60; minutes += 5) {
      await w.manager.report('acme', id, { busy: true });
      await w.pass(5 * MINUTE);
    }
    assert.equal((await w.one(ann, id)).state, 'running');
    const pauses = w.provider.calls.filter((it) => it === 'pause').length;
    assert.ok(pauses >= 2 && pauses <= 4, String(pauses));
  });

  it('refuses what is not allowed, and says why', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    await assert.rejects(w.start(ann, { repository: 'github.com/other/app' }), refused('repository_not_allowed'));
    await assert.rejects(w.start(ann, { repository: 'github.com/example/app/../../x' }), refused('invalid'));
    await assert.rejects(w.start(ann, { branch: '--upload-pack=x' }), refused('invalid'));
    await assert.rejects(w.start(ann, { size: 'constructor' }), refused('size_gone'));
    await assert.rejects(w.manager.changeSettings(ann, {}), refused('forbidden'));
    await assert.rejects(w.manager.changeProvider(ann, {}), refused('forbidden'));
    await assert.rejects(w.start(w.person('ann', 'nobody')), refused('not_set_up'));
    const { id, version } = await w.running(ann);
    await w.manager.extend(ann, id);
    await assert.rejects(w.manager.pause(ann, id, { version }), refused('changed'));
  });

  it('tells an app who can set it up, and what there is to choose from', async (t) => {
    const w = await world(t);
    assert.deepEqual(await w.manager.options(w.person('zoe', 'new')), { available: false, isAdmin: false });
    assert.deepEqual(await w.manager.options(w.admin('new')), { available: false, isAdmin: true });
    const { offers } = await w.manager.customer(w.admin('new')) as { offers: unknown };
    assert.deepEqual(offers, { providers: [{ driver: 'fake', needsKey: true }], ai: [{ name: 'anthropic', title: 'Anthropic' }] });
    assert.equal((await w.manager.options(w.person('ann')) as { isAdmin: boolean }).isAdmin, false);
  });

  it('takes a customer’s key, tries it first and never shows it', async (t) => {
    const w = await world(t);
    const admin = w.admin('new');
    await assert.rejects(w.manager.changeProvider(admin, { driver: 'fake', key: 'bad-key' }), refused('provider_refused'));
    assert.equal((await w.manager.customer(admin) as { provider: unknown }).provider, null);
    const key = 'good-secret-0123456789';
    const shown = JSON.stringify(await w.manager.changeProvider(admin, { driver: 'fake', key }));
    await w.manager.changeSettings(admin, { image: { kind: 'oci', ref: 'x' }, repositories: ['github.com/example/app'], sizes: SETTINGS.sizes });
    await w.running(w.person('zoe', 'new'));
    assert.ok(shown.includes('"6789"') && !shown.includes(key));
    const kept = JSON.stringify(await w.store.customer('new'));
    assert.ok(!kept.includes(key) && !w.logs.join().includes(key));
    // Another customer's sealed key opens nothing here.
    const { provider } = await w.store.customer('new');
    assert.throws(() => w.vault.open('acme', 'fake', provider?.sealedKey ?? ''));
    await assert.rejects(w.manager.removeProvider(admin), refused('machines_exist', { machines: 1 }));
  });

  it('says which size a provider does not have, before anyone waits for a machine', async (t) => {
    const w = await world(t);
    const admin = w.admin();
    const sizes = { small: { values: { cpus: 1, memoryGb: 1 } }, big: { values: { cpus: 8, memoryGb: 16, diskGb: 100 } } };
    const unable = (error: unknown): boolean => {
      assert.ok(error instanceof MachinesError);
      assert.deepEqual([error.code, error.details], ['unsupported', { sizes: { big: ['diskGb'] } }]);
      return true;
    };
    await w.manager.changeSettings(admin, { ...SETTINGS, sizes });
    // The provider turns out to be less, as when its owner moves it to another computer.
    w.provider.sizing = (asked) => {
      const form = new SizeForm(asked);
      const cpus = form.number('cpus', { min: 1, max: 32, usual: 4 });
      const memoryGb = form.number('memoryGb', { min: 1, max: 128, unit: 'GB', usual: 8 });
      return form.done({ cpus, memoryGb, diskGb: null, arch: 'x64' }, 0.2);
    };
    const { small } = sizes;
    const old = { values: { cpus: 8, memoryGb: 16, diskGb: 100 } };
    await assert.rejects(w.manager.changeSettings(admin, { ...SETTINGS, sizes: { small, big: old }, idleMinutes: 77 }), unable);
    await assert.rejects(w.manager.changeProvider(admin, { driver: 'fake', key: 'good' }), unable);
    assert.equal((await w.store.customer('acme')).settings?.idleMinutes, 30);
    const { id } = await w.start(w.person('ann'), { size: 'big' });
    await w.after(1000);
    const failed = await w.one(w.person('ann'), id);
    assert.deepEqual([failed.state, failed.reason], ['failed', 'provider_refused']);
    assert.equal(w.provider.held.size, 0);
    // What the settings show can be sent back as it is.
    await w.manager.changeSettings(admin, { ...SETTINGS, sizes: { small } });
    const { settings } = await w.manager.customer(admin) as { settings: CustomerSettings };
    assert.deepEqual(settings.sizes, { small: { values: { cpus: 1, memoryGb: 1 }, cpus: 1, memoryGb: 1, diskGb: null, arch: 'x64', usdPerHour: 0.2 } });
    await w.manager.changeSettings(admin, settings);
    // Another key asks for the prices again.
    const cheaper = w.provider.sizing;
    w.provider.sizing = (asked, image) => ({ ...cheaper(asked, image), usdPerHour: 0.1 });
    await w.manager.changeProvider(admin, { driver: 'fake', key: 'good' });
    assert.equal((await w.store.customer('acme')).settings?.sizes['small']?.usdPerHour, 0.1);
  });

  it('loses nothing that one admin writes while another one does', async (t) => {
    const w = await world(t);
    const admin = w.admin();
    const change = (key: string) => w.manager.changeProvider(admin, { driver: 'fake', key });
    const { promise, resolve } = Promise.withResolvers<void>();
    w.provider.slow = { key: 'good-new-key', until: promise };
    // The provider takes its time to answer, and the settings change meanwhile.
    const slow = change('good-new-key');
    await sleep(20);
    await w.manager.changeSettings(admin, { ...SETTINGS, idleMinutes: 77 });
    resolve();
    await slow;
    const customer = await w.store.customer('acme');
    assert.equal(customer.settings?.idleMinutes, 77);
    assert.equal(w.vault.open('acme', 'fake', customer.provider?.sealedKey ?? ''), 'good-new-key');

    // A key that was taken away meanwhile does not come back.
    const again = Promise.withResolvers<void>();
    w.provider.slow = { key: 'good-late-key', until: again.promise };
    const late = change('good-late-key');
    await sleep(20);
    await w.manager.removeProvider(admin);
    again.resolve();
    await assert.rejects(late, refused('changed'));
    assert.equal((await w.store.customer('acme')).provider, undefined);

    // Many at once, from two managers.
    const other = await RedisStore.connect(REDIS_URL ?? '', w.namespace, () => {});
    t.after(() => other.close());
    await Promise.all(Array.from({ length: 20 }, async (_, at) => {
      const store = at % 2 === 0 ? w.store : other;
      await store.changeCustomer('acme', (found) => ({ ...found, [`x${at}`]: 1 } as Customer));
    }));
    assert.equal(Object.keys(await w.store.customer('acme')).filter((it) => it.startsWith('x')).length, 20);
  });

  it('gets a change in among many others, says when it cannot, and never saves one that nobody looks after', async (t) => {
    const w = await world(t);
    const other = await RedisStore.connect(REDIS_URL ?? '', w.namespace, () => {});
    t.after(() => other.close());
    const redis = createClient({ url: REDIS_URL ?? '' });
    await redis.connect();
    t.after(() => redis.close());
    const key = `{machines:${w.namespace}:acme}:customer`;
    let writes = 0;
    let goesOn = true;
    const crowd = Array.from({ length: 8 }, async () => {
      while (goesOn) {
        writes += 1;
        await other.changeCustomer('acme', (found) => ({ ...found, busy: writes } as Customer));
      }
    });
    for (let at = 0; at < 10; at += 1) {
      await w.store.changeCustomer('acme', (found) => ({ ...found, [`x${at}`]: 1 } as Customer));
    }
    goesOn = false;
    await Promise.all(crowd);
    assert.equal(Object.keys(await w.store.customer('acme')).filter((it) => /^x\d/u.test(it)).length, 10);

    // Someone is always faster, or so it looks: what is there never reads the same twice.
    const settled = await redis.get(key);
    await redis.set(key, Buffer.from([...Buffer.from('{"odd":"'), 0xff, ...Buffer.from('"}')]));
    let tries = 0;
    await assert.rejects(w.store.changeCustomer('acme', (found) => {
      tries += 1;
      return { ...found, slower: 1 } as Customer;
    }), refused('unavailable'));
    assert.ok(tries > 10 && tries < 500, String(tries));
    assert.equal('slower' in await w.store.customer('acme'), false);
    await redis.set(key, settled ?? '');

    // It breaks off right after the first step, and whoever has settings is on the list by then.
    await redis.rPush(`{machines:${w.namespace}:new}:customer`, 'no text');
    await assert.rejects(w.store.changeCustomer('new', (found) => found), /WRONGTYPE/u);
    assert.ok((await w.store.tenants()).includes('new'));
    // One on the list without any is nothing to the worker.
    await redis.del(`{machines:${w.namespace}:new}:customer`);
    await w.manager.tick();
    await w.manager.sweep();
  });

  it('lets no customer’s slow provider hold up another', async (t) => {
    const w = await world(t);
    await w.setUp('other');
    await w.manager.tick();
    const { promise, resolve } = Promise.withResolvers<void>();
    w.provider.slow = { key: 'good-key-of-acme', until: promise };
    await w.start(w.person('ann'));
    const held = w.manager.tick();
    const zoe = w.person('zoe', 'other');
    const { id } = await w.start(zoe);
    await w.manager.tick();
    assert.equal((await w.one(zoe, id)).state, 'running');
    resolve();
    await held;
    assert.equal(w.provider.countRunning(), 2);
  });

  it('pauses the machines of someone who was taken off', async (t) => {
    const w = await world(t);
    await Promise.all([w.running(w.person('ann')), w.running(w.person('ann')), w.running(w.person('bob'))]);
    await w.start(w.person('ann'));
    await w.manager.personLeft('acme', 'ann');
    await w.pass(2 * MINUTE);
    assert.equal(w.provider.countRunning(), 1);
    assert.ok((await w.manager.list(w.person('ann'))).machines.every(({ reason }) => reason === 'person_left'));
  });

  it('tells a waiting app at once, and only of its own', async (t) => {
    const w = await world(t);
    const [ann, bob] = [w.person('ann'), w.person('bob')];
    const { cursor } = await w.manager.list(ann);
    const [forAnn, forBob] = [
      w.manager.changes(ann, { after: cursor, waitMs: 5000 }), w.manager.changes(bob, { after: cursor, waitMs: 300 }),
    ];
    const { id } = await w.start(ann);
    const told = await forAnn;
    assert.deepEqual(told.machines.map((it) => it.id), [id]);
    assert.deepEqual((await forBob).machines, []);
    assert.deepEqual((await w.manager.changes(ann, { after: told.cursor })).machines, []);
  });

  it('forgets a machine a day after it went, and tells an app to read again', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    const { cursor } = await w.manager.list(ann);
    await w.manager.remove(ann, id, { confirmed: ['unsaved_work'] });
    await w.manager.tick();
    const told = await w.manager.changes(ann, { after: cursor });
    assert.equal(told.machines[0]?.state, 'deleted');
    await w.after(1.1 * DAY);
    assert.deepEqual((await w.manager.list(ann)).machines, []);
    assert.equal((await w.manager.changes(ann, { after: cursor })).reset, true);
    assert.equal((await w.manager.changes(ann, { after: told.cursor })).reset, false);
  });

  it('tells an app to read again when a machine is forgotten during its question', async (t) => {
    const w = await world(t);
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    const { cursor } = await w.manager.list(ann);
    await w.manager.remove(ann, id, { confirmed: ['unsaved_work'] });
    await w.manager.tick();
    await w.start(ann);
    const gone = await w.store.machine('acme', id);
    assert.ok(gone !== null);
    // Between the list of what changed and the records themselves.
    const read = w.store.machine.bind(w.store);
    w.store.machine = async (tenant, wanted) => {
      if (wanted === id) {
        w.store.machine = read;
        assert.equal(await w.store.forget('acme', gone), true);
      }
      return read(tenant, wanted);
    };
    assert.equal((await w.manager.changes(ann, { after: cursor })).reset, true);
  });

  it('answers in any process, and tells each of them of a change', async (t) => {
    const w = await World.start();
    const store = await RedisStore.connect(REDIS_URL ?? '', w.namespace, () => {});
    t.after(async () => {
      await store.close();
      await w.stop();
    });
    const works = w.manager;
    const other = w.open(store);
    const ann = w.person('ann');
    const { cursor } = await other.list(ann);
    const heard = works.changes(ann, { after: cursor, waitMs: 5000 });
    const started = performance.now();
    const { id } = await other.start(ann, { requestId: 'one', size: 'standard', repository: 'github.com/example/app' });
    assert.deepEqual((await heard).machines.map((it) => it.id), [id]);
    assert.ok(performance.now() - started < 2000, 'it waited for the end of its time');
    await works.tick();
    assert.equal((await w.one(ann, id)).state, 'running');
  });

  it('knows which environment runs on a machine, and says when it is gone', async (t) => {
    const w = await World.start();
    t.after(() => w.stop());
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    assert.equal((await w.one(ann, id)).environmentId, undefined);
    await w.manager.report('acme', id, { environmentId: 'env-1' });
    const joined = await w.one(ann, id);
    assert.deepEqual([joined.environmentId, joined.busy], ['env-1', false]);
    await assert.rejects(w.manager.report('acme', id, { environmentId: 7 }), refused('invalid'));

    w.relayAnswers = false;
    await w.manager.remove(ann, id, { confirmed: ['unsaved_work'] });
    await w.after(0);
    await w.after(0);
    assert.deepEqual([(await w.one(ann, id)).state, w.ended.length], ['deleted', 0]);
    w.relayAnswers = true;
    await w.after(MINUTE);
    await w.pass(10 * MINUTE);
    assert.deepEqual(w.ended, ['https://acme.s1.example.com env-1']);
    await w.pass(DAY, 60 * MINUTE);
    assert.deepEqual([(await w.manager.list(ann)).machines, w.ended.length], [[], 1]);
  });

  it('gives up telling a relay that does not answer for a day', async (t) => {
    const w = await World.start();
    t.after(() => w.stop());
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    await w.manager.report('acme', id, { environmentId: 'env-1' });
    w.relayAnswers = false;
    await w.manager.remove(ann, id, { confirmed: ['unsaved_work'] });
    await w.pass(DAY + 60 * MINUTE, 10 * MINUTE);
    assert.deepEqual((await w.manager.list(ann)).machines, []);
  });

  it('does not call every step of an agent a change', async (t) => {
    const w = await World.start();
    t.after(() => w.stop());
    const ann = w.person('ann');
    const { id } = await w.running(ann);
    await w.manager.report('acme', id, { busy: true });
    const { version } = await w.one(ann, id);
    await w.manager.report('acme', id, { busy: true });
    assert.equal((await w.one(ann, id)).version, version);
    await w.manager.report('acme', id, { busy: false });
    assert.equal((await w.one(ann, id)).busy, false);
  });
});
