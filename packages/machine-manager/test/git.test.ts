/** How a machine gets to its repository, with a pretend GitHub and a pretend machine. */

import assert from 'node:assert/strict';
import { type TestContext, describe, it } from 'node:test';

import type { MachineAccess } from '../src/manager.ts';
import { DriverError, MachinesError, type MachinesErrorCode } from '../src/index.ts';
import { PretendGitHub } from '../src/testing/index.ts';
import { MINUTE, REDIS_URL, World } from './support.ts';

const refused = (code: MachinesErrorCode) => (error: unknown): boolean => {
  assert.ok(error instanceof MachinesError, String(error));
  assert.equal(error.code, code);
  return true;
};

interface Ticket {
  id: string;
  user: string;
  ticket: string;
}

/** A machine as the manager sees it: it swaps a ticket and says how far it is. */
async function begin(t: TestContext, { withApp = true, write = true } = {}) {
  const github = await PretendGitHub.start();
  const w = await World.start();
  t.after(async () => {
    await w.stop();
    await github.stop();
  });
  w.github = github.server;
  github.now = () => w.now;
  github.installed.add('example/app');
  w.open();
  const app = { clientId: github.clientId, privateKey: github.privateKey, write };
  if (withApp) {
    await w.manager.changeGitHub(w.admin(), app);
  }
  const machine = {
    checkout: 'ready',
    tickets: [] as Ticket[],
    token: undefined as string | undefined,
    asked: [] as string[],
    swaps: true,
  };
  w.provider.answers = async (command) => {
    const [, program, what = '', shown] = command;
    if (program !== '/opt/agentuplink/access.mjs') {
      return { exitCode: 0, output: '{"unsaved":0}' };
    }
    machine.asked.push(what);
    if (what === 'forget') {
      github.tokens.delete(machine.token ?? '');
      machine.token = undefined;
      return { exitCode: 0, output: '{"ended":true}' };
    }
    if (shown === undefined) {
      return { exitCode: 0, output: JSON.stringify({ checkout: machine.checkout, hasAccess: machine.token !== undefined }) };
    }
    const ticket = JSON.parse(shown) as Ticket;
    machine.tickets.push(ticket);
    let hasAccess = false;
    if (machine.swaps) {
      const got = await w.manager.takeAccess({ tenant: 'acme', user: ticket.user }, ticket.id, ticket.ticket)
        .catch(() => undefined);
      machine.token = got?.git?.token ?? (got?.isPart ? machine.token : undefined);
      hasAccess = got !== undefined && got.isPart !== true;
    }
    return { exitCode: 0, output: JSON.stringify({ checkout: machine.checkout, hasAccess }) };
  };
  return { w, github, app, machine, ann: w.person('ann') };
}

describe('a machine and its repository', { skip: REDIS_URL === undefined && 'TEST_REDIS_URL is not set', concurrency: 4 }, () => {
  it('is seen to have stopped by itself when it is next asked, and not only by the sweep', async (t) => {
    const { w, machine, ann } = await begin(t);
    const { id } = await w.running(ann);
    machine.checkout = 'fetching';
    await w.after(5000);
    const held = [...w.provider.held.values()][0] ?? assert.fail();
    held.machine = { ...held.machine, state: 'paused' };
    await w.after(60_000);
    const stopped = await w.one(ann, id);
    assert.deepEqual([stopped.state, stopped.reason], ['paused', 'time_ran_out']);
    // Nobody saw what was on it, so nobody may call it saved.
    assert.equal(stopped.unsaved, null);
    await w.manager.resume(ann, id);
    await w.after(1000);
    assert.equal((await w.one(ann, id)).state, 'running');
  });

  it('is not taken for stopped when the provider only refuses a program', async (t) => {
    const { w, machine, ann } = await begin(t);
    const { id } = await w.running(ann);
    machine.checkout = 'fetching';
    for (let at = 0; at < 5; at += 1) {
      w.provider.fail('run', 'conflict');
      await w.after(5000);
    }
    assert.equal((await w.one(ann, id)).state, 'running');
  });

  it('is not taken for stopped when its person paused and started it while it was asked', async (t) => {
    const { w, machine, ann } = await begin(t);
    const { id } = await w.running(ann);
    machine.checkout = 'fetching';
    await w.after(5000);
    const held = [...w.provider.held.values()][0] ?? assert.fail();
    const answers = w.provider.answers ?? assert.fail();
    const isAsked = Promise.withResolvers<void>();
    const goesOn = Promise.withResolvers<void>();
    w.provider.answers = async () => {
      w.provider.answers = answers;
      isAsked.resolve();
      await goesOn.promise;
      throw new DriverError('conflict', 'it does not run');
    };
    const asks = w.after(60_000);
    await isAsked.promise;
    // Another manager does what its person wants meanwhile.
    w.open();
    const before = (await w.store.machine('acme', id))?.record.runningSince;
    await w.manager.pause(ann, id, { confirmed: ['unsaved', 'busy', 'unknown'] });
    for (let at = 0; at < 5; at += 1) {
      await w.after(1000);
    }
    assert.equal((await w.one(ann, id)).state, 'paused');
    await w.manager.resume(ann, id);
    await w.after(1000);
    assert.equal((await w.one(ann, id)).state, 'running');
    assert.notEqual((await w.store.machine('acme', id))?.record.runningSince, before);
    // The first one hears of the old pause from the provider only now.
    const now = held.machine;
    w.provider.meanwhile = (call) => {
      if (call === 'get') {
        w.provider.meanwhile = () => {};
        held.machine = { ...now, state: 'paused' };
        setImmediate(() => { held.machine = now; });
      }
    };
    goesOn.resolve();
    await asks;
    assert.equal((await w.one(ann, id)).state, 'running');
  });

  it('gets a token for its own repository, and another before that ends', async (t) => {
    const { w, github, machine, ann } = await begin(t);
    machine.checkout = 'waiting';
    const { id } = await w.running(ann, { branch: 'feature' });
    const boot = JSON.parse([...w.provider.held.values()][0]?.request.boot ?? '') as { git: object };
    assert.deepEqual(boot.git, {
      origin: 'https://acme.s1.example.com', url: `${github.url}/example/app`, branch: 'feature', waits: true,
    });
    await w.after(1000);
    assert.equal((await w.one(ann, id)).checkout, 'waiting');
    const [first] = github.tokens.values();
    assert.deepEqual([first?.repositories, first?.permissions], [['example/app'], { contents: 'write', metadata: 'read' }]);
    machine.checkout = 'ready';
    await w.after(4000);
    assert.deepEqual([(await w.one(ann, id)).checkout, machine.tickets.length], ['ready', 1]);

    await w.manager.report('acme', id, { busy: true });
    for (let minute = 0; minute < 118; minute += 1) {
      await w.after(MINUTE);
      await w.manager.report('acme', id, { busy: true });
      assert.ok((github.tokens.get(machine.token ?? '')?.endsAt ?? 0) > w.now + 15 * MINUTE, `it ran short at ${minute}`);
    }
    assert.equal(machine.tickets.length, 3);
    // Nobody but its admin sees when, and nobody sees a token.
    const { machines: [seen] } = await w.manager.list(w.admin(), true);
    assert.ok(Date.parse(seen?.gitAccessAt ?? '') > w.now - 41 * MINUTE);
    assert.equal((await w.one(ann, id)).gitAccessAt, undefined);
    const kept = JSON.stringify([await w.store.machines('acme', null), await w.store.customer('acme'), w.logs]);
    assert.ok(github.issued.every((token) => !kept.includes(token)));
    assert.ok(!kept.includes('PRIVATE KEY'));
  });

  it('takes a ticket once, for a minute, from its own machine while it runs', async (t) => {
    const { w, github, app, machine, ann } = await begin(t);
    machine.swaps = false;
    const { id } = await w.running(ann);
    const show = async (ticket: string, user = 'ann', which = id): Promise<unknown> => (
      w.manager.takeAccess({ tenant: 'acme', user }, which, ticket)
    );
    await w.after(1000);
    const first = machine.tickets[0]?.ticket ?? '';
    assert.match(first, /^[0-9a-f]{32}$/u);
    // The machine never used it, and what it answered took the ticket back.
    await assert.rejects(show(first), refused('forbidden'));

    // Shown while the machine is still being asked.
    machine.swaps = true;
    let late = '';
    const answers = w.provider.answers ?? assert.fail();
    w.provider.answers = async (command, on) => {
      const ticket = command[3] === undefined ? undefined : (JSON.parse(command[3]) as Ticket).ticket;
      if (ticket !== undefined) {
        await assert.rejects(show(ticket, 'bob'), refused('forbidden'));
        await assert.rejects(show('0'.repeat(32)), refused('forbidden'));
        const both = await Promise.allSettled([show(ticket), show(ticket)]);
        assert.deepEqual(both.map(({ status }) => status).sort(), ['fulfilled', 'rejected']);
        late = ticket;
      }
      return answers?.(command, on) ?? { exitCode: 0, output: '' };
    };
    await w.after(MINUTE);
    await assert.rejects(show(late), refused('forbidden'));
    assert.equal(github.issued.length, 1);

    await w.manager.changeGitHub(w.admin(), app);
    let waited = '';
    w.provider.answers = async (command) => {
      waited = command[3] === undefined ? waited : (JSON.parse(command[3]) as Ticket).ticket;
      w.now += 2 * MINUTE;
      await assert.rejects(show(waited), refused('forbidden'));
      return { exitCode: 1, output: '' };
    };
    await w.after(MINUTE);
    assert.notEqual(waited, '');
    assert.equal(github.issued.length, 1);
  });

  it('ends the token before a pause, after the look, and gets another when it resumes', async (t) => {
    const { w, github, machine, ann } = await begin(t);
    const { id } = await w.running(ann);
    await w.after(1000);
    assert.equal(github.tokens.size, 1);
    await w.manager.pause(ann, id);
    await w.after(1000);
    const paused = await w.one(ann, id);
    assert.deepEqual([paused.state, paused.unsaved, paused.checkout, github.tokens.size], ['paused', 0, 'ready', 0]);
    await w.manager.resume(ann, id);
    await w.after(1000);
    await w.after(2000);
    assert.equal(github.tokens.size, 1);
    await w.manager.remove(ann, id);
    await w.after(1000);
    assert.deepEqual([(await w.one(ann, id)).state, github.tokens.size], ['deleted', 0]);
    assert.deepEqual(machine.asked, ['give', 'forget', 'give', 'forget']);
  });

  it('goes on without GitHub, and says when a repository is out of reach', async (t) => {
    const { w, github, machine, ann, app } = await begin(t, { withApp: false });
    machine.checkout = 'no_access';
    const { id } = await w.running(ann);
    await w.after(1000);
    assert.deepEqual([(await w.one(ann, id)).checkout, machine.tickets.length], ['no_access', 0]);
    // An admin adds the App, and only then installs it on the repository.
    github.installed.clear();
    await w.manager.changeGitHub(w.admin(), app);
    await w.after(1000);
    assert.deepEqual([machine.tickets.length, github.issued.length], [1, 0]);
    github.installed.add('example/app');
    machine.checkout = 'ready';
    await w.pass(2 * MINUTE, 10_000);
    assert.deepEqual([(await w.one(ann, id)).checkout, github.issued.length], ['ready', 1]);

    // Taken away again: what there is ends by itself, and nothing follows.
    await w.manager.removeGitHub(w.admin());
    await w.manager.report('acme', id, { busy: true });
    for (let count = 0; count < 12; count += 1) {
      await w.after(9 * MINUTE);
      await w.manager.report('acme', id, { busy: true });
    }
    assert.equal(github.issued.length, 1);
    assert.equal((await w.one(ann, id)).state, 'running');
  });

  it('lets an agent ask an AI provider while GitHub is down, and gets git its token after', async (t) => {
    const { w, github, machine, ann } = await begin(t);
    w.ai = { aiToken: ({ id }) => `token-of-${id}` };
    w.open();
    await w.store.changeCustomer('acme', (it) => ({
      ...it, ai: { anthropic: { sealedKey: '', keyHint: '', by: '', checkedAt: 0 } },
    }));
    github.isDown = true;
    const { id } = await w.running(ann);
    const { takeAccess } = w.manager;
    const got: MachineAccess[] = [];
    w.manager.takeAccess = async (...about) => {
      const it = await takeAccess.apply(w.manager, about);
      got.push(it);
      return it;
    };
    await w.after(1000);
    assert.deepEqual(got.map(({ ai, git, isPart }) => [ai?.token, git, isPart]), [[`token-of-${id}`, undefined, true]]);
    github.isDown = false;
    await w.after(10_000);
    assert.equal(github.tokens.size, 1);
    assert.equal(got.at(-1)?.git?.token, machine.token);
    assert.equal(got.at(-1)?.ai?.token, `token-of-${id}`);
  });

  it('gets another token when the answer with the first one is lost, or the machine loses it', async (t) => {
    const { w, machine, ann } = await begin(t);
    const whole = w.provider.answers ?? assert.fail();
    let lost = 0;
    w.provider.answers = async (command, id) => {
      const answer = await whole(command, id);
      if (command[2] === 'give' && command[3] !== undefined && lost < 2) {
        // GitHub gave one, and the manager died before it was told.
        lost += 1;
        assert.ok(machine.token !== undefined);
        machine.token = undefined;
        throw new Error('the manager was killed here');
      }
      return answer;
    };
    const { id } = await w.running(ann);
    await w.pass(MINUTE, 5000);
    assert.equal(lost, 2);
    assert.ok(machine.token !== undefined);
    // What holds it on the machine starts again, which the next look sees.
    machine.checkout = 'waiting';
    for (let gone = 0; gone < 42; gone += 2) {
      await w.manager.report('acme', id, { busy: true });
      await w.pass(2 * MINUTE);
    }
    const { length } = machine.tickets;
    machine.token = undefined;
    await w.pass(2 * MINUTE, 5000);
    assert.equal(machine.tickets.length, length + 1);
    assert.ok(machine.token !== undefined);
  });

  it('looks again at once when something changed during a look that takes long', async (t) => {
    const { w, github, app, machine, ann } = await begin(t);
    const whole = w.provider.answers ?? assert.fail();
    machine.checkout = 'waiting';
    await w.running(ann);
    await w.pass(MINUTE, 5000);
    const [slow, isAsked] = [Promise.withResolvers<void>(), Promise.withResolvers<void>()];
    w.provider.answers = async (command, id) => {
      const answer = await whole(command, id);
      if (command[2] === 'give') {
        isAsked.resolve();
        await slow.promise;
      }
      return answer;
    };
    machine.checkout = 'ready';
    const looking = w.after(30_000);
    await isAsked.promise;
    // All tokens so far are of the old App.
    await w.manager.changeGitHub(w.admin(), { ...app, write: false });
    const { length } = machine.tickets;
    slow.resolve();
    await looking;
    await w.pass(MINUTE / 2, 5000);
    assert.equal(machine.tickets.length, length + 1);
    assert.equal(github.tokens.size > 0, true);
  });

  it('gives one token too many, and no trouble, when a machine has it and only its word is lost', async (t) => {
    const { w, github, machine, ann } = await begin(t);
    const whole = w.provider.answers ?? assert.fail();
    let lost = 0;
    w.provider.answers = async (command, id) => {
      const before = machine.token;
      const answer = await whole(command, id);
      if (command[2] === 'give' && command[3] !== undefined) {
        // As access.mjs does with the one before.
        github.tokens.delete(before ?? '');
        lost += 1;
        if (lost <= 2) {
          throw new Error('the word was lost');
        }
      }
      return answer;
    };
    await w.running(ann);
    await w.pass(2 * MINUTE, 5000);
    assert.equal(machine.tickets.length, 3);
    assert.deepEqual([...github.tokens.keys()], [machine.token]);
    await w.pass(20 * MINUTE);
    assert.equal(machine.tickets.length, 3);
  });

  it('renews the time of a machine in use whose looks take longer than they are apart', async (t) => {
    const { w, machine, ann } = await begin(t);
    const whole = w.provider.answers ?? assert.fail();
    machine.checkout = 'waiting';
    w.provider.answers = async (command, id) => {
      w.now += 40_000;
      return whole(command, id);
    };
    const { id } = await w.running(ann);
    for (let gone = 0; gone < 120; gone += 1) {
      await w.manager.report('acme', id, { busy: true });
      await w.after(30_000);
      assert.equal(w.provider.countRunning(), 1, `after ${gone} looks`);
    }
  });

  it('does not lose a machine when GitHub or the image does not answer', async (t) => {
    const { w, github, machine, ann } = await begin(t);
    github.isDown = true;
    const { id } = await w.running(ann);
    await w.pass(20 * MINUTE);
    assert.equal((await w.one(ann, id)).state, 'running');
    assert.ok(machine.tickets.length > 3 && machine.tickets.length < 15, `${machine.tickets.length} tickets`);
    // An image without the program.
    w.provider.answers = async () => ({ exitCode: 127, output: 'not found' });
    await w.pass(5 * MINUTE);
    assert.equal((await w.one(ann, id)).state, 'running');
    await w.pass(10 * MINUTE);
    assert.equal((await w.one(ann, id)).state, 'paused');
  });

  it('takes an admin’s App only when GitHub knows it, and shows no key', async (t) => {
    const { w, github, ann, app } = await begin(t, { withApp: false });
    const admin = w.admin();
    await assert.rejects(w.manager.changeGitHub(ann, app), refused('forbidden'));
    await assert.rejects(w.manager.changeGitHub(admin, { ...app, privateKey: 'x' }), refused('invalid'));
    await assert.rejects(w.manager.changeGitHub(admin, { ...app, clientId: 'another' }), refused('github_refused'));
    await assert.rejects(w.manager.githubReach(admin), refused('not_set_up'));
    github.permissions = { contents: 'read', metadata: 'read' };
    await assert.rejects(w.manager.changeGitHub(admin, app), refused('github_refused'));
    const said = await w.manager.changeGitHub(admin, { ...app, write: false }) as { github: Record<string, unknown> };
    assert.deepEqual([said.github['slug'], said.github['write']], ['our-machines', false]);
    assert.match(String(said.github['keyFingerprint']), /^SHA256:/u);
    assert.ok(!JSON.stringify(said).includes('sealed'));
    assert.deepEqual(await w.manager.githubReach(admin), {
      owners: [{ owner: 'example', repositories: ['example/app'], more: 0 }],
    });
    assert.equal(github.tokens.size, 0, 'the token for looking was left');
    await w.running(ann);
    await w.after(1000);
    assert.deepEqual([...github.tokens.values()].map(({ permissions }) => permissions['contents']), ['read']);
    // Another provider does not take the App along.
    await w.manager.removeGitHub(admin);
    assert.equal((await w.manager.customer(admin) as { github: unknown }).github, null);
  });
});
