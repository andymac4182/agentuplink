/**
 * Everything that can happen to one machine, in every situation it can be in.
 * `docs/cloud-machine-states.md` says what comes of each, and this holds the
 * manager to it.  `STATES_WRITE=1` writes the tables anew, to be read.
 */

import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { after, describe, it } from 'node:test';

import { MachinesError } from '../src/index.ts';
import { EVENTS, One, SITUATIONS, said } from './situations.ts';
import { REDIS_URL, SETTINGS, World } from './support.ts';

const DOC = new URL('../../../docs/cloud-machine-states.md', import.meta.url);

/** What the provider fails to do once.  A look that fails is another matter: then nobody can tell what is there. */
const FAILS = ['create', 'get', 'list', 'delete', 'pause', 'resume', 'renew'] as const;

async function whatComes(situation: string, event: (one: One) => Promise<unknown>, fails = false): Promise<string> {
  const { reach, settings = {}, describe: description = {} } = SITUATIONS[situation] ?? assert.fail(situation);
  const w = await World.start();
  try {
    w.provider.description = description;
    w.open();
    await w.manager.changeSettings(w.admin(), { ...SETTINGS, ...settings });
    const one = new One(w);
    await reach(one);
    let answer: string;
    try {
      await event(one);
      answer = said(await one.record());
    } catch (error) {
      assert.ok(error instanceof MachinesError, String(error));
      answer = `*${error.code}*`;
    }
    const hadWork = (one.unsaved ?? 1) > 0 && one.held() !== undefined;
    const wasTold = (await one.record()).said?.wasTold === true;
    if (fails) {
      FAILS.forEach((call) => w.provider.fail(call, 'unavailable'));
    }
    // Not so long that an idle machine is paused again.
    for (let gone = 0; gone < (fails ? 24 : 10); gone += 1) {
      await w.after(20_000);
      await w.manager.sweep().catch(() => {});
    }
    const last = await one.record();
    const isUnknown = (await w.store.unknown('acme')).length === 1;
    // Whatever the table says, this must hold.
    if (last.state === 'deleted' && hadWork && !wasTold && event !== EVENTS['What goes on without a word']?.['it is gone at the provider']) {
      assert.ok(isUnknown || answer === 'deleted', 'work went without a word');
    }
    const there = one.held()?.machine.state;
    assert.equal(there, isUnknown ? 'paused' : { running: 'running', paused: 'paused' }[last.state as string], `${situation}: ${last.state}, but ${there} at the provider`);
    const end = isUnknown ? `${said(last)}, and an admin sees it` : said(last);
    return answer === end ? answer : `${answer} → ${end}`;
  } finally {
    await w.stop();
  }
}

/** The tables under each heading, as `situation → event → cell`. */
function tablesOf(doc: string): Map<string, Map<string, Map<string, string>>> {
  const tables = new Map<string, Map<string, Map<string, string>>>();
  let heading = '';
  let columns: string[] = [];
  for (const line of doc.split('\n')) {
    if (line.startsWith('## ')) {
      heading = line.slice(3);
      columns = [];
    } else if (line.startsWith('| ') && heading in EVENTS) {
      const cells = line.slice(1, -1).split('|').map((cell) => cell.trim());
      if (columns.length === 0) {
        columns = cells;
        tables.set(heading, new Map());
      } else {
        tables.get(heading)?.set(cells[0] ?? '', new Map(columns.slice(1).map((name, at) => [name, cells[at + 1] ?? ''])));
      }
    }
  }
  return tables;
}

describe('one machine', { skip: REDIS_URL === undefined && 'TEST_REDIS_URL is not set', concurrency: 8 }, async () => {
  const doc = await readFile(DOC, 'utf8').catch(() => '');
  const tables = tablesOf(doc);
  const found = new Map<string, string>();
  for (const [heading, events] of Object.entries(EVENTS)) {
    for (const situation of Object.keys(SITUATIONS)) {
      for (const [name, event] of Object.entries(events)) {
        it(`${situation}: ${name}`, async () => {
          const cell = await whatComes(situation, event);
          found.set(`${heading}\0${situation}\0${name}`, cell);
          if (process.env['STATES_WRITE'] === undefined) {
            assert.equal(cell, tables.get(heading)?.get(situation)?.get(name));
          }
        });
        it(`${situation}: ${name}, and then the provider fails once`, async () => {
          assert.equal(await whatComes(situation, event, true), await whatComes(situation, event));
        });
      }
    }
  }
  after(async () => {
    if (process.env['STATES_WRITE'] === undefined) {
      return;
    }
    let text = doc;
    for (const [heading, events] of Object.entries(EVENTS)) {
      const names = Object.keys(events);
      const rows = [
        `| | ${names.join(' | ')} |`, `|---|${names.map(() => '---|').join('')}`,
        ...Object.keys(SITUATIONS).map((situation) => (
          `| ${situation} | ${names.map((name) => found.get(`${heading}\0${situation}\0${name}`) ?? '?').join(' | ')} |`
        )),
      ].join('\n');
      const at = text.indexOf(`## ${heading}\n`);
      const from = at < 0 ? -1 : text.indexOf('\n| ', at) + 1;
      const to = from <= 0 ? -1 : text.indexOf('\n\n', from);
      text = at < 0 ? `${text}\n## ${heading}\n\n${rows}\n\n`
        : `${text.slice(0, from)}${rows}${to < 0 ? '\n' : text.slice(to)}`;
    }
    await writeFile(DOC, text);
  });
});
