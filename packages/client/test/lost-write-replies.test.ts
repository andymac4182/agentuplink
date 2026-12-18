import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { LostWriteReplies } from '../e2e/lost-write-replies.ts';
import { encode } from '../src/ninep/codec.ts';

const write = (tag: number) =>
  encode({ kind: 'Twrite', tag, fid: 1, offset: 0n, data: new Uint8Array(8) });
const reply = (tag: number, count = 8) => encode({ kind: 'Rwrite', tag, count });

test('lose replies only after session close, count each tag once and release the socket', async () => {
  const loss = new LostWriteReplies();
  let closes = 0;
  const close = () => { closes++; };
  assert.equal(loss.deferClose(close), false);
  assert.equal(loss.discard(reply(1)), false);
  loss.observe(write(2));
  loss.observe(write(3));
  assert.throws(() => loss.observe(write(2)));
  assert.equal(loss.deferClose(close), true);
  assert.equal(loss.discard(reply(3)), true);
  const result = loss.drain(1000);
  assert.equal(loss.discard(reply(2)), true);
  assert.equal(await result, 2);
  assert.equal(closes, 0);
  loss.release();
  loss.release();
  assert.equal(closes, 1);
});

test('refuse duplicate, unmatched, malformed and short replies', async () => {
  for (const invalid of [reply(1), reply(3), reply(2, 7), new Uint8Array()]) {
    const loss = new LostWriteReplies();
    loss.observe(write(1));
    loss.observe(write(2));
    loss.deferClose(() => {});
    loss.discard(reply(1));
    loss.discard(invalid);
    loss.discard(reply(2));
    await assert.rejects(loss.drain(1000), /incomplete/);
  }
});

test('an early disconnect or a missing reply fails under a bound', async () => {
  for (const disconnect of [true, false]) {
    const loss = new LostWriteReplies();
    loss.observe(write(1));
    loss.deferClose(() => {});
    const result = loss.drain(disconnect ? 1000 : 1);
    if (disconnect) loss.disconnected();
    await assert.rejects(result, /incomplete/);
  }
});
