// Paired fixture only. Count streams on the exact sessions admitted before
// the operation. Keep neither the sessions nor the request headers alive.
import assert from "node:assert/strict";
import { subscribe, unsubscribe } from "node:diagnostics_channel";

export const sessionOwners = new WeakMap();

export async function expectRequestOn(allowed, path, send) {
  const channel = "http2.client.stream.created";
  let count = 0;
  let matched = 0;
  const observe = ({ stream, headers }) => {
    if (headers?.[":path"] !== path) return;
    count++;
    if (allowed.includes(sessionOwners.get(stream.session))) matched++;
  };
  subscribe(channel, observe);
  try {
    const result = await send();
    assert.equal(count, 1, "expected one new HTTP/2 stream for the operation");
    assert.equal(matched, 1, "stream used a different session");
    return result;
  } finally {
    unsubscribe(channel, observe);
  }
}
