// Only the paired fixture imports this module. Forward each call unchanged,
// including its original promise. Do not infer welcomes from address writes.
import { EventEmitter } from "node:events";
import * as client from "fixture:connection";
import { sessionOwners } from "./sealed-requests.mjs";
export * from "fixture:connection";

export const openings = [];
export const changes = new EventEmitter();

function observe(direct, pending) {
  const attempt = { direct };
  openings.push(attempt);
  pending.then(({ http, welcomed, relayHello }) => {
    sessionOwners.set(http, attempt);
    attempt.hello = relayHello !== undefined;
    attempt.hints = relayHello?.request?.here;
    const settings = () => {
      attempt.admitted = http.remoteSettings?.enableConnectProtocol === true;
      changes.emit("changed");
    };
    if (!http.destroyed && http.remoteSettings?.enableConnectProtocol) settings();
    else http.once("remoteSettings", settings);
    welcomed.then((said) => {
      attempt.offer = { passing: said.passing, direct: said.direct };
      changes.emit("changed");
    }, () => {});
  }, () => {});
  return pending;
}

export function openSealedConnection(...args) {
  return observe(false, client.openSealedConnection(...args));
}

export function openDirectConnection(...args) {
  return observe(true, client.openDirectConnection(...args));
}
