// Preloaded into T3 Code's host by `accept.mjs limits`: its sessions for apps
// last T3_CONNECT_CHECK_SESSION_SECONDS in place of an hour.  Its files stay
// as they are.
"use strict";

const { registerHooks } = require("node:module");

const HOUR = "Duration.hours(1)";
const seconds = Number(process.env.T3_CONNECT_CHECK_SESSION_SECONDS);

registerHooks({
  load(url, context, next) {
    const loaded = next(url, context);
    if (!url.endsWith("/auth/EnvironmentAuth.ts")) return loaded;
    const source = String(loaded.source);
    if (!source.includes(HOUR)) throw new Error("T3 Code's session no longer lasts Duration.hours(1)");
    return { ...loaded, source: source.replaceAll(HOUR, `Duration.seconds(${seconds})`) };
  },
});
