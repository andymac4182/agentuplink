// Preloaded into every Node process of the check: sends the test's tunnel
// names, which no DNS has, to the server under test.  Everything above the
// socket (TLS, certificate names, HTTP, WebSockets) stays as it is.
"use strict";

const net = require("node:net");

const port = Number(process.env.T3_CONNECT_CHECK_PORT);
const domain = `.${process.env.T3_CONNECT_CHECK_DOMAIN}`;
const connect = net.Socket.prototype.connect;

net.Socket.prototype.connect = function (...args) {
  // Node passes either the options or its own [options, callback] pair.
  const holder = Array.isArray(args[0]) ? args[0] : args;
  const options = holder[0];
  if (typeof options === "object" && String(options?.host).endsWith(domain)) {
    holder[0] = { ...options, host: "127.0.0.1", port };
  }
  return connect.apply(this, args);
};
