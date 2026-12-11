# @agentuplink/relay-napi

Embed the agentuplink relay in an existing Node web server. Your server keeps its public HTTP listener and routes; the relay opens no public listener of its own and is handed the tunnel traffic. It runs in cluster mode against a shared Redis, as the standalone `tunnel-relay` does.

A native addon (napi-rs) with the prebuilt library for each supported platform inside the package: no install script, no dependencies, nothing downloaded at install time.

## Install

```sh
npm install @agentuplink/relay-napi
```

## Use

```js
const http = require('node:http')
const { EmbeddedRelay } = require('@agentuplink/relay-napi')

async function main() {
  const relay = await EmbeddedRelay.start('relay.toml') // a relay ServeConfig with an [embedded] table
  const server = http.createServer((req, res) => relay.handleRequest(req, res))
  server.on('upgrade', (req, socket, head) => relay.handleUpgrade(req, socket, head))
  server.listen(8080)
  process.on('SIGTERM', async () => { server.close(); await relay.shutdown(); process.exit(0) })
}
main()
```

Also on the running relay: `relay.pathPrefix` and `relay.wellKnownPath` (where it is mounted, from the configuration), `await relay.ready()` (what its `/readyz` answers), `await relay.metrics()` (Prometheus text for a listener of your own), `await relay.reloadPeerKeys()`, and `relay.stopped`. Both handlers take a last argument `{ headers, removeHeaders }` that replaces or removes request headers before the relay sees them, which is how the caller's credentials are swapped for the token the relay accepts. A rejected `start` carries a `code`: `MEMBERSHIP_NOT_READY` (retry), `CATALOG_UNAVAILABLE`, `CONFIG_ERROR` or `START_FAILED`.

Mount the relay before anything that reads request bodies. The configuration file, the load balancer requirements, shutdown and every error the wrapper produces are in the [embedding guide](https://github.com/andymac4182/agentuplink/blob/main/docs/embedding-guide.md) and the [reference](https://github.com/andymac4182/agentuplink/blob/main/docs/embedding.md).

## Supported platforms

| Platform | `process.platform`-`process.arch` |
|---|---|
| macOS, Apple silicon | `darwin-arm64` |
| macOS, Intel | `darwin-x64` |
| Linux x86-64, glibc 2.28 or later | `linux-x64` |
| Linux arm64, glibc 2.28 or later | `linux-arm64` |

Node 20 or later. Not supported: Windows (the relay does not run there) and musl Linux such as Alpine. On an unsupported platform `require` throws an `Error` whose `code` is `UNSUPPORTED_PLATFORM`.

The package loads only a library inside its own directory. No environment variable or option names another one.

## Licence

MIT
