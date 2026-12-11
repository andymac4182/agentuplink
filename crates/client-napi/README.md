# @agentuplink/client-napi

Run the agentuplink tunnel client inside a Node or Electron application. The client dials the relay itself and keeps the device connected (reconnect, backoff, rotation) until you stop it. Credentials are passed as PEM text and held in memory only.

A native addon (napi-rs) with the prebuilt library for each supported platform inside the package: no install script, no dependencies, nothing downloaded at install time, and no rebuild for Electron.

## Install

```sh
npm install @agentuplink/client-napi
```

## Use

```js
const { startClient } = require('@agentuplink/client-napi')

const client = startClient(
  { profileToml, certificatePem, privateKeyPem, serverCaPem },
  (event) => console.log(event.type), // ready, status, disconnected, backoff, reconnecting, reconnected, stopped
)
client.wait().then(
  () => process.exit(0), // stop() was called
  (error) => { console.error(error.code); process.exit(1) }, // a terminal cause
)
process.on('SIGTERM', () => client.stop())
```

In Electron, load the package in a `utilityProcess`, not the main process, and unpack `**/*.node` from the asar archive. The profile, the events, the cause codes and Electron packaging are in the [embedding guide](https://github.com/andymac4182/agentuplink/blob/main/docs/embedding-guide.md) and the [reference](https://github.com/andymac4182/agentuplink/blob/main/docs/embedding.md).

## Supported platforms

| Platform | `process.platform`-`process.arch` |
|---|---|
| macOS, Apple silicon | `darwin-arm64` |
| macOS, Intel | `darwin-x64` |
| Linux x86-64, glibc 2.28 or later | `linux-x64` |
| Linux arm64, glibc 2.28 or later | `linux-arm64` |
| Windows x86-64 | `win32-x64` |

Node 20 or later, or an Electron whose Node is. Not supported: Windows on arm64 and musl Linux such as Alpine. On an unsupported platform `require` throws an `Error` whose `code` is `UNSUPPORTED_PLATFORM`.

The package loads only a library inside its own directory. No environment variable or option names another one.

## Licence

MIT
