# @agentuplink/client-napi

Run the agentuplink tunnel client inside a Node or Electron application. The client dials the relay itself and keeps the device connected (reconnect, backoff, rotation) until you stop it. Credentials are passed as PEM text and held in memory only.

A native addon (napi-rs) with the prebuilt library for each supported platform inside the package: no install script, no dependencies, nothing downloaded at install time, and no rebuild for Electron.

## Install

Use matching, checksum-verified archives from the same build for the client
and relay. For a pinned example lockfile use the [archive installer](https://github.com/andymac4182/agentuplink/blob/main/scripts/napi-install.cjs).
For a new application with a local tarball run the following command.

```sh
npm install --save-exact ./agentuplink-client-napi-0.1.0.tgz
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

The packaged client supports WebSocket (default) and [MASQUE over HTTP/3
or HTTP/2](https://github.com/andymac4182/agentuplink/blob/main/docs/device-transports.md).
For a direct mTLS relay with MASQUE enabled, set `transport = "auto"`
in the profile’s `[connection]` table. Embedded key proof and explicit
proxies use WebSocket. For a local Cargo build, enable `client-napi/masque`.

## Device credentials

The Node client reads the device credentials supplied in memory. It rejects
`[viewer_mtls]` and `gateway_credential_file` during startup and credential
preflight. For an exit that needs an additional gateway identity, use the
[Rust host or CLI](https://github.com/andymac4182/agentuplink/blob/main/docs/gateway-credentials.md).

In the trusted utility process, `createDeviceCsr(deviceId)` generates
an ML-DSA-65 key and returns
`{ privateKeyPem, csrPem }`. Protect the pending key on the device and
send only the CSR to your authenticated issuer. Register the issued
certificate on the relay before switching. Run
`client.preflightCredentials(nextOptions)` in the trusted utility process
to check the replacement locally. A failure throws and leaves the client
running. Stop the client, await its
exit and start a fresh one with the new pair. A new `ready` event confirms
admission. See the [Electron sample](https://github.com/andymac4182/agentuplink/tree/main/examples/electron-app#rotate-device-credentials).

The native addon handles the key through AWS-LC. Node 20 can load the
addon even though its own `node:crypto` cannot parse the ML-DSA-65 key.
Keep the key in the trusted process and pass its PEM directly to the addon.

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
