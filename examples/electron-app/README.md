# Sample: an Electron application that keeps a device connected

A minimal Electron application that runs the agentuplink client through
`@agentuplink/client-napi`. The client dials out to the relay by itself,
reconnects by itself, and serves what the device exports; the application
only has to start it, hand it the device's credentials, and stop it in order.

| File | What it is |
|---|---|
| `main.js` | The main process: single-instance lock, credentials, the utility process, an ordered stop before quitting, reconnect after sleep. |
| `client-host.js` | The main-process lifecycle controller and `createElectronClientHost` factory. |
| `client-diagnostics.js` | The allowlist for worker messages and log fields. |
| `tunnel-worker.js` | The utility process: the client and nothing else. |
| `client.example.toml` | The client profile, every field explained. |
| `package.json`, `package-lock.json` | Electron 45.7.0, pinned. The manifest pins the client's exact workspace version; the unpublished client is added to a copy of the lock by `scripts/napi-install.cjs`. |

The sample opens no window. `main.js` marks where yours goes.

Supported: macOS (arm64, x64), Windows x64, and Linux with glibc 2.28 or
later (x64, arm64). The addon is an N-API library: it is **not** rebuilt for
Electron, and `electron-rebuild` is not needed.

The reference for everything here is [docs/embedding.md](../../docs/embedding.md).

## Install

The package is not on the npm registry yet. From the application directory,
install the verified tarball (the installer keeps the manifest's exact
version and records the local archive in `package-lock.json`):

```sh
node /path/to/agentuplink/scripts/napi-install.cjs \
  --project . \
  --client-tarball ./agentuplink-client-napi-0.1.0.tgz \
  --checksums ./SHA256SUMS
```

`--checksums` is the workflow artifact's sidecar; omit it for a tarball you
just made locally.

That also installs Electron from the lock file. The addon package has no
install script and no dependencies. Keep `vendor/agentuplink-napi/` with the
lock file so a later `npm ci` remains bound to the checked tarball.

## Configure

The application reads four files from one directory: Electron's `userData`
directory by default, or the directory `AGENTUPLINK_CONFIG_DIR` names.

| File | What it is |
|---|---|
| `client.toml` | The profile: copy `client.example.toml` and fill it in. |
| `device-cert.pem` | The device's certificate chain, issued by the device CA the relay trusts for this `device_id`. |
| `device-key.pem` | The device's private key. |
| `relay-ca.pem` | The CA your server's public TLS certificate chains to. The client trusts this and nothing else; it does not use the system's root store. |

The device, its certificate and the service it exports must exist in the
relay's catalog ([docs/operator.md](../../docs/operator.md) describes how a
device is enrolled and what its certificate must contain).

Reading the key from a file keeps the sample short. In your application keep
it in the operating system's credential store; replace `readClientOptions` in
`main.js` with a reader for your protected credential store. The client takes the PEM text and
never reads a credential from disk itself.

## Run

```sh
AGENTUPLINK_CONFIG_DIR=/path/to/config npm start
```

The application logs one JSON line per event on stdout. A healthy start ends
with `ready`, then `status` lines as the session changes:

```text
{"at":"...","type":"ready","sessionId":"...","epoch":1,"generation":1,...}
```

While the relay cannot be reached you see `disconnected` and `backoff` lines
with a `code`; the client keeps trying. `client_ended` with `"ok":false` and
a `code` is terminal: `CREDENTIAL_ERROR` means the device must be enrolled
again, not restarted. The codes are listed in
[docs/embedding.md](../../docs/embedding.md#lifecycle).

To quit in order from outside (an updater, an uninstaller, a script), launch
it again with `--quit`:

```sh
npx electron . --quit
```

The running instance logs `quit_requested`, `stop_requested`, the client's
`stopped` event, `client_ended` with `"ok":true`, and exits 0. Quitting from
the menu or with Cmd-Q goes through the same ordered stop.

## Moving this into your application

- **Run the client in a `utilityProcess`,** as here, not in the main process
  or a renderer.
- **Take `app.requestSingleInstanceLock()` first.** Two clients with one
  device identity fight over the device; the second is refused `OWNER_BUSY`.
- **Pass credentials over the message port,** not through the environment or
  the command line.
- **Hold `before-quit`** until the worker has exited, with a bound. Without
  it the device vanishes instead of leaving, and the relay keeps it owned for
  up to about 30 s.
- **Deliver the final result before calling `process.exit()`.** A queued
  message can be lost if the worker exits immediately. The host replies to
  `ended` or a terminal `failed` with `terminal-received`. The worker exits
  unsuccessfully if the receipt is missing after 1.5 seconds. The host
  still waits for the worker to exit before replacing it. This receipt
  confirms only local delivery and says nothing about upstream requests.
- **Call `reconnectNow()` on `powerMonitor`'s `resume`** (and when a renderer
  reports `online`).
- **Do not restart the client in a loop.** It already retries everything that
  can be retried. When `wait()` rejects, show the `code`.
- **A `Client` is single-use.** To connect again after it ended, start a new
  worker (or call `startClient` again).

## Rotate device credentials

Start the controller from your trusted main process. Keep the worker, its message port and the credential store out of renderer IPC.

```js
const { createElectronClientHost } = require('./client-host')
const host = createElectronClientHost()
host.on('event', event => {
  if (event.type === 'ready') console.log('Connected at epoch', event.epoch)
})
async function connect({ profileToml, certificatePem, privateKeyPem, serverCaPem }) {
  await host.start({ profileToml, certificatePem, privateKeyPem, serverCaPem })
}
```

Before expiry, generate a fresh key on the device using `createDeviceCsr(deviceId)` in a trusted utility process. Send only the CSR to your issuer and wait for your Node server to confirm [the new registration](../../docs/embedding-guide.md#renew-the-same-device-before-expiry).

The controller asks the active worker to run `client.preflightCredentials(nextOptions)`. The native client checks the candidate in memory using the same cryptography as the tunnel. Electron's built-in crypto can reject valid ML-DSA-65 key encodings. Only a matching approval allows the controller to drain the current worker. An invalid pair or a missing reply leaves the current worker in place. The check uses the status timeout (two seconds by default). A second check returns `REPLACEMENT_BUSY` until the previous worker reply arrives or that worker exits. A late reply cannot switch credentials.

Keep `profileToml` unchanged for a credential switch. For a different profile, stop the existing worker and start the new configuration explicitly. Pause new work and call `await host.replaceCredentials(nextOptions)`. This stops the old worker before starting the new one. Wait for a fresh `ready` event to confirm admission. A timeout or unexpected disconnect can leave application work with an unknown outcome. Confirm the result before resubmitting any operation with side effects.

On logout, call `await host.stop()` to cancel a pending replacement and wait for the current worker to exit. A state listener can also request a stop during startup. Handle the pending start's `CANCELLED` rejection, or `HOST_CLOSED` if you used `close()`. Calls to `stop()` during the same worker's shutdown share its completion. Starting again after a stop creates a new worker.

Use `host.refreshStatus()` for a new status snapshot, `host.reconnectNow()` after resume and `await host.close()` before quitting. A first launch with `--quit` exits without reading credentials. A second launch with `--quit` tells the existing instance to stop.

## Packaging

This sample has no packager among its dependencies (this repository's
licence policy does not admit their dependency trees; your project decides
for itself). Nothing below is run by this repository's CI. With
electron-builder, the `build` section of your `package.json` needs the
native library outside the archive:

```json
{
  "build": {
    "appId": "com.example.yourapp",
    "asarUnpack": ["**/*.node"]
  }
}
```

- **`asarUnpack` is required in practice.** Left inside `app.asar` the
  library still loads, but from a copy Electron extracts to a temporary
  file, which is not the file you signed. Unpacked, the package needs no
  other change: Electron redirects the path to `app.asar.unpacked`.
- **Sign the library with your application's identity** before the bundle is
  sealed (macOS: check with `codesign -dv` on the unpacked `.node` file), so
  that the hardened runtime's library validation can stay on. This
  repository has no signing identity and has not tested a signed build.
- **`tunnel-deadman`:** only if the device exports something that starts
  child processes. Ship that executable unpacked as well and set
  `TUNNEL_DEADMAN_BIN` to its unpacked path before starting the client.
  The echo export used here starts none.

What has and has not been verified about packaged applications, code signing
and the hardened runtime is in
[docs/embedding.md](../../docs/embedding.md#the-packaged-cases).

## What this sample is not

There is no window, no tray icon, no enrolment flow and no update
mechanism, and the private key is read from a plain file. It is checked by
`scripts/napi-samples-verify.sh`, which runs `main.js` and
`tunnel-worker.js` unmodified from an installed tarball;
[examples/README.md](../README.md) says how to run it and what it proves.
