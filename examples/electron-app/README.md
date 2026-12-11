# Sample: an Electron application that keeps a device connected

A minimal Electron application that runs the agentuplink client through
`@agentuplink/client-napi`. The client dials out to the relay by itself,
reconnects by itself, and serves what the device exports; the application
only has to start it, hand it the device's credentials, and stop it in order.

| File | What it is |
|---|---|
| `main.js` | The main process: single-instance lock, credentials, the utility process, an ordered stop before quitting, reconnect after sleep. |
| `tunnel-worker.js` | The utility process: the client and nothing else. |
| `client.example.toml` | The client profile, every field explained. |
| `package.json`, `package-lock.json` | Electron 45.6.1, pinned. The lock does not list `@agentuplink/client-napi` yet, because that package is installed from a tarball until it is published. |

The sample opens no window. `main.js` marks where yours goes.

Supported: macOS (arm64, x64), Windows x64, and Linux with glibc 2.28 or
later (x64, arm64). The addon is an N-API library: it is **not** rebuilt for
Electron, and `electron-rebuild` is not needed.

The reference for everything here is [docs/embedding.md](../../docs/embedding.md).

## Install

The package is not on the npm registry yet. Install the tarball you were
given:

```sh
npm install ./agentuplink-client-napi-0.1.0.tgz
```

That also installs Electron from the lock file. The addon package has no
install script and no dependencies.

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
it in the operating system's credential store; `readClientOptions` in
`main.js` shows where `safeStorage` goes. The client takes the PEM text and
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
- **Call `process.exit()` in the worker after `wait()` settles.** An Electron
  utility process does not exit by itself.
- **Call `reconnectNow()` on `powerMonitor`'s `resume`** (and when a renderer
  reports `online`).
- **Do not restart the client in a loop.** It already retries everything that
  can be retried. When `wait()` rejects, show the `code`.
- **A `Client` is single-use.** To connect again after it ended, start a new
  worker (or call `startClient` again).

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
