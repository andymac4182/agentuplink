# Check a change of network on a real Mac

`follow_network` becomes the default only after this check passes on a Mac that
really moves. It has two parts:

1. **[On the Mac alone](#1-on-the-mac-alone).** A disposable relay runs on the Mac
   itself. One command does it all, and the Mac's owner is needed for about
   5 minutes.
2. **[Against a relay elsewhere](#2-against-a-relay-elsewhere).** Only this shows
   that an HTTP/3 connection survives a move, and what a VPN does.

[`scripts/network-change-check.py`](../scripts/network-change-check.py) does the
measuring in both. It starts an exit node for each transport, calls a service
through each five times a second, takes each step once for all of them and prints
PASS or FAIL.

## 1. On the Mac alone

Build at the commit under test, and write the commit down. `redis-server` has to
be on the `PATH`.

```sh
cargo build --release --locked -p tunnel-relay
cargo build --release --locked -p tunnel-exit-node --features masque
cargo build --release --locked -p tunnel-test-harness --features fleet --example relay_fleet
scripts/network-change-mac.py --dry-run --out ~/network-check/dry
```

The dry run changes nothing on the Mac. All four lines have to say PASS before
anybody is asked for anything. It needs no live server and no account: the relay,
Redis, the service and all keys are made for the run and deleted after it.

| Part | Who | Command | Time |
| --- | --- | --- | ---: |
| Wi-Fi off for 10 seconds and on | nobody | `scripts/network-change-mac.py --only alone --out ~/network-check/alone` | 2 min |
| The same, and sleep with a timed wake | the owner types the Mac's password once | add `--wake` | 4 min |
| Phone and back, lid closed and opened | the owner | `scripts/network-change-mac.py --only asking --out ~/network-check/asking` | 5 min |

- **Turning Wi-Fi off cuts off every other program too,** a remote session
  included. Start the command so that it goes on without one, such as with
  `nohup`, and run nothing else on the Mac that needs the network or must not
  sleep.
- **The script says what to do and sees by itself that it is done.** Nothing has to
  be pressed after a change. The iPhone needs Personal Hotspot with **Allow Others
  to Join**, and the Mac should have joined it before.
- **macOS may ask** whether `tunnel-relay` may accept connections. Either answer
  will do, because only the Mac itself connects.

The exit nodes reach the relay at the Mac's own `.local` name. When the Mac moves,
the old address goes for both, and the exit has to notice, look the name up again
and get its place back from a relay that has not seen it leave. A fourth exit
node, `off`, has the setting off. It has to be late after each move, or the check
shows nothing.

**What this cannot show:** the relay moves too, so no HTTP/3 connection can follow
it, and `h3` may take as long as silence takes to end it. A VPN changes nothing
between the Mac and itself.

## 2. Against a relay elsewhere

You need a relay on a public address that runs the same commit with
`device_follow_network = true`, its UDP port open for HTTP/3, and a service behind
the exit node that answers with 200.

1. Make a directory for each transport: `ws`, `h2`, `h3`, and `off` for WebSocket
   with the setting off. Put the exit node's configuration into each as
   `client.toml`, with `transport = "websocket"`, `"masque-h2"` or `"masque"`, and
   `follow_network = true` under `[connection]`. Behind CloudFront only `ws` works.
   Each needs a device of its own.
2. Put the address of the service and its headers into `curl.txt` in each
   directory. Keep it out of the repository, because it holds a token:

   ```
   url = "https://relay.example.com/path"
   header = "authorization: Bearer ..."
   ```

3. Keep the Mac on power, and unplug any network cable. Then:

   ```sh
   scripts/network-change-check.py --exit-node target/release/tunnel-exit-node \
     --exit ws --exit h2 --exit h3 --exit off --control off \
     --relay relay.example.com:443 --hotspot --sleep --vpn "Work" \
     --out ~/network-check/elsewhere
   ```

`--vpn` takes the name of a VPN from System Settings and switches it by command, so
that part needs nobody. Leave it out without one.

## Pass marks

Time counts from the moment the relay can be reached again, because the calls
come from the same Mac. The script waits 75 seconds after each step, since a
session of less than a minute makes the exit wait longer before its next try.

| Step | Calls work again within | New sessions |
| --- | ---: | ---: |
| Wi-Fi off and on | 10 s | 0 or 1 |
| Wi-Fi to the phone, and back | 10 s | 0 or 1 |
| Sleep, and wake | 10 s | 0 or 1 |
| VPN on | 40 s | 0 or 1 |
| VPN off | 10 s | 0 or 1 |

- **Every step, every round:** no call fails in the last 15 seconds, and the exit
  node goes on running. Two new sessions for one change would mean that the old
  and the new connection take turns.
- **HTTP/3 should need no new session** for a move against a relay elsewhere. One
  is allowed: the phone's network may block UDP, or have no IPv6 where the Wi-Fi
  had it. On the Mac alone it gets 40 seconds for a move.
- **VPN on has the longer limit** because the Mac keeps its old address. A TCP
  connection may go on, or be cut off without notice. Then only 25 seconds of
  silence end it, with or without the setting.
- **`off` passes when it is late after a move.** For the other steps its result
  does not count.

**It passes when every line says PASS.** One round is enough to find a fault; add
`--rounds 3` before a release. Keep the output,
`steps.jsonl` and the commit. The logs hold device and session identifiers, so do
not publish them. A single FAIL is a finding: write it down, and do not repeat the
step until it passes.

## What was tried without a Mac

On 26 December `network-change-mac.py` ran on Linux, on a computer whose name moved
with its address. All four exit nodes ran at once, one round.

| Exit | `follow_network` | Move | 45 s without running |
| --- | --- | ---: | ---: |
| `ws` | on | 5.7 s | 0.6 s |
| `h2` | on | 6.9 s | 0.9 s |
| `h3`, whose relay moved too | on | 29.8 s | 0.9 s |
| `off` | off | 31.4 s, as it should | not run |

Against a relay that stays, `h3` kept its connection through both moves and no
call failed.

A stopped program is not a sleep: on a Mac the program's own clock stands still
too. Only the real check shows that. The last column is from an earlier run of
[`network-change-check.py`](../scripts/network-change-check.py).
