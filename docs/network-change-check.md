# Check a change of network on a real Mac

`follow_network` becomes the default only after this check passes on a Mac that
really moves. So far it has run on simulated networks. It takes about
25 minutes for each transport, and a person has to be there: for the phone, for
the sleep, and for the keychain if it asks.

[`scripts/network-change-check.py`](../scripts/network-change-check.py) starts the
exit node, calls a service through it ten times a second, takes each step, and
prints PASS or FAIL.

## What you need

- **A relay on a public address** with this code and `device_follow_network = true`.
  A relay on the Mac or at home does not do: the first never sees the Mac move,
  and the phone's network cannot reach the second. HTTP/3 needs the relay's UDP
  port open too. Without that, check WebSocket only.
- **A service behind the exit node** that answers a GET with 200.
- **An iPhone** with Personal Hotspot on and **Allow Others to Join**, which the Mac
  has joined before.
- **A VPN** in System Settings, for steps 4 and 5. Leave them out without one.

No other exit node may run with the same device key.

## Prepare

1. Build at the commit under test, and write the commit down. The relay has to run
   the same commit.

   ```sh
   cargo build --release --locked -p tunnel-exit-node --features masque
   git rev-parse HEAD
   ```

2. Copy the exit node's configuration once for each transport: `ws.toml` with
   `transport = "websocket"`, `h2.toml` with `"masque-h2"` and `h3.toml` with
   `"masque"`. Behind CloudFront only `ws.toml` works. Give each this:

   ```toml
   [connection]
   follow_network = true
   ```

3. Make `off.toml`, a copy of `ws.toml` with `follow_network = false`.
4. Put the headers that the service needs into `headers.txt`, one on each line.
   Keep the file out of the repository, because it holds a token. Check it:

   ```sh
   URL=https://relay.example.com/path     # answered by the service
   RELAY=relay.example.com:443            # any TCP port of the relay
   curl -sf -H @headers.txt "$URL" -o /dev/null && echo works
   ```

5. Keep the Mac on power, close other VPNs, and unplug any network cable.

## Run

First show that the check can fail. With the setting off, both moves must say
FAIL, with calls back about 25 to 35 seconds after the network:

```sh
check() {
  scripts/network-change-check.py --exit-node target/release/tunnel-exit-node \
    --url "$URL" --relay "$RELAY" --curl 'curl -H @headers.txt' "$@"
}
check --config off.toml --rounds 1 --wifi "Home" --hotspot "Phone" --out ~/network-check/off
```

Then each transport, three rounds:

```sh
for t in ws h2 h3; do
  check --config $t.toml --wifi "Home" --hotspot "Phone" --sleep --vpn "Work" \
    --out ~/network-check/$t
done
```

If macOS refuses to join by command, add `--by-hand`, and the script asks for each
change. To sleep, choose **Sleep** in the Apple menu, wait 90 seconds, wake the Mac,
unlock it and press Return.

## Pass marks

Time counts from the moment the relay can be reached again, because the calls
come from the same Mac. The script waits 75 seconds after each step, since a
session of less than a minute makes the exit wait longer before its next try.

| Step | Calls work again within | New sessions |
| --- | ---: | ---: |
| 1. Wi-Fi to the phone | 10 s | 0 or 1 |
| 2. Phone to Wi-Fi | 10 s | 0 or 1 |
| 3. Sleep for more than a minute, and wake | 10 s | 0 or 1 |
| 4. VPN on | 40 s | 0 or 1 |
| 5. VPN off | 10 s | 0 or 1 |

- **Every step, every round:** no call fails in the last 15 seconds, and the exit
  node goes on running. Two new sessions for one change would mean that the old
  and the new connection take turns.
- **HTTP/3 should need no new session** in steps 1, 2 and 5. One is allowed: the
  phone's network may block UDP, or have no IPv6 where the Wi-Fi had it.
- **VPN on has the longer limit** because the Mac keeps its old address. A TCP
  connection may go on, or be cut off without notice. Then only 25 seconds of
  silence end it, with or without the setting.

**It passes when all 15 steps of each transport say PASS** and the run with the
setting off said FAIL for both moves. Keep the output, `steps.jsonl` and the
commit. `exit-node.log` holds device and session identifiers, so do not publish
it. A single FAIL is a finding: write it down, and do not repeat the step until it
passes.

## What was tried without a Mac

On 26 December the script ran against a real relay on Linux, one round for each
transport. The machine got another address twice, and the exit node and the script
were stopped together for 45 seconds.

| Transport | `follow_network` | First move | Second move | After the stop |
| --- | --- | ---: | ---: | ---: |
| WebSocket | on | 6.4 s | 4.3 s | 0.6 s |
| HTTP/2 | on | 6.6 s | 6.4 s | 0.9 s |
| HTTP/3 | on | 0.0 s, no new session | 0.0 s, no new session | 0.9 s |
| WebSocket | off | 32.0 s, FAIL | 31.3 s, FAIL | not run |

A stopped program is not a sleep: on a Mac the program's own clock stands still
too. Only the real check shows that.
