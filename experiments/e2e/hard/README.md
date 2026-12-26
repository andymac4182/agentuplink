# Attacks on the desktop app's end

A relay that does its worst to T3 Code's own encrypted connection (`apps/desktop/src/sealed` on the branch
`sealed-connections` of our fork), with the machine's real end behind it. For trials on one computer; it is no
review of the encryption.

- `storm.mjs [CONNECTIONS] [SEED]`: does one of sixteen things to one TLS record of each connection, 24 at a time.
  Each answer has to be whole and the right one, or an error. The app has to work again afterwards.
  `STRIP=1` makes the relay drop what the app says with its request.
- `rude.mjs`: floods, huge messages, odd answers and silence below the encryption.
- `heal.mjs`: how long a silence at each stage lasts for the app.
- `crowd.mjs [STRANGERS]`: strangers who come back without end, and an app 170 ms away that links and comes back
  meanwhile, with its pass and without.
- `direct.mjs`: the ways to one machine, at its own address and through a server between, with
  `tunnel-exit-node direct` and the Mac app's own code: at home, away, a wrong machine at the address, a changed
  key, moves in the middle of work, and a network that changes all the time. Linux, as root.
- `direct-speed.mjs`: plain http, encrypted and direct, and encrypted by a server 80 ms away.
- `sizes.mjs`: what crosses the network for a chat, with encryption off, on, and with other ways to compress.
- `speed.mjs`: time to the first byte and for 5 MB each way, plain and sealed, on a pretended road.

Before: build `machine` (its `Cargo.toml` names the checkout of `claude/e2e-machine` that it uses), and make a
certificate for `localhost` as `k.pem` and `c.pem` here with `openssl req -x509`. Then:

    export T3CODE=/path/to/t3code HARD_MACHINE=/path/to/hard-machine NODE_EXTRA_CA_CERTS=$PWD/c.pem
    node storm.mjs 1200

Found on December 26, 2026, and fixed in `ff622099b5`: one changed byte right after the handshake ended the whole
app, and pings whose answers a relay never read piled up in it, some hundred megabytes in 15 seconds. Since then about 5,000
connections: no wrong or half answer, and no request arrived twice. A relay that goes silent costs 15 seconds
while a connection opens, and 25 once it is open.

## Sizes and speed

December 26, 2026, one computer, a debug build, a pretended road of 20 Mbit/s with the relay beside the machine.
These are no figures from a real distance.

| Milliseconds to the first byte, by round trip | 0 | 30 | 80 |
| --- | --- | --- | --- |
| Plain, new connection | 11 | 98 | 249 |
| Sealed before `x-sealed-hello`, new connection | 28 | 175 | 423 |
| Sealed now, new connection | 22 | 142 | 341 |
| Plain, open connection | 3 | 31 | 81 |
| Sealed, open connection | 4 | 32 | 83 |

5 MB of program text at 80 ms, either way: 2.1 s plain, 2.1 s sealed without zstd, 0.6 s sealed with zstd. What the
relay's own zstd does to the plain one is not in here.

A chat of 4,000 small messages (2.9 MB) is 501 KB plain and 639 KB sealed; a long chat in one message is 206 and
207 KB. T3 Code's own WebSocket compression does that, and nothing is packed twice.

After zstd inside and the shorter opening, 1,200 more connections of `storm.mjs`: no wrong or half answer.

With the pass, 900 connections and 200 with `STRIP=1`: the same. Against 160 strangers, some 7,000 connections a second,
the app linked and came back 12 times of 12. Without a pass it got in 0 times of 44.
