# Attacks on the desktop app's end

A relay that does its worst to T3 Code's own encrypted connection (`apps/desktop/src/sealed` on the branch
`sealed-connections` of our fork), with the machine's real end behind it. For trials on one computer; it is no
review of the encryption.

- `storm.mjs [CONNECTIONS] [SEED]`: does one of sixteen things to one TLS record of each connection, 24 at a time.
  Each answer has to be whole and the right one, or an error. The app has to work again afterwards.
- `rude.mjs`: floods, huge messages, odd answers and silence below the encryption.
- `heal.mjs`: how long a silence at each stage lasts for the app.

Before: build `machine` (its `Cargo.toml` names the checkout of `claude/e2e-machine` that it uses), and make a
certificate for `localhost` as `k.pem` and `c.pem` here with `openssl req -x509`. Then:

    export T3CODE=/path/to/t3code HARD_MACHINE=/path/to/hard-machine NODE_EXTRA_CA_CERTS=$PWD/c.pem
    node storm.mjs 1200

Found on December 26, 2026, and fixed in `ff622099b5`: one changed byte right after the handshake ended the whole
app, and pings whose answers a relay never read piled up in it, some hundred megabytes in 15 seconds. Since then about 5,000
connections: no wrong or half answer, and no request arrived twice. A relay that goes silent costs 15 seconds
while a connection opens, and 25 once it is open.
