# T3 Connect: what has to hold before anyone is invited

One list for the whole path, from an invitation to a server that restarts.
Nobody but the operator gets an invitation to a relay until every line has passed
on that relay.

| Column | Where a line was tried |
| --- | --- |
| **AWS** | The deployed demo: real CloudFront, DNS, certificates and devices |
| **Copy** | The demo as `deploy/aws` lays it out, with its scripts and Redis settings, on one Linux machine. Stand-ins take the place of CloudFront, DNS and AWS's own services |
| **Check** | [`scripts/t3-connect/accept.mjs`](../scripts/t3-connect/accept.mjs), which anyone can run. It has the same stand-in for CloudFront |

`yes` passed, `no` failed, `open` was not tried there, and `—` cannot be shown
there. In the last two, T3 Code's own host and client library run from a checkout
of [our fork](https://github.com/andymac4182/t3code), and passkeys are made in
software. No app has a screen there. Results are from 26 December 2026, a relay
built from `7c38717d` and T3 Code `459857a9`; the copy ran `2bd98b22` and T3 Code
`71e1e655`. Every line of the check passed again later that day with the published
files of `v0.1.0-main.51872468459.634a94ffe06f`, the first release in which line 24
passes, and line 24 on the copy too.

T3 Connect answers on the AWS demo, behind the real CloudFront, since 26
December. The [six questions](../deploy/aws/t3-connect-check.sh) put to it there
passed: its addresses, what it refuses, and that a machine can open a WebSocket.
None of them is a line of this list. Nobody has signed in there yet.

## Signing in

| | Line | What proves it | AWS | Copy | Check |
| --- | --- | --- | --- | --- | --- |
| 1 | An invitation adds a passkey, once | The second use of a link is refused | open | yes | yes |
| 2 | The passkey signs a person in again | A new sign-in without an invitation | open | yes | yes |
| 3 | A real passkey does both | A phone or laptop, in its browser, with its own prompt | open | — | — |
| 4 | The desktop and phone apps sign in | Each app, built from the fork, comes back from its browser signed in | open | — | — |

## Machines

| | Line | What proves it | AWS | Copy | Check |
| --- | --- | --- | --- | --- | --- |
| 5 | `t3 connect link` links a machine and it comes online | T3 Code lists it, and its client calls it over its WebSocket | open | yes | yes |
| 6 | The same on a Mac, with the released files | The connector of the release, as macOS lets it run | open | — | — |
| 7 | A pairing code adds an app without an account, once | The second use is refused | open | yes | yes |
| 8 | Web, desktop and phone open the machine and work on it | A turn with an agent, a terminal and a diff, in each | open | — | — |

After a new machine's first `t3 serve`, up to 30 seconds pass before it is
online: T3 Code waits a random time, so that many machines do not register at
once. It does not wait when it starts again on the same port.

## Two people in one tenant

| | Line | What proves it | AWS | Copy | Check |
| --- | --- | --- | --- | --- | --- |
| 9 | Each sees only their own machine | Both lists | open | yes | yes |
| 10 | Neither gets to the other's | Status, connect and unlink with the other's machine id are refused, and its address says `authenticated: false` | open | yes | yes |
| 11 | A person who is removed loses everything at once | What they had open closes within 10 seconds. Signing in, listing and connecting are refused | open | yes | yes |
| 12 | Nobody else loses anything by it | The other person's app works again at once | open | yes | yes |

For line 12: the relay cannot tell whose an open connection is, so a removal ends
every open connection of the tenant. The apps open theirs again by themselves,
which took under two seconds.

## Size

| | Line | What proves it | AWS | Copy | Check |
| --- | --- | --- | --- | --- | --- |
| 13 | A long conversation opens and is read to its beginning | 200 messages, 12 MB: its end shows within a second, all of it within five | open | yes | yes |
| 14 | A file of 50 MiB, the largest T3 Code takes here, is uploaded | The host takes it. One of 60 MiB is refused with a reason | open | yes | yes |
| 15 | An app stays usable when it is left open for a day | Past the hour a sign-in token lasts, and the 24 hours a stream may | open | — | — |

## When things break

An app is open with a terminal that counts. Nobody helps. The app has to work
again within 60 seconds, and the terminal has to have gone on. The time is how
long that took after the fault was over, in the check.

| | Line | Took | AWS | Copy | Check |
| --- | --- | --- | --- | --- | --- |
| 16 | The relay restarts | 2 s | open | yes | yes |
| 17 | CloudFront closes every connection | 2 s | open | yes | yes |
| 18 | The exit node on a machine is killed | 2 s | open | yes | yes |
| 19 | T3 Code's host is killed and started again; it keeps its address | — | open | yes | yes |
| 20 | A machine has no network for 20 s, and for 100 s | 2 s | open | yes | yes |
| 21 | A machine sleeps for 60 s | 3 s | open | open | yes |
| 22 | A phone changes from Wi-Fi to mobile data, and a laptop's lid is closed | — | open | — | — |
| 23 | Redis restarts and keeps its data | 2 to 12 s | open | yes | yes |
| 24 | The server restarts: Redis and the relay | 2 to 29 s | open | yes | yes |
| 25 | An unattended package upgrade on the server | — | open | — | — |

- **Line 23** needs `redis_restart_continuity_seconds` in `relay.toml`. `prepare.py`
  and `t3-connect.sh enable` set it since 26 December. A relay that was set up
  before has to be given it.
- **Line 24** was M6-C82 in [tasks.md](tasks.md), which took the AWS demo down
  from 24 to 26 December, when an automatic upgrade restarted both. It passes
  with the file in which a relay keeps its last token. `install-services.sh` and
  `t3-connect.sh enable` set it up, `enable` also on a server that has T3 Connect
  already. By hand it takes [these settings](operator.md#an-existing-server).
  Without them an operator runs
  `rebind-redis-run --redis-restarted-in-place`.

## Only the deployed relay or a real device can show

Lines 3, 4, 6, 8, 15, 22 and 25. Of the others, CloudFront, DNS, the
certificates and their renewal, and the release's own build for the server's
processor are new there, so every line is run again on it.

## Run the check

It needs what [`verify.mjs --cloudfront`](t3-connect.md#how-it-is-tested) needs,
and `redis-server` in place of a running Redis. It takes about six minutes.

```sh
cargo build --locked -p tunnel-relay -p tunnel-exit-node
node scripts/t3-connect/accept.mjs ../t3code                # everything
node scripts/t3-connect/accept.mjs ../t3code redis reboot   # joining, and these parts
```

The parts are `use`, `breaks`, `redis`, `remove` and `reboot`.
