# T3 Code as a service of the HTTP proxy

The owner asked for one HTTP proxy with settings, and no path of T3 Code's own.
This compares the two paths that exist, says what moves, what stays and what
goes, and in which order. The first version is in the code and off until a
tenant's file has [`[http_proxy]`](public-services.md#as-a-service-of-the-http-proxy).

## Where T3 Code's traffic goes today

A request for a public address does not use `http-proxy-v1`. The relay opens a
stream for each connection to the service, in the profile `byte-stream-v1`, and
speaks HTTP/1.1 inside it. That path is not T3 Code's: every public address
uses it. It exists because the HTTP proxy refused much of what a browser or an
app sends.

`crates/t3-connect` is not a path for traffic. It is T3 Code's own API: how a
person signs in from its apps, links a machine, sees which are online and gets
an alert. An HTTP proxy has no settings for that, so it stays an adapter.

## Comparison

| | `byte-stream-v1` | `http-proxy-v1` before | With `pass_through` |
| --- | --- | --- | --- |
| Headers | Any | A list, at most 32 fields and 8 KiB | Any end-to-end header, at most 128 fields and 16 KiB |
| `Authorization`, DPoP | Reach the service | Taken by the relay | Reach the service |
| Cookies | Yes | A setting | Yes |
| Paths and queries | Any | No `%2F`, `//`, `@`, `:`, and no `token=` | Any, up to 8 KiB each |
| `Content-Encoding` | Any | Refused | Any, unread |
| Bodies | Any size | Up to 1 GiB | Up to 1 TiB, or a limit you set |
| WebSockets | Yes, any upgrade | A setting | A setting; other upgrades are not passed on |
| Streaming answers | Yes, for a day | Yes, for the deadline | Yes, for a day |
| Methods | Any | GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS | The same seven |
| Who may call | Checked when a connection opens | Checked for every request | Checked for every request |
| Connections to the service | Kept by the relay for 4 s, across the tunnel | Kept by the device for 2 s, beside the service | As before |
| A service that closed a kept connection | The relay learns of it a trip later, and repeats a safe request | The request fails | The device sees it at once, and repeats a safe request |
| Resuming after a drop | The session's, the same for both | The same | The same |
| Compression in the tunnel | Not possible without looking inside the stream | zstd for bodies, for a service that has it switched on | The same, on by default. `http_body_zstd = false` in the tenant's file turns it off. Sign-in and token bodies, and bodies that have a coding already are left alone |
| Limits by request, errors by code | No: the relay sees bytes | Yes | Yes |

A terminal comes back the same way on both: a lost data socket is replaced
below either profile, and when the session itself ends, T3 Code opens a new
WebSocket and its own protocol resumes.

### Round trips

Measured by `slow_link.rs`: a device whose bytes take 100 ms each way, in round
trips of 200 ms. The first pair is a device from before it asked for
[wide windows](public-services.md) (T3C-58), the second one as it joins now.

| | Byte stream, before | HTTP proxy, before | Byte stream | HTTP proxy |
| --- | --- | --- | --- | --- |
| GET after a pause | 3.5 | 2.3 | 3.3 | 2.5 |
| GET just after another | 1.2 | 1.5 | 1.9 | 1.5 |
| Small POST just after a GET | 1.3 | 2.5 | 1.5 | 1.3 |
| WebSocket just after a request | 3.7 | 2.5 | 3.5 | 2.5 |
| WebSocket after a pause | 3.3 | 2.3 | 3.5 | 2.3 |
| 2 MiB there and back | 43.9 | 45.0 | 6.0 | 4.6 |

The proxy saves a round trip whenever nothing is open yet. The wide windows
matter far more for large bodies, on either path, and only their profile lets a
small POST travel with its opening.

## What moves, stays and goes

| | What |
| --- | --- |
| Becomes a setting | `pass_through` and `websockets` of a service of the HTTP proxy. For T3 Code that is all of `[http_proxy]` |
| Stays, for T3 Code only | `crates/t3-connect`: its API, linking, activity and alerts. They are its contract, not proxying |
| Stays, for every public address | Names, sign-in at the relay, joining, shares, held webhooks, `x-forwarded-*` |
| Goes at the end | `io.rs` and most of `profile.rs` in `tunnel-connector`; the connection pool and `Line` in `tunnel-public/src/edge.rs`; `handler.rs` in the device's `connector`; `idle_timeout_seconds` and `idle_connections` |
| Names left over | `t3-origin`, `t3md_` and two help texts in `tunnel-public`. The first two are in certificates, DNS and tokens in use, so new names have to be accepted beside them |

Moving the origin of a device that is connected (`/origin`) still uses the
byte-stream service, so that has to move before the profile can go.

## How it works

1. A device says in its request to join which kind of proxy service it knows
   (`httpProxy: 1`). An older relay ignores that.
2. If the tenant has `[http_proxy]`, the relay adds an ordinary
   `http-proxy-v1` service for the device to the catalog, with the tenant's
   settings, and names it in its answer. An older device never gets one.
3. The device exports both services, with the same loopback origin. The proxy
   service is what a configuration file would describe.
4. The relay notes in the grant for the device's byte streams which proxy
   service it took. The edge sends a request to that service if it is the one
   that the tenant's settings ask for, and otherwise opens a byte stream.
5. The edge calls the same routes as a relay that is only an HTTP proxy. It
   names the service in an attachment that exists only inside the process, so
   the client's own `Authorization` and headers stay as they are. The
   credential, the grant and the limits are checked as for any consumer.

So no machine and no app has to be linked again, and nothing changes for an app:

| Relay | Device | Tenant's file | Path |
| --- | --- | --- | --- |
| Old | Any | - | Byte stream |
| New | Old | With the table | Byte stream |
| New | New | Without it | Byte stream |
| New | New, joined before the table | With it | Byte stream, until it connects again |
| New | New | With it | HTTP proxy |

Taking the table away puts every device back within seconds, without a
reconnect.

## Order

1. Give joined devices the wide windows, on either path. Done with T3C-58.
2. Release the relay and the device program with this, turned off. Every relay
   of a cluster needs it before any tenant uses it.
3. Turn it on for the tenant `check` of a deployed relay and run
   [the acceptance list](t3-connect-acceptance.md) with it. On one machine
   [it passed](#checks).
4. Turn it on for T3 Code's tenants. Devices follow as they reconnect.
5. Make it the default for new tenants, and move `/origin` to a service of its
   own.
6. When no device in use is older than step 2, delete the byte streams.

Step 6 ends the released profile `byte-stream-v1`: a device program from before
step 2 could then not serve an address any more. That is the owner's decision.

**Going back.** A relay from before this refuses a tenant file it does not know
all of, and stops serving that tenant. Take `[http_proxy]` out before you
install an older relay.

## Known differences

- A device that falls silent without closing its connection shows after the
  session's own check, and not after `open_timeout_seconds` (504).
- A request whose headers exceed 16 KiB is refused with 400 or 413 by the relay.
  Node refuses it too by default, with 431.
- A method other than the seven is refused.
- A tenant that sets `request_body_bytes` answers 413 itself.

## Checks

`T3_CONNECT_TEST_HTTP_PROXY=1` runs every end-to-end test of public addresses
and T3 Connect with the table in each tenant's file, except those of
`[public.http_forward]`, which are about byte streams:

```sh
T3_CONNECT_TEST_HTTP_PROXY=1 cargo test --locked -p tunnel-relay --test public -- --ignored
```

`http_proxy.rs` has what is new: what a service receives and answers, and
devices that move to the proxy and back. The same variable turns the table on
for the two scripts that run T3 Code:

```sh
T3_CONNECT_TEST_HTTP_PROXY=1 node scripts/t3-connect/verify.mjs ../t3code --cloudfront
T3_CONNECT_TEST_HTTP_PROXY=1 node scripts/t3-connect/accept.mjs ../t3code
```

`accept.mjs` asks which way each machine's requests go, so that a run cannot pass
on the other path. Its part `path` moves a linked machine to the other path and
back while an app is open with a terminal that counts.

**T3 Code itself ran against it** on 26 December 2026, on one Linux machine, from
the fork's branch `custom-t3-connect` at `00558c9d` with nothing changed in it.
Both scripts passed on the proxy and on byte streams: signing in, linking,
pairing, two people, 50 MiB up, a conversation of 12 MB, a terminal, changed
files and their diff, a web server of the machine in the preview, and every
break in [the list](t3-connect-acceptance.md#when-things-break). A linked machine
moved from each path to the other and back within 2 seconds each time, and the
terminal went on. That branch's contract lacks the operation for managed phones
that the relay has, so the two steps of `verify.mjs` that compare contracts were
left out. Not tried: an app's own screen, a turn with an agent, a
real distance, and a deployed relay.
