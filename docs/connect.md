# Connect to other services on a device

A device's [public address](public-services.md) shows one service. With this,
its owner can also open connections *through* the device: to a VNC server, SSH, a
database, or another machine that the device reaches. The client asks the relay
with HTTP CONNECT, the relay asks the device over the tunnel that is there
already, and the device opens plain TCP or UDP.

It is off until the relay's configuration has a `[public.connect]` table, and a
device opens nothing until its owner writes a rule on the device.

The connections go through the relay's [HTTP proxy](http-proxy.md), as one more
thing that a service of it can allow. Callers of the proxy itself, with a token of
the relay's issuer, can use them too: see
[Through the HTTP proxy](#through-the-http-proxy).

## Open a screen

On the device, allow VNC's port:

```sh
tunnel-exit-node allow tcp:5900
```

On your own computer, name the device's address:

```sh
tunnel-exit-node forward https://laptop--home.example.com --to localhost:5900 --listen 5901
```

The first time, it shows a link and a code to sign in with. Then point the VNC
app at `localhost:5901`. The command stays when the device drops: once the device
is back, connect the app again.

`localhost` after `--to` is the device. For SSH, let the program itself be the
connection:

```sh
ssh -o ProxyCommand='tunnel-exit-node forward https://laptop--home.example.com --to %h:%p --stdio' me@localhost
```

`--udp` takes datagrams instead. `--sign-out` ends the sign-in on this computer
and closes the connections made with it.

## What a device opens

The rules are in `~/.agent-uplink/connect.toml` on the device
(`AGENT_UPLINK_HOME` moves it). `tunnel-exit-node allow` writes them, or edit
them by hand:

```toml
allow = [
  "tcp:5900",               # this device
  "tcp:192.168.1.10:22",    # another machine that it reaches
  "tcp:db.internal:5432",   # by name
  "udp:10.0.0.0/24:5000-5010",
]
```

- A rule without a host means the device itself, and nothing else on its network.
- The relay never sends a rule, so whoever holds the relay cannot open more. A
  client only hears whether its own target is allowed.
- A change counts within two seconds. It also closes connections that no rule
  covers any more.
- Link-local, multicast, unspecified and known cloud credential addresses, such as `169.254.169.254`,
  are never opened, not even with a rule for a network around them. A name is
  looked up on the device, and what it leads to is checked and then dialed, so a
  name cannot change in between. A name in a rule never leads to the device's own
  loopback addresses. It can lead to any other address, so such a rule trusts
  whoever answers for the name.
- A file that others can write is ignored, and the device says so.
- Whoever runs `tunnel-exit-node` as another user or in a container has the file
  of that user, and `localhost` is then the container.

## Who may connect

Only the account that owns the address, whatever its `--access` says. An address
that `anyone` on the internet may open, as T3 Code's are, is still only its owner's to
connect through.

- **Programs** sign in as the app `agentuplink-connect`, with a code that the
  person confirms in a browser. Its access tokens last an hour and are good for
  nothing else, and no other app's tokens connect.
- **Pages** served at the device's own address may open a WebSocket with the
  session of the person who looks at them. The `Origin` must be that address.
  It does not work for addresses of the `service` kind, which have no session.

Every connection is checked when it opens, and every ten seconds after that. It
ends when the person signs out, is removed, or loses the address, and after a
minute in which nobody can say. The relay logs each one when it opens, closes or
is refused: device, target, form, bytes, seconds and why. It logs no contents and
no tokens.

This is why the relay is no open proxy: a stranger gets 407 before any target is
looked at, a person who is signed in gets only devices of their own, and those
open only what their owner wrote down on them. The relay itself dials nothing.

## Turn it on

```toml
[public.connect]
# bind = "0.0.0.0:8445"
```

The table lets WebSockets and upgrades at a device's own address carry
connections. A relay that ends TLS itself also takes CONNECT at its ordinary
port.

`bind` adds a listener for CONNECT alone, with the public certificate, HTTP/1.1
and HTTP/2, and TLS 1.3. It is for a relay behind something that does not pass
CONNECT on. It needs that port open to the internet, and a name or address
that leads to the relay and not to CloudFront. The client says which device it means in TLS, so
`laptop--home.example.com` must be the name it asks for, whatever address it
dials. `forward --connect-to relay.example.com:8445` does both, and so do curl's
`--resolve` and Envoy. A client that can only dial the name it asks for
needs that name to lead to the relay.

| In front of the relay | WebSocket | `connect-tcp`, `connect-udp` upgrade | CONNECT |
| --- | --- | --- | --- |
| Nothing, or something that passes TCP on (a Fly service without handlers) | yes | yes | yes |
| CloudFront | yes | no | no; use `bind` |
| Fly's HTTP or TLS handlers | yes | no | no; use a service without handlers |

## The protocol

The three forms lead to the same request to the device.

**CONNECT** (RFC 9110), over HTTP/1.1 or HTTP/2. The proxy is the device's address,
so any client of an HTTPS proxy works:

```sh
token=$(tunnel-exit-node forward https://laptop--home.example.com --print-token)
curl --proxy https://laptop--home.example.com:8445 --proxy-user "me:$token" -p http://localhost:8080/
```

The token goes in `Proxy-Authorization`, as a bearer's or as the password of any
name. The bytes after a 200 are the connection's.

**Upgrades and extended CONNECT** at `/.well-known/masque/tcp/{host}/{port}/` with
`connect-tcp`, as in the IETF's draft for templated TCP proxies, and
`/.well-known/masque/udp/{host}/{port}/` with `connect-udp` (RFC 9298). The bytes
are in capsules (RFC 9297), one DATAGRAM each for UDP.

**A WebSocket** at the same paths, for CloudFront and browsers. Binary messages
hold a connection's bytes in any pieces, or one datagram each. With the
subprotocol `connect-tcp` the capsules above are inside, so that each side can say
that it is done; `binary` is what noVNC asks for.

Refusals have `agent-uplink-error` and, after RFC 9209, `proxy-status`:

| Status | `agent-uplink-error` | Meaning |
| --- | --- | --- |
| 400 | `bad_target` | No host and port |
| 401, 407 | `sign_in_required` | No token, or not a good one |
| 403 | `not_your_device` | No device of this name is yours |
| 403 | `not_allowed` | The device has no rule for it |
| 502 | `service_unreachable` | Nothing answers at the target |
| 502 | `device_too_old` | Update `tunnel-exit-node` on the device |
| 503 | `device_offline`, `busy`, `unavailable` | Try again |
| 504 | `device_timeout` | No answer in time |

A refused CONNECT closes an HTTP/1.1 connection, because bytes that the client
sent early must not be read as its next request.

Between relay and device each one is an exchange of `http-proxy-v1`: a head with
the method `CONNECT`, the path `/.well-known/masque/tcp/localhost/5900/` and no
headers. The device answers 200 once it has the connection, and from then on the
two bodies are its two directions. UDP stays in capsules up to the device. A
device that joins says whether it can, and one that cannot gets no such service
and keeps working for its own.

## Through the HTTP proxy

A relay that serves only [`http-proxy-v1`](http-proxy.md) opens connections for a
service whose record says so, for callers with a grant for it:

```toml
# The service, as `provision-catalog` reads it.
[service]
type = "http-forward"
operations = ["http:connect"]
http_forward_profile = "http-proxy-v1"

[service.proxy_options]
connect = true
```

```toml
# The device's configuration. Such a service needs no `upstream`.
[exports."SERVICE-ID"]
type = "http-forward"

[exports."SERVICE-ID".proxy]
connect_allow = ["tcp:5900"]

[exports."SERVICE-ID".proxy.options]
connect = true
```

`http:connect` is an operation of its own, in the grant and in the token's scope.
A grant for `http:invoke` opens nothing, and one for `http:connect` sends no
HTTP request. A service may have both, with an `upstream` as well.

A caller names the service in the headers it uses for requests, one device or a
group, and gives its token in `Proxy-Authorization`:

```sh
curl --proxy https://relay.example.com -p http://localhost:8080/ \
  --proxy-header "Proxy-Authorization: Bearer $TOKEN" \
  --proxy-header "X-Exit-Node-ID: $DEVICE" --proxy-header "X-Service-ID: $SERVICE"
```

`connect-tcp` and `connect-udp` upgrades of HTTP/1.1 work here too, with the token
in `Authorization`. A WebSocket has to offer the subprotocol `connect-tcp`, or
`connect-udp` for datagrams, because a service may have WebSockets of its own at
any path. Extended CONNECT over HTTP/2 is only for public addresses.

The relay reads the grant again every ten seconds and ends the connection when it
is gone, and when the token expires. Connections may hold half of the relay's
`max_pending_operations` and half of a device's `max_pending_operations_per_owner`,
and one caller half of each of these, so requests and other callers keep their places.

Update all relays of a cluster before a service of the HTTP proxy uses `http:connect`:
an older one that owns the device's session refuses the connection. Connections
through a device's own address look after this themselves. Where the device or its
relay has only the first version, `074b6aa7`, they go the way that version has, as
a `POST` to `/connect` among the byte streams. The device's rules hold on both ways.

## Envoy as a client

An Envoy that wraps plain TCP or UDP works as it is, with `tunneling_config` of
its TCP and UDP proxies. Envoy 1.38 offers TLS 1.2 at most as a client unless told
otherwise:

```yaml
transport_socket:
  name: envoy.transport_sockets.tls
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
    sni: laptop--home.example.com
    common_tls_context:
      tls_params: { tls_maximum_protocol_version: TLSv1_3 }
      alpn_protocols: [h2]
```

Its `hostname` is the target, such as `localhost:5900`, and `headers_to_add`
carries the token: `proxy-authorization` for TCP and `authorization` for UDP. A
token lasts an hour, so this suits a test better than a server that nobody
looks after.

The split is Envoy's too: one proxy forwards the CONNECT and the last one ends it.
Like Envoy, a relay takes CONNECT only where it was turned on, sends nothing on before the far end
is connected, ends both ways when the target closes one, and drops datagrams
rather than let them queue. Unlike Envoy, the far end's own list decides about
targets, every connection needs a person's sign-in, and a quiet connection is
kept for as long as both ends answer pings and not for an hour.

## Limits

| Limit | Value |
| --- | --- |
| A client or a target that has vanished without a word | 2 minutes |
| Connections through one device | 24 through its own address, and 40 at the device for all its services together |
| What one connection carries | 1 TiB each way |
| Connections of one account | 64 |
| Longest connection | 24 hours, as for every stream |
| A target's time to answer | 5 seconds |
| A UDP exchange without a datagram | 2 minutes |
| A WebSocket whose client answers no ping | 80 seconds |
| The same, while it still has bytes to take | 10 minutes |
| An end that takes nothing of what waits for it, in any form | 10 minutes |
| A client that is done sending, and nothing more from the target | 5 minutes, without the time the client takes over what came |
| An HTTP/2 connection at `bind` without a connection in it, since the last one | 30 seconds |

A connection that breaks on one side is reset on the other, so that a service
never takes half of an upload for the whole.

A client is told of such a break only in the forms with capsules, where an end is
said. A plain `CONNECT` or a `binary` WebSocket ends for it as if the target had
closed.

A plain `CONNECT` over HTTP/2 has one doubt left. A client that ends its stream
and also cancels it within about 5 milliseconds counts as one that broke off,
because the relay sees both as one. Leave the stream alone after its end, close
the connection, or use the form with capsules.

## Distance and UDP

Measured on Linux with a link emulator that adds delay, loss and a rate of
100 Mbit/s, a release build, and the client and the device each far from the
relay:

- **Latency.** The way through the relay added less than a millisecond to the
  round trip.
- **Throughput.** One connection carried about 1 MB/s with 200 ms between client
  and device. The window of a stream between relay and device sets that, as it does
  for everything at a public address; it is the same for CONNECT and WebSocket.
  With the [wider windows](long-distance-links.md) for distant devices it carried
  6.5 MB/s down and 4.6 MB/s up, and `scp` of 20 MB took 7 seconds in place of 23.
  On links of 1 Gbit/s, and with only the device 80 ms away, one connection
  carried 11 to 12.5 MB/s each way; with only the client that far, 24 to 32 MB/s.
- **An outage.** With the client's link cut for 12 seconds, connections of both
  forms went on.

UDP works, but it is not UDP on the way. In a WebSocket, and in the
tunnel to the device, datagrams travel over TCP: none is lost, and one lost packet holds
up those behind it. With 100 ms of round trip and 1% loss each way on both links:

| | Arrived | Median | 95% | 99% | Slowest |
| --- | --- | --- | --- | --- | --- |
| UDP without a relay | 96.2% | 101 ms | 102 ms | 102 ms | 104 ms |
| Through the relay, in a WebSocket | 100% | 104 ms | 173 ms | 214 ms | 254 ms |

That is fine for DNS and for control traffic. Calls and games will notice it, and
so will protocols that repeat what they think is lost. Datagrams that travel as
QUIC datagrams all the way would need HTTP/3 at the relay and a tunnel to the device
that has them.

## Not there

- CONNECT over HTTP/3.
- Credentials for a server that nobody signs in to.
- Rules for one address of several on the same device: the file is for all of them.
