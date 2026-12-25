# Public services, sign-in and joining

Status: design, in progress. Nothing here is verified until its row in
[the task tracker](tasks.md) says so.

T3 Connect brought four things that every Agent Uplink service can use: public
addresses, sign-in, tenants that change while the relay runs, and a way for a
machine to join by itself. They move out of the `t3-connect-*` crates and into
the relay. [T3 Connect](t3-connect.md) becomes an adapter that translates T3
Code's contract to them.

No part of Agent Uplink imitates another vendor's tunnel program. T3 Code
starts the ordinary exit node and reads the [connector protocol](#connector-protocol).

## What is native and what is not

| Native | T3 Connect adapter |
| --- | --- |
| Public names, the listener, forwarding, shares | T3 Code's API, its errors and its OpenAPI document |
| Tenants: directory, settings, commands | Link, mint, health and activity messages |
| Sign-in: the OAuth server and the provider client | T3 Code's client IDs and scopes, as data; Clerk's tokens |
| Joining, connector tokens, the connector protocol | The link that ends in a connector token |
| Requests held while a device is away | The signed envelope T3 Code expects around one |

The native crates never depend on a `t3-connect-*` crate, and
`scripts/m6-release-checks.py` refuses such a dependency.

## Public addresses

A public address is a catalog record: a name, a tenant, a device, a service
and an access mode. It is written and removed by the same atomic scripts as
the device and the service, so revoking a device ends its addresses with it
and nothing has to be reconciled later.

| Access | Who gets through |
| --- | --- |
| `signed_in` (default) | A person who is signed in to the tenant and has a grant on the service |
| `service` | Anyone. The service signs people in itself, as T3 Code does |

`service` must be asked for by name. The cookie of a `signed_in` address is a
`__Host-` cookie and is removed before the request reaches the service.

Requests are HTTP/1.1 over one tunnel stream for each connection, so
WebSockets, streaming and large bodies pass through unchanged. The stream
service dials one fixed loopback address on the device. The caller cannot
choose it.

The edge calls the relay's own consumer routes with a short-lived credential
that it signs itself. Its key is derived from the shared `state_dir`, so every
relay of a cluster recognises it. No public or consumer listener accepts it.
When a request arrives at a relay that does not own the device, that relay
forwards it as it does any other. The owner then verifies the credential and
checks the grant in the catalog again, and allows only the byte-stream
profile.

Limits on clients and hosts are counted by each relay, not across the cluster.

The edge sets `x-forwarded-for`, `x-forwarded-proto`, `x-forwarded-host` and
`x-agent-uplink-request`, an opaque ID, and removes any the client sent.

When the edge itself answers, the response has `agent-uplink-error`:

| Status | `agent-uplink-error` | Meaning |
| --- | --- | --- |
| 503 | `device_offline` | No device is connected for this name, or the name is unknown |
| 502 | `service_unreachable` | The device is there and its service does not accept |
| 504 | `device_timeout` | The device did not answer in time |
| 503 | `busy` | A share is used up; `retry-after` is set |

An unknown name and an offline device are deliberately the same answer.

## Joining

A **connector token** names a relay, a tenant and a device, and carries a
secret, which the relay does not store. A device uses it like this:

1. It creates its key locally. The private key never leaves the device and the
   relay never derives or sees it.
2. It sends a digest of the token's secret, and a certificate request signed
   with its key.
3. The relay registers that key for the device and answers with a certificate,
   the service to export and the address to connect to.

A device joins before every session, so its certificate is always fresh.
Joining with another key replaces the device's key and revokes the one before,
in one step in the catalog. A key that was replaced is never accepted again,
so of two machines with one token the later one stays and the other is told
`key_replaced`. A token is therefore as sensitive as the device. Revoking the
device ends the token.

A person gets a token in one of two ways:

- `tunnel-exit-node join https://home.example.com` shows a code, and a
  signed-in person approves it in a browser after comparing the code and the
  key's fingerprint;
- an adapter issues one after its own proof, as a T3 Code link does.

Relays whose operator signs certificates offline keep doing so. Joining is off
until the relay has a device authority of its own to sign with.

## Connector protocol

For a program that starts the exit node itself. Version 1.

```sh
tunnel-exit-node connector            # run
tunnel-exit-node connector --version  # {"protocol":1,"version":"..."}
```

| Environment | Meaning |
| --- | --- |
| `RELAY_CONNECTOR_TOKEN` | The connector token. Never an argument, which other users can read |
| `RELAY_CONNECTOR_STATE_DIR` | A private directory for the device's key |
| `RELAY_CONNECTOR_PROXY` | Optional, `http://host:port` |
| `NODE_EXTRA_CA_CERTS` | Optional PEM, trusted beside the public CAs |

Standard output has one JSON object on each line and nothing else. Standard
error is text for people and has no meaning. A reader ignores events and
members it does not know, so version 1 can grow.

| `event` | Members | When |
| --- | --- | --- |
| `started` | `protocol`, `version` | First line |
| `connected` | `hostname`, `origin` | A session is ready to serve |
| `disconnected` | `code`: `relay_unavailable`, `session_failed` or `session_ended`; `retryInMs` | The session ended; the connector retries by itself |
| `origin` | `origin` | The relay moved the service to another loopback address |
| `rejected` | `code`: `token_unknown`, `device_revoked`, or `key_replaced` when another machine joined with this token later | Only a new token helps. The connector keeps retrying slowly |
| `heartbeat` | `connected` | Every 15 seconds. Three missing ones mean that it hangs |

The connector ends on `SIGTERM`, or when its standard input closes if it was
started with `--stop-on-stdin-close`, which is how to stop it on Windows.

## Order of work

Each step leaves T3 Connect working.

1. The check against a real T3 Code runs in CI.
2. The connector protocol, joining and the T3 Code side of it.
3. Public addresses, including clusters.
4. Tenants and sign-in.
5. One record for each device, and held requests.
6. The connector that imitated `cloudflared` is deleted, with its log lines,
   its status codes and its provider kind.
