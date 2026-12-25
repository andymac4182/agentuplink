# Encrypted push alerts for T3 Connect

Status: designed. T3 Code's fork has the relay's and the machine's parts. Agent Uplink's part
([T3C-23](tasks.md)) and the phones' parts are not built, so nothing arrives this way yet.

## The problem

Apple and Google deliver a push only for whoever holds the app's own credentials. T3 holds them for
T3 Code, so a T3 Connect server that someone else runs cannot alert that app. Giving T3's server the
alert would work, but the alert names projects and threads.

So the machine encrypts each alert for one phone, and every server on the way passes on what it
cannot read.

```text
machine ──sealed──> Agent Uplink ──sealed──> push gateway ──sealed──> Apple or Google ──> phone
```

The **push gateway** is a server with T3 Code's relay code (`infra/relay`) and the credentials of
the app on the phone. For T3's published app that is T3's own server, once T3 has taken the change
and deployed it. For your own build of the app it is one that you deploy.

## Who knows what

| | Alert text | Phone's push token | That an alert was sent, and when |
|---|---|---|---|
| Machine | yes | no | yes |
| Agent Uplink | no | no | yes |
| Push gateway | no | yes | yes |
| Apple or Google | no | yes | yes |
| Phone | yes | yes | yes |

Every alert has the same length. The gateway knows neither the person nor the machine, only the
address of the server that called it.

**What it does not stop.** The phone's public key reaches the machine through the T3 Connect tunnel,
whose TLS ends at the relay. An operator who changes the relay's code could swap the key and read
later alerts. That operator can already read the same connection's threads, so this adds no exposure,
but it is not protection from your own relay.

## How it works

1. The phone makes a P-256 key pair and a 16-byte secret, and keeps the private key.
2. It gives the gateway its push token and gets back an **address**: 32 random bytes that stand for
   the token and expire in 90 days. The gateway stores only the address's hash.
3. It gives each machine its public key, secret, address and choices, over their own connection
   (`server.setSealedAlerts`).
4. When an agent needs a person, the machine encrypts the alert as Web Push does (RFC 8291) and posts
   `{ address, sealed }` to its T3 Connect server.
5. That server passes it to the gateway, which hands it to Apple or Google with fixed visible text,
   "An agent needs your attention".
6. The phone decrypts it and shows the real text. If it cannot, the fixed text stays.

## Agent Uplink's part

`POST /v1/sealed-push/messages`, with the body and answers of T3 Code's `RelaySealedPushGroup`:

| Rule | Why |
|---|---|
| Only a linked machine may call it, with its environment credential | Otherwise the relay is an open sender |
| The gateway's URL comes from the tenant's settings, never from the request | A request that named it could make the relay call any address |
| It must be `https`, and redirects are not followed | The same |
| Body at most 4 KiB. A limit for each machine and each tenant, and a bounded number in flight | One tenant must not use up the relay or the gateway's allowance |
| The gateway gets the body alone: no account, machine or tenant | It needs none of them |
| The gateway's `410` and `429` go back as they are. A timeout or a `5xx` is `503` | The machine stops at `410` and retries the rest for ten minutes |
| The address and the sealed text are never logged. Each outcome has a counter, and the call to the gateway a latency histogram | Holding an address is enough to send to that phone |
| Without a gateway it answers `404`, as today | The machine then says once that its server cannot pass alerts on |

Nothing is queued in the relay. The machine keeps what was not taken and tries again, so a relay
restart loses nothing and several relays need not agree.

Discovery names the gateway. A phone turns alerts on only when that is the server its own build
registers with, since another one cannot reach the app.

## Decisions to review

- **Web Push's encryption, not a new format.** It is a published standard with test vectors, and iOS,
  Android and Node have its parts.
- **An address instead of the push token.** The machine and Agent Uplink never hold a token, and a
  phone can cancel one server without the others.
- **The machine decides what to alert.** A server that cannot read an alert cannot choose either.
- **Alerts only.** Live Activities on a locked iPhone cannot run code to decrypt, so they stay out.
- **The gateway keeps addresses in PostgreSQL.** That is T3 Code's own relay and its rules. Agent
  Uplink stores nothing for this, so Redis stays its only store.

## What only you can supply

An Apple developer account with an APNs key and a Firebase project, for your own build of the app,
and somewhere to run the gateway. Or T3's agreement to run it for theirs.
