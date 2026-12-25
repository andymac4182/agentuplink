# T3 Connect API

What a T3 Connect server on Agent Uplink answers, for whoever writes a client
or looks into a failed request. [T3 Connect](t3-connect.md) is about running
one, and [Public services](public-services.md) about the relay below it.

Every tenant serves its own description at `https://<tenant>/openapi.json`
(OpenAPI 3.1), with the shape of each request, answer and error. It needs no
sign-in, so a tool that reads OpenAPI can take it from there. The sources are
[T3 Code's contract](../crates/t3-connect/src/contract.openapi.json) and
[the sign-in](../crates/tunnel-public/src/signin.openapi.json).

## Start here

1. Read `/.well-known/openid-configuration`. Its `t3_connect` member says that
   this is a T3 Connect server, what it is called, and which push gateway it
   uses, if any.
2. Sign a person in at `/oauth/authorize`, with PKCE, and get tokens at
   `/oauth/token`. A machine without a browser uses
   `/oauth/device_authorization`.
3. List machines at `/v1/environments` with the access token.
4. To reach one, exchange the access token at `/v1/client/dpop-token` for a
   token bound to your own key, and ask
   `/v1/environments/{environmentId}/connect`. The answer has the machine's
   address and a credential for it. From there on you talk to the machine.

## Who may ask

| Caller | Sends | Gets it from |
| --- | --- | --- |
| A signed-in app | `Authorization: Bearer <access token>` | `/oauth/token`, or Clerk where the tenant uses it |
| An app that reaches a machine, or a phone | `Authorization: DPoP <token>` and a `DPoP` proof for this method and address | `/v1/client/dpop-token` |
| A linked machine | `Authorization: Bearer <credential>` | The answer that linked it |

Any web page may call the API: no cookie counts there. An app may only be
answered at the addresses in [Signing in](t3-connect.md#signing-in).

## Errors

A refusal of the T3 Connect operations has a JSON body:

```json
{ "_tag": "RelayAuthInvalidError", "code": "auth_invalid", "reason": "invalid_bearer", "traceId": "…" }
```

`code` and `reason` are for programs. `traceId` is also in the relay's log when
the server failed. The sign-in answers as OAuth does: `{ "error": "invalid_grant" }`.

| Status | What to do |
| --- | --- |
| 400 | Correct the request. At `/oauth/token`, `authorization_pending` and `slow_down` mean ask again later, and `invalid_grant` means sign in again |
| 401 | Renew the token, or make a new proof. If that fails, sign in again. With a `deviceFailureReason`, the [organization's device management](t3-connect.md#managed-phones) has to act |
| 403 | The person may not do this, the machine is not linked, or the account has all the machines it may have |
| 404, 409, 410 | It is not there, it was already answered, or the phone's address has ended |
| 429 | Wait. `retryAfterSeconds` says how long, where it is there |
| 500, 503 | The server or its Redis failed. Try again later, with a growing wait |
| 502, 504 | The machine answered wrongly or not at all, or the server took too long |

A body may have 256 KiB. An encrypted alert may have 4 KiB, and a request to add a
machine or to the sign-in 16 KiB.

## Signing in

| Operation | What it does | Refusals |
| --- | --- | --- |
| `GET /.well-known/openid-configuration` | Find out about this server | — |
| `GET /oauth/jwks` | Read the keys of ID tokens | — |
| `GET /oauth/authorize` | Open the sign-in page | 400, 429, 503 |
| `POST /oauth/token` | Get tokens | 400, 500, 503, 504 |
| `POST /oauth/revoke` | End a sign-in | 400, 503, 504 |
| `GET /oauth/userinfo` | Read who signed in | 401, 503, 504 |
| `POST /oauth/device_authorization` | Sign in a machine without a browser | 400, 429, 503, 504 |
| `POST /agentuplink/joins` | Ask for a device and an address | 400, 429, 503, 504 |
| `POST /agentuplink/joins/result` | Ask what the person said | 400, 503, 504 |

`/device`, `/oauth/callback`, `/oauth/consent`, the passkey pages and `/connect`
are pages for people, not for apps.

## Apps

| Operation | What it does | Refusals |
| --- | --- | --- |
| `GET /v1/environments` | List linked environments | 401, 500 |
| `GET /v1/client/devices` | List registered iOS devices (legacy clients) | 401, 500 |
| `GET /v2/client/devices` | List registered mobile devices | 401, 500 |
| `POST /v1/client/environment-links` | Link an environment | 400, 401, 403, 500, 503 |
| `POST /v1/client/environment-link-challenges` | Create an environment-link challenge | 401, 500 |
| `DELETE /v1/client/environment-links/{environmentId}` | Unlink an environment | 401, 500 |
| `DELETE /v1/client/environment-links/{environmentId}/tunnel` | Release an environment's managed tunnel | 401, 500 |
| `GET /v1/client/host-requests` | List live pending and approved machines asking to join this account | 400, 401, 404, 409, 429, 500 |
| `POST /v1/client/host-requests/{requestId}/approve` | Approve a host request for this exact host key | 400, 401, 404, 409, 429, 500 |
| `POST /v1/client/host-requests/{requestId}/reject` | Reject a host request | 400, 401, 404, 409, 429, 500 |
| `GET /v1/client/t3chat-link` | Get the linked T3 Chat account | 401, 500 |
| `DELETE /v1/client/t3chat-link` | Unlink the T3 Chat account | 401, 500 |
| `POST /v1/client/dpop-token` | Exchange a sign-in for a DPoP access token | 401, 500 |
| `POST /v1/client/managed-device` | Show the token that device management gave this phone. `not_required` where the tenant wants none | 401, 500 |
| `POST /v1/environments/{environmentId}/connect` | Connect to an environment | 401, 403, 500, 502, 504 |
| `POST /v1/environments/{environmentId}/status` | Check environment status | 401, 403, 500, 502, 504 |

## Phones

| Operation | What it does | Refusals |
| --- | --- | --- |
| `POST /v1/mobile/devices` | Register or update a mobile device | 401, 500 |
| `POST /v1/mobile/live-activities` | Register a Live Activity push token | 401, 404, 500 |
| `GET /v1/mobile/agent-activity` | Read the current Live Activity aggregate | 401, 500 |
| `DELETE /v1/mobile/devices/{deviceId}` | Unregister a mobile device | 401, 500 |
| `POST /v1/sealed-push/messages` | Pass on an alert that only the phone can read | 401, 404, 410, 429, 500 |

Nothing here sends a readable alert or a Live Activity.
[Encrypted push](encrypted-push.md) says how alerts reach a phone. The phone
gets its push address from the gateway, not from this server.

## Machines

| Operation | What it does | Refusals |
| --- | --- | --- |
| `POST /v1/environments/{environmentId}/tunnel/recovery` | Register managed tunnel recovery without provisioning | 401, 500 |
| `POST /v1/environments/{environmentId}/tunnel` | Recover an environment's managed tunnel | 401, 500 |
| `POST /v1/environments/{environmentId}/threads/{threadId}/agent-activity` | Publish agent activity | 401, 429, 500 |
| `POST /v1/environments/{environmentId}/link-preferences` | Update an environment's link preferences | 401, 500 |
| `POST /v1/environments/{environmentId}/live-activity-preference` | Turn Live Activities for a machine on or off | 401, 500 |
| `POST /v1/environments/{environmentId}/mint-key-readiness` | Report which mint keys an environment can verify | 401, 500 |
| `POST /v1/environments/{environmentId}/hooks/wake` | Deliver webhook requests held while the environment was offline now | 401, 500 |
| `POST /v1/host-requests` | Ask to add this machine to an account | 400, 401, 404, 409, 429, 500 |
| `POST /v1/host-requests/{requestId}/poll` | Check a host request | 400, 401, 404, 409, 429, 500 |
| `POST /v1/host-requests/{requestId}/cancel` | Cancel a host request | 400, 401, 404, 409, 429, 500 |
| `POST /v1/host-requests/{requestId}/link` | Claim an approval once and link the machine to the approving account | 400, 401, 403, 404, 409, 429, 500, 503 |

## Webhooks

| Operation | What it does | Refusals |
| --- | --- | --- |
| `POST /v1/hooks/{endpointKey}/{hookId}/{token}` | Pass a webhook to a machine | — |
| `PUT /v1/hooks/{endpointKey}/{hookId}/{token}` | Pass a webhook to a machine | — |
| `PATCH /v1/hooks/{endpointKey}/{hookId}/{token}` | Pass a webhook to a machine | — |
| `GET /v1/hooks/{endpointKey}/{hookId}/{token}` | Pass a webhook to a machine | — |

The answer is the machine's own, or 202 when the request
[waits](public-services.md#requests-that-wait) for it.

## The server itself

| Operation | What it does | Refusals |
| --- | --- | --- |
| `GET /health` | Check relay health | 500 |
| `GET /v1/cloud-mint-keys` | List signed cloud mint key manifests | — |
| `GET /.well-known/oauth-authorization-server` | Read OAuth authorization-server metadata | — |
| `GET /.well-known/oauth-protected-resource` | Read OAuth protected-resource metadata | — |

## Not supported

These answer 501 `not_supported`.

| Operation | Why |
| --- | --- |
| `POST /v1/client/t3chat-link-requests` | A private agreement between T3's services |
| `POST /v1/mobile/observe/{projectId}/v1/{signal}` | Telemetry of T3's own app |
| `POST /v1/webhooks/clerk` | Clerk's account events. Unlink a deleted user's machines first |

## Changing the API

A route that is not described, or a description without a route, fails the tests
of `t3-connect`, and so does an operation that this page does not name.

The contract belongs to T3 Code. When it changes there, pin the new commit in
`.github/workflows/t3-code.yml` and write the copy again:

```bash
node scripts/t3-connect/contract.ts T3CODE_CHECKOUT > crates/t3-connect/src/contract.openapi.json
```

`verify.mjs` compares the copy with the T3 Code it runs. The run each night uses
the fork's newest commit, so it fails when the contract has moved on.
