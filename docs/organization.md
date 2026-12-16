# Organization deployment

An organization deployment gives each calling identity only the exit nodes and services its tenant policy names. This guide is for the person who registers those records, approves employee machines and reviews changes on shared servers.

## Start with the four roles

Keep the roles separate when you design a rollout:

- The **calling client** is the application or operator that sends a request.
- The **relay** authenticates that caller and applies the catalog policy.
- An **exit node** is the enrolled employee desktop or server process that owns the outbound connection.
- A **service** is one fixed export on that exit node, such as an HTTP origin, MCP server, ACP agent or rooted filesystem.

A tenant is the authorization boundary. The relay derives the tenant and principal from the verified caller identity, then joins that identity to exact tenant, user, exit-node, service and grant records. A header can select a record inside that boundary, but it cannot choose a tenant. See the [tenant-routing walkthrough](/docs/tenant-routing) for the request trace.

## Choose an operating shape

### One employee desktop

Give one enrolled exit node one or more fixed services. Grant a named calling principal only the operation it needs on each service. Use a direct exit-node selector when a request must stay on that machine. This is the simplest shape for a developer workstation or a dedicated support computer.

Start with the [configuration helper](/docs/configure) and keep the resulting private files on that machine.

### Several exit nodes or a shared server pool

Register each exit node with its own identity and service record. Give the same logical service UUID and `exit_node_group_id` to the members that may answer the same request. The group is a routing choice, not a grant. Every user, exit node and service combination still needs its own exact grant.

A group balances new requests across eligible live members. It never moves an in-flight response or replays an accepted side effect.

> **Shared server rule**
> Treat a shared server as a controlled exit-node host, not as a place to share a user private key. Use one unique key and identity per exit node, narrow the service origins, and give each calling principal only the grants it needs.

## Onboard one desktop or server

1. **Define the scope.** Record the tenant, the caller subject, one exit-node UUID and one service UUID. Name the exact operation, such as `http:invoke`. For a group, choose the group UUID only after deciding which independently enrolled exit nodes may answer.

2. **Create exact catalog records.** Add the exit node, its fixed service export and the per-user grant. Keep service UUIDs equal to the UUID in the exit-node export. Do not use a wildcard service, device, tenant or operation.

3. **Prepare the machine.** Use the [configuration helper](/docs/configure) to create a local profile, then have an operator review the fixed origins, capabilities, paths and IDs. The helper does not enroll a key, write Redis, provision the relay or store a company password.

4. **Enroll and compare.** Install the approved exit-node release in a private directory. The machine creates or imports its own key and shows an enrollment identity or fingerprint. Compare that value out of band before approving the exact device record. Keep the terminal open while the identity is being approved.

5. **Check and connect.** Run the local check before starting the long-lived process. These commands validate the profile and keep the exit node in the foreground so its state is visible:

   ```sh
   tunnel-exit-node config check --config /absolute/path/client.toml
   tunnel-exit-node connect --config /absolute/path/client.toml
   ```

For relay-side changes, dry-run the record file first. Apply one small policy change at a time and retain the reviewed record with its change ticket.

```sh
tunnel-relay add-service --config /etc/agent-tunnel/relay.toml \
  --records /etc/agent-tunnel/service.toml --dry-run
tunnel-relay set-grant --config /etc/agent-tunnel/relay.toml \
  --records /etc/agent-tunnel/grant.toml --dry-run
tunnel-relay provision-catalog --config /etc/agent-tunnel/relay.toml \
  --records /etc/agent-tunnel/catalog.toml --dry-run
```

Use the [setup workflow](/docs/setup) for the relay listener, OIDC verification, Redis authority and certificate trust. Keep private keys, issuer material and bearer tokens out of record files and source control.

## Route a request without crossing the tenant boundary

The calling client sends the relay bearer and exactly one selector. A direct request names one exit node:

```text
Authorization: Bearer <relay-bearer>
X-Exit-Node-ID: 33333333-3333-4333-8333-333333333333
X-Service-ID: 88888888-8888-4888-8888-888888888888
```

An active-active request names the group instead:

```text
Authorization: Bearer <relay-bearer>
X-Exit-Node-Group-ID: 77777777-7777-4777-8777-777777777777
X-Service-ID: 88888888-8888-4888-8888-888888888888
```

The relay verifies the bearer issuer, audience, expiry, subject and required scope, then resolves that subject to a tenant-scoped principal. It consumes the routing headers before dispatch and checks the exact service, exit node, group membership, live owner and `http:invoke` grant. There is no trusted `X-Tenant-ID` shortcut and the caller cannot supply an origin, device role or arbitrary destination.

For HTTP proxy, `Authorization` authenticates the caller to the relay. `X-Authorization` is a separate optional workload credential. It is forwarded only when the relay service record and exit-node export both opt in, then the fixed destination may receive it as `Authorization`. Do not put a workload credential in the relay bearer slot. Read the [Envoy credential exchange](/docs/http-proxy#envoy) rules before enabling it.

## Apply least privilege per tenant and user

| Policy object | Admin decision | Safe default |
| --- | --- | --- |
| Tenant | Which organization owns the records and issuer mapping | One explicit tenant boundary per catalog namespace |
| Calling principal | Which verified issuer and subject may invoke | A separate grant for each user and service |
| Exit node | Which enrolled machine may hold a service export | One key and identity per exit node |
| Service | Which fixed origin or local capability is exposed | One UUID, narrow origin and minimum operations |
| Grant | Which principal may use which service on which exit node | Exact operation names such as `http:invoke`, never `*` |

Use the intersection of the service capability and the user grant as the effective permission. A files export should have a narrow root and explicit read or write capabilities. MCP and ACP profiles should expose only the intended server or agent. Computer use belongs on a dedicated disposable VM with reviewed operations, never on an active personal desktop. The [profile generator](/docs/configure) keeps these choices visible, but the relay catalog remains the authority for caller grants.

For a group, repeat the grant for every member that a principal may reach. Removing one member from a group or revoking one device does not grant access to another member and does not change the caller's tenant.

## Manage the policy lifecycle

1. **Plan.** Choose the tenant and caller subjects, list each exit node and service, and write the exact operations. Decide whether a direct selector or group selector is appropriate.
2. **Review.** Compare the service UUID in the relay record with the exit-node export. Check every origin, local path, executable, capability, group value and principal. Dry-run provisioning before it can mutate Redis.
3. **Enroll.** Approve one machine identity after its fingerprint is compared. Start the exit node and verify its live owner claim. A catalog row alone does not mean that the machine is online.
4. **Exercise.** Make a safe read-only request through the direct selector first. Test the group only after each member passes its own direct check. Record the response status and which exit node answered when the caller exposes that diagnostic.
5. **Change.** Add a new service or group member as a separate exact record. Rotate certificates one exit node at a time using the [rolling mTLS procedure](/docs#rolling-mtls). Keep the old identity until the replacement is connected and the owner handoff is verified.
6. **Revoke and reconcile.** Revoke the grant for a departing user, then the service or exit node if the machine is leaving the organization. Remove an unintended group member. Confirm a fresh request is refused and preserve the record of the change.

Revocation is enforced on fresh authorization and ownership checks, with bounded propagation through live sessions. It does not retroactively cancel work already admitted. If a request breaks after dispatch, its external side effect can be ambiguous. Reconcile with the destination before retrying.

## Known limits to put in the runbook

- The relay is a trusted path. It authenticates the caller and can observe proxied service traffic. Use destination TLS and workload authentication where the service requires it.
- Redis is the authoritative catalog and coordination store. It does not hold private keys or turn an owner lease into proof that a request completed. Backup restore and recovery require an operator decision and a new deployment incarnation.
- A direct selector never silently fails over. A group selects only active, authorized members. Current HTTP group admission examines at most 32 visible members per request, and a group never replays an accepted request on a sibling.
- Certificate expiry, grant revocation, group membership and owner leases have different deadlines. Plan rotations and incident response around those separate states rather than assuming one switch is immediate everywhere.
- The configuration helper is a browser-side profile aid. It does not install software, create a private key on the administrator machine, enroll a host, configure CloudFront or write the relay catalog.
- HTTP proxy destinations remain fixed in the exit-node export. A Host authority override does not change the DNS or IP dial target or the HTTPS TLS name. Forwarded credentials require the explicit Envoy opt-in and the documented HTTPS or loopback plaintext constraints.

## Administrator review checklist

- Tenant, issuer and principal subject are the intended values
- Each exit node has its own key, certificate identity and service export
- Every service UUID matches between the relay record and the exit-node profile
- Every user grant names one tenant, one principal, one exit node, one service and allowed operations
- Group members share only the intended `exit_node_group_id` and still have independent grants
- No wildcard grant, bearer, private key, password or workload credential appears in a profile or ticket
- Direct request succeeds before group testing, and revocation has a documented refusal check

For the protocol and deployment details, continue to [HTTP proxy](/docs/http-proxy), [tenant routing](/docs/tenant-routing) and [configure an exit node](/docs/configure). These pages describe the current contract and its explicit limits rather than promising unattended organization-wide provisioning.
