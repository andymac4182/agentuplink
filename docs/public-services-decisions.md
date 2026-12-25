# Decisions to review: public services

Made while T3 Connect's features moved into the relay, without asking the
owner first. Each one says what was chosen, why, and how to change it.

| # | Decision | Why | To change it |
| --- | --- | --- | --- |
| 1 | The access modes are `owner` (default), `members` and `service`. The first design had only `signed_in` and `service`. | "Signed in" did not say whether a colleague may open your machine. Private is the safer default. | `AddressAccess` in `tunnel-catalog`, `may_enter` in `tunnel-public/src/visit.rs` |
| 2 | An address is `<name>--<tenant>.<domain>`. T3 hosts were `t3-<tag>-<key>.<domain>`. | One wildcard certificate still covers everything, and the tenant can be read from the name. Tenant labels are now at most 29 characters and may not contain `--`. | `address_label` in `tunnel-public/src/config.rs` |
| 3 | `[t3_connect]` is now `[public]`, `tunnel-relay t3-connect` is `tunnel-relay public`, and T3's own settings sit under `[adapter]` in a tenant's file. Old names are refused, not translated. | T3 Connect was not on in the AWS demo, and two spellings would be an edge case for ever. | - |
| 4 | Keys, Redis keys and T3's signing key have new names, so existing T3 Connect links and sign-ins end. Hosts must be linked again and people must sign in again. | As above. There is no migration. | Would need a migration command |
| 5 | A T3 host that shut down no longer keeps a place in its account's limit. If the account filled up meanwhile, the host is refused until a place is free. | The address is the only record now, and it ends when the host releases it. | `release_tunnel` in `t3-connect/src/link.rs` |
| 6 | `cf-connecting-ip` from a stranger is still removed, with the other headers that name a client. | Nothing here imitates Cloudflare, but services behind the relay may trust that header. | `CLIENT_ADDRESS_HEADERS` in `tunnel-public/src/edge.rs` |
| 7 | Webhook refusals say `device_unavailable` and `device_timeout`, not `environment_...`. | The queue is native and knows no T3 environments. Senders read the status. | `receive` in `tunnel-public/src/held.rs` |
