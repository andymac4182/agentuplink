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
| 8 | The provider kind is `t3_relay`, and T3 Code starts `tunnel-exit-node connector` for it. An unknown provider kind is read as `manual` by our T3 Code. | A new kind says what it is, and needs no imitation. | T3's released hosts cannot link to this server until T3 takes the change; use our fork's `main`. **To raise with T3's team.** |
| 9 | T3 Code's changes are on `main` of `andymac4182/t3code` only. The last one is a test commit, `71e1e655`. No pull request to T3 was opened. | You asked for that. | - |
| 10 | CI runs a pinned commit of our fork for each change, and the fork's newest `main` every day. The first design said T3's own `main` every day. | T3's own cannot link here until it has the change, so that check would always fail. | `T3CODE_REF` in `.github/workflows/t3-code.yml` |
| 11 | New commands `tunnel-exit-node join` and `leave`. They keep the key and the token in `~/.agent-uplink`, readable by the user alone. | One command for a person, beside `connector` for programs. | `join_command.rs` |
| 12 | Two machines with one connector token take the address from each other each time one starts. Nothing limits that yet. | The later one winning is simple, and is what moving a machine needs. A copied machine shows `key_replaced`. | `replace_device_key` in `tunnel-catalog` |
| 13 | Passkeys and CloudFront, which arrived on `main` meanwhile, are native too: `[passkeys]` in any tenant, `[public.cloudfront]`, and `tunnel-relay public invite`, `people`, `remove-passkey` and `remove-person`. | Any service can use them without T3 Code. | - |
| 14 | `remove-person` ends every address of the account, not only T3 Code's. `remove-passkey` keeps the addresses and signs the person out everywhere, also in browsers that visit one. | Someone who left keeps nothing. Someone who lost a phone keeps their machines. | `passkeys.rs` in `tunnel-public` |
| 15 | The address is made when the device collects the approval, not when the person clicks Yes. So the terminal, not the page, says when the account is at its limit. | A click for a command that was stopped left a name that only an operator could free. | `collect` in `tunnel-public/src/signin.rs` |
| 16 | What waits for an address goes only to the device it was sent to, or for T3 Code to the same account. If you leave and join again, native webhooks that waited are lost. | The next owner of a name must not get them. | `owner` of `HeldRequest` |
| 17 | A webhook that times out is tried again for up to a day, so a service can get it twice. | The relay cannot tell whether it arrived. `x-agent-uplink-delivery` tells the service. | `drain` in `tunnel-public/src/held.rs` |
| 18 | An older relay's recovery commands stop at address records. Remove the tenants before going back to one if you need them. | The recovery check refuses every record it does not know. | - |
| 19 | The check against T3 Code skips three operations of its contract, for sealed push alerts. | They are T3C-23, which another session is building. | `scripts/t3-connect/verify.mjs` |
| 20 | The scripts of the AWS runbook were changed for `[public]` and only checked for syntax. Nothing was deployed. | It needs your account. | `deploy/aws/t3-connect.md` |
