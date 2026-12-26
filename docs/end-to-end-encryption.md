# End-to-end encryption

Status: a design, as of 26 December 2026. Nothing of it is in agentuplink or in T3 Code, and nobody
outside has reviewed it. Today the relay can read what it carries. A small test of the riskiest part
is on the branch `claude/e2e-encryption`; [what it showed](#what-was-tested).

The recommended way is a second encrypted connection, from the app to the machine, inside the one that exists today. The relay and CloudFront keep carrying it but can no longer open it.

```text
app ══════════════ new: encrypted from app to machine ══════════════ machine
app ──── today's TLS ────> CloudFront and relay ──── today's TLS ────> machine
```

It uses TLS 1.3, the same standard as HTTPS, so there is no new encryption to invent. It works through CloudFront as it is and adds no hosting cost. In a test with a real browser and a real relay it was as fast as today once open.

It costs three things:

- **Opening a machine takes longer:** 2.3 seconds in place of 1.8, at a simulated Australia to US distance.
- **Every app has to change:** web, Mac and phone, and the machine's tunnel program. T3 Code's part belongs in [our fork](https://github.com/andymac4182/t3code).
- **A new device has to be let in:** by scanning a code that the machine shows, or from a device you already use.

**Encryption alone isn't enough.** T3 Code on a linked machine accepts a new device on the relay's word, unless "approve new devices" is on, and it's off by default. A dishonest relay could simply sign itself in. So the design turns that approval on for every encrypted machine. This comes from reading the code (`CloudLink.ts` and `EnvironmentAuth.ts` in T3 Code). Nobody tried it.

Nothing here has been reviewed by a security expert. It shouldn't be called secure until someone outside has done that.

## Open decisions

The first one starts the work. The others can wait until the step they belong to.

1. **Whether to take this approach.** Until the owner decides, code stays on its own branch.
2. **What an app does with a machine that isn't encrypted yet.** Suggested: a clear label, "Not end-to-end
   encrypted", and a setting for a tenant that refuses such machines. Refusing them straight away
   would cut off everything linked today.
3. **Where the web app comes from.** Suggested: an address of its own, away from the relay and the
   machine. Whoever serves the page can change what it does.
4. **When an outside review happens.** Suggested: after the Mac app works, and before anyone is told
   that it is encrypted.
5. **Whether plain public addresses need this too.** An address that anyone opens in a browser needs a
   different method, below. Suggested: later.

## What the relay can read today

The relay and CloudFront can read everything except phone alerts. Both end the encryption and start it again, so all of this passes through their memory as plain text.

| Traffic | Relay and CloudFront today | With this design |
| --- | --- | --- |
| T3 threads, code, diffs and terminals (WebSocket) | Read everything | Nothing |
| Requests, files, images and uploads | Read everything, with addresses and headers | Nothing |
| Tokens an app uses at a machine | Read them. Most are tied to the app's key, but the ones in image and file addresses aren't | Nothing |
| Sign-in to T3 Connect | The relay does the sign-in itself | The same |
| The one-time pass for a new connection | Pass it on. It's tied to the app's key | The same, and the machine also wants an approved device |
| Activity shown in the apps | The relay gets project title, thread title, status and model from the machine | Switched off for encrypted machines, or sealed like alerts |
| Phone alerts | Can't read them, but could swap the phone's key | Can't read them or swap the key, because the key arrives encrypted |
| Webhooks | Read them, and keep waiting ones in Redis for up to a day | The same. The sender knows only the relay |
| Guest links and public addresses | Read everything | The same, until the separate step for browsers |
| Normal HTTP proxy | Reads everything, and checks and limits it | Nothing, once a caller uses the encrypted way |

The relay is built not to log contents or credentials. This is about what it could read, and what someone who broke into it could read.

### What stays visible whatever we do

- **Who and where:** the account, the network addresses, which machine, and when each is online.
- **How much and when:** sizes and timing. Someone watching could tell that an agent is typing, but not what.
- **Names:** each machine's public hostname. Today a machine's address also shows its name, system and T3 version to anyone who asks. An encrypted machine should stop doing that.

## Ways to do it

| Way | Keeps out the relay | Web browser | CloudFront stays | What it costs |
| --- | --- | --- | --- | --- |
| **TLS inside today's connection (recommended)** | Yes, once the app knows the machine's key | Works with 390 KB of extra code | Yes | Every app changes |
| **Noise inside today's connection** | The same | Works, with less code | Yes | Every app changes, and the main Rust library says it was never audited |
| **Certificate on each machine, relay passes TLS through** | From a passive reader only. Whoever controls the domain can get another certificate | Works with no change at all | No | A second way in beside CloudFront |
| **WebTransport with a pinned certificate** | Yes | Chrome, Firefox and Safari since 26.4 | No, it needs UDP | New transport, and phones need their own |
| **Direct connection (WebRTC)** | Yes, if the keys are checked | Yes | For setup only | Fails on some networks, so a fallback is still needed |
| **Encrypt each message (HPKE or MLS)** | Yes | Yes | Yes | Made for stored messages and groups. Terminals and live streams would need a protocol of our own |

**Why TLS and not Noise.** Both would do the job. TLS is what an outside reviewer already knows, the relay's own code uses the same library, and it brings the post-quantum key exchange that agentuplink already requires on its tunnels.

**Why not certificates on the machines.** It's the only way that covers any browser with no change, so it fits public addresses and guest links later. For T3 it protects less, because the operator, or anyone who got into the domain's settings, could get a second certificate. It also publishes every machine's hostname in public logs, and Let's Encrypt allows 50 new names a week for a domain.

### The web browser, honestly

A web page can't check itself. Whoever serves its code can change that code to send away what you type or the keys it holds.

| Where the web app comes from | What it protects against |
| --- | --- |
| The relay's own address, or a machine's address through the relay | Someone who only reads traffic or logs. Not a relay that has been taken over |
| An address of its own, hosted somewhere else | A relay or CloudFront that has been taken over. Not the company that hosts the page |
| `localhost` on the same computer | The relay, because the page never passes through it |
| The Mac and phone apps | The relay, because the code is signed and installed. You still trust whoever builds the app |

Browsers can't yet check a page against a public log. Mozilla has an early version in Firefox's test builds, with no release date. So the apps should be the recommended way for sensitive work, and the web app should say so.

## Keys and trust

The rule is that nothing the relay says about a key counts. The app learns a machine's key from the machine, and the machine keeps its own list of who may come in.

### The first device

1. The machine makes its key when it's set up. The key never leaves it.
2. It shows a QR code, and the same thing as a link to copy for a server without a screen. Both hold the machine's address, the fingerprint of its key and a secret that works once.
3. The app connects through the relay and goes on only if the far end proves it has that key.
4. The app then sends the secret through the encrypted connection, so the machine knows this is the device that saw the code. It adds the app's key to its list.

One scan therefore proves both sides. The relay never sees the fingerprint or the secret.

### Everything after that

| What happens | What it takes |
| --- | --- |
| A second device of yours | Scan a code shown by a device you already use. It passes on each machine's address and key, and a one-time pass from each machine |
| Another person | The same, with only the rights you choose. Send them the link in a way you trust, not through the relay |
| A machine gets a new key as planned | It tells the apps through the encrypted connection, signed with the old key |
| A machine's key changes without that | The app stops and says so. There's no "continue anyway". Pair again with a new code |
| A lost device | Remove it on the machine, or from another approved device. Its open connections end. Recorded traffic stays closed, because each connection has its own keys |
| Someone leaves | Remove them at the relay, as today, and on each machine. The relay can't add them back |
| A relay swaps keys, or says a machine is too old for encryption | The app refuses. Once paired, it never goes back to the plain way for that machine |
| All devices lost | Show a new code on the machine itself. The relay can't help, by design |

Three existing parts carry over. Each T3 app already has a signing key of its own. T3 Code already has a list of approved devices with a short code to compare. And each machine already has a long-lived key of its own that can vouch for the tunnel's key.

The weak moment is the code itself. Someone who gets the link before you use it can pair in your place, so it works once, expires in minutes, and the machine shows which device came in.

## What it protects against

| Who | Mac and phone apps | Web app on its own address |
| --- | --- | --- |
| Someone reading the relay's traffic, memory or logs | Protected | Protected |
| CloudFront or AWS reading traffic | Protected | Protected |
| A relay that was broken into and changes traffic or keys | Protected | Protected |
| Whoever runs the relay | Protected, unless they also build the app | Not if they also host the web app |
| Someone recording now to decrypt with a future quantum computer | Protected by the key exchange. Signatures are today's kind | The same |
| A relay that delays, drops or blocks | Not protected. It can always refuse | Not protected |
| Guessing from sizes and timing | Not protected, only made harder | Not protected, only made harder |
| Someone on the machine or on your phone | Not protected | Not protected |
| The provider of a rented cloud machine | Not protected. It can look inside the machine | Not protected |

"Protected" here means that the design covers it. It isn't a claim about finished code.

## What changes or stops working

- **Compression moves to the two ends.** The relay can't shrink what it can't read, so the zstd work between relay and machine does nothing for encrypted traffic. App and machine have to compress first and then encrypt.
- **Compression can leak.** If text chosen by an attacker is compressed together with a secret, the size gives hints about the secret. So each message is compressed by itself, tokens and secrets are never compressed, and sizes are rounded up.
- **The relay's checks move to the machine.** That covers header rules, body limits, limits for each request and the automatic second try of a safe request. The relay still decides who may connect, and limits connections and bytes.
- **Fewer connections.** An app needs two for each machine, where today 24 requests at once are 24 streams. That helps a relay with many machines, and the [limit of 32](public-services.md#shares) for one client at one device.
- **A drop ends everything in flight at once.** The app reconnects as it does now, and opening costs about half a second more each time.
- **Images and previews need work.** A page loads images by address, and those requests don't go through the encrypted connection by themselves. The apps need a small piece that catches them.
- **Phones need native code.** The engine in React Native can't be relied on to run the browser version, so the same Rust code has to be built into the iPhone and Android apps.
- **Webhooks stay readable.** GitHub sends them to the relay. The relay could lock waiting ones with the machine's key when they arrive.
- **Guest links stay readable** until there's a way for plain browsers. An encrypted machine should warn before it makes one.
- **Support gets harder.** Nobody can look at the relay to see what went wrong. The machine and the app have to log more.
- **Cloud machines.** The machine manager would pass on each new machine's fingerprint, so it has to be something you trust and not part of the relay.

### Older versions

Nothing released breaks. An older app or machine keeps using today's way, and the relay needs no protocol change, because it already carries plain WebSockets. An encrypted machine can later be set to refuse the plain way.

### What T3 Code needs

The apps need the encrypted connection in place of their usual one, the pairing code, the label and the key warnings. The machine side needs to show the code, vouch for the tunnel's key and have device approval on. All of it goes in our fork.

## First version, in steps

Everything stays off until it's switched on for a machine.

1. **The machine's end:** `tunnel-exit-node` makes the key, shows the fingerprint and takes encrypted connections. It ships in agentuplink, off by default.
2. **One shared piece for the apps,** in Rust: the encrypted connection, the check of the machine's key, and two connections so that large transfers don't hold up small ones.
3. **The Mac app and pairing:** QR code or link, approval always on, the label, and the stop when a key changes.
4. **Attack tests:** a relay that swaps keys, replays, downgrades, drops and signs itself in. Each one has to fail in a test that runs with the project's checks.
5. **Outside review,** then fixes. Only after this does anything say "end-to-end encrypted" to people outside.
6. **iPhone, then the web app** on its own address, then Android.
7. **Later:** the normal HTTP proxy for programs, sealed activity, and certificates on machines for public addresses.

Steps 1 to 3 show whether it's pleasant to use. Step 4 shows whether it holds.

## What was tested

The riskiest part came first: a real browser doing its own encryption, through a real relay, without getting slow. It works.

The browser was Chromium 158. The relay and tunnel program were built from main at 398ad790. A stand-in took the place of CloudFront. The distance was simulated at 100 ms each way between CloudFront and the relay, on both sides, which makes about 430 ms from the browser to the machine and back.

| Middle of three runs | Today | Encrypted |
| --- | --- | --- |
| Open a machine: first answer and first live message | 1.80 s | 2.29 s |
| One small request | 0.44 s | 0.44 s |
| 24 small requests at once | 1.31 s | 0.44 s |
| A live message there and back | 0.43 s | 0.43 s |
| Download 4 MiB | 9.5 s | 9.5 s |
| A small request during that download | 0.44 s | 0.44 s |
| Upload 4 MiB | 11.8 s | 9.1 s |

With no distance, opening took 0.10 s in place of 0.05 s, and the rest was level or a little faster. Transfers are slow both ways because of a tunnel limit that the upload work already fixes.

- **The relay read nothing.** The test records what it hands to the machine. A marker in the test data showed up 37 times today and never when encrypted.
- **A wrong key was refused** before any request was sent.
- **It lasts.** One connection stayed open for 11 minutes and carried 2,481 messages, none late or changed. The tunnel is set to change its own data socket every five minutes.
- **One connection isn't enough.** With a single one, a small request waited 2.8 seconds behind the download. A second connection for large transfers fixed it.
- **Post-quantum key exchange works in the browser,** but needed about 60 lines of our own to join two libraries. That part most needs a reviewer.

**Not tested:** T3 Code itself over the encrypted connection, the Mac app, any phone, Safari and Firefox, the real AWS relay, lost packets, compression and pairing.

The test is on the branch `claude/e2e-encryption` of agentuplink, in `experiments/e2e`.

## How others do it

Every product here that keeps its relay blind either encrypts inside the connection, as recommended here, or keeps the certificate on the machine.

| Product | How | What it admits or leaves out |
| --- | --- | --- |
| [VS Code Remote Tunnels](https://code.visualstudio.com/docs/remote/tunnels) | SSH inside the tunnel | Its page describes no key check by the person. [Forwarded web ports](https://learn.microsoft.com/azure/developer/dev-tunnels/security) aren't end-to-end |
| [Happy](https://happy.engineering/docs/how-it-works), a phone app for coding agents | Encrypts messages, paired by QR code | [The operator still sees](https://github.com/slopus/happy/blob/main/PRIVACY.md) IDs, times and push tokens |
| [Claude Code Remote Control](https://code.claude.com/docs/en/remote-control.md) | TLS to Anthropic's servers, which keep the transcript while connected | Its page makes no end-to-end claim |
| [Tailscale Funnel](https://tailscale.com/docs/features/tailscale-funnel) | Certificate on the machine | [Hostnames become public](https://tailscale.com/kb/1153/enabling-https) |
| [Tailscale Tailnet Lock](https://tailscale.com/docs/features/tailnet-lock) | Your devices sign new ones, so Tailscale can't add any | You trust Tailscale the first time |
| [Home Assistant Cloud](https://nabucasa.com/config/remote) | Certificate on the machine | It says that it could issue another certificate and read everything |
| [ngrok](https://ngrok.com/docs/universal-gateway/tls-termination) | Certificate on the machine, as an option | By default ngrok reads the traffic |
| [Cloudflare](https://developers.cloudflare.com/ssl/keyless-ssl/configuration/cloudflare-tunnel/), which T3's own Connect uses | Ends TLS at its edge | So T3's own Connect isn't end-to-end either |
| [Syncthing relays](https://docs.syncthing.net/users/relaying.html) | TLS between devices that know each other's IDs | The relay sees addresses and amounts |
| [Signal](https://support.signal.org/hc/en-us/articles/360007060632-What-is-a-safety-number-and-why-do-I-see-that-it-changed) | Devices linked by QR code | Warns when a key changes. [Its install page](https://support.signal.org/hc/en-us/articles/360008216551-Installing-Signal) lists no web app |
| [WhatsApp Web](https://engineering.fb.com/2022/03/10/security/code-verify/) | Offers a browser extension that checks the page's code | The page alone can't prove itself |

## Sources

Read on 26 December 2026. The product pages are linked above.

- This repository at 398ad790: [architecture](architecture.md), [public addresses](public-services.md), [T3 Connect](t3-connect.md), [encrypted push](encrypted-push.md) and [CloudFront](cloudfront.md)
- Our T3 Code fork, branch `custom-t3-connect`: `docs/internals/06_t3-connect.md`, `CloudLink.ts`, `EnvironmentAuth.ts`, `relay.ts`
- [CloudFront ends and restarts TLS](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-https.html)
- [Mozilla on checking web app code](https://hacks.mozilla.org/2026/05/trustworthy-javascript-for-the-open-web/)
- [WebTransport and pinned certificates](https://developer.mozilla.org/en-US/docs/Web/API/WebTransport/WebTransport), and [which browsers have them](https://caniuse.com/mdn-api_webtransport_webtransport_options_servercertificatehashes_parameter)
- [Let's Encrypt's limits](https://letsencrypt.org/docs/rate-limits/) and [public logs](https://letsencrypt.org/docs/ct-logs/)
- [BREACH, on compressing secrets](https://www.breachattack.com/)
- [rustls's audit from 2020](https://cure53.de/pentest-report_rustls.pdf) by Cure53, which found no serious flaw but is older than the version used here
- [snow, the Noise library](https://github.com/mcginty/snow), which says it was never formally audited
