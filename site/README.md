# Agent Uplink website

Vercel project `agentuplink` is connected to GitHub `andymac4182/agentuplink`.
Production follows `main`, with `site` as the root directory and files outside
that root excluded. Pushes to the production branch trigger Vercel builds.
The site offers System, Light and Dark themes with browser-local persistence.

The guest handout at `/agent-uplink-demo.pdf` contains the public URL and
the same QR image as the website. Regenerate it with
`python3 scripts/build-demo-handout.py` from the repository root with
ReportLab installed. Never include a pairing code or enrollment invitation.
The AWS preflight at `/docs/production` is a browser-only checklist. Its
optional Envoy section and progress reset on reload. To check the interactive
controls separately, run `SITE_ONLY=production node site/verify.cjs`.
The synthetic demo workflow runs this check in Chrome on loopback. It
checks fleet sizing for an individual exit, a pair and a surviving member,
bandwidth, bytes in flight and replay hashing per receiver at desktop
and phone widths. It also checks the expandable SHA-256 explanation and
verifies that the measured rates remain visible with JavaScript disabled.

`/docs/production#direct-transports` compares direct WebSocket, HTTP/2
MASQUE and HTTP/3 MASQUE. The browser test checks the three numeric columns and bar lengths
against [the measured results](../docs/http-distance.md). When refreshing
the comparison, rerun the [local matrix](../docs/http-load.md#compare-websocket-with-masque)
and the separate 32-concurrent local POST trials. Update the guide and
`directResults` in `build-production.cjs` together.
Keep the native macOS comparison, [Linux packet tests](../docs/http-distance.md#packet-delay-on-linux)
and CloudFront deployment figures separate. Include refused calls when
refreshing the Linux note.

## Design system and themes

`theme.css` is the single token file for the home page, the docs, the
architecture explainer and the brand lab: surfaces, text levels, lines, accent,
focus, code and diagram colours, plus the type and spacing scales and the shared
header and footer. Components read tokens only; there are no per-component dark
overrides. Light is the default. Dark applies automatically from the operating
system through `prefers-color-scheme`, with CSS alone, and changes live when the
system switches. `theme.js` is optional: it adds a System, Light and Dark control
(stored in this browser under `agentuplink-theme`), mirrors the resolved theme
on `<html data-theme>`, and forces light or dark when asked. The dark values in
`theme.css` appear twice, once for the automatic path and once for the forced
path; keep the two blocks identical.

## Interactive architecture page

`/docs/architecture` opens with an explainer of four scenes: the relay cluster,
the daemon connection, an agent request and the relay embedded in a Node server. Its content (scenes, steps, part
descriptions and diagram geometry) is plain data in `build-architecture.cjs`,
which `build-docs.cjs` renders into the page as an inline SVG and ordinary
ordered lists. `architecture.js` holds no content: it reads those lists and adds
tabs, a stepper, moving packets, a detail panel and a linkable URL hash. Without
JavaScript the page keeps the static diagram and every step as text. Correct a
fact in `build-architecture.cjs` and regenerate; do not edit the engine for it.

Below it, "Native and embedded, together" shows the two forms of the relay
(standalone binary, embedded in Node) and of the client (command-line, embedded
in Electron) and the four ways they pair. Its content and geometry are plain
data in `build-deployments.cjs`; `deployments.js` holds no content and adds the
choice buttons, the highlighted pairing and the moving packets. Without
JavaScript the section is the static diagram, the shared rule and all four
pairings as text. Each pairing says what exercises it; keep those statements
in step with `../docs/embedding.md` and the E1 rows of `../docs/tasks.md`.

## T3 Connect page

`/docs/t3-connect` shows T3 Connect on a relay beside T3's own setup: five views
to step through, details for every part, a comparison, and what has no
equivalent. Its content and geometry are plain data in `build-t3-connect.cjs`.
The page runs the architecture page's engine, `architecture.js`, and styles;
`t3-connect.js` only adds the switch that renames the parts, and holds no names.
Every step has a `theirs` line, so the comparison is there without JavaScript.
Keep it in step with `../docs/t3-connect.md` and the T3C rows of
`../docs/tasks.md`. T3's side was read at the T3 Code commit in `T3_REVISION`;
read it again before you move that. T3 Code is another company's product: name
it, and leave out its logo and artwork. The home page links here from its T3
Connect section. `SITE_ONLY=t3-connect node site/verify.cjs` checks all of it.

## Interactive HTTP proxy page

`/docs/http-proxy` follows an outbound connection and a request in eight
steps. Edit the steps, diagram labels and example settings in
`build-http-proxy.cjs` and regenerate the docs. The page exposes every step
as text before `http-proxy.js` adds navigation, playback, linkable steps
and examples of refused requests. It makes no tunnel connections and needs
no credentials. The copy button copies a Bash command that reads the token
privately in the terminal and passes the authorization header to curl on stdin.
The SDK, HTTP, join and setup guides share the examples in `build-curl.cjs`.
After rebuilding, run `node site/test-curl.cjs` with Node 26, Bash, OpenSSL
3.5 or newer and curl linked to OpenSSL 3.5 or newer. It generates a temporary
ML-DSA-65 certificate and exercises the examples against two local listeners.
It checks the route and body with hybrid TLS 1.3 and requires rejection of a
classical-only key exchange before the server receives an HTTP request.

The `#phone` link jumps to the public QR code and instructions for the
separate AWS tester. The browser checks read the button labels from
`../deploy/aws/phone/index.html`, so run them with the full checkout.

`/docs/configure` prepares device, service and grant TOML in the browser.
Edit `build-configure.cjs` for the form, `configure-model.js` for validation
and output, and `configure.js` for the interactive controls. Regenerate the
pages and run `node site/test-configure.cjs` before browser verification.

The demo and CloudFront hostnames use WebSocket. Other hostnames can
select a direct MASQUE carrier in the self-hosted form. The generated
`relay-settings.toml` contains top-level keys to merge into the existing
relay config. The listener must support TCP and UDP on its device port.
For a custom domain in front of CloudFront choose WebSocket explicitly.

Check the generated direct profiles with an opt-in exit build and
OpenSSL 3.5 or later. No listeners are started by this check.

```sh
cargo build --locked -p tunnel-relay -p tunnel-exit-node --bins --features tunnel-exit-node/masque
node site/test-service-profiles.cjs --masque
SITE_ONLY=configure node site/verify.cjs
```

Pass `--bin-dir target/release` to the profile check to test already-built
release binaries. The browser test verifies downloaded relay settings,
both CloudFront resets and copy actions on phone and desktop layouts.

## Documentation publishing

The downloads/setup pages query public GitHub releases for the newest complete
main development release. Drafts, incomplete matrices and other tag formats
are excluded; failed API lookups do not invent a version. A release is
complete when it has every advertised target's archive and checksum; the
additional Linux arm64 download is listed when the release carries it and is
never required, so releases published before it existed are still shown.
`test-releases.cjs` tests these states with synthetic responses. No browser
credentials are used.
Main release workflow activation requires landing `.github/workflows/release.yml`
on the default branch, and all existing main CI gates must pass before packaging.
Published builds are prereleases, not production or complete platform acceptance.

Static documentation pages live in `docs/`, including `join`, the tester guide for joining an existing relay. Their reviewed content is
maintained in `build-docs.cjs`; regenerate with `node site/build-docs.cjs` from
the repository root. Each page records the reviewed source revision. The last deployment in `provenance.json` is historical evidence and does not certify runtime acceptance.
The hourly thread automation fetches and reviews upstream changes, updates
public documentation when relevant, deploys website assets and verifies them.
It must not overwrite local work, publish runtime source, or bypass Git approval.

Standalone static marketing site. Deploy only this directory, never the repository root.
There are no runtime credentials, backend, analytics or third-party scripts.
The configuration form works locally and sends no information to the demo.
The hardware photograph is AI-generated illustrative imagery, not a product screenshot.

The copy intentionally describes development scope rather than general availability.
Feature status is grounded in `../docs/tasks.md`; protocol boundaries are described in
`../docs/architecture.md`. Existing package and wire identifiers are not renamed.

Link the intended Vercel personal project from this directory before deploying.
Hobby deployment requires a personal, non-commercial project. Domain registration,
contact selection, DNS, and production deployment require their respective confirmations.

## Branding exploration

Open `brand-lab.html` locally for twenty numbered logo and palette options.
The comparison follows the Mount brand-lab five-role palette format. Shortlists
are stored only in this browser's local storage. Generated marks are concepts,
not cleared trademarks or production vector artwork. The board and its assets
are included in Vercel deployment at `/brand-lab` for sharing. Shortlist selections
remain browser-local and are not shared with other viewers.

Verified on 2026-09-22 in Chrome at 1440, 390 and 320 pixel widths: twenty
options, one hundred swatches, loaded source image, no horizontal overflow,
and shortlist filtering. The marketing site separately passed local and live
verification at 1440, 1920, 390 and 320 pixels via `verify.cjs`.

`verify.cjs` serves the site locally with the response headers from
`vercel.json`, including the Content-Security-Policy, and fails on any console
error, CSP violation or failed response. It covers the manual theme control,
the automatic theme with and without JavaScript, the architecture explainer
(scenes, stepping, relay choice, failure, rotation, keyboard panel, text size,
hash links, reduced motion) and its no-JavaScript fallback. It needs Playwright
or playwright-core resolvable by Node and a local Chrome; nothing is installed
into this repository.
