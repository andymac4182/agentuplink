// Content and static markup for /docs/t3-connect. Build-time only:
// build-docs.cjs requires this file and writes its output into
// docs/t3-connect.html.
//
// The diagram uses the engine and styles of the architecture page
// (architecture.js, architecture.css), so scenes, steps and parts have the same
// shape as in build-architecture.cjs. t3-connect.js adds one control: it swaps
// the names in the diagram for those of T3's own setup, which are generated
// into data attributes here. Neither script holds content.
//
// Sources, Agent Uplink: docs/t3-connect.md, docs/public-services.md,
// crates/t3-connect, crates/tunnel-public, crates/tunnel-relay/src/public.rs,
// deploy/aws/t3-connect.yaml.
// Sources, T3 Code at T3_REVISION: docs/internals/06_t3-connect.md,
// docs/operations/02_connect-setup.md, docs/user/remote-access.md, infra/relay,
// packages/contracts/src/relay.ts, packages/shared/src/relayClient.ts.

const { scene, link, esc } = require('./build-architecture.cjs');

const T3_REVISION = '01468ea622e6cc9fd62ce5f07a98666ad3d18ff0';
const t3 = (file, text) => `<a href="https://github.com/pingdotgg/t3code/blob/${T3_REVISION}/${file}">${text}</a>`;
const file = (path, text) => `<a href="https://github.com/andymac4182/agentuplink/blob/main/${path}">${text}</a>`;
const guide = (anchor, text) => `<a href="https://github.com/andymac4182/agentuplink/blob/main/docs/t3-connect.md${anchor}">${text}</a>`;

// Every part of the diagram: what it is here, what does that job in T3's own
// setup, and what is different for you.
const parts = {
  app: {
    name: 'T3 Code app',
    ours: 'T3 Code on the web, a desktop or a phone, used from another device. It needs a change to sign in at an address you type.',
    theirs: 'The same app, as T3 publishes it.',
    differs: 'T3\'s published apps have their server and Clerk key built in, so they can\'t sign in to your relay. They can still add one machine by its address and a pairing code.',
  },
  provider: {
    name: 'Sign-in provider',
    ours: 'Any OpenID Connect or OAuth 2.0 provider, Clerk included. The relay is its client, and is itself the OAuth server that T3 Code sees. With passkeys you need no provider.',
    theirs: 'Clerk, with T3\'s own application.',
    differs: 'You choose the provider and who may come in: by email address, email domain or the provider\'s ID of a person. Or you invite each person to a passkey.',
  },
  edge: {
    name: 'Edge',
    ours: 'The part of the relay that answers each machine\'s public name. It finds the name in Redis and opens a stream to that machine.',
    theirs: 'Cloudflare\'s network, with a DNS record for each machine.',
    differs: 'One wildcard DNS name and one wildcard certificate cover every machine. The traffic goes through your relay, where Cloudflare has a global network. Clients reach the edge over HTTP/1.1.',
  },
  home: {
    name: 'Tenant address: home',
    ours: 'A tenant\'s own address. It serves sign-in, passkeys and T3 Connect\'s API: linking, listing, connecting, unlinking and webhooks. It is an adapter inside the relay, over the same sign-in and addresses that any service can have.',
    theirs: 'T3\'s relay, a Cloudflare Worker at one address for everyone.',
    differs: 'Both implement T3\'s contract. A few calls answer 501 here; they are listed under "No equivalent".',
  },
  work: {
    name: 'Tenant address: work',
    ours: 'A second tenant on the same relay, with its own address, provider, access list, keys and machines.',
    theirs: 'Nothing. T3 runs one shared service with accounts and no tenants.',
    differs: 'A person in two tenants has two accounts, told apart by address.',
  },
  core: {
    name: 'Relay core',
    ours: 'The same relay that serves Agent Uplink\'s other services. It holds the tunnel sessions and passes each stream to the right machine.',
    theirs: 'Cloudflare Tunnel.',
    differs: 'T3 Connect runs on one relay or on a cluster. In a cluster, each relay counts its own limits, and a host whose relay stops connects again through another.',
  },
  redis: {
    name: 'Redis',
    ours: 'Your Redis, over TLS. It holds accounts, machines, sign-ins, the public keys of passkeys and held webhooks. The keys that sign things are in a directory on the relay.',
    theirs: 'Postgres at PlanetScale for records, and a Cloudflare Durable Object for each link\'s held webhooks.',
    differs: 'One store to run and back up, and it is yours.',
  },
  connector: {
    name: 'Exit node',
    ours: 'tunnel-exit-node, the same program that connects any other device. T3 Code starts it to keep the tunnel open and reads its state as JSON events.',
    theirs: 'cloudflared, which T3 Code can download by itself.',
    differs: 'You copy it to the machine and set T3CODE_RELAY_CONNECTOR_PATH to it. T3 Code needs a change to start it, which is in our fork and not in T3\'s releases yet.',
  },
  host: {
    name: 'T3 Code on the machine',
    ours: 'The T3 Code server that runs your agents, from our fork for now. Environment variables point it at your relay.',
    theirs: 'The same program, with T3\'s addresses built in.',
    differs: 'A machine that is linked to T3\'s service has to be unlinked there before you switch it.',
  },
  cdn: {
    name: 'CloudFront',
    ours: 'An optional CloudFront distribution in front of the relay. It takes every tenant address and machine name on port 443, and the relay can listen on any port.',
    theirs: 'Nothing to add. T3\'s relay and the tunnels already run at Cloudflare.',
    differs: 'The relay closes any connection that doesn\'t hold CloudFront\'s client key. CloudFront can read the traffic, because TLS ends there too. The live demo runs this way. Sign-in and linked machines have been tested only behind a stand-in.',
  },
  'l-signin': {
    name: 'Sign-in',
    ours: 'The browser goes to the tenant\'s provider and comes back through the relay. The relay uses PKCE, state and nonce, each once. A passkey doesn\'t use this line.',
    theirs: 'The browser signs in with Clerk.',
    differs: 'The app never talks to your provider and needs none of its settings.',
  },
  'l-api': {
    name: 'App to tenant address',
    ours: 'Sign-in, the list of machines, and the request to connect to one.',
    theirs: 'The same calls, to T3\'s relay.',
    differs: 'Only the address, and the sign-in behind it.',
  },
  'l-name': {
    name: 'App to machine name',
    ours: 'Everything the app does with a machine: HTTP requests, WebSockets and uploads, at the machine\'s own public name.',
    theirs: 'The same traffic, to a name at Cloudflare.',
    differs: 'TLS ends at your relay here and at Cloudflare there. Whoever runs that point can read the traffic. With CloudFront in front of the relay, that includes CloudFront.',
  },
  'l-inside': {
    name: 'Inside the relay',
    ours: 'A call within one process. T3 Connect\'s routes use credentials that the relay\'s other routes don\'t accept, and the other way round.',
    theirs: 'T3\'s relay reaches a machine at its Cloudflare name.',
    differs: 'Here the API and the tunnel are one program. There they are two services.',
  },
  'l-store': {
    name: 'Relay to Redis',
    ours: 'Reads and writes under a prefix for each tenant.',
    theirs: 'The Worker reaches Postgres through Cloudflare Hyperdrive.',
    differs: 'The relay needs Redis 7 or later, with TLS and persistence.',
  },
  'l-machine': {
    name: 'Machine to tenant address',
    ours: 'Outbound HTTPS from the machine: T3 Code links itself, and the connector trades its token for a certificate.',
    theirs: 'T3 Code calls T3\'s relay in the same way.',
    differs: 'The machine makes the connector\'s key itself and gets a new certificate for each session.',
  },
  'l-tunnel': {
    name: 'Tunnel',
    ours: 'An Agent Uplink session that the connector dials out: one WebSocket for control and one for data.',
    theirs: 'The connections that cloudflared dials out to Cloudflare.',
    differs: 'A machine takes 64 streams at a time, T3 Connect as a whole 512, and a stream closes after 24 hours.',
  },
  'l-local': {
    name: 'Connector to T3 Code',
    ours: 'Plain HTTP on the machine\'s loopback address.',
    theirs: 'The same, from cloudflared.',
    differs: 'Nothing.',
  },
};

const scenes = [
  {
    id: 'signin',
    tab: 'Sign in',
    title: 'How a person signs in',
    intro: 'The relay is an OAuth server to T3 Code. Behind that it asks your provider, or a passkey it keeps the public key of, so the app sees one kind of sign-in whatever you use.',
    main: [
      { title: 'Type one address', nodes: 'app home', flow: 'app-home app-home<',
        text: 'The person types their tenant\'s address, such as home.t3.example.com. The app reads there how to sign in.',
        theirs: 'Nothing to type. The address and the Clerk key are set when T3 builds the app.' },
      { title: 'Go to your provider', nodes: 'app home provider', flow: 'app-home app-idp',
        text: 'The relay sends the person\'s browser on to the tenant\'s own provider. The app needs none of the provider\'s settings.',
        theirs: 'The person signs in with Clerk.' },
      { title: 'Check who it is', nodes: 'home provider redis', flow: 'home-idp home-idp< store',
        text: 'The relay checks the provider\'s answer and the tenant\'s access list, then asks the person whether to let this app in. It uses the provider\'s tokens once and drops them.',
        theirs: 'T3\'s relay checks the token that Clerk issued.' },
      { title: 'Give the app a session', nodes: 'home app', flow: 'app-home<',
        text: 'The app gets an access token for an hour and a refresh token that changes with each use. The access list is checked again at every request, so taking someone off it works at once.',
        theirs: 'The app keeps a Clerk session and sends its token to T3\'s relay.' },
    ],
    altHeading: 'With passkeys and no provider',
    altLabel: 'Use passkeys instead',
    altBack: 'Use a provider',
    alt: [
      { title: 'Invite a person', nodes: 'home redis', flow: 'store',
        text: 'You run one command for each person, and it prints a link. The link works once, for an hour, and whoever opens it first can sign in as that person.',
        theirs: 'Clerk keeps the accounts.' },
      { title: 'Add the passkey', nodes: 'app home redis', flow: 'app-home store',
        text: 'They open the link in the browser of the phone or computer that should have the passkey. The relay keeps its public key in Redis. The private key never reaches the relay.',
        theirs: 'Nothing to set up on a server of yours.' },
      { title: 'Sign in with it', nodes: 'app home redis', flow: 'app-home store app-home<',
        text: 'From then on the relay\'s sign-in page asks for the passkey. It is for this tenant\'s exact address, so no other tenant or machine name can ask for it. There are no passwords.',
        theirs: 'The person signs in with Clerk.' },
      { title: 'Take someone off', nodes: 'home redis', flow: 'store',
        text: 'One command removes a lost passkey and signs its person out. Another removes a person and unlinks their machines. An app may still hold a machine\'s own token, which T3 Code gives out for an hour.',
        theirs: 'Accounts are managed in Clerk.' },
    ],
  },
  {
    id: 'link',
    tab: 'Link a machine',
    title: 'How a machine joins',
    intro: 'Environment variables give T3 Code your address and the exit node to start. Any other device can join with one command and no T3 Code.',
    main: [
      { title: 'Point T3 Code at your relay', nodes: 'host',
        text: 'Set the variables that the relay prints for the tenant, then run t3 connect link on the machine.',
        theirs: 'Released builds have T3\'s relay address and Clerk key in them.' },
      { title: 'Sign a challenge', nodes: 'host home', flow: 'api api< api',
        text: 'The relay issues a challenge that names the account, and the machine signs it with its own key. That ties the account to this machine.',
        theirs: 'The same exchange. It is part of T3\'s contract.' },
      { title: 'Get a name and a token', nodes: 'home redis host', flow: 'store api<',
        text: 'The relay records the machine and answers with a public name and a token for the connector. One wildcard DNS name covers every machine.',
        theirs: 'T3\'s relay creates a Cloudflare Tunnel and a DNS record for the machine, and answers with a cloudflared token.' },
      { title: 'Start the connector', nodes: 'host connector home', flow: 'local< api',
        text: 'T3 Code starts tunnel-exit-node, which makes a key that never leaves the machine and trades its token for a certificate for this session.',
        theirs: 'T3 Code starts cloudflared.' },
      { title: 'Open the tunnel outward', nodes: 'connector core', flow: 'tunnel<',
        text: 'The connector dials out to the relay and keeps two WebSockets open, one for control and one for data. The tunnel needs no inbound port on the machine.',
        theirs: 'cloudflared dials out to Cloudflare\'s network.' },
    ],
    altHeading: 'Unlinking a machine',
    altLabel: 'Unlink the machine',
    altBack: 'Link it again',
    alt: [
      { title: 'Remove the record first', nodes: 'home redis', flow: 'store',
        text: 'The account\'s record of the machine goes first, so its public name stops working at once.',
        theirs: 'T3\'s relay also takes the access away first.' },
      { title: 'Revoke the tunnel', nodes: 'home core connector', flow: 'home-core tunnel',
        text: 'The name and the device behind it are one record, so the tunnel ends in the same step.',
        theirs: 'T3\'s relay deletes the tunnel and the DNS record at Cloudflare.' },
      { title: 'Stopping is different', nodes: 'host connector home', flow: 'api api<',
        text: 'A machine that only stops keeps its name. When it comes back it proves its key and gets the same name with a new token.',
        theirs: 'The same: the name stays reserved while the tunnel is given up.' },
    ],
  },
  {
    id: 'open',
    tab: 'Open a machine',
    title: 'How an app reaches a machine',
    intro: 'The relay introduces the app to the machine, and then carries what they send each other. In T3\'s own setup those are two services.',
    main: [
      { title: 'Pick a machine', nodes: 'app home redis', flow: 'app-home store app-home<',
        text: 'The app trades its sign-in for a 30-minute token that is bound to a key of its own, lists the account\'s machines and picks one.',
        theirs: 'The same calls, to T3\'s relay.' },
      { title: 'Ask the machine', nodes: 'home core connector host', flow: 'home-core tunnel local',
        text: 'The relay sends the machine a signed request through the tunnel.',
        theirs: 'T3\'s relay sends it to the machine\'s Cloudflare name.' },
      { title: 'Get a one-time credential', nodes: 'host connector core home app', flow: 'local< tunnel< home-core< app-home<',
        text: 'The machine answers with a credential that works once, and only with the app\'s key. The relay passes it on and can\'t use it alone.',
        theirs: 'The same. It is T3\'s design.' },
      { title: 'Go to the machine\'s name', nodes: 'app edge redis', flow: 'app-edge store',
        text: 'The app connects to the machine\'s public name. The relay\'s edge looks the name up in Redis to find the machine.',
        theirs: 'Cloudflare\'s network answers the name. T3\'s relay is not in this path.' },
      { title: 'Work through the tunnel', nodes: 'app edge core connector host', flow: 'app-edge edge-core tunnel local',
        text: 'HTTP, WebSockets and uploads pass through to T3 Code on the machine. TLS ends at the relay, which can read this traffic, so run it where you trust it.',
        theirs: 'TLS ends at Cloudflare, which passes the traffic to cloudflared.' },
    ],
    altHeading: 'If the machine goes offline',
    altLabel: 'Take the machine offline',
    altBack: 'Bring it back',
    alt: [
      { title: 'The tunnel drops', nodes: 'connector core', links: 'tunnel',
        text: 'The connector tries again by itself, waiting up to 30 seconds between attempts.',
        theirs: 'cloudflared reconnects by itself.' },
      { title: 'The name answers with an error', nodes: 'app edge', flow: 'app-edge app-edge<',
        text: 'The name answers 503 while the machine is away, and 502 if the connector is there and T3 Code isn\'t. A header says which, so an app can tell it from T3 Code\'s own errors.',
        theirs: 'Cloudflare answers with codes of its own.' },
      { title: 'Webhooks can wait', nodes: 'home redis', flow: 'store',
        text: 'A machine can ask for its webhooks to be held while it is offline: 100 for each webhook, for up to a day.',
        theirs: 'A Durable Object holds them for as long, also 100 for each webhook.' },
      { title: 'Back under the same name', nodes: 'connector core edge', flow: 'tunnel<',
        text: 'The connector opens a new session, and the same name works again. Nothing has to be linked a second time.',
        theirs: 'The same.' },
    ],
  },
  {
    id: 'tenants',
    tab: 'Many tenants',
    title: 'How one relay serves separate groups',
    intro: 'A tenant is a group of people with their own address, sign-in, keys and machines. A household or a team needs one.',
    main: [
      { title: 'One listener, three jobs', nodes: 'edge work home core',
        text: 'The host name in a request decides what it is for: a tenant\'s address, a machine\'s name, or the address where connectors keep their sessions.',
        theirs: 'One service at one address. It has accounts and no tenants.' },
      { title: 'Home', nodes: 'app home provider', flow: 'app-home home-idp',
        text: 'home.t3.example.com has its own provider, access list, keys and machines.',
        theirs: 'Everyone signs in through T3\'s Clerk application.' },
      { title: 'Work', nodes: 'app work provider', flow: 'app-work work-idp',
        text: 'work.t3.example.com can use another provider. Someone who belongs to both has two separate accounts.',
        theirs: 'One account for everything.' },
      { title: 'The address decides first', nodes: 'work home redis', links: 'store',
        text: 'The host name chooses the settings, keys and Redis records before the relay reads anything else. A token or a name from one tenant means nothing to another.',
        theirs: 'Records are kept apart by account.' },
      { title: 'Add one while it runs', nodes: 'work redis', flow: 'store',
        text: 'One command adds a tenant from a small file, and it works within seconds. The relay keeps serving.',
        theirs: 'Another service would be another deployment on Cloudflare, PlanetScale and Clerk.' },
    ],
  },
  {
    id: 'cdn',
    tab: 'Behind CloudFront',
    title: 'How CloudFront can stand in front',
    intro: 'This is optional. A CloudFront distribution gives people plain host names on port 443, while the relay listens on any port.',
    main: [
      { title: 'People use plain names', nodes: 'app cdn-app edge home', flow: 'app-home app-edge',
        text: 'Every tenant address and machine name leads to CloudFront, under one wildcard name. CloudFront passes each request on to the relay and caches nothing.',
        theirs: 'Nothing to add. Cloudflare\'s network already answers the names.' },
      { title: 'Only CloudFront gets in', nodes: 'cdn-app cdn-machine edge work home core',
        text: 'CloudFront shows the relay a client certificate. The relay closes a connection that doesn\'t hold that key before it reads a request, so requests can\'t go round CloudFront.',
        theirs: 'T3\'s relay runs at Cloudflare, so there is no server of its own to protect.' },
      { title: 'Machines take the same way', nodes: 'host connector cdn-machine home core', flow: 'api tunnel<',
        text: 'T3 Code\'s own calls and the connector\'s WebSockets go through CloudFront as well. The connector still proves its own key to the relay, inside its WebSocket.',
        theirs: 'cloudflared dials out to Cloudflare\'s network.' },
      { title: 'Know what changes', nodes: 'cdn-app cdn-machine', links: 'app-edge tunnel',
        text: 'CloudFront ends TLS on both sides, so it can read the traffic. It ends a response that is silent for 120 seconds and a WebSocket that is silent for 10 minutes. T3 Code sends something every 20 seconds.',
        theirs: 'Cloudflare ends TLS there.' },
    ],
  },
];

// Nodes: [x, y, w, h, [label, sub], [label, sub] in T3's own setup].
// Bands: [x, y, w, h] of CloudFront across the lines it takes, shown in its own view.
const app = ['T3 Code app', 'web, desktop or phone'];
const layouts = {
  wide: {
    viewBox: '20 0 840 514', packet: 7,
    frames: [
      [40, 104, 520, 232, 544, 324, 'end', 'One Agent Uplink relay, run by you', 'Run by T3 on Cloudflare'],
      [40, 396, 640, 110, 56, 495, 'start', 'The machine you code on', 'The machine you code on'],
    ],
    nodes: {
      app: [40, 10, 240, 56, app, app],
      provider: [600, 10, 240, 56, ['Your sign-in provider', 'OpenID Connect or OAuth 2.0'], ['Clerk', 'T3\'s application']],
      edge: [56, 140, 156, 60, ['Edge', 'a name per machine'], ['Cloudflare\'s edge', 'a DNS record each']],
      work: [222, 140, 156, 60, ['work', 'work.t3.example.com'], ['No tenants', 'one shared service']],
      home: [388, 140, 156, 60, ['home', 'home.t3.example.com'], ['T3\'s relay', 'a Cloudflare Worker']],
      core: [56, 244, 488, 60, ['Relay core', 'passes each stream to the right machine'], ['Cloudflare Tunnel', 'passes each connection to the right machine']],
      redis: [640, 140, 200, 60, ['Redis', 'yours, over TLS'], ['Postgres', 'at PlanetScale']],
      connector: [56, 414, 240, 60, ['Exit node', 'tunnel-exit-node'], ['cloudflared', 'Cloudflare\'s connector']],
      host: [424, 414, 240, 60, ['T3 Code', 'our fork, for now'], ['T3 Code', 'as T3 releases it']],
    },
    bands: { 'cdn-app': [40, 73, 380, 24], 'cdn-machine': [40, 352, 640, 28] },
    paths: {
      'app-idp': 'M 280 38 L 600 38', 'app-edge': 'M 80 66 L 134 140', 'app-work': 'M 160 66 L 280 140', 'app-home': 'M 240 66 L 440 140',
      'home-idp': 'M 500 140 L 720 66', 'work-idp': 'M 340 140 L 640 66', store: 'M 560 160 L 640 160',
      'edge-core': 'M 134 200 L 134 244', 'work-core': 'M 300 200 L 300 244', 'home-core': 'M 466 200 L 466 244',
      tunnel: 'M 134 304 L 134 414', local: 'M 296 444 L 424 444', api: 'M 610 396 L 610 184 L 544 184',
    },
  },
  narrow: {
    viewBox: '0 0 300 476', packet: 6,
    frames: [
      [0, 94, 284, 174, 278, 258, 'end', 'Your Agent Uplink relay', 'T3, on Cloudflare'],
      [0, 384, 300, 90, 8, 465, 'start', 'The machine you code on', 'The machine you code on'],
    ],
    nodes: {
      app: [2, 6, 140, 50, ['T3 Code app', 'on another device'], ['T3 Code app', 'on another device']],
      provider: [158, 6, 140, 50, ['Your sign-in', 'OpenID or OAuth'], ['Clerk', 'T3\'s application']],
      edge: [6, 106, 88, 50, ['Edge', 'by name'], ['Edge', 'Cloudflare']],
      work: [98, 106, 88, 50, ['work', 'tenant'], ['None', 'one service']],
      home: [190, 106, 88, 50, ['home', 'tenant'], ['T3\'s relay', 'a Worker']],
      core: [6, 188, 272, 50, ['Relay core', 'finds the right machine'], ['Cloudflare Tunnel', 'finds the right machine']],
      redis: [140, 294, 140, 46, ['Redis', 'yours'], ['Postgres', 'at PlanetScale']],
      connector: [6, 394, 138, 50, ['Exit node', 'connector'], ['cloudflared', 'connector']],
      host: [156, 394, 138, 50, ['T3 Code', 'our fork'], ['T3 Code', 'unmodified']],
    },
    bands: { 'cdn-app': [2, 62, 164, 22], 'cdn-machine': [2, 350, 296, 24] },
    paths: {
      'app-idp': 'M 142 31 L 158 31', 'app-edge': 'M 30 56 L 50 106', 'app-work': 'M 75 56 L 132 106', 'app-home': 'M 120 56 L 215 106',
      'home-idp': 'M 252 106 L 252 56', 'work-idp': 'M 155 106 L 195 56', store: 'M 210 268 L 210 294',
      'edge-core': 'M 50 156 L 50 188', 'work-core': 'M 142 156 L 142 188', 'home-core': 'M 234 156 L 234 188',
      tunnel: 'M 50 238 L 50 394', local: 'M 144 419 L 156 419', api: 'M 292 384 L 292 131 L 278 131',
    },
  },
};

// id: kind (line style in architecture.css), part, what it joins.
const links = {
  'app-idp': ['public', 'l-signin', 'Sign-in: the browser to the provider'],
  'app-home': ['public', 'l-api', 'App to the address of the tenant home'],
  'app-work': ['public', 'l-api', 'App to the address of the tenant work'],
  'app-edge': ['data', 'l-name', 'App to a machine\'s public name'],
  'home-idp': ['public', 'l-signin', 'Sign-in: the tenant home to its provider'],
  'work-idp': ['public', 'l-signin', 'Sign-in: the tenant work to its provider'],
  store: ['store', 'l-store', 'Relay to Redis'],
  'edge-core': ['data', 'l-inside', 'Edge to the relay core'],
  'work-core': ['public', 'l-inside', 'The tenant work to the relay core'],
  'home-core': ['public', 'l-inside', 'The tenant home to the relay core'],
  api: ['ctl', 'l-machine', 'Machine to its tenant address'],
  tunnel: ['data', 'l-tunnel', 'Tunnel, dialled out by the connector'],
  local: ['data', 'l-local', 'Connector to T3 Code'],
};
const legend = [['public', 'Sign-in and API'], ['data', 'Traffic to a machine'], ['ctl', 'The machine\'s own calls'], ['store', 'Stored state']];
const theirNames = { provider: 'Clerk', edge: 'Cloudflare\'s edge', home: 'T3\'s relay', work: 'No tenants', core: 'Cloudflare Tunnel', redis: 'Postgres', connector: 'cloudflared' };

function svg(name) {
  const layout = layouts[name];
  const text = (cls, x, y, ours, theirs) => `<text class="${cls}" x="${x}" y="${y}" data-theirs="${esc(theirs)}">${esc(ours)}</text>`;
  const frame = ([x, y, w, h, tx, ty, anchor, ours, theirs]) => `<rect class="tc-frame" x="${x}" y="${y}" width="${w}" height="${h}" rx="10"/>${text(`ax-zone${anchor === 'end' ? ' tc-zone-end' : ''}`, tx, ty, ours, theirs)}`;
  const node = ([id, [x, y, w, h, ours, theirs]]) => {
    const cx = x + w / 2;
    return `<g class="ax-node ax-n-${id}" data-node="${id}" data-part="${id}" data-name="${esc(parts[id].name)}" data-name-theirs="${esc(theirNames[id] || parts[id].name)}"><rect x="${x}" y="${y}" width="${w}" height="${h}" rx="6"/>${text('ax-label', cx, y + h / 2 - 3, ours[0], theirs[0])}${text('ax-sub', cx, y + h / 2 + 15, ours[1], theirs[1])}</g>`;
  };
  const band = ([id, [x, y, w, h]]) => `<g class="ax-node tc-band" data-node="${id}" data-part="cdn" data-name="CloudFront" data-name-theirs="Cloudflare"><rect x="${x}" y="${y}" width="${w}" height="${h}" rx="6"/>${text('ax-label', x + w / 2, y + h / 2 + 5, 'CloudFront', 'Already Cloudflare')}</g>`;
  const lines = Object.entries(links).map(([id, [kind, part, title]]) => link([id, kind, part, title, layout.paths[id]])).join('');
  return `<svg class="ax-svg ax-${name}" data-packet="${layout.packet}" viewBox="${layout.viewBox}" role="img" aria-labelledby="tc-svg-title-${name} tc-svg-desc-${name}" xmlns="http://www.w3.org/2000/svg"><title id="tc-svg-title-${name}">T3 Connect on an Agent Uplink relay</title><desc id="tc-svg-desc-${name}">A T3 Code app signs in at a tenant's address on the relay, which uses the tenant's own sign-in provider. The relay also has an edge that answers each machine's public name, a core that holds the tunnels, and a Redis beside it. On the machine you code on, a connector keeps a tunnel open to the relay and passes traffic to T3 Code. CloudFront can stand between the relay and everything outside it. The steps below the diagram describe each flow in words, with what does the same job in T3's own setup.</desc>${layout.frames.map(frame).join('')}<g class="ax-links">${lines}</g><g class="ax-nodes">${Object.entries(layout.nodes).map(node).join('')}${Object.entries(layout.bands).map(band).join('')}</g><g class="ax-packets" aria-hidden="true"></g></svg>`;
}

const partsList = () => Object.entries(parts).map(([id, part]) => `<article class="ax-part" data-part-info="${id}"><h4>${esc(part.name)}</h4><dl><dt>Agent Uplink</dt><dd>${esc(part.ours)}</dd><dt>T3's own setup</dt><dd>${esc(part.theirs)}</dd><dt>What differs</dt><dd>${esc(part.differs)}</dd></dl></article>`).join('');

const diagram = () => `<section class="ax tc" data-ax data-tc aria-labelledby="tc-title"><h2 id="tc-title">Follow it through the diagram</h2><p>Five views of one diagram. Each step says what happens on your relay and what does the same job when T3 runs it.</p><div class="ax-stage"><figure class="ax-figure">${svg('wide')}${svg('narrow')}<figcaption class="ax-legend">${legend.map(([kind, label]) => `<span class="ax-key"><svg class="ax-key-line ax-k-${kind}" viewBox="0 0 34 8" aria-hidden="true"><path class="ax-link-line" d="M 1 4 L 33 4"/></svg>${esc(label)}</span>`).join('')}</figcaption></figure></div><div class="ax-scenes">${scenes.map(scene).join('')}</div><details class="ax-parts"><summary>Every part of the diagram, in words</summary>${partsList()}</details></section>`;

const comparison = [
  ['Connector on the machine', '<code>cloudflared</code>, which T3 Code can download', '<code>tunnel-exit-node</code>, the ordinary exit node, started by T3 Code'],
  ['Tunnel', 'Cloudflare Tunnel, one for each machine', 'An Agent Uplink session to your relay'],
  ['Public names', 'A DNS record for each machine at Cloudflare', 'The relay\'s edge, under one wildcard DNS name and certificate'],
  ['Who carries the traffic', 'Cloudflare\'s network. T3\'s relay is not in the path.', 'Your relay. Its location and bandwidth set the speed.'],
  ['In front of the relay', 'Cloudflare\'s network', 'Nothing, or <a href="#cloudfront">a CloudFront distribution</a>'],
  ['Accounts and API', 'T3\'s relay, a Cloudflare Worker', 'An adapter inside your relay'],
  ['Sign-in', 'Clerk', '<a href="#sign-in">Passkeys</a> with no provider, or any OpenID Connect or OAuth 2.0 provider, Clerk included'],
  ['Stored state', 'Postgres at PlanetScale', 'Your Redis'],
  ['Webhooks held while offline', 'A Durable Object for each link', 'Your Redis, with the same day and 100 for each webhook'],
  ['Separate groups', 'None: one shared service with accounts', 'Tenants, each with its own address, sign-in and keys'],
  ['Machines for each account', '3, or more with a paid T3 Chat plan', 'You set it: 16 by default, 64 at most'],
  ['Who runs it', 'T3', 'You'],
];
const missing = [
  ['Sign-in from T3\'s published apps', 'Their server is fixed when T3 builds them. See <a href="#apps">which apps work</a>.'],
  ['Push notifications and Live Activities', 'Devices register and the app shows activity, but the relay sends nothing to Apple or Google. It can pass alerts that only the phone can read to a server that has the app\'s push credentials.'],
  ['Changing the signing key without linking again', 'T3 can move machines to a new key. Here every machine of that tenant is linked again.'],
  ['Where a join request came from', 'Always shown as unknown.'],
  ['T3 Chat plans, mobile telemetry and Clerk\'s account-deletion webhook', 'These calls answer 501.'],
];
const apps = [
  ['T3 Code on the machine you code on', 'Yes, from our fork', 'It needs a change that starts the exit node. The change is in <a href="https://github.com/andymac4182/t3code">our fork</a> and not in T3\'s releases yet.'],
  ['Web, desktop and phone apps from T3', 'By pairing code only', 'They can\'t sign in to your relay. They can add one machine by its public name and a pairing code.'],
  ['The same apps, built with your own Clerk application', 'Yes, by design', 'For a tenant that accepts Clerk. Not tried with a real Clerk application.'],
  ['The same apps, changed to sign in at an address you type', 'Yes', 'Changed web and desktop apps passed against an earlier relay, all on one computer. The changed phone app hasn\'t been on a real phone. None of them is published yet.'],
];

const cloudfront = [
  ['Who can read the traffic', 'CloudFront and your relay. TLS ends at both.'],
  ['A response that sends nothing for 120 seconds', 'It is cut off. T3 Code\'s event streams send something every 20 seconds.'],
  ['A WebSocket on which the machine sends nothing for 10 minutes', 'It is closed. T3 Code sends a heartbeat every 20 seconds. A page of your own with a silent WebSocket loses it.'],
];

function render({ code, table, note }) {
  return `
    <p class="lede">T3 Connect lets you use T3 Code from your other devices. An Agent Uplink relay can be the server behind it. People sign in with passkeys or your own provider, your Redis keeps the records, and your relay carries the traffic.</p>
    ${note('<strong>New, and early.</strong> T3 Connect is off until you turn it on in the relay\'s configuration. The first release that has it was built from <code>4642aa7a</code>, and T3 Code needs a change that T3 has not released. The live demo\'s relay runs it, by invitation only.')}
    <p>T3 Code is made by T3 Tools Inc. Agent Uplink is a separate project that implements T3 Connect's public contract. T3 doesn't run or endorse it.</p>
    ${diagram()}
    <h2 id="compare">What replaces what</h2>
    <p>T3's own setup is built from hosted services, mostly Cloudflare's. On Agent Uplink one relay does those jobs.</p>
    ${table(['Job', 'T3\'s own setup', 'Agent Uplink'], comparison)}
    <h3>No equivalent</h3>
    ${table(['In T3\'s own setup', 'On Agent Uplink'], missing)}
    <h2 id="apps">Which apps work</h2>
    ${table(['T3 Code', 'With your relay', 'Details'], apps)}
    <h2 id="setup">Set it up</h2>
    <p>You need a relay with a public address, Redis 7 or later, and a domain with a wildcard DNS name and certificate. Passkeys need nothing more; a sign-in provider is the other choice. ${guide('#set-it-up', 'The full guide')} covers each one.</p>
    <h3>1. Turn it on in the relay</h3>
    ${code('[public]\ndomain = "t3.example.com"\ntls_cert_chain = "/etc/tunnel/t3/fullchain.pem"\ntls_private_key = "/etc/tunnel/t3/privkey.pem"\nstate_dir = "/var/lib/tunnel/t3"')}
    <p>Run <code>tunnel-relay public init --config relay.toml</code> once, then start the relay. Back up <code>state_dir</code>: without it every machine has to be linked again.</p>
    <h3>2. Add a tenant</h3>
    ${code('label = "home"\nname = "Our machines"\n[passkeys]\n[adapter]\nkind = "t3-connect"')}
    ${code('tunnel-relay public add --config relay.toml --tenant home.toml')}
    <p>It prints the variables to set on each machine.</p>
    <h3 id="sign-in">3. Let people in</h3>
    <p>With <code>[passkeys]</code>, nobody comes in without an invitation. This prints a link for one person:</p>
    ${code('tunnel-relay public invite --config relay.toml --label home --person alex')}
    <p>Send the link only to that person. It works once, for an hour, and whoever opens it first gets the passkey. To add a passkey for another device, or to replace a lost one, invite the same name again: people can't do that alone. A tenant's address is part of every passkey, so a new address means inviting everyone again.</p>
    <p>To use a provider, put this in the tenant's file in place of <code>[passkeys]</code>, or beside it to offer both. <code>add</code> then also prints the redirect address to register with the provider.</p>
    ${code('[provider]\nissuer = "https://login.example.com"\nclient_id = "..."\nclient_secret_file = "home-client-secret"\n\n[access]\nemails = ["you@example.com"]')}
    <h3>4. Link a machine</h3>
    ${code('# With the variables that "add" printed, and the exit node:\nexport T3CODE_RELAY_CONNECTOR_PATH=/usr/local/bin/tunnel-exit-node\nt3 connect link\nt3 serve')}
    <h2 id="cloudfront">Behind CloudFront</h2>
    <p>CloudFront is optional. With it, addresses are plain host names on port 443 and the relay can listen on another port. Keep both <code>tls_</code> settings and tell the relay which client key is CloudFront's:</p>
    ${code('[public.cloudfront]\norigin_client_ca = "/etc/tunnel/t3/origin-client-ca.pem"\norigin_client_spki_sha256 = ["..."]')}
    <p>${file('deploy/aws/t3-connect.yaml', 'An AWS template')} has the distribution, and ${file('docs/public-services.md#behind-cloudfront', 'the guide')} says why each setting is there. These things change:</p>
    ${table(['What', 'Behind CloudFront'], cloudfront)}
    <h2 id="tested">What has been tested</h2>
    <p>As of 26 December 2026. ${file('docs/t3-connect-acceptance.md', 'The full list')} says what has to pass before anyone is invited to a relay, and where each line stands.</p>
    <ul>
      <li><strong>Passed on the live demo:</strong> connections through CloudFront itself. A tenant's address answers, a machine can open its WebSocket, and the relay turns away whoever doesn't come through CloudFront.</li>
      <li><strong>Passed on one computer:</strong> T3 Code from our fork, with passkeys made in software and a stand-in for CloudFront. Two people linked a machine each, and neither could reach the other's. A person who was removed lost access within 10 seconds.</li>
      <li><strong>Recovered by itself there:</strong> an app was working again within a minute after the relay restarted, every connection was closed, a machine lost its network, or Redis restarted with its data.</li>
      <li><strong>Doesn't recover by itself yet:</strong> when the whole server restarts, Redis and the relay together, the relay stays down until an operator runs a command.</li>
      <li><strong>Not tested:</strong> a passkey from a real phone or laptop, linking a machine to the live demo, this version with the apps' own screens, an app left open for a day, a commercial sign-in provider, a real Clerk application, and Windows machines.</li>
    </ul>
    <p>Read ${guide('', 'the design and its limits')}. T3's side of this page comes from ${t3('docs/internals/06_t3-connect.md', 'its T3 Connect notes')} and ${t3('infra/relay/README.md', 'its relay\'s source')}, read on 25 December 2026. Both can change.</p>`;
}

module.exports = { render, scenes, parts, comparison };
