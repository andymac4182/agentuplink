// Content and static markup for "Native and embedded, together" on
// /docs/architecture: the two forms of the relay, the two forms of the client
// and the four ways they pair. Build-time only: build-docs.cjs requires this
// file and writes its output into docs/architecture.html. The browser engine
// (deployments.js) holds no content; it reads the generated articles and data
// attributes, so every correction is made here.
//
// Sources: docs/embedding.md, docs/protocol.md (key proof in protocol),
// docs/cluster.md (embedded profile), docs/tasks.md rows E1-06, E1-07, E1-10
// and E1-17 for what each pairing's evidence is.

const relays = {
  standalone: {
    choice: 'Standalone binary',
    wide: ['Standalone relay', 'tunnel-relay binary · ends mutual TLS itself', 'its own Redis and membership authority'],
    narrow: ['Standalone relay', 'ends mutual TLS'],
  },
  node: {
    choice: 'Embedded in Node',
    wide: ['Relay embedded in Node', 'addon in your web server · a proxy ends TLS', 'its own Redis and membership authority'],
    narrow: ['Relay in Node', 'a proxy ends TLS'],
  },
};

const clients = {
  cli: {
    choice: 'Command-line client',
    wide: ['Command-line client', 'tunnel-exit-node, run as a daemon'],
    narrow: ['Command line', 'tunnel-exit-node'],
  },
  electron: {
    choice: 'Embedded in Electron',
    wide: ['Client embedded in Electron', 'native addon in a utility process'],
    narrow: ['Electron app', 'client addon'],
  },
};

const fixed = {
  consumer: { wide: ['Agent or application', 'the consumer, running anywhere'], narrow: ['Agent or app', 'the consumer'] },
  caps: { wide: ['Local capabilities', 'MCP · ACP · files · HTTP forward'], narrow: ['Local capabilities', 'MCP · ACP · files · HTTP'] },
};

const mtls = {
  auth: 'Mutual TLS on the control socket and on the data socket. The relay checks the device certificate before it accepts the WebSocket.',
  tls: 'Inside the relay. A load balancer in front of it must pass TCP straight through.',
  consumer: 'An access token from your identity provider, checked by the relay.',
};
const proof = {
  auth: 'A signed challenge on every device socket. The signature covers the relay hostname, the socket role and, on a data socket, its ticket.',
  tls: 'At the load balancer or proxy in front of Node. No client certificate reaches Node or the relay.',
  consumer: 'Your Node server signs the user in, then signs a token of about 60 seconds that the relay verifies as it would any other.',
};

// One entry per pairing. `kind` is how the device proves its key, which is the
// only thing that has to match between a client and a relay.
const combos = [
  { relay: 'standalone', client: 'cli', kind: 'mtls',
    title: 'Command-line client to a standalone relay',
    summary: 'Both sides run as their own processes. This is the original deployment.',
    ...mtls,
    profile: ['device_auth = "mtls"', ', the default, with the certificate and key read from files.'],
    evidence: 'The repository\'s real-socket gates for echo, rotation and the three-relay cluster run this pairing.' },
  { relay: 'node', client: 'electron', kind: 'proof',
    title: 'Electron client to a relay embedded in Node',
    summary: 'Both sides are native addons inside a host application: your web server and your desktop app.',
    ...proof,
    profile: ['device_auth = "key-proof"', '. The app passes the certificate and key as text, held in memory.'],
    evidence: 'A gate starts Electron, loads the client in a utility process, reaches ready by key proof and answers an echo through an embedded relay, unpackaged and packaged, on macOS, Linux and Windows. Code signing and notarisation are not covered.' },
  { relay: 'node', client: 'cli', kind: 'proof',
    title: 'Command-line client to a relay embedded in Node',
    summary: 'The relay lives in your web server; the computer runs the ordinary client.',
    ...proof,
    profile: ['device_auth = "key-proof"', ' in the same profile file the client always reads.'],
    evidence: 'The connection code and the supervisor are the ones the command-line client runs. Gates exercise them as a library, and as the addon under plain Node against three embedded relays behind Envoy. No gate runs the tunnel-exit-node executable itself in this pairing.' },
  { relay: 'standalone', client: 'electron', kind: 'mtls',
    title: 'Electron client to a standalone relay',
    summary: 'The desktop app embeds the client and dials a relay that runs as its own process.',
    ...mtls,
    profile: ['device_auth = "mtls"', ', the default. The app passes the certificate and key as text, held in memory.'],
    evidence: 'The profile allows it, but no gate runs the addon against a standalone relay: every addon gate uses the key-proof profile. Treat this pairing as untested.' },
];

const rule = [
  'A client is not tied to one kind of relay, and a relay cannot tell which kind of client it is talking to. Both client forms run the same supervisor and read the same profile; both relay forms run the same relay code and speak the same protocol. A consumer\'s request looks the same in every pairing.',
  'One thing has to match: how the device proves its key. A standalone relay accepts only mutual TLS, an embedded relay accepts only a signed challenge in protocol, and one line of the client\'s profile says which to use. Either way it is the same device key and certificate.',
  'The two relay forms are drawn as two separate deployments, each with its own Redis and membership authority. The documentation describes a cluster as all standalone or all embedded; one cluster that mixes the two is not a documented deployment.',
];

// Geometry. Two layouts of the same diagram, as in build-architecture.cjs.
const layouts = {
  wide: {
    viewBox: '20 0 800 490',
    nodes: {
      consumer: [300, 8, 240, 56], 'relay-standalone': [40, 130, 340, 92], 'relay-node': [460, 130, 340, 92],
      'client-cli': [40, 312, 340, 70], 'client-electron': [460, 312, 340, 70], caps: [270, 430, 300, 52],
    },
    links: {
      'pub-standalone': 'M 370 64 L 250 130', 'pub-node': 'M 470 64 L 590 130',
      'dev-standalone-cli': 'M 80 312 L 80 222', 'dev-node-electron': 'M 760 312 L 760 222',
      'dev-node-cli': 'M 310 312 L 530 222', 'dev-standalone-electron': 'M 530 312 L 310 222',
      'local-cli': 'M 250 382 L 360 430', 'local-electron': 'M 590 382 L 480 430',
    },
    boundary: { y: 268, x1: 40, x2: 800, label: 'The user\'s computers · outbound only', lx: 96, ly: 290 },
    packet: 7,
  },
  narrow: {
    viewBox: '0 0 300 444',
    nodes: {
      consumer: [50, 4, 200, 50], 'relay-standalone': [0, 104, 140, 74], 'relay-node': [160, 104, 140, 74],
      'client-cli': [0, 250, 140, 74], 'client-electron': [160, 250, 140, 74], caps: [40, 384, 220, 54],
    },
    links: {
      'pub-standalone': 'M 120 54 L 80 104', 'pub-node': 'M 180 54 L 220 104',
      'dev-standalone-cli': 'M 30 250 L 30 178', 'dev-node-electron': 'M 270 250 L 270 178',
      'dev-node-cli': 'M 110 250 L 190 178', 'dev-standalone-electron': 'M 190 250 L 110 178',
      'local-cli': 'M 90 324 L 120 384', 'local-electron': 'M 210 324 L 180 384',
    },
    boundary: { y: 214, x1: 0, x2: 300 },
    packet: 6,
  },
};

const esc = value => String(value).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;');
const lines = (id, name) => {
  const [group, key] = id.split('-');
  return (group === 'relay' ? relays[key] : group === 'client' ? clients[key] : fixed[id])[name];
};
const comboFor = (relay, client) => combos.find(item => item.relay === relay && item.client === client);

function linkMeta(id) {
  const [group, a, b] = id.split('-');
  if (group === 'pub') return { kind: 'public', relay: a, name: `Public HTTPS from the consumer to the ${relays[a].wide[0].toLowerCase()}` };
  if (group === 'local') return { kind: 'local', client: a, name: `Local hand-off from the ${clients[a].wide[0].toLowerCase()} to a capability` };
  const combo = comboFor(a, b);
  return { kind: combo.kind, relay: a, client: b, name: `Device sockets: ${combo.title.toLowerCase()}, by ${combo.kind === 'mtls' ? 'mutual TLS' : 'key proof in protocol'}` };
}

function svg(name) {
  const layout = layouts[name];
  const node = ([id, [x, y, w, h]]) => {
    const text = lines(id, name);
    const cx = x + w / 2;
    const top = y + h / 2 - (text.length - 1) * 10 + 5;
    const [group, key] = id.split('-');
    const pick = group === 'relay' ? ` data-relay="${key}"` : group === 'client' ? ` data-client="${key}"` : '';
    return `<g class="dx-node dx-n-${group}" data-dx-node="${id}"${pick}><rect x="${x}" y="${y}" width="${w}" height="${h}" rx="6"/>${text.map((line, i) => `<text class="${i ? 'dx-sub' : 'dx-label'}" x="${cx}" y="${top + i * 20}">${esc(line)}</text>`).join('')}</g>`;
  };
  const link = ([id, d]) => {
    const meta = linkMeta(id);
    const pick = `${meta.relay ? ` data-relay="${meta.relay}"` : ''}${meta.client ? ` data-client="${meta.client}"` : ''}`;
    return `<g class="dx-link dx-k-${meta.kind}" data-dx-link="${id}"${pick}><title>${esc(meta.name)}</title><path class="dx-link-hit" d="${d}"/><path class="dx-link-line" d="${d}"/></g>`;
  };
  const b = layout.boundary;
  return `<svg class="dx-svg dx-${name}" data-packet="${layout.packet}" viewBox="${layout.viewBox}" role="img" aria-labelledby="dx-svg-title-${name} dx-svg-desc-${name}" xmlns="http://www.w3.org/2000/svg"><title id="dx-svg-title-${name}">Native and embedded relays and clients</title><desc id="dx-svg-desc-${name}">An agent or application can reach a standalone relay or a relay embedded in a Node web server; the two are separate deployments. On the user's computers, a command-line client and a client embedded in an Electron app can each connect to either relay: by mutual TLS to the standalone relay, and by a key proof in protocol to the embedded relay. Both clients hand requests to local capabilities. The four pairings are described in words below the diagram.</desc><line class="dx-boundary" x1="${b.x1}" y1="${b.y}" x2="${b.x2}" y2="${b.y}"/>${b.label ? `<text class="dx-zone" x="${b.lx}" y="${b.ly}">${esc(b.label)}</text>` : ''}<g class="dx-links">${Object.entries(layout.links).map(link).join('')}</g><g class="dx-nodes">${Object.entries(layout.nodes).map(node).join('')}</g><g class="dx-packets" aria-hidden="true"></g></svg>`;
}

const legend = [['mtls', 'Device sockets, mutual TLS'], ['proof', 'Device sockets, key proof in protocol'], ['public', 'Public HTTPS'], ['local', 'Local hand-off']];

function comboArticle(item) {
  const flow = `pub-${item.relay} dev-${item.relay}-${item.client}< local-${item.client}`;
  return `<article class="dx-combo" data-relay="${item.relay}" data-client="${item.client}" data-kind="${item.kind}" data-flow="${flow}"><h4>${esc(item.title)}</h4><p>${esc(item.summary)}</p><dl><dt>Device proves its key by</dt><dd>${esc(item.auth)}</dd><dt>Client profile</dt><dd><code>${esc(item.profile[0])}</code>${esc(item.profile[1])}</dd><dt>TLS ends</dt><dd>${esc(item.tls)}</dd><dt>Consumer signs in with</dt><dd>${esc(item.consumer)}</dd><dt>Exercised by</dt><dd>${esc(item.evidence)}</dd></dl></article>`;
}

function choices(group, label, items) {
  return `<div class="dx-choice" data-dx-group="${group}" data-label="${esc(label)}">${Object.entries(items).map(([key, item]) => `<span data-value="${key}">${esc(item.choice)}</span>`).join('')}</div>`;
}

function render() {
  return `<section class="dx" id="native-and-embedded" data-dx aria-labelledby="dx-title"><h2 id="dx-title">Native and embedded, together</h2><p>The relay and the client each come in two forms: a native executable, and an addon embedded in a host application. Any client form can connect to any relay form. Choose a relay and a client to see what that pairing uses.</p><div class="dx-controls" hidden>${choices('relay', 'Relay runs as', relays)}${choices('client', 'Client runs as', clients)}</div><div class="dx-stage"><figure class="dx-figure">${svg('wide')}${svg('narrow')}<figcaption class="dx-legend">${legend.map(([kind, label]) => `<span class="dx-key"><svg class="dx-key-line dx-k-${kind}" viewBox="0 0 34 8" aria-hidden="true"><path class="dx-link-line" d="M 1 4 L 33 4"/></svg>${esc(label)}</span>`).join('')}</figcaption></figure></div><div class="dx-detail"><div class="dx-rule"><h3>What every pairing shares</h3>${rule.map(text => `<p>${esc(text)}</p>`).join('')}</div><div class="dx-combos"><h3>The four pairings</h3>${combos.map(comboArticle).join('')}</div></div></section>`;
}

module.exports = { render, combos, relays, clients };
