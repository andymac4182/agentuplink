// Content for the request-path centerpiece on /docs/architecture.
// The browser engine (request-path.js) only selects this existing content and
// changes classes/text; every protocol and lifecycle fact remains visible when
// JavaScript is disabled.

const esc = value => String(value)
  .replaceAll('&', '&amp;')
  .replaceAll('<', '&lt;')
  .replaceAll('>', '&gt;');

const attr = value => esc(value).replaceAll('"', '&quot;').replaceAll("'", '&#39;');

const protocols = [
  {
    id: 'http', label: 'HTTP',
    endpoint: 'GET /status?detail=1',
    grant: 'http:invoke',
    route: 'caller → relay auth → owner peer → exit export → optional Envoy → fixed origin',
    tunnel: 'Consumer HTTPS enters the relay; the scoped stream crosses the steady control/data WSS pair.',
    terminates: 'Configured HTTP export at the exit node; optional Envoy ext_authz before the service.',
    note: 'The HTTP proxy preserves the path and query. X-Exit-Node-ID or X-Exit-Node-Group-ID selects the destination and X-Service-ID selects the service. The exit config fixes the origin and Host. With Bulk-64 or small-256, a bodyless GET or HEAD can complete in one round trip. The relay must use an offer from the same session within 500 ms of receiving it. Small-256 also accepts a fixed-length POST of 1 byte to 64 KiB. The first request after a quiet period, private HTTP/3 forwarding, older peers and larger uploads take two round trips. Every request checks the grant, owner and credential in Redis. The exit verifies the request before it calls the service. A large reply may need more round trips for flow control.'
  },
  {
    id: 'mcp', label: 'MCP',
    endpoint: 'POST /v1/devices/{device_id}/services/{service_id}/http/mcp',
    grant: 'http:invoke',
    route: 'caller → relay grant → /http/mcp profile → MCP HTTP or stdio bridge',
    tunnel: 'The stream uses the same relay/device transport; MCP lifecycle and session state stay in the selected profile.',
    terminates: 'Allowlisted MCP HTTP or stdio bridge on the enrolled computer.',
    note: 'The selected profile owns its route/header rules. The relay bearer does not reach the local MCP server.'
  },
  {
    id: 'acp', label: 'ACP',
    endpoint: 'POST /v1/devices/{device_id}/services/{service_id}/http/acp',
    grant: 'http:invoke',
    route: 'caller (HTTP/2) → relay grant → /http/acp → ACP HTTP/SSE bridge',
    tunnel: 'The relay carries bounded ACP events; sessions and permission callbacks remain scoped to the principal.',
    terminates: 'CLI-supervised ACP HTTP/SSE bridge on the enrolled computer.',
    note: 'The acp-http-v1 profile is HTTP/2-only; callbacks and sessions stay bounded and scoped to the principal.'
  },
  {
    id: 'files', label: 'Files',
    endpoint: 'GET or WSS /v1/devices/{device_id}/services/{service_id}/fs',
    grant: 'fs:connect (plus effective fs:* operations)',
    route: 'caller → relay fs grant → consumer WSS → confined 9P provider',
    tunnel: 'The consumer filesystem socket is separate from device sockets; the capability descriptor and grant revision stay bound.',
    terminates: 'Confined Rust 9P2000.L filesystem provider; consumer WSS remains separate from device sockets.',
    note: 'Discovery returns a capability descriptor. The upgrade carries its grant revision and uses subprotocol agent-tunnel.9p.v1.'
  },
  {
    id: 'computer', label: 'Computer use',
    endpoint: 'POST /v1/devices/{device_id}/services/{service_id}/http/computer',
    grant: 'computer:observe / computer:input (profile-specific)',
    route: 'caller → relay grant → /http/computer → computer.v1 facade → local CUA backend',
    tunnel: 'Each bounded command follows the selected export policy; input additionally requires a lease.',
    terminates: 'Explicit computer.v1 facade and local CUA backend; input requires a separate lease.',
    note: 'This is a gated profile, not unrestricted desktop access. The backend and export intersect their command allowlists.'
  },
  {
    id: 'echo', label: 'Echo',
    endpoint: 'POST /v1/devices/{device_id}/services/{service_id}/echo',
    grant: 'echo:invoke',
    route: 'caller → relay echo grant → /echo → finite echo export',
    tunnel: 'The control/data WSS transport proves the scoped path; the response is synthetic and finite.',
    terminates: 'Finite synthetic echo export on the enrolled computer.',
    note: 'The echo is the smallest transport probe. A response proves the scoped path, not a durable application side effect.'
  },
];

const steps = [
  {
    phase: '01 / ADMIT', title: 'The calling client names a scoped path',
    summary: 'A client calls the HTTP proxy with an exit node or group and a service in headers. Other protocols use their own routes, shown below.',
    nodes: ['caller'], wires: ['request'], packets: ['request'],
    headers: 'Authorization: Bearer <consumer token>',
    selectors: 'X-Exit-Node-Group-ID + X-Service-ID',
    proof: 'Not yet — consumer authentication is separate from device identity.',
    forwarded: 'No routing headers leave the public relay boundary.',
    terminal: 'Relay HTTPS :8443 / selected protocol endpoint',
  },
  {
    phase: '02 / AUTHORIZE', title: 'The relay checks who can call this service',
    summary: 'The relay verifies the token. Redis resolves the caller and tenant, then checks current permissions. For a group, the relay reserves one eligible exit and checks its grant again.',
    nodes: ['caller', 'relay'], wires: ['request', 'auth'], packets: ['request', 'auth'],
    headers: 'Authorization → consumed at relay',
    selectors: 'X-Exit-Node-ID or X-Exit-Node-Group-ID; X-Service-ID',
    proof: 'Catalog identity + grant revision + owner readiness',
    forwarded: 'Bearer and proxy selectors are stripped from service traffic; the private owner peer re-verifies the canonical context.',
    terminal: 'Relay owner / peer route / service export admission',
  },
  {
    phase: '03 / PROVE', title: 'Both WebSockets prove the exit node’s identity',
    summary: 'The exit node opens a control WebSocket, then presents a one-use attachment ticket on the data WebSocket. Both sockets prove the same identity. Direct mTLS uses ML-DSA-65 certificates. CloudFront passes a P-256 certificate to the relay over an independently authenticated origin connection.',
    nodes: ['relay', 'tunnel', 'exit-a', 'exit-b'], wires: ['control', 'data', 'auth'], packets: ['control', 'data', 'auth'],
    headers: 'Direct TLS 1.3 · X25519MLKEM768 · ML-DSA-65',
    selectors: 'Session, epoch, generation, connection ID are bound internally.',
    proof: 'Each socket proves the exit-node key. The relay checks registration and revocation.',
    forwarded: 'No caller bearer. Device identity is verified before stream admission.',
    terminal: 'Direct mTLS listener or configured key-proof profile',
  },
  {
    phase: '04 / ROUTE', title: 'Choose an available exit node',
    summary: 'The relay balances new calls across the authorized members. If A goes offline, B can reach either gateway. A request already sent through A stays with A.',
    nodes: ['tunnel', 'exit-a', 'exit-b', 'envoy-1', 'envoy-2'], wires: ['request', 'active-a', 'active-b'], packets: ['request'],
    headers: 'Internal owner envelope: tenant, principal, device, service, grant revision',
    selectors: 'Group membership is not a grant; grants stay per exit node.',
    proof: 'Owner lease + relay peer mTLS + approved public-key membership',
    forwarded: 'X-Service-ID becomes an authorized export, not a caller-selected URL.',
    terminal: 'Exit node export; optional Envoy 1 or Envoy 2',
  },
  {
    phase: '05 / DISPATCH', title: 'Envoy exchanges the workload token',
    summary: 'The exit chooses host_header and dial from its fixed export. If opted in, Envoy ext_authz exchanges the workload OIDC bearer for a short-lived scoped token; direct and CloudFront mTLS remain trusted transport variants.',
    nodes: ['exit-a', 'exit-b', 'envoy-1', 'envoy-2', 'service'], wires: ['active-a', 'active-b', 'envoy'], packets: ['envoy'],
    headers: 'Exit node maps X-Authorization → Authorization. Envoy exchanges the workload JWT for a scoped bearer.',
    selectors: 'host_header = configured authority; dial = configured origin address; caller cannot choose scheme, host, port or path prefix.',
    proof: 'Envoy ext_authz checks issuer, signature, audience, expiry and subject policy.',
    forwarded: 'Host is rebuilt from configured origin; relay bearer never reaches service; X-Authorization is opt-in only.',
    terminal: 'Configured service origin / Envoy upstream',
  },
  {
    phase: '06 / RETURN', title: 'The response returns on the same logical stream',
    summary: 'The exit streams the reply on the existing data socket. As the caller reads, WINDOW_UPDATE lets the exit send more. For example, a 4 MiB reply needs at least four 1 MiB windows. A faster opening saves a round trip before the first byte. A slow caller can still delay the last byte.',
    nodes: ['service', 'envoy-1', 'envoy-2', 'exit-a', 'exit-b', 'tunnel', 'relay', 'caller'], wires: ['response', 'data'], packets: ['response'],
    headers: 'Approved response headers only; no upstream cookies or credentials',
    selectors: 'Operation ID and stream direction remain stable through the carrier.',
    proof: 'ACK confirms receipt and FIN ends a direction. Application success needs its own result. The tunnel never retries an uncertain side effect.',
    forwarded: 'No redirect follow and no new inbound device connection.',
    terminal: 'Original consumer HTTP/SSE response',
  },
  {
    phase: '07 / ROTATE', title: 'Data rotation fences streams before COMMIT',
    summary: 'The relay normally rotates the data socket every 300 seconds. It can start the first swap up to 15 seconds early, using 31 half-second phase choices to aim for 3 seconds between simultaneous active-active peers. Busy relays can share slots, so there is no fleet-wide guarantee. A temporary third socket carries the replacement. Both sides finish sending and acknowledging the agreed frames before commit. If setup fails, the old socket continues or the exit reconnects. Rotation does not retry a request.',
    nodes: ['relay', 'tunnel', 'exit-a', 'exit-b'], wires: ['control', 'data', 'rotation'], packets: ['control', 'rotation'],
    headers: 'ROTATE_PREPARE → QUIESCE → FROZEN → DRAIN → COMMIT → RETIRE',
    selectors: 'Two steady sockets; one candidate data socket only during bounded handover.',
    proof: 'Peer fences + contiguous ACKs in both directions before replacement commit.',
    forwarded: 'Logical stream, fids, ACP sessions and operation IDs do not restart.',
    terminal: 'Old carrier retires only after connector evidence or forced deadline.',
  },
  {
    phase: '08 / RENEW', title: 'Certificate replacement is a separate rolling operation',
    summary: 'A successor private key and CSR are generated locally, approved and installed. Restart and verify A, then independently restart and verify B; socket rotation never switches the pinned certificate.',
    nodes: ['exit-a', 'exit-b', 'tunnel'], wires: ['auth', 'rotation'], packets: ['auth'],
    headers: 'Fresh local key + CSR; certificate chain only after approval',
    selectors: 'Device identity, tenant, certificate binding and revocation stay authoritative in Redis.',
    proof: 'New mTLS certificate and key match; old credential retires after verified overlap.',
    forwarded: 'Private keys stay local and never enter Redis or diagnostics.',
    terminal: 'A verified, then B verified — independent of data-socket rotation.',
  },
];

function protocolTabs() {
  return protocols.map((protocol, index) => `<button type="button" class="rp-tab" role="tab" aria-controls="rp-protocol-panel-${protocol.id}" aria-selected="${index === 0 ? 'true' : 'false'}" data-rp-protocol="${protocol.id}">${protocol.label}</button>`).join('');
}

function protocolPanels() {
  return protocols.map((protocol, index) => `<article class="rp-protocol-panel" id="rp-protocol-panel-${protocol.id}" role="tabpanel" aria-labelledby="rp-protocol-tab-${protocol.id}" data-rp-protocol-panel="${protocol.id}"${index === 0 ? '' : ' hidden'}>
      <div class="rp-protocol-name"><span class="rp-protocol-mark" aria-hidden="true">${index + 1}</span><div><p class="rp-panel-kicker">PROTOCOL PROFILE</p><h3>${protocol.label}</h3></div></div>
      <dl class="rp-contract">
        <div><dt>Endpoint</dt><dd><code>${esc(protocol.endpoint)}</code></dd></div>
        <div><dt>Grant</dt><dd><code>${esc(protocol.grant)}</code></dd></div>
        <div><dt>Terminates at</dt><dd>${esc(protocol.terminates)}</dd></div>
      </dl>
      <div class="rp-protocol-note"><p><strong>Path</strong> ${esc(protocol.route)}</p><p><strong>Tunnel</strong> ${esc(protocol.tunnel)}</p><p>${esc(protocol.note)}</p></div>
    </article>`).join('');
}

function stepList() {
  return steps.map((step, index) => `<li class="rp-step" data-rp-step="${index}" data-rp-title="${attr(step.title)}" data-rp-summary="${attr(step.summary)}" data-rp-phase="${attr(step.phase)}" data-rp-nodes="${attr(step.nodes.join(' '))}" data-rp-wires="${attr(step.wires.join(' '))}" data-rp-packets="${attr(step.packets.join(' '))}" data-rp-headers="${attr(step.headers)}" data-rp-selectors="${attr(step.selectors)}" data-rp-proof="${attr(step.proof)}" data-rp-forwarded="${attr(step.forwarded)}" data-rp-terminal="${attr(step.terminal)}">
      <button type="button" class="rp-step-button" aria-controls="rp-caption" aria-current="${index === 0 ? 'step' : 'false'}"><span class="rp-step-number">${String(index + 1).padStart(2, '0')}</span><span><strong>${esc(step.title)}</strong><small>${esc(step.phase)}</small></span></button>
      <div class="rp-step-static"><p>${esc(step.summary)}</p><p><strong>Inspector:</strong> ${esc(step.terminal)}</p></div>
    </li>`).join('');
}

function icon(name) {
  const paths = {
    caller: 'M3 5h18v12H3z M3 20h18 M8 17v3m8-3v3',
    relay: 'M4 5h16v5H4z M4 14h16v5H4z M7 7.5h.5m0 9h.5m5-9h4m-4 9h4',
    tunnel: 'M12 2l8 4v5c0 5-3.4 9.1-8 11-4.6-1.9-8-6-8-11V6z M9 12l2 2 4-5',
    exit: 'M4 5h16v6H4z M4 14h16v5H4z M7 8h.5m0 8h.5m4-8h5m-5 8h5',
    envoy: 'M5 6h14v12H5z M8 10h8m-8 4h5',
    desktop: 'M4 4h16v11H4z M2 19h20M8 15v4m8-4v4',
    server: 'M4 4h16v6H4z M4 14h16v6H4z M7 7h.5m0 10h.5m3-10h6m-6 10h6',
    service: 'M4 6h16v13H4z M4 10h16 M8 8h.5m3 0h.5',
  };
  return `<svg class="rp-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="${paths[name] || paths.service}"/></svg>`;
}

function wideSvg() {
  return `<svg class="rp-svg rp-svg-wide" viewBox="0 0 1200 470" role="group" aria-labelledby="rp-wide-title rp-wide-desc" xmlns="http://www.w3.org/2000/svg">
    <title id="rp-wide-title">Agent Uplink request path</title>
    <desc id="rp-wide-desc">Each exit node opens authenticated control and data WebSockets. A caller reaches the relay, which routes to an authorized exit node, either optional Envoy gateway and a permitted desktop or server. The diagram also shows response, rotation and certificate paths.</desc>
    <defs><pattern id="rp-wide-grid" width="36" height="36" patternUnits="userSpaceOnUse"><path d="M36 0H0V36" fill="none" stroke="currentColor" stroke-opacity=".12"/></pattern><marker id="rp-wide-arrow" markerUnits="userSpaceOnUse" markerWidth="9" markerHeight="9" refX="7" refY="3" orient="auto"><path d="M0 0L8 3 0 6z" fill="currentColor"/></marker></defs>
    <rect class="rp-grid" x="0" y="0" width="1200" height="470" rx="12"/>
    <path class="rp-zone-line" d="M206 48v380M390 48v380M612 48v380M838 48v380M1050 48v380"/>
    <g class="rp-zone-labels"><text x="28" y="29">CALLING CLIENT</text><text x="228" y="29">RELAY</text><text x="414" y="29">mTLS TUNNEL</text><text x="637" y="29">ACTIVE EXITS</text><text x="858" y="29">OPTIONAL ENVOY</text><text x="1070" y="29">LOCAL TARGETS</text></g>
    <g class="rp-wires" fill="none" stroke-linecap="round" marker-end="url(#rp-wide-arrow)">
      <path class="rp-wire rp-wire-request" data-rp-wire="request" d="M148 196C176 196 178 154 218 154"/>
      <path class="rp-wire rp-wire-control" data-rp-wire="control" d="M352 148C390 118 416 118 455 148"/>
      <path class="rp-wire rp-wire-data" data-rp-wire="data" d="M352 179C393 179 415 179 455 179"/>
      <path class="rp-wire rp-wire-auth" data-rp-wire="auth" d="M352 212C389 239 416 239 455 212"/>
      <path class="rp-wire rp-wire-request" data-rp-wire="request" d="M590 177C624 177 623 118 661 118"/>
      <path class="rp-wire rp-wire-request" data-rp-wire="request" d="M590 205C628 205 628 296 661 296"/>
      <path class="rp-wire rp-wire-active-a" data-rp-wire="active-a" d="M764 118C800 118 797 91 838 91"/>
      <path class="rp-wire rp-wire-active-a" data-rp-wire="active-a" d="M764 118C804 118 801 245 838 245"/>
      <path class="rp-wire rp-wire-active-b" data-rp-wire="active-b" d="M764 296C804 296 801 91 838 91"/>
      <path class="rp-wire rp-wire-active-b" data-rp-wire="active-b" d="M764 296C800 296 797 245 838 245"/>
      <path class="rp-wire rp-wire-envoy" data-rp-wire="envoy" d="M980 91C1008 91 1010 88 1044 88"/>
      <path class="rp-wire rp-wire-envoy" data-rp-wire="envoy" d="M980 91C1012 91 1011 276 1044 276"/>
      <path class="rp-wire rp-wire-envoy" data-rp-wire="envoy" d="M980 245C1012 245 1011 88 1044 88"/>
      <path class="rp-wire rp-wire-envoy" data-rp-wire="envoy" d="M980 245C1008 245 1010 276 1044 276"/>
      <path class="rp-wire rp-wire-response" data-rp-wire="response" d="M1044 313C1004 313 1004 274 980 274"/>
      <path class="rp-wire rp-wire-response" data-rp-wire="response" d="M838 274C802 274 802 218 764 218"/>
      <path class="rp-wire rp-wire-rotation" data-rp-wire="rotation" d="M251 362C354 424 549 424 635 362"/>
    </g>
    <g class="rp-labels">
      <text x="388" y="107">CONTROL WSS · KEY PROOF</text><text x="389" y="258">DATA WSS · KEY PROOF</text>
      <text x="444" y="453">rotation: PREPARE → QUIESCE → FROZEN → DRAIN → COMMIT → RETIRE</text>
    </g>
    <g class="rp-nodes">
      <g class="rp-node" data-rp-node="caller" tabindex="0" role="button" aria-label="Calling client"><rect x="20" y="155" width="130" height="82" rx="10"/><g transform="translate(70 167)">${icon('caller').replace('<svg class="rp-icon" viewBox="0 0 24 24" aria-hidden="true">','').replace('</svg>','')}</g><text x="85" y="221">Calling client</text></g>
      <g class="rp-node" data-rp-node="relay" tabindex="0" role="button" aria-label="Relay"><rect x="218" y="127" width="134" height="116" rx="10"/><g transform="translate(273 141)">${icon('relay').replace('<svg class="rp-icon" viewBox="0 0 24 24" aria-hidden="true">','').replace('</svg>','')}</g><text x="285" y="224">Relay</text><text class="rp-node-sub" x="285" y="240">tenant + grant</text></g>
      <g class="rp-node rp-node-tunnel" data-rp-node="tunnel" tabindex="0" role="button" aria-label="mTLS tunnel"><rect x="455" y="127" width="135" height="116" rx="10"/><g transform="translate(508 140)">${icon('tunnel').replace('<svg class="rp-icon" viewBox="0 0 24 24" aria-hidden="true">','').replace('</svg>','')}</g><text x="522" y="221">mTLS tunnel</text><text class="rp-node-sub" x="522" y="239">Rust · ordered</text></g>
      <g class="rp-node" data-rp-node="exit-a" tabindex="0" role="button" aria-label="Exit node A"><rect x="661" y="76" width="103" height="84" rx="10"/><g transform="translate(699 88)">${icon('exit').replace('<svg class="rp-icon" viewBox="0 0 24 24" aria-hidden="true">','').replace('</svg>','')}</g><text x="712" y="144">Exit A</text><text class="rp-node-sub" x="712" y="156">active</text></g>
      <g class="rp-node" data-rp-node="exit-b" tabindex="0" role="button" aria-label="Exit node B"><rect x="661" y="254" width="103" height="84" rx="10"/><g transform="translate(699 266)">${icon('exit').replace('<svg class="rp-icon" viewBox="0 0 24 24" aria-hidden="true">','').replace('</svg>','')}</g><text x="712" y="322">Exit B</text><text class="rp-node-sub" x="712" y="334">active</text></g>
      <g class="rp-node" data-rp-node="envoy-1" tabindex="0" role="button" aria-label="Envoy 1"><rect x="838" y="50" width="142" height="82" rx="10"/><g transform="translate(857 64)">${icon('envoy').replace('<svg class="rp-icon" viewBox="0 0 24 24" aria-hidden="true">','').replace('</svg>','')}</g><text x="923" y="88">Envoy 1</text><text class="rp-node-sub" x="923" y="108">optional · ext_authz</text></g>
      <g class="rp-node" data-rp-node="envoy-2" tabindex="0" role="button" aria-label="Envoy 2"><rect x="838" y="204" width="142" height="82" rx="10"/><g transform="translate(857 218)">${icon('envoy').replace('<svg class="rp-icon" viewBox="0 0 24 24" aria-hidden="true">','').replace('</svg>','')}</g><text x="923" y="242">Envoy 2</text><text class="rp-node-sub" x="923" y="262">optional · ext_authz</text></g>
      <g class="rp-node" data-rp-node="desktop" tabindex="0" role="button" aria-label="Company desktop"><rect x="1044" y="50" width="136" height="76" rx="10"/><g transform="translate(1062 60)">${icon('desktop').replace('<svg class="rp-icon" viewBox="0 0 24 24" aria-hidden="true">','').replace('</svg>','')}</g><text x="1113" y="101">Desktop</text><text class="rp-node-sub" x="1113" y="118">employee tools</text></g>
      <g class="rp-node" data-rp-node="service" tabindex="0" role="button" aria-label="Company server rack"><rect x="1044" y="230" width="136" height="92" rx="10"/><g transform="translate(1062 242)">${icon('server').replace('<svg class="rp-icon" viewBox="0 0 24 24" aria-hidden="true">','').replace('</svg>','')}</g><text x="1113" y="286">Server rack</text><text class="rp-node-sub" x="1113" y="304">company APIs · fixed</text></g>
    </g>
    <g class="rp-badges"><g class="rp-badge" data-rp-badge="proof"><rect x="400" y="292" width="208" height="34" rx="17"/><text x="504" y="314">Exit nodes connect first</text></g><g class="rp-badge rp-badge-warn" data-rp-badge="failover"><rect x="722" y="368" width="184" height="34" rx="17"/><text x="814" y="390">A + B active-active</text></g></g>
    <g class="rp-packets" aria-hidden="true"><circle class="rp-packet" data-rp-packet="control" cx="360" cy="148" r="6"/><circle class="rp-packet" data-rp-packet="data" cx="360" cy="179" r="6"/><circle class="rp-packet" data-rp-packet="auth" cx="360" cy="212" r="6"/><circle class="rp-packet" data-rp-packet="request" cx="150" cy="196" r="6"/><circle class="rp-packet" data-rp-packet="envoy" cx="982" cy="91" r="6"/><circle class="rp-packet" data-rp-packet="response" cx="1042" cy="313" r="6"/><circle class="rp-packet" data-rp-packet="rotation" cx="252" cy="362" r="6"/></g>
  </svg>`;
}

function narrowSvg() {
  return `<svg class="rp-svg rp-svg-narrow" viewBox="0 0 360 760" role="group" aria-labelledby="rp-narrow-title rp-narrow-desc" xmlns="http://www.w3.org/2000/svg">
    <title id="rp-narrow-title">Agent Uplink request path, mobile view</title>
    <desc id="rp-narrow-desc">A vertical request path from calling client to relay, mTLS tunnel, active exits, optional Envoy and two permitted targets: a desktop and a company server.</desc>
    <defs><pattern id="rp-narrow-grid" width="30" height="30" patternUnits="userSpaceOnUse"><path d="M30 0H0V30" fill="none" stroke="currentColor" stroke-opacity=".12"/></pattern><marker id="rp-narrow-arrow" markerUnits="userSpaceOnUse" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto"><path d="M0 0L7 3 0 6z" fill="currentColor"/></marker></defs>
    <rect class="rp-grid" x="0" y="0" width="360" height="760" rx="12"/>
    <g class="rp-narrow-wires" fill="none" stroke-linecap="round" marker-end="url(#rp-narrow-arrow)">
      <path class="rp-wire rp-wire-request" data-rp-wire="request" d="M180 84V130"/>
      <path class="rp-wire rp-wire-control" data-rp-wire="control" d="M166 218V258"/>
      <path class="rp-wire rp-wire-data" data-rp-wire="data" d="M194 218V258"/>
      <path class="rp-wire rp-wire-auth" data-rp-wire="auth" d="M180 230V258"/>
      <path class="rp-wire rp-wire-request" data-rp-wire="request" d="M180 346V386"/>
      <path class="rp-wire rp-wire-active-a" data-rp-wire="active-a" d="M157 474C120 490 104 505 104 536"/>
      <path class="rp-wire rp-wire-active-a" data-rp-wire="active-a" d="M180 474V536"/>
      <path class="rp-wire rp-wire-active-b" data-rp-wire="active-b" d="M203 474C240 490 256 505 256 536"/>
      <path class="rp-wire rp-wire-active-b" data-rp-wire="active-b" d="M180 474V536"/>
      <path class="rp-wire rp-wire-envoy" data-rp-wire="envoy" d="M104 606C104 628 90 632 90 634"/>
      <path class="rp-wire rp-wire-envoy" data-rp-wire="envoy" d="M104 606C104 628 270 632 270 634"/>
      <path class="rp-wire rp-wire-envoy" data-rp-wire="envoy" d="M256 606C256 628 90 632 90 634"/>
      <path class="rp-wire rp-wire-envoy" data-rp-wire="envoy" d="M256 606C256 628 270 632 270 634"/>
      <path class="rp-wire rp-wire-response" data-rp-wire="response" d="M90 692V720"/>
      <path class="rp-wire rp-wire-response" data-rp-wire="response" d="M270 692V720"/>
      <path class="rp-wire rp-wire-rotation" data-rp-wire="rotation" d="M282 278C324 315 324 420 282 456"/>
    </g>
    <g class="rp-node rp-node-narrow" data-rp-node="caller" tabindex="0" role="button" aria-label="Calling client"><rect x="70" y="40" width="220" height="44" rx="10"/><text x="180" y="68">Calling client · scoped request</text></g>
    <g class="rp-node rp-node-narrow" data-rp-node="relay" tabindex="0" role="button" aria-label="Relay"><rect x="70" y="130" width="220" height="88" rx="10"/><text x="180" y="165">Relay</text><text class="rp-node-sub" x="180" y="188">token, tenant and grant</text><text class="rp-node-sub" x="180" y="207">selectors consumed here</text></g>
    <g class="rp-node rp-node-narrow rp-node-tunnel" data-rp-node="tunnel" tabindex="0" role="button" aria-label="mTLS tunnel"><rect x="70" y="258" width="220" height="88" rx="10"/><text x="180" y="292">mTLS tunnel · Rust</text><text class="rp-node-sub" x="180" y="315">control + data WSS</text><text class="rp-node-sub" x="180" y="334">direct / CloudFront passthrough</text></g>
    <g class="rp-node rp-node-narrow" data-rp-node="exit-a" tabindex="0" role="button" aria-label="Exit node A"><rect x="22" y="400" width="130" height="74" rx="10"/><text x="87" y="432">Exit A</text><text class="rp-node-sub" x="87" y="454">active</text></g>
    <g class="rp-node rp-node-narrow" data-rp-node="exit-b" tabindex="0" role="button" aria-label="Exit node B"><rect x="208" y="400" width="130" height="74" rx="10"/><text x="273" y="432">Exit B</text><text class="rp-node-sub" x="273" y="454">active</text></g>
    <g class="rp-node rp-node-narrow" data-rp-node="envoy-1" tabindex="0" role="button" aria-label="Envoy 1"><rect x="38" y="536" width="130" height="70" rx="10"/><text x="103" y="566">Envoy 1</text><text class="rp-node-sub" x="103" y="588">optional ext_authz</text></g>
    <g class="rp-node rp-node-narrow" data-rp-node="envoy-2" tabindex="0" role="button" aria-label="Envoy 2"><rect x="192" y="536" width="130" height="70" rx="10"/><text x="257" y="566">Envoy 2</text><text class="rp-node-sub" x="257" y="588">optional ext_authz</text></g>
    <g class="rp-node rp-node-narrow" data-rp-node="desktop" tabindex="0" role="button" aria-label="Company desktop"><rect x="20" y="634" width="140" height="58" rx="10"/><g transform="translate(31 647)">${icon('desktop').replace('<svg class="rp-icon" viewBox="0 0 24 24" aria-hidden="true">','').replace('</svg>','')}</g><text x="108" y="660">Desktop</text><text class="rp-node-sub" x="108" y="678">employee tools</text></g>
    <g class="rp-node rp-node-narrow" data-rp-node="service" tabindex="0" role="button" aria-label="Company server rack"><rect x="200" y="634" width="140" height="58" rx="10"/><g transform="translate(211 647)">${icon('server').replace('<svg class="rp-icon" viewBox="0 0 24 24" aria-hidden="true">','').replace('</svg>','')}</g><text x="288" y="660">Server rack</text><text class="rp-node-sub" x="288" y="678">company APIs</text></g>
    <g class="rp-packets" aria-hidden="true"><circle class="rp-packet" data-rp-packet="control" cx="166" cy="228" r="5"/><circle class="rp-packet" data-rp-packet="data" cx="194" cy="228" r="5"/><circle class="rp-packet" data-rp-packet="auth" cx="180" cy="230" r="5"/><circle class="rp-packet" data-rp-packet="request" cx="180" cy="85" r="5"/><circle class="rp-packet" data-rp-packet="envoy" cx="104" cy="606" r="5"/><circle class="rp-packet" data-rp-packet="response" cx="90" cy="692" r="5"/><circle class="rp-packet" data-rp-packet="rotation" cx="282" cy="278" r="5"/></g>
  </svg>`;
}

function render() {
  return `<section class="rp" id="request-path" data-rp aria-labelledby="rp-title">
    <div class="rp-hero">
      <div class="rp-hero-copy">
        <p class="rp-kicker"><span class="rp-kicker-rule" aria-hidden="true"></span> INTERACTIVE WALKTHROUGH</p>
        <h1 id="rp-title">Inside the tunnel</h1>
        <p class="rp-lede">Follow a simulated HTTP request. Select a node to see which credentials it checks and where the request goes next.</p>
      </div>
      <a class="rp-live-link" href="https://demo.agentuplink.dev/#live">View live connections <span aria-hidden="true">↗</span></a>
    </div>
    <section class="rp-explainer" aria-label="Request, failover and rotation">
      <div class="rp-controls" data-rp-controls hidden>
        <div class="rp-control-group" role="group" aria-label="Request path playback"><button type="button" class="rp-control-button" data-rp-prev aria-label="Previous request path step">← Prev</button><button type="button" class="rp-control-button rp-control-primary" data-rp-play aria-pressed="false" aria-label="Play request path">Play</button><button type="button" class="rp-control-button" data-rp-next aria-label="Next request path step">Next →</button></div><p class="rp-step-count" data-rp-step-count>Step 1 of ${steps.length}</p>
      </div>
      <div class="rp-hero-stage" role="group" aria-label="Request path diagram">${wideSvg()}${narrowSvg()}</div>
      <div class="rp-legend" aria-label="Diagram legend"><span><i class="rp-legend-line rp-legend-request"></i>request / response</span><span><i class="rp-legend-line rp-legend-control"></i>control</span><span><i class="rp-legend-line rp-legend-data"></i>data</span><span><i class="rp-legend-line rp-legend-auth"></i>key proof / auth</span><span><i class="rp-legend-line rp-legend-rotation"></i>rotation</span></div>
      <div class="rp-live-caption" id="rp-caption" role="status" aria-live="polite"><div><p class="rp-caption-phase" data-rp-caption-phase>${esc(steps[0].phase)}</p><h4 data-rp-caption-title>${esc(steps[0].title)}</h4><p data-rp-caption-summary>${esc(steps[0].summary)}</p></div><span class="rp-caption-state" data-rp-caption-state>request at edge</span></div>
      <ol class="rp-steps" aria-label="Request path steps">${stepList()}</ol>
      <aside class="rp-inspector" aria-labelledby="rp-inspector-title"><div class="rp-inspector-head"><div><p class="rp-kicker"><span class="rp-kicker-rule" aria-hidden="true"></span> LIVE INSPECTOR</p><h4 id="rp-inspector-title">What crosses this hop?</h4></div><span class="rp-inspector-badge" data-rp-inspector-badge>PUBLIC MODEL</span></div><dl><div><dt>Headers / control</dt><dd><code data-rp-inspector-headers>${esc(steps[0].headers)}</code></dd></div><div><dt>Selectors / scope</dt><dd><code data-rp-inspector-selectors>${esc(steps[0].selectors)}</code></dd></div><div><dt>Identity proof</dt><dd data-rp-inspector-proof>${esc(steps[0].proof)}</dd></div><div><dt>Forwarded next</dt><dd data-rp-inspector-forwarded>${esc(steps[0].forwarded)}</dd></div><div><dt>Terminates at</dt><dd data-rp-inspector-terminal>${esc(steps[0].terminal)}</dd></div></dl><p class="rp-inspector-foot">Payloads, credentials and raw response bodies never appear in diagnostics.</p></aside>
    </section>

    <div class="rp-hero-notes">
      <aside class="rp-public-note"><span class="rp-note-mark" aria-hidden="true">i</span><div><strong>Try the same route on a phone</strong><p>Pair with the <a href="https://demo.agentuplink.dev/#live">live demo</a> to see which exit nodes are connected. Send a request and see which exit node and gateway answered. The walkthrough above runs locally in this browser.</p></div></aside>
      <aside class="rp-crypto-note"><h2>What TLS 1.3 protects</h2><p>Direct mTLS requires <code>X25519MLKEM768</code> to establish session keys and <code>ML-DSA-65</code> to authenticate certificates. CloudFront terminates TLS twice and uses classical certificates. <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/aws-pqc-compatibility.md">See measured TLS support</a>.</p></aside>
    </div>

    <div class="rp-protocols" aria-labelledby="rp-protocol-title">
      <div class="rp-section-head"><div><p class="rp-kicker"><span class="rp-kicker-rule" aria-hidden="true"></span> PROTOCOL PROFILES</p><h3 id="rp-protocol-title">Choose a protocol</h3></div><p>Each profile has its own endpoint, grant and local termination. Connectivity does not imply access.</p></div>
      <div class="rp-tabs" role="tablist" aria-label="Protocol profiles">${protocols.map((protocol, index) => `<button type="button" class="rp-tab" id="rp-protocol-tab-${protocol.id}" role="tab" aria-controls="rp-protocol-panel-${protocol.id}" aria-selected="${index === 0 ? 'true' : 'false'}" data-rp-protocol="${protocol.id}">${protocol.label}</button>`).join('')}</div>
      <div class="rp-protocol-panels">${protocolPanels()}</div>
      <noscript><p class="rp-noscript">JavaScript is off, so all six protocol contracts remain listed above. The diagrams and lifecycle notes below are static.</p></noscript>
    </div>

    <div class="rp-lifecycles" aria-labelledby="rp-lifecycles-title">
      <div class="rp-section-head"><div><p class="rp-kicker"><span class="rp-kicker-rule" aria-hidden="true"></span> TWO INDEPENDENT LIFECYCLES</p><h3 id="rp-lifecycles-title">How sockets and certificates rotate</h3></div><p>The relay and exit node replace data sockets on a timer. Certificate renewal changes the identity material used on the next handshake.</p></div>
      <div class="rp-lifecycle-grid"><article class="rp-lifecycle-card"><span class="rp-card-number">01</span><h4>WebSocket rotation</h4><p>Default cadence is 300 seconds after the first phase. The first default rotation may be up to 15 seconds early from at most 31 half-second choices. The sparse target is about 3 seconds between simultaneous active-active peers. Dense fleets can share phases and there is no fleet-wide guarantee. Prepare one candidate data socket, quiesce admission, freeze immutable per-stream/direction fences in both directions, drain contiguous ACKs, commit, then retire the old carrier. Abort before COMMIT returns to the old carrier or reconnects with backoff. No request is replayed. Two steady sockets and a bounded temporary third remain the limit.</p><div class="rp-sequence"><span>PREPARE</span><b>→</b><span>QUIESCE</span><b>→</b><span>FROZEN</span><b>→</b><span>DRAIN</span><b>→</b><span>COMMIT</span><b>→</b><span>RETIRE</span></div><a href="https://github.com/andymac4182/agentuplink/blob/main/docs/protocol.md#scheduled-handover-prepare-fence-drain-commit-retire">Read the rotation contract ↗</a></article><article class="rp-lifecycle-card"><span class="rp-card-number">02</span><h4>Rolling mTLS replacement</h4><p>Generate a fresh private key and CSR locally, obtain approval, install the successor, restart and verify A, then independently restart and verify B. Socket rotation never switches the pinned certificate.</p><div class="rp-sequence"><span>LOCAL KEY</span><b>→</b><span>CSR</span><b>→</b><span>APPROVE</span><b>→</b><span>VERIFY A</span><b>→</b><span>VERIFY B</span></div><a href="/docs#rolling-mtls">Read the rolling mTLS notes ↗</a></article></div>
    </div>

    <div class="rp-source-row"><p><strong>Trace the contracts in the docs:</strong> <a href="/docs/tenant-routing">tenant routing</a>, <a href="/docs/production#round-trips">tunnel latency</a>, <a href="/docs/http-proxy#envoy">HTTP proxy + Envoy</a>, <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/protocol.md#key-proof-in-protocol">key proof in protocol</a>, and <a href="https://github.com/andymac4182/agentuplink/blob/main/docs/device-certificate-lifecycle.md#renewal-and-revocation">certificate replacement</a>.</p><p class="rp-boundary">CloudFront passthrough and direct mTLS are both trusted-path variants; neither creates end-to-end encryption through a relay.</p></div>
  </section>`;
}

module.exports = { render };
