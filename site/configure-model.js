/* Pure, browser-safe serialization for the public exit-node configuration helper. */
(function expose(root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.ConfigureModel = factory();
}(typeof globalThis === 'object' ? globalThis : this, () => {
  const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  const HOST = /^[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?$/;
  const PATH = /^(?![\\/])[^\u0000\r\n]+$/;
  const UPSTREAM = /^(https?):\/\/(\[[0-9a-f:.]+\]|[^/?#@:\s]+)(?::([0-9]{1,5}))?\/?$/i;
  const DNS_LABEL = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;
  const LABEL = /^[\x20-\x7e]{1,64}$/;
  const DEMO_UPSTREAM = 'http://127.0.0.1:19485';
  const ENTRY_KINDS = ['http', 'mcp', 'acp', 'cua', 'files', 'echo'];
  const MCP_PROFILES = ['mcp-2026-07-28', 'mcp-2025-11-25'];
  const MCP_TRANSPORTS = ['stdio', 'streamable-http'];
  const CUA_OPERATIONS = ['describe', 'capture', 'screen_info', 'cursor_position', 'click', 'double_click', 'move', 'drag', 'scroll', 'type_text', 'press_key', 'hotkey'];
  const CUA_READ_OPERATIONS = ['describe', 'capture', 'screen_info', 'cursor_position'];
  const FS_CAPABILITIES = ['read', 'write', 'list', 'delete'];
  const FS_FEATURES = ['atomicRename', 'exclusiveCreate', 'symlinks', 'hardLinks'];
  const HTTP_WINDOW_KIB = [128, 512, 1024];
  const EXIT_TRANSPORTS = ['websocket', 'masque-h2', 'masque', 'auto'];
  const HTTP_OPEN_PROFILES = ['ordinary', 'bulk-64', 'small-256'];
  const RELAY_HTTP_QUEUE_BYTES = 67108864;
  const EXIT_HTTP_QUEUE_BYTES = 134217728;

  const DEFAULTS = {
    serverHost: 'relay.example.test',
    serverPort: '443',
    deviceId: '33333333-3333-4333-8333-333333333333',
    tenantId: '11111111-1111-4111-8111-111111111111',
    userId: '22222222-2222-4222-8222-222222222222',
    clientCertificate: 'credentials/device-cert-chain.pem',
    clientKey: 'credentials/device-key.pem',
    serverCa: 'credentials/relay-ca.pem',
    transport: 'websocket',
    deviceAuth: 'mtls',
    keyPolicy: 'software',
    httpWindowKib: 128,
    httpOpenProfile: 'ordinary',
    httpOpenReservations: true,
    demo: true,
    services: {
      http: {
        enabled: true,
        id: '88888888-8888-4888-8888-888888888888',
        groupId: '',
        upstream: DEMO_UPSTREAM,
        upstreamSecondary: '',
        hostHeader: '',
        forwardAuthorization: false,
      },
      echo: {
        enabled: false,
        id: '44444444-4444-4444-8444-444444444444',
        canary: 'synthetic-device',
      },
    },
  };

  const ENTRY_IDS = {
    http: '88888888-8888-4888-8888-888888888888',
    echo: '44444444-4444-4444-8444-444444444444',
    mcp: '55555555-5555-4555-8555-555555555555',
    acp: '66666666-6666-4666-8666-666666666666',
    cua: '77777777-7777-4777-8777-777777777777',
    files: '99999999-9999-4999-8999-999999999999',
  };

  const clone = value => JSON.parse(JSON.stringify(value));

  function defaultEntry(kind, id = ENTRY_IDS[kind]) {
    const common = { kind, enabled: true, id, name: '' };
    switch (kind) {
      case 'http':
        return { ...common, name: 'HTTP proxy', groupId: '', upstream: DEMO_UPSTREAM, upstreamSecondary: '', hostHeader: '', forwardAuthorization: false };
      case 'mcp':
        return { ...common, name: 'MCP server', profile: 'mcp-2026-07-28', transport: 'stdio', command: '/opt/agent-uplink/mcp-server', args: [], workspace: '/srv/agent-uplink/mcp', url: 'http://127.0.0.1:8931/mcp', bearerTokenFile: '', maxChildren: 8, sessionIdleSeconds: 600 };
      case 'acp':
        return { ...common, name: 'ACP agent', profile: 'acp-http-v1', command: '/opt/agent-uplink/acp-agent', args: [], workspace: '/srv/agent-uplink/acp' };
      case 'cua':
        return { ...common, name: 'Computer-use VM', profile: 'computer-v1', target: 'primary', pointWidth: 1280, pointHeight: 800, operations: clone(CUA_READ_OPERATIONS), command: '/opt/agent-uplink/cua-backend', args: [], workspace: '/srv/agent-uplink/cua', addressFile: '/srv/agent-uplink/cua/backend.address', startupSeconds: 20 };
      case 'files':
        return { ...common, name: 'Files export', root: '/srv/agent-uplink/files', capabilities: ['read', 'list'], features: [], caseSensitivity: 'sensitive' };
      case 'echo':
        return { ...common, name: 'Synthetic echo', canary: 'synthetic-device' };
      default:
        return null;
    }
  }

  function newEntry(kind, id) {
    if (!ENTRY_KINDS.includes(kind)) throw new Error(`Unknown export kind ${kind}`);
    const entry = defaultEntry(kind, id || ENTRY_IDS[kind]);
    entry.enabled = true;
    return clone(entry);
  }

  function legacyEntries(services, includeEcho = false) {
    const http = { ...defaultEntry('http'), ...(services.http || {}) };
    const echo = { ...defaultEntry('echo'), ...(services.echo || {}) };
    const entries = [{ ...http, kind: 'http', name: http.name || 'HTTP proxy' }];
    if (includeEcho || echo.enabled) entries.push({ ...echo, kind: 'echo', name: echo.name || 'Synthetic echo' });
    return entries;
  }

  function normalizeEntry(input, index) {
    const source = input || {};
    const requestedKind = String(source.kind ?? '').trim();
    const kind = ENTRY_KINDS.includes(requestedKind) ? requestedKind : (requestedKind || 'unknown');
    const fallbackId = ENTRY_IDS[kind] || `00000000-0000-4000-8000-${String(index + 1).padStart(12, '0')}`;
    const entry = { ...(defaultEntry(kind, fallbackId) || { kind, enabled: true, id: fallbackId, name: '' }), ...source, kind };
    entry.id = String(entry.id ?? '').trim();
    entry.name = String(entry.name ?? '').trim();
    entry.enabled = entry.enabled !== false;
    if (kind === 'mcp') {
      entry.args = Array.isArray(entry.args) ? entry.args.map(value => String(value)) : [];
      entry.bearerTokenFile = String(entry.bearerTokenFile ?? '').trim();
    }
    if (kind === 'acp' || kind === 'cua') entry.args = Array.isArray(entry.args) ? entry.args.map(value => String(value)) : [];
    if (kind === 'cua') entry.operations = Array.isArray(entry.operations) ? entry.operations.map(value => String(value)) : [];
    if (kind === 'files') {
      entry.capabilities = Array.isArray(entry.capabilities) ? entry.capabilities.map(value => String(value)) : [];
      entry.features = Array.isArray(entry.features) ? entry.features.map(value => String(value)) : [];
    }
    return entry;
  }

  function normalize(input = {}) {
    const source = input || {};
    const services = source.services || {};
    const mergedServices = {
      http: { ...clone(DEFAULTS.services.http), ...(services.http || {}) },
      echo: { ...clone(DEFAULTS.services.echo), ...(services.echo || {}) },
    };
    const hasEntries = Array.isArray(source.entries);
    const includesLegacyEcho = Object.prototype.hasOwnProperty.call(services, 'echo');
    const entries = (hasEntries ? source.entries : legacyEntries(mergedServices, includesLegacyEcho)).map(normalizeEntry);
    const firstHttp = entries.find(entry => entry.kind === 'http');
    const firstEcho = entries.find(entry => entry.kind === 'echo');
    return {
      ...clone(DEFAULTS),
      ...source,
      services: hasEntries ? {
        http: firstHttp ? { ...mergedServices.http, ...clone(firstHttp) } : { ...mergedServices.http, enabled: false },
        echo: firstEcho ? { ...mergedServices.echo, ...clone(firstEcho) } : { ...mergedServices.echo, enabled: false },
      } : mergedServices,
      entries,
    };
  }

  function canonicalUuid(value) {
    const text = String(value ?? '').trim().toLowerCase();
    return UUID.test(text) && !/^0{8}-0{4}-0{4}-0{4}-0{12}$/.test(text) ? text : null;
  }

  function tomlString(value) { return JSON.stringify(String(value)); }
  function tomlArray(values) { return `[${values.map(tomlString).join(', ')}]`; }

  function validPath(value) {
    const text = String(value ?? '').trim();
    return PATH.test(text) && !/[\u0000-\u001f\u007f]/.test(text) && !/^[a-zA-Z]:[\\/]/.test(text) && !text.split(/[\\/]/).includes('..');
  }

  function validAbsolutePath(value, allowParent = false) {
    const text = String(value ?? '').trim();
    if (!text || !text.startsWith('/') || /[\u0000-\u001f\u007f]/.test(text)) return false;
    if (!allowParent && text.split('/').includes('..')) return false;
    return text.length <= 4096;
  }

  function validText(value, max = 4096) {
    const text = String(value ?? '');
    return text.length <= max && !text.includes('\u0000') && !/[\u0000-\u001f\u007f]/.test(text);
  }

  function validArgs(args) { return Array.isArray(args) && args.length <= 64 && args.every(arg => validText(arg)); }

  function validOrigin(value) {
    const text = String(value ?? '').trim();
    const match = UPSTREAM.exec(text);
    if (!match) return false;
    const port = match[3] ? Number(match[3]) : null;
    const host = match[2].replace(/^\[|\]$/g, '');
    return validHostnameOrIp(host) && (port === null || (port >= 1 && port <= 65535)) && !/[\u0000-\u001f\u007f]/.test(text) && !text.includes('\\');
  }

  function originDetails(value) {
    const match = UPSTREAM.exec(String(value ?? '').trim());
    if (!match) return null;
    const scheme = match[1].toLowerCase();
    return { scheme, host: match[2].replace(/^\[|\]$/g, '').toLowerCase(), port: match[3] ? Number(match[3]) : (scheme === 'https' ? 443 : 80) };
  }

  function originKey(value) {
    const origin = originDetails(value);
    return origin ? `${origin.scheme}://${origin.host}:${origin.port}` : null;
  }

  function validIpv4(host) {
    const parts = host.split('.');
    return parts.length === 4 && parts.every(part => /^(?:0|[1-9][0-9]{0,2})$/.test(part) && Number(part) <= 255);
  }

  function validIpv6(host) {
    if (!/^[0-9a-f:]+$/i.test(host) || host.includes(':::')) return false;
    const halves = host.split('::');
    if (halves.length > 2) return false;
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
    if ([...left, ...right].some(part => !/^[0-9a-f]{1,4}$/i.test(part))) return false;
    return halves.length === 2 ? left.length + right.length < 8 : left.length === 8;
  }

  function validHostnameOrIp(value) {
    const host = String(value ?? '').trim();
    if (!host || host.length > 253 || host.includes('..')) return false;
    if (validIpv4(host) || validIpv6(host)) return true;
    const labels = host.split('.');
    if (labels.length === 4 && labels.every(label => /^[0-9]+$/.test(label))) return false;
    return labels.every(label => DNS_LABEL.test(label));
  }

  function validAuthority(value) {
    const text = String(value ?? '').trim();
    if (!text || text.length > 255 || /[\\/?#@\s\u0000-\u001f\u007f]/.test(text)) return false;
    let host = text;
    let port = null;
    if (text.startsWith('[')) {
      const end = text.indexOf(']');
      if (end < 0) return false;
      host = text.slice(1, end);
      const suffix = text.slice(end + 1);
      if (suffix && !/^:[1-9][0-9]{0,4}$/.test(suffix)) return false;
      port = suffix ? Number(suffix.slice(1)) : null;
      if (!validIpv6(host)) return false;
    } else {
      const match = /^(.*?)(?::([1-9][0-9]{0,4}))?$/.exec(text);
      if (!match || !match[1] || match[1].includes(':')) return false;
      host = match[1];
      port = match[2] ? Number(match[2]) : null;
      if (!validHostnameOrIp(host)) return false;
    }
    return port === null || (port >= 1 && port <= 65535);
  }

  function loopbackHost(value) {
    const host = String(value ?? '').toLowerCase().replace(/^\[|\]$/g, '');
    if (host === 'localhost' || host === 'localhost.') return true;
    if (validIpv4(host)) return Number(host.split('.')[0]) === 127;
    if (host.startsWith('::ffff:') && validIpv4(host.slice(7))) return Number(host.slice(7).split('.')[0]) === 127;
    return host === '::1' || host === '0:0:0:0:0:0:0:1';
  }

  function validMcpUrl(value) {
    const text = String(value ?? '').trim();
    if (!text || /[\u0000-\u001f\u007f]/.test(text)) return false;
    let parsed;
    try { parsed = new URL(text); } catch { return false; }
    const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    const path = parsed.pathname;
    return parsed.protocol === 'http:' && !parsed.username && !parsed.password && !parsed.search && !parsed.hash
      && (validIpv4(host) || validIpv6(host)) && loopbackHost(host)
      && Number(parsed.port || 80) >= 1 && Number(parsed.port || 80) <= 65535
      && path.startsWith('/') && path !== '/' && !path.includes('//') && !path.split('/').includes('..')
      && !/[\s]/.test(path);
  }

  function validateName(entry, errors) {
    if (!LABEL.test(String(entry.name ?? '').trim())) errors.push(`${entry.kind} export name must be 1 to 64 printable ASCII characters.`);
  }

  function validateHttp(entry, errors) {
    if (!validOrigin(entry.upstream)) errors.push('HTTP upstream must be an http or https origin with no path, query or credentials.');
    const upstreamSecondary = String(entry.upstreamSecondary ?? '').trim();
    const primaryOrigin = originDetails(entry.upstream);
    const secondaryOrigin = upstreamSecondary ? originDetails(upstreamSecondary) : null;
    if (upstreamSecondary && !validOrigin(upstreamSecondary)) errors.push('Second HTTP upstream must be an http or https origin with no path, query or credentials.');
    if (primaryOrigin && secondaryOrigin && primaryOrigin.scheme !== secondaryOrigin.scheme) errors.push('HTTP upstreams must use the same scheme.');
    if (primaryOrigin && secondaryOrigin && originKey(entry.upstream) === originKey(upstreamSecondary)) errors.push('HTTP upstreams must be distinct.');
    const groupId = String(entry.groupId ?? '').trim();
    if (groupId && !canonicalUuid(groupId)) errors.push('Exit-node group ID must be a non-zero canonical UUID when supplied.');
    const hostHeader = String(entry.hostHeader ?? '').trim();
    if (hostHeader && !validAuthority(hostHeader)) errors.push('HTTP Host header must be a strict DNS or IP authority with an optional port.');
    if (typeof entry.forwardAuthorization !== 'boolean') errors.push('Authorization forwarding must be a boolean opt-in.');
    if (entry.forwardAuthorization === true) {
      for (const origin of [primaryOrigin, secondaryOrigin]) {
        if (origin && origin.scheme === 'http' && !loopbackHost(origin.host)) {
          errors.push('Authorization forwarding requires HTTPS or an HTTP localhost or loopback origin.');
          break;
        }
      }
    }
  }

  function validateMcp(entry, errors) {
    if (!MCP_PROFILES.includes(entry.profile)) errors.push('MCP profile must be mcp-2026-07-28 or mcp-2025-11-25.');
    if (!MCP_TRANSPORTS.includes(entry.transport)) errors.push('MCP transport must be stdio or streamable-http.');
    const idle = Number(entry.sessionIdleSeconds);
    if (!Number.isInteger(idle) || idle < 1 || idle > 86400) errors.push('MCP session idle seconds must be between 1 and 86400.');
    if (entry.transport === 'stdio') {
      if (!validAbsolutePath(entry.command, true)) errors.push('MCP command must be an absolute path.');
      if (!validAbsolutePath(entry.workspace, true)) errors.push('MCP workspace must be an absolute path.');
      if (!validArgs(entry.args)) errors.push('MCP arguments must contain at most 64 values of at most 4096 characters.');
      const children = Number(entry.maxChildren);
      if (!Number.isInteger(children) || children < 1 || children > 64) errors.push('MCP max children must be between 1 and 64.');
    } else {
      if (!validMcpUrl(entry.url)) errors.push('MCP HTTP URL must be a loopback IP literal with an HTTP path and no credentials, query or fragment.');
      const tokenFile = String(entry.bearerTokenFile ?? '').trim();
      if (tokenFile && !validAbsolutePath(tokenFile, true)) errors.push('MCP bearer-token file must be an absolute path.');
    }
  }

  function validateAcp(entry, errors) {
    if (entry.profile !== 'acp-http-v1') errors.push('ACP profile must be acp-http-v1.');
    if (!validAbsolutePath(entry.command)) errors.push('ACP command must be an absolute path with no parent components.');
    if (!validAbsolutePath(entry.workspace)) errors.push('ACP workspace must be an absolute path with no parent components.');
    if (!validArgs(entry.args)) errors.push('ACP arguments must contain at most 64 values of at most 4096 characters.');
  }

  function validateCua(entry, errors) {
    if (entry.profile !== 'computer-v1') errors.push('Computer-use profile must be computer-v1.');
    const target = String(entry.target ?? '').trim();
    if (target && (target.length > 128 || !validText(target, 128))) errors.push('Computer-use target must be at most 128 characters.');
    const width = entry.pointWidth === '' || entry.pointWidth == null ? null : Number(entry.pointWidth);
    const height = entry.pointHeight === '' || entry.pointHeight == null ? null : Number(entry.pointHeight);
    if ((width === null) !== (height === null) || (width !== null && (!Number.isInteger(width) || width < 1 || width > 65535)) || (height !== null && (!Number.isInteger(height) || height < 1 || height > 65535))) errors.push('Computer-use point width and height must be supplied together, each from 1 to 65535.');
    if (!Array.isArray(entry.operations) || !entry.operations.length || entry.operations.some(operation => !CUA_OPERATIONS.includes(operation))) errors.push('Computer-use operations must include at least one pinned operation.');
    if (!validAbsolutePath(entry.command)) errors.push('Computer-use backend command must be absolute.');
    if (!validAbsolutePath(entry.workspace)) errors.push('Computer-use backend workspace must be absolute.');
    if (!validAbsolutePath(entry.addressFile)) errors.push('Computer-use backend address file must be absolute.');
    if (String(entry.addressFile).trim() === String(entry.workspace).trim()) errors.push('Computer-use address file must differ from its workspace.');
    if (!validArgs(entry.args)) errors.push('Computer-use backend arguments must contain at most 64 values of at most 4096 characters.');
    const startup = Number(entry.startupSeconds);
    if (!Number.isInteger(startup) || startup < 1 || startup > 120) errors.push('Computer-use startup seconds must be between 1 and 120.');
  }

  function validateFiles(entry, errors) {
    if (!validAbsolutePath(entry.root)) errors.push('Files root must be an absolute path with no parent components.');
    if (!Array.isArray(entry.capabilities) || !entry.capabilities.length || entry.capabilities.some(capability => !FS_CAPABILITIES.includes(capability)) || new Set(entry.capabilities).size !== entry.capabilities.length) errors.push('Files capabilities must include one or more of read, write, list or delete.');
    if (!Array.isArray(entry.features) || entry.features.some(feature => !FS_FEATURES.includes(feature)) || new Set(entry.features).size !== entry.features.length) errors.push('Files features must use unique pinned feature names.');
    if (!['sensitive', 'insensitive-preserving'].includes(entry.caseSensitivity)) errors.push('Files case sensitivity must be sensitive or insensitive-preserving.');
  }

  function validateEcho(entry, errors) {
    if (!validText(entry.canary, 128) || !String(entry.canary ?? '').trim()) errors.push('Echo canary must be a short single-line value.');
  }

  function parseHttpWindowKib(value) {
    return HTTP_WINDOW_KIB.find(kib => value === kib || value === String(kib)) ?? null;
  }

  function parseHttpOpenProfile(value) {
    return HTTP_OPEN_PROFILES.includes(value) ? value : null;
  }

  function enabledHttpProfile(state) {
    return state.entries.some(entry => entry.kind === 'http' && entry.enabled);
  }

  function httpPerformance(input) {
    const state = normalize(input);
    if (state.demo || !enabledHttpProfile(state)) {
      return { profile: 'ordinary', reservations: DEFAULTS.httpOpenReservations, window: 128, largePool: false };
    }
    const profile = parseHttpOpenProfile(state.httpOpenProfile) || 'ordinary';
    const largePool = profile !== 'ordinary';
    return {
      profile,
      reservations: largePool || state.httpOpenReservations === true,
      window: largePool ? 1024 : parseHttpWindowKib(state.httpWindowKib) || 128,
      largePool,
    };
  }

  function httpPerformanceSummary(input) {
    const state = normalize(input);
    const settings = httpPerformance(state);
    if (state.demo) return 'The hosted demo keeps the ordinary profile and emits no HTTP tuning settings.';
    if (!enabledHttpProfile(state)) return 'Enable an HTTP export before choosing an HTTP opening profile.';
    const queues = 'Queue limits are 64 MiB per relay session and 128 MiB on the exit.';
    if (settings.largePool) {
      const workload = settings.profile === 'small-256'
        ? 'Small-256 allows 256 streams with an 84 KiB minimum each. Bodyless GET and HEAD requests and a POST with a single declared length of 1 byte to 64 KiB can take one round trip.'
        : 'Bulk-64 allows 64 streams. Bodyless GET and HEAD requests can take one round trip.';
      return `${workload} The call must reach the owning relay directly, and that relay must use a fresh offer within 500 ms of receipt. Each direction shares 32 MiB with a 1 MiB ceiling per stream. ${queues} Both ends must support the profile.`;
    }
    const opening = settings.reservations
      ? 'Eligible GET and HEAD requests can use a warm reservation on the owning relay within 500 ms of receipt.'
      : 'Each request uses the ordinary challenge.';
    const window = settings.window === 1024 ? '1 MiB' : `${settings.window} KiB`;
    return `Up to 64 streams with a ${window} window. ${opening}${settings.window !== 128 ? ' ' + queues : ''}`;
  }

  // CloudFront distributions receive only WebSocket tunnels here. This
  // routing constraint is separate from the narrower TLS exception below.
  function websocketOnly(state) {
    return Boolean(state.demo)
      || /(?:^|\.)cloudfront\.net\.?$/i.test(String(state.serverHost).trim());
  }

  // Mirrors RuntimeConfig::is_cloudfront_compatibility_profile. TLS port
  // 443 is normalized away when the generated wss URL is parsed in Rust.
  function cloudfrontProfile(state) {
    return state.transport === 'websocket' && state.deviceAuth === 'mtls'
      && Number(state.serverPort) === 443
      && /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]\.cloudfront\.net$/i.test(String(state.serverHost).trim());
  }

  function validate(input) {
    const state = normalize(input);
    const errors = [];
    const deviceId = canonicalUuid(state.deviceId);
    if (!deviceId) errors.push('Exit-node UUID must be a non-zero canonical UUID.');
    if (!HOST.test(String(state.serverHost ?? '').trim())) errors.push('Server hostname must contain only DNS hostname characters.');
    const port = Number(state.serverPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) errors.push('Server port must be between 1 and 65535.');
    for (const [label, value] of [['certificate', state.clientCertificate], ['private key', state.clientKey], ['server CA', state.serverCa]]) {
      if (!validPath(value)) errors.push(`${label} path must be a non-empty relative path without a parent traversal.`);
    }
    if (!canonicalUuid(state.tenantId)) errors.push('Tenant UUID must be a non-zero canonical UUID.');
    if (!canonicalUuid(state.userId)) errors.push('User UUID must be a non-zero canonical UUID.');
    if (!EXIT_TRANSPORTS.includes(state.transport)) errors.push('Unknown exit-node transport.');
    else if (!state.demo && websocketOnly(state) && state.transport !== 'websocket') {
      errors.push('Use WebSocket for a CloudFront distribution. MASQUE requires a direct relay.');
    }
    if (state.deviceAuth !== 'mtls') errors.push('This public helper requires mTLS exit-node authentication.');
    if (state.keyPolicy === 'require-hardware' && !cloudfrontProfile(state)) {
      errors.push('Direct connections require ML-DSA-65. The current hardware providers support P-256 only. Choose software or prefer hardware to use a local ML-DSA-65 key.');
    }
    if (!['software', 'prefer-hardware', 'require-hardware'].includes(state.keyPolicy)) errors.push('Key policy must be software, prefer-hardware or require-hardware.');

    const entries = Array.isArray(state.entries) ? state.entries : [];
    const enabled = [];
    const ids = [];
    for (const entry of entries) {
      if (!ENTRY_KINDS.includes(entry.kind)) {
        errors.push('Export kind is not supported by this helper.');
        continue;
      }
      const id = canonicalUuid(entry.id);
      if (entry.enabled) {
        if (!id) errors.push(`${entry.kind} service UUID must be a non-zero canonical UUID.`);
        validateName(entry, errors);
        if (entry.kind === 'http') validateHttp(entry, errors);
        if (entry.kind === 'mcp') validateMcp(entry, errors);
        if (entry.kind === 'acp') validateAcp(entry, errors);
        if (entry.kind === 'cua') validateCua(entry, errors);
        if (entry.kind === 'files') validateFiles(entry, errors);
        if (entry.kind === 'echo') validateEcho(entry, errors);
      }
      if (id) ids.push(id);
      if (entry.enabled) enabled.push({ ...entry, id });
    }
    if (new Set(ids).size !== ids.length) errors.push('Every export entry must have a distinct service UUID.');
    if (!enabled.length) errors.push('Enable at least one service export.');

    const hasHttp = enabledHttpProfile(state);
    const httpWindow = parseHttpWindowKib(state.httpWindowKib);
    if (hasHttp && httpWindow === null) errors.push('HTTP window must be exactly 128, 512 or 1024 KiB.');
    if (state.demo && hasHttp && httpWindow !== null && httpWindow !== 128) errors.push('Larger HTTP windows are available only for self-hosted HTTP profiles.');
    const httpOpenProfile = parseHttpOpenProfile(state.httpOpenProfile);
    if (httpOpenProfile === null) errors.push('HTTP opening profile must be ordinary, bulk-64 or small-256.');
    if (typeof state.httpOpenReservations !== 'boolean') errors.push('HTTP opening reservations must be a boolean.');
    if (!hasHttp && httpOpenProfile !== 'ordinary') errors.push('HTTP opening settings require an enabled HTTP export.');
    if (state.demo && httpOpenProfile !== 'ordinary') errors.push('HTTP opening settings are available only for self-hosted HTTP profiles.');

    if (state.demo) {
      const http = entries.find(entry => entry.kind === 'http');
      if (!http || !http.enabled) errors.push('The CloudFront demo preset requires the fixed HTTP service.');
      if (enabled.some(entry => entry.kind !== 'http')) errors.push('The CloudFront demo preset emits only the fixed HTTP service.');
      if (http && String(http.upstream).trim() !== DEMO_UPSTREAM) errors.push(`The CloudFront demo origin is fixed at ${DEMO_UPSTREAM}.`);
      if (http && (String(http.upstreamSecondary ?? '').trim() || String(http.hostHeader ?? '').trim() || http.forwardAuthorization === true)) errors.push('The CloudFront demo preset does not enable a pool, Host override or authorization forwarding.');
      if (state.transport !== 'websocket' || state.deviceAuth !== 'mtls') errors.push('The CloudFront demo requires websocket transport and mTLS.');
    }
    return { ok: errors.length === 0, errors, state, deviceId: deviceId || String(state.deviceId ?? '').trim().toLowerCase() };
  }

  function requireValid(input) {
    const result = validate(input);
    if (!result.ok) throw new Error(result.errors.join(' '));
    return result.state;
  }

  function relayUrl(state) { return `wss://${String(state.serverHost).trim()}:${Number(state.serverPort)}/v1/tunnel/control`; }
  function enabledServices(state) { return state.entries.filter(entry => entry.enabled); }

  function httpWindowLines(settings, queueBytes) {
    if (settings.window === 128) return [];
    const lines = [`max_queue_bytes = ${queueBytes}`, `http_window_kib = ${settings.window}`];
    if (settings.largePool) lines.push('http_window_large_pool = true');
    return lines;
  }

  function exitHttpLimitLines(settings) {
    const lines = httpWindowLines(settings, EXIT_HTTP_QUEUE_BYTES);
    if (settings.profile === 'small-256') {
      lines.push('http_open_profile = "small-256"', 'max_streams = 256', 'max_queue_frames = 1024');
    }
    return lines;
  }

  function relayHttpLimitLines(settings) {
    // On by default. A larger profile names it, for a relay from before that.
    const lines = [];
    if (!settings.reservations) lines.push('http_open_reservations = false');
    else if (settings.largePool) lines.push('http_open_reservations = true');
    lines.push(...httpWindowLines(settings, RELAY_HTTP_QUEUE_BYTES));
    if (settings.profile === 'small-256') {
      lines.push('http_open_profile = "small-256"', 'max_streams_per_device = 256',
        'max_pending_operations = 512', 'max_pending_operations_per_owner = 256', 'max_queue_messages = 1024');
    }
    return lines;
  }

  function serializeClientToml(input) {
    const state = requireValid(input);
    const lines = [
      '# Generated locally for one enrolled exit node. Replace synthetic IDs before use.',
      '# This file contains paths only. It does not contain a private key or token.',
      `device_id = ${tomlString(state.deviceId.trim().toLowerCase())}`,
      `relay_url = ${tomlString(relayUrl(state))}`,
      '',
      '[connection]',
      `transport = ${tomlString(state.transport)}`,
      'device_auth = "mtls"',
      '',
      '[credentials]',
      `client_certificate = ${tomlString(state.clientCertificate.trim())}`,
      `client_key = ${tomlString(state.clientKey.trim())}`,
      `server_ca = ${tomlString(state.serverCa.trim())}`,
    ];
    if (state.keyPolicy !== 'software') lines.push(`key_policy = ${tomlString(state.keyPolicy)}`);
    const httpSettings = httpPerformance(state);
    const exitLimitLines = exitHttpLimitLines(httpSettings);
    if (exitLimitLines.length) lines.push('', '[limits]', ...exitLimitLines);
    for (const entry of enabledServices(state)) {
      const id = entry.id.trim().toLowerCase();
      lines.push('', `[exports.${tomlString(id)}]`);
      if (entry.kind === 'http') {
        lines.push('type = "http-forward"', '', `[exports.${tomlString(id)}.proxy]`);
        if (String(entry.upstreamSecondary ?? '').trim()) lines.push(`upstreams = [${tomlString(entry.upstream.trim())}, ${tomlString(entry.upstreamSecondary.trim())}]`);
        else lines.push(`upstream = ${tomlString(entry.upstream.trim())}`);
        if (String(entry.hostHeader ?? '').trim()) lines.push(`host_header = ${tomlString(entry.hostHeader.trim())}`);
        if (entry.forwardAuthorization === true) lines.push('forward_authorization = true');
      } else if (entry.kind === 'mcp') {
        lines.push('type = "http-forward"', '', `[exports.${tomlString(id)}.mcp]`, `profile = ${tomlString(entry.profile)}`, '', `[exports.${tomlString(id)}.mcp.backend]`);
        if (entry.transport === 'stdio') {
          lines.push('kind = "stdio"', `command = ${tomlString(entry.command.trim())}`, `args = ${tomlArray(entry.args)}`, `workspace = ${tomlString(entry.workspace.trim())}`, `max_children = ${Number(entry.maxChildren)}`, `session_idle_seconds = ${Number(entry.sessionIdleSeconds)}`);
        } else {
          lines.push('kind = "streamable-http"', `url = ${tomlString(entry.url.trim())}`);
          if (String(entry.bearerTokenFile ?? '').trim()) lines.push(`bearer_token_file = ${tomlString(entry.bearerTokenFile.trim())}`);
          lines.push(`session_idle_seconds = ${Number(entry.sessionIdleSeconds)}`);
        }
      } else if (entry.kind === 'acp') {
        lines.push('type = "http-forward"', '', `[exports.${tomlString(id)}.acp]`, 'profile = "acp-http-v1"', '', `[exports.${tomlString(id)}.acp.agent]`, `command = ${tomlString(entry.command.trim())}`, `args = ${tomlArray(entry.args)}`, `workspace = ${tomlString(entry.workspace.trim())}`);
      } else if (entry.kind === 'cua') {
        lines.push('type = "http-forward"', '', `[exports.${tomlString(id)}.cua]`, 'profile = "computer-v1"');
        if (entry.target) lines.push(`target = ${tomlString(entry.target.trim())}`);
        if (entry.pointWidth !== '' && entry.pointWidth != null) lines.push(`point_width = ${Number(entry.pointWidth)}`, `point_height = ${Number(entry.pointHeight)}`);
        lines.push(`operations = ${tomlArray(entry.operations)}`, '', `[exports.${tomlString(id)}.cua.backend]`, `command = ${tomlString(entry.command.trim())}`, `args = ${tomlArray(entry.args)}`, `workspace = ${tomlString(entry.workspace.trim())}`, `address_file = ${tomlString(entry.addressFile.trim())}`, `startup_seconds = ${Number(entry.startupSeconds)}`);
      } else if (entry.kind === 'files') {
        lines.push('type = "fs"', '', `[exports.${tomlString(id)}.fs]`, `root = ${tomlString(entry.root.trim())}`, `capabilities = ${tomlArray(entry.capabilities)}`, `features = ${tomlArray(entry.features)}`);
      } else {
        lines.push('type = "echo"', `device_canary = ${tomlString(entry.canary.trim())}`);
      }
    }
    return `${lines.join('\n')}\n`;
  }

  function fsOperations(capabilities) {
    return ['fs:connect', ...FS_CAPABILITIES.filter(capability => capabilities.includes(capability)).map(capability => `fs:${capability}`)];
  }

  function serviceRecordForEntry(state, entry) {
    const id = entry.id.trim().toLowerCase();
    const lines = [
      '# Owner provisioning only. This record belongs in the relay catalog.',
      '[service]',
      `tenant = ${tomlString(state.tenantId.trim().toLowerCase())}`,
      `device = ${tomlString(state.deviceId.trim().toLowerCase())}`,
      `id = ${tomlString(id)}`,
      `display_name = ${tomlString(entry.name.trim())}`,
    ];
    if (entry.kind === 'http') {
      lines.push('type = "http-forward"', 'operations = ["http:invoke"]', 'http_forward_profile = "http-proxy-v1"');
      if (entry.forwardAuthorization === true) lines.push('forward_authorization = true');
      if (String(entry.groupId ?? '').trim()) lines.push(`exit_node_group_id = ${tomlString(entry.groupId.trim().toLowerCase())}`);
    } else if (entry.kind === 'mcp') {
      lines.push('type = "http-forward"', 'operations = ["http:invoke"]', `http_forward_profile = ${tomlString(entry.profile)}`);
    } else if (entry.kind === 'acp') {
      lines.push('type = "http-forward"', 'operations = ["http:invoke"]', 'http_forward_profile = "acp-http-v1"');
    } else if (entry.kind === 'cua') {
      lines.push('type = "http-forward"', 'operations = ["http:invoke"]', 'http_forward_profile = "computer-v1"');
    } else if (entry.kind === 'files') {
      lines.push('type = "fs"', `operations = ${tomlArray(fsOperations(entry.capabilities))}`, `fs_case_sensitivity = ${tomlString(entry.caseSensitivity)}`);
    } else {
      lines.push('type = "echo"', 'operations = ["echo:invoke"]');
    }
    lines.push('# The executable, root or fixed upstream belongs in the exit-node profile, not this relay record.');
    return `${lines.join('\n')}\n`;
  }

  function grantRecordForEntry(state, entry) {
    const operation = entry.kind === 'files' ? fsOperations(entry.capabilities) : [entry.kind === 'echo' ? 'echo:invoke' : 'http:invoke'];
    return [
      '[grant]',
      `tenant = ${tomlString(state.tenantId.trim().toLowerCase())}`,
      `user = ${tomlString(state.userId.trim().toLowerCase())}`,
      `device = ${tomlString(state.deviceId.trim().toLowerCase())}`,
      `service = ${tomlString(entry.id.trim().toLowerCase())}`,
      `operations = ${tomlArray(operation)}`,
      '',
    ].join('\n');
  }

  function legacyEntryForKey(state, key) {
    if (key === 'fs') key = 'files';
    return state.entries.find(entry => entry.kind === key);
  }

  function serviceRecord(input, key) {
    const state = requireValid(input);
    const entry = legacyEntryForKey(state, key);
    return entry && entry.enabled ? serviceRecordForEntry(state, entry) : '';
  }

  function grantRecord(input, key) {
    const state = requireValid(input);
    const entry = legacyEntryForKey(state, key);
    return entry && entry.enabled ? grantRecordForEntry(state, entry) : '';
  }

  function provisioningSnippets(input) {
    const state = requireValid(input);
    const counts = new Map();
    return enabledServices(state).map(entry => {
      const count = counts.get(entry.kind) || 0;
      counts.set(entry.kind, count + 1);
      const key = count === 0 ? entry.kind : `${entry.kind}-${entry.id}`;
      return {
      key,
      kind: entry.kind,
      entry: clone(entry),
      service: serviceRecordForEntry(state, entry),
      grant: grantRecordForEntry(state, entry),
      };
    });
  }

  function serviceRecords(input) { return provisioningSnippets(input).map(snippet => snippet.service); }
  function grantRecords(input) { return provisioningSnippets(input).map(snippet => snippet.grant); }

  function relaySettingsToml(input) {
    const state = requireValid(input);
    const listener = state.transport === 'websocket' ? '' : 'device_masque = true\n';
    return listener + httpSettingsForRelay(state);
  }

  function relayHttpWindowToml(input) {
    return httpSettingsForRelay(requireValid(input));
  }

  function httpSettingsForRelay(state) {
    const lines = relayHttpLimitLines(httpPerformance(state));
    return lines.length ? `${lines.join('\n')}\n` : '';
  }

  return {
    DEMO_UPSTREAM,
    ENTRY_KINDS,
    MCP_PROFILES,
    MCP_TRANSPORTS,
    CUA_OPERATIONS,
    CUA_READ_OPERATIONS,
    FS_CAPABILITIES,
    FS_FEATURES,
    HTTP_WINDOW_KIB,
    HTTP_OPEN_PROFILES,
    EXIT_TRANSPORTS,
    RELAY_HTTP_QUEUE_BYTES,
    EXIT_HTTP_QUEUE_BYTES,
    DEFAULTS,
    canonicalUuid,
    newEntry,
    normalize,
    validate,
    cloudfrontProfile,
    websocketOnly,
    relaySettingsToml,
    relayUrl,
    serializeClientToml,
    serviceRecord,
    grantRecord,
    provisioningSnippets,
    serviceRecords,
    grantRecords,
    relayHttpWindowToml,
    httpPerformance,
    httpPerformanceSummary,
    serviceRecordForEntry,
    grantRecordForEntry,
  };
}));
