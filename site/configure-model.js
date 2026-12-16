/* Pure, browser-safe serialization for the public client configuration helper. */
(function expose(root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.ConfigureModel = factory();
}(typeof globalThis === 'object' ? globalThis : this, () => {
  const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  const HOST = /^[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?$/;
  const PATH = /^(?![\\/])[^\u0000\r\n]+$/;
  const UPSTREAM = /^(https?):\/\/([^/?#@:\s]+)(?::([0-9]{1,5}))?\/?$/i;
  const DEMO_UPSTREAM = 'http://127.0.0.1:19485';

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
    demo: true,
    services: {
      http: {
        enabled: true,
        id: '88888888-8888-4888-8888-888888888888',
        groupId: '',
        upstream: DEMO_UPSTREAM,
      },
      echo: {
        enabled: false,
        id: '44444444-4444-4444-8444-444444444444',
        canary: 'synthetic-device',
      },
    },
  };

  const clone = value => JSON.parse(JSON.stringify(value));

  function normalize(input = {}) {
    const source = input || {};
    const services = source.services || {};
    return {
      ...clone(DEFAULTS),
      ...source,
      services: {
        http: { ...clone(DEFAULTS.services.http), ...(services.http || {}) },
        echo: { ...clone(DEFAULTS.services.echo), ...(services.echo || {}) },
      },
    };
  }

  function canonicalUuid(value) {
    const text = String(value ?? '').trim().toLowerCase();
    return UUID.test(text) && !/^0{8}-0{4}-0{4}-0{4}-0{12}$/.test(text) ? text : null;
  }

  function tomlString(value) {
    return JSON.stringify(String(value));
  }

  function validPath(value) {
    const text = String(value ?? '').trim();
    return PATH.test(text) && !/[\u0000-\u001f\u007f]/.test(text) && !/^[a-zA-Z]:[\\/]/.test(text) && !text.split(/[\\/]/).includes('..');
  }

  function validOrigin(value) {
    const text = String(value ?? '').trim();
    const match = UPSTREAM.exec(text);
    if (!match) return false;
    const port = match[3] ? Number(match[3]) : null;
    return (port === null || (port >= 1 && port <= 65535)) && !/[\u0000-\u001f\u007f]/.test(text) && !text.includes('\\');
  }

  function validate(input) {
    const state = normalize(input);
    const errors = [];
    const deviceId = canonicalUuid(state.deviceId);
    if (!deviceId) errors.push('Device UUID must be a non-zero canonical UUID.');
    if (!HOST.test(String(state.serverHost ?? '').trim())) errors.push('Server hostname must contain only DNS hostname characters.');
    const port = Number(state.serverPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) errors.push('Server port must be between 1 and 65535.');
    for (const [label, value] of [['certificate', state.clientCertificate], ['private key', state.clientKey], ['server CA', state.serverCa]]) {
      if (!validPath(value)) errors.push(`${label} path must be a non-empty relative path without a parent traversal.`);
    }
    if (!canonicalUuid(state.tenantId)) errors.push('Tenant UUID must be a non-zero canonical UUID.');
    if (!canonicalUuid(state.userId)) errors.push('User UUID must be a non-zero canonical UUID.');
    if (state.transport !== 'websocket') errors.push('This public helper emits websocket transport only.');
    if (state.deviceAuth !== 'mtls') errors.push('This public helper requires mTLS device authentication.');
    if (!['software', 'prefer-hardware', 'require-hardware'].includes(state.keyPolicy)) errors.push('Key policy must be software, prefer-hardware or require-hardware.');

    const enabled = [];
    const http = state.services.http;
    const echo = state.services.echo;
    if (http.enabled) {
      const id = canonicalUuid(http.id);
      if (!id) errors.push('HTTP service UUID must be a non-zero canonical UUID.');
      if (!validOrigin(http.upstream)) errors.push('HTTP upstream must be an http or https origin with no path, query or credentials.');
      const groupId = String(http.groupId ?? '').trim();
      if (groupId && !canonicalUuid(groupId)) errors.push('Client group ID must be a non-zero canonical UUID when supplied.');
      enabled.push({ key: 'http', id, operation: 'http:invoke' });
    }
    if (echo.enabled) {
      const id = canonicalUuid(echo.id);
      if (!id) errors.push('Echo service UUID must be a non-zero canonical UUID.');
      if (!String(echo.canary ?? '').trim() || /[\u0000-\u001f\u007f]/.test(String(echo.canary))) errors.push('Echo canary must be a short single-line value.');
      enabled.push({ key: 'echo', id, operation: 'echo:invoke' });
    }
    if (!enabled.length) errors.push('Enable at least one service export.');
    if (enabled.some(item => !item.id) || new Set(enabled.map(item => item.id)).size !== enabled.length) errors.push('Enabled service UUIDs must be distinct.');

    if (state.demo) {
      if (!http.enabled) errors.push('The CloudFront demo preset requires the fixed HTTP service.');
      if (echo.enabled) errors.push('The CloudFront demo preset emits only the fixed HTTP service.');
      if (String(http.upstream).trim() !== DEMO_UPSTREAM) errors.push(`The CloudFront demo origin is fixed at ${DEMO_UPSTREAM}.`);
      if (state.transport !== 'websocket' || state.deviceAuth !== 'mtls') errors.push('The CloudFront demo requires websocket transport and mTLS.');
    }
    return { ok: errors.length === 0, errors, state, deviceId: deviceId || String(state.deviceId ?? '').trim().toLowerCase() };
  }

  function requireValid(input) {
    const result = validate(input);
    if (!result.ok) throw new Error(result.errors.join(' '));
    return result.state;
  }

  function relayUrl(state) {
    return `wss://${String(state.serverHost).trim()}:${Number(state.serverPort)}/v1/tunnel/control`;
  }

  function enabledServices(state) {
    const result = [];
    if (state.services.http.enabled) result.push({ key: 'http', ...state.services.http });
    if (state.services.echo.enabled) result.push({ key: 'echo', ...state.services.echo });
    return result;
  }

  function serializeClientToml(input) {
    const state = requireValid(input);
    const lines = [
      '# Generated locally for one enrolled device. Replace synthetic IDs before use.',
      '# This file contains paths only. It does not contain a private key or token.',
      `device_id = ${tomlString(state.deviceId.trim().toLowerCase())}`,
      `relay_url = ${tomlString(relayUrl(state))}`,
      '',
      '[connection]',
      'transport = "websocket"',
      'device_auth = "mtls"',
      '',
      '[credentials]',
      `client_certificate = ${tomlString(state.clientCertificate.trim())}`,
      `client_key = ${tomlString(state.clientKey.trim())}`,
      `server_ca = ${tomlString(state.serverCa.trim())}`,
    ];
    if (state.keyPolicy !== 'software') lines.push(`key_policy = ${tomlString(state.keyPolicy)}`);
    for (const service of enabledServices(state)) {
      lines.push('');
      if (service.key === 'http') {
        lines.push(`[exports.${tomlString(service.id.trim().toLowerCase())}]`, 'type = "http-forward"', '', `[exports.${tomlString(service.id.trim().toLowerCase())}.proxy]`, `upstream = ${tomlString(service.upstream.trim())}`);
      } else {
        lines.push(`[exports.${tomlString(service.id.trim().toLowerCase())}]`, 'type = "echo"', `device_canary = ${tomlString(service.canary.trim())}`);
      }
    }
    return `${lines.join('\n')}\n`;
  }

  function serviceRecord(input, key) {
    const state = requireValid(input);
    const service = state.services[key];
    if (!service || !service.enabled) return '';
    if (key === 'http') {
      const lines = [
        '# Owner provisioning only. This record belongs in the relay catalog.',
        '[service]',
        `tenant = ${tomlString(state.tenantId.trim().toLowerCase())}`,
        `device = ${tomlString(state.deviceId.trim().toLowerCase())}`,
        `id = ${tomlString(service.id.trim().toLowerCase())}`,
        'type = "http-forward"',
        'display_name = "Generated HTTP service"',
        'operations = ["http:invoke"]',
        'http_forward_profile = "http-proxy-v1"',
      ];
      if (service.groupId.trim()) lines.push(`client_group_id = ${tomlString(service.groupId.trim().toLowerCase())}`);
      lines.push('# The fixed upstream belongs in the device profile, not this relay record.');
      return `${lines.join('\n')}\n`;
    }
    return [
      '# Owner provisioning only. This record belongs in the relay catalog.',
      '[service]',
      `tenant = ${tomlString(state.tenantId.trim().toLowerCase())}`,
      `device = ${tomlString(state.deviceId.trim().toLowerCase())}`,
      `id = ${tomlString(service.id.trim().toLowerCase())}`,
      'type = "echo"',
      'display_name = "Generated echo service"',
      'operations = ["echo:invoke"]',
      '',
    ].join('\n');
  }

  function grantRecord(input, key) {
    const state = requireValid(input);
    const service = state.services[key];
    if (!service || !service.enabled) return '';
    const operation = key === 'http' ? 'http:invoke' : 'echo:invoke';
    return [
      '[grant]',
      `tenant = ${tomlString(state.tenantId.trim().toLowerCase())}`,
      `user = ${tomlString(state.userId.trim().toLowerCase())}`,
      `device = ${tomlString(state.deviceId.trim().toLowerCase())}`,
      `service = ${tomlString(service.id.trim().toLowerCase())}`,
      `operations = [${tomlString(operation)}]`,
      '',
    ].join('\n');
  }

  function provisioningSnippets(input) {
    const state = requireValid(input);
    return enabledServices(state).map(service => ({
      key: service.key,
      service: serviceRecord(state, service.key),
      grant: grantRecord(state, service.key),
    }));
  }

  return {
    DEMO_UPSTREAM,
    DEFAULTS,
    canonicalUuid,
    normalize,
    validate,
    relayUrl,
    serializeClientToml,
    serviceRecord,
    grantRecord,
    provisioningSnippets,
  };
}));
