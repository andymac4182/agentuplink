// A Node `--import` preload for scripts/m3-sdk-conformance.sh (task row M3-17).
//
// * AGENTUPLINK_LOOPBACK_ONLY=1 binds a listener that names only a port to
//   127.0.0.1.  The conformance suite's reference server calls
//   `app.listen(PORT)`, which would otherwise listen on every interface.
// * AGENTUPLINK_RELAY_ORIGIN plus AGENTUPLINK_TOKEN add
//   `Authorization: Bearer <token>` to every global `fetch` aimed at that
//   origin.  The conformance suite (0.1.16) has no option to send a
//   credential, and the relay's consumer listener requires one.  Requests to
//   any other origin, and requests that already carry Authorization, are
//   left untouched.  The token is never printed.
import net from 'node:net';
import { orderReferenceFetch } from './reference-order.mjs';

if (process.env.AGENTUPLINK_LOOPBACK_ONLY === '1') {
  const listen = net.Server.prototype.listen;
  net.Server.prototype.listen = function patchedListen(...args) {
    const [first, second] = args;
    const portOnly = typeof first === 'number' || (typeof first === 'string' && /^\d+$/.test(first));
    if (portOnly && typeof second !== 'string') {
      args.splice(1, 0, '127.0.0.1');
    }
    return listen.apply(this, args);
  };
}

const origin = process.env.AGENTUPLINK_RELAY_ORIGIN;
const token = process.env.AGENTUPLINK_TOKEN;
if (origin && token) {
  const inner = globalThis.fetch;
  globalThis.fetch = function fetchWithBearer(input, init) {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.origin !== origin) return inner(input, init);
    const headers = new Headers(input instanceof Request ? input.headers : undefined);
    new Headers(init?.headers).forEach((value, name) => headers.set(name, value));
    if (!headers.has('authorization')) headers.set('authorization', `Bearer ${token}`);
    // The pinned 0.1.16 SEP-1699 case advertises 2025-11-25 but sends
    // three POSTs with 2025-03-26. Record the real refusals. Only a second,
    // explicitly labelled run of that single case may correct the header.
    const mode = process.env.AGENTUPLINK_SEP1699;
    if (mode && init?.method === 'POST' && headers.get('mcp-protocol-version') === '2025-03-26'
        && headers.has('mcp-session-id') && typeof init.body === 'string') {
      const { method, id } = JSON.parse(init.body);
      if (method === 'tools/list' && [1000, 1001, 1002].includes(id)) {
        if (mode === 'profile') headers.set('mcp-protocol-version', '2025-11-25');
        return inner(input, { ...init, headers }).then(async response => {
          if (mode === 'stock' && response.status === 400) {
            const rejection = await response.clone().json();
            if (rejection.error?.code === -32022 && rejection.id === id) {
              console.error(`sep1699 unsupported-version id=${id}`);
            }
          } else if (mode === 'profile' && response.status === 200) {
            console.error(`sep1699 accepted id=${id}`);
          }
          return response;
        });
      }
    }
    return inner(input, { ...init, headers });
  };
}

// M3-55. Apply the same startup ordering to both reference-suite runs.
// Ordinary SDK clients and the separate SEP-1699 probe do not install it.
if (process.env.AGENTUPLINK_REFERENCE_URL) {
  globalThis.fetch = orderReferenceFetch(globalThis.fetch, process.env.AGENTUPLINK_REFERENCE_URL);
}
