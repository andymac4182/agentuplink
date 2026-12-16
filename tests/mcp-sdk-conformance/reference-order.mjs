// Only for the pinned conformance reference. It sends server requests on
// the standalone GET, which the SDK starts without waiting for its head.
// Keep a tool call behind the GET the same session already started. Do not
// introduce a GET, retry a request, modify messages or wait for SSE bodies.
const tools = new Set([
  'test_sampling',
  'test_elicitation',
  'test_elicitation_sep1034_defaults',
  'test_elicitation_sep1330_enums',
]);

export function orderReferenceFetch(fetch, endpoint, waitMs = 5000) {
  const pending = new Map();
  const target = new URL(endpoint).href;
  return async function ordered(input, init) {
    if (!init?.headers) return fetch(input, init);
    const url = new URL(input instanceof Request ? input.url : input);
    if (url.href !== target) return fetch(input, init);
    const session = new Headers(init?.headers).get('mcp-session-id');
    if (!session) return fetch(input, init);

    if (init.method === 'GET') {
      if (pending.size >= 64) throw new Error('too many reference GETs');
      const head = fetch(input, init);
      pending.set(session, head);
      try {
        return await head;
      } finally {
        if (pending.get(session) === head) pending.delete(session);
      }
    }

    const head = pending.get(session);
    if (head && init.method === 'POST' && typeof init.body === 'string') {
      let message;
      try {
        message = JSON.parse(init.body);
      } catch {
        return fetch(input, init);
      }
      if (message?.method === 'tools/call' && tools.has(message.params?.name)) {
        let timer;
        try {
          const timeout = new Promise((_, reject) => {
            timer = setTimeout(() => reject(new Error('reference SSE GET was not ready')), waitMs);
          });
          const response = await Promise.race([head, timeout]);
          if (!response.ok || !/^text\/event-stream(?:\s*;|$)/i.test(response.headers.get('content-type') ?? '')) {
            throw new Error('reference SSE GET was refused');
          }
        } finally {
          clearTimeout(timer);
        }
        init.signal?.throwIfAborted();
      }
    }
    return fetch(input, init);
  };
}
