// The repository intentionally has no npm TypeScript dependency. These tiny
// declarations let the fixture check the public addon declarations with a
// standalone TypeScript 5.9+ binary; an application should use @types/node.
declare module 'node:http' {
  export interface IncomingMessage {}
  export interface ServerResponse {}
}

declare module 'node:http2' {
  export interface Http2ServerRequest {}
  export interface Http2ServerResponse {}
}

declare module 'node:stream' {
  export interface Duplex {}
}
