/** A synchronous or asynchronous source of one current raw access token. */
export type AccessTokenProvider = () => string | PromiseLike<string>

export type Body = string | Uint8Array | ArrayBuffer

export interface RelayClientOptions {
  /** Fixed HTTPS origin of a standalone http-proxy-v1 relay listener. */
  origin: string
  /** Called once per request. The returned value is sent as `Bearer <value>`. */
  token: AccessTokenProvider
  /** Optional PEM trust anchor(s), as text or bytes. Default is Node's WebPKI roots. */
  ca?: string | Uint8Array
  /** Require TLS 1.3 with X25519MLKEM768 even on the public caller leg. */
  requireHybrid?: boolean
  /** One absolute deadline for DNS, TLS, request upload and response download. */
  timeoutMs?: number
}

/** Exactly one exit-node selector is required at compile time and at runtime. */
export type RelayCall = (
  | { exitNodeId: string; exitNodeGroupId?: never }
  | { exitNodeGroupId: string; exitNodeId?: never }
) & {
  /** Service export UUID. */
  serviceId: string
  /** Origin-form path and query, preserved byte-for-byte. */
  path: string
  method?: 'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'OPTIONS' | string
  /** Only the http-proxy-v1 request allowlist is accepted. */
  headers?: Record<string, string>
  body?: Body | null
  /** Mapped to the separate `X-Authorization: Bearer <value>` field. */
  workloadToken?: string
  signal?: AbortSignal
}

export interface RelayResponse {
  status: number
  headers: Readonly<Record<string, string | readonly string[]>>
  body: Uint8Array
}

export interface RelayClientErrorShape extends Error {
  code:
    | 'INVALID_CONFIG'
    | 'INVALID_REQUEST'
    | 'TOKEN_PROVIDER_FAILED'
    | 'POOL_BUSY'
    | 'POOL_CLOSED'
    | 'ABORTED'
    | 'TIMEOUT'
    | 'NETWORK_ERROR'
    | 'RESPONSE_TOO_LARGE'
    | 'FETCH_UNAVAILABLE'
    | 'PROTOCOL_ERROR'
    | string
  /** True when a request may have reached the device origin. Never retry it automatically. */
  uncertain?: boolean
  statusCode?: number
}

export class RelayClientError extends Error implements RelayClientErrorShape {
  readonly code: RelayClientErrorShape['code']
  readonly uncertain?: boolean
  readonly statusCode?: number
}

export interface ScopedRequest {
  /** A fixed endpoint path is used when omitted. A query may be appended. */
  path?: string
  method?: RelayCall['method']
  headers?: Record<string, string>
  body?: Body | null
  workloadToken?: string
  signal?: AbortSignal
}

export interface ScopedEndpoint {
  readonly kind: 'acp' | 'computer' | 'mcp' | 'filesystem'
  readonly origin: string
  readonly pathname: string
  readonly url: string
  request(input?: ScopedRequest): Promise<RelayResponse>
  /** A fixed-origin fetch adapter. It does not implement the protocol itself. */
  fetch(input: string | URL | { url: string; method?: string; headers?: unknown; signal?: AbortSignal; arrayBuffer?: () => Promise<ArrayBuffer> }, init?: {
    method?: string
    headers?: Record<string, string> | unknown
    body?: Body | null
    signal?: AbortSignal
  }): Promise<Response>
}

export interface AcpEndpoint extends ScopedEndpoint {
  readonly kind: 'acp'
}

export interface ComputerEndpoint extends ScopedEndpoint {
  readonly kind: 'computer'
}

export interface McpEndpoint extends ScopedEndpoint {
  readonly kind: 'mcp'
}

export interface FilesystemEndpoint extends ScopedEndpoint {
  readonly kind: 'filesystem'
  /** Use the existing 9P client/WebSocket implementation for this URL. */
  readonly webSocketUrl: string
  /** Authenticated descriptor discovery; this SDK does not implement 9P. */
  discover(input?: Omit<ScopedRequest, 'method' | 'path'>): Promise<RelayResponse & { descriptor: unknown }>
}

export interface DeviceServiceScope {
  deviceId: string
  serviceId: string
}

export interface RelayClient {
  call(input: RelayCall): Promise<RelayResponse>
  acp(scope: DeviceServiceScope): AcpEndpoint
  computer(scope: DeviceServiceScope): ComputerEndpoint
  /** `path` is the explicitly configured HTTP export path; no MCP path is guessed. */
  mcp(scope: DeviceServiceScope & { path: string }): McpEndpoint
  filesystem(scope: DeviceServiceScope): FilesystemEndpoint
}

/** Bounded HTTP/1.1 keep-alive for a single client's proxy requests. */
export interface RelayCallPool {
  /** Rejects before acquiring a token on POOL_BUSY or POOL_CLOSED. Never retries. */
  call(input: RelayCall): Promise<RelayResponse>
  /** Stop admission and release sockets when all admitted calls have finished. */
  close(): void
}

export const MAX_REQUEST_BODY_BYTES: number
export const MAX_RESPONSE_BODY_BYTES: number

export function createRelayClient(options: RelayClientOptions): RelayClient
/** Limit concurrent calls, including token acquisition, and sockets to 1–16. */
export function createRelayCallPool(client: RelayClient, maxConnections: number): RelayCallPool
export function createAcpEndpoint(client: RelayClient, scope: DeviceServiceScope): AcpEndpoint
export function createComputerEndpoint(client: RelayClient, scope: DeviceServiceScope): ComputerEndpoint
export function createMcpEndpoint(client: RelayClient, scope: DeviceServiceScope & { path: string }): McpEndpoint
export function createFilesystemEndpoint(client: RelayClient, scope: DeviceServiceScope): FilesystemEndpoint
