export interface ExitNodeOptions {
  profileToml: string
  certificatePem: string
  privateKeyPem: string
  serverCaPem: string
  reconnect?: boolean
}

export interface DeviceCsr {
  privateKeyPem: string
  csrPem: string
}

export type ExitNodeEvent =
  | { type: 'ready'; sessionId: string; epoch: number; generation: number; failurePolicy: string }
  | { type: 'status'; phase: string; sessionId: string | null; epoch: number | null; generation: number | null; connectionId: string | null; candidateGeneration: number | null; rotationId: string | null; streams: number }
  | { type: 'disconnected'; attempt: number; sessions: number; sessionId: string | null; readyMs: number | null; code: string; message: string }
  | { type: 'backoff'; attempt: number; sessions: number; code: string; message: string; delayMs: number }
  | { type: 'reconnecting'; attempt: number; sessions: number }
  | { type: 'reconnected'; attempt: number; sessions: number; sessionId: string | null }
  | { type: 'children_unreaped'; unreaped: number; boundMs: number }
  | { type: 'stopped'; failurePolicy: string; request: string }
  | { type: 'renewal_recovered'; recovery: string }
  | { type: 'ipc_unavailable'; code: string; message: string }

export interface ExitNodeError extends Error {
  code: string
}

export interface ExitNodeHandle {
  stop(): Promise<void>
  abort(): Promise<void>
  reconnectNow(): void
  wait(): Promise<void>
  status(): string | null
  /** Check the next credential pair locally before stopping the current host. */
  preflightCredentials(options: ExitNodeOptions): void
}

export function startExitNode(options: ExitNodeOptions, onEvent?: (event: ExitNodeEvent) => void | Promise<void>): ExitNodeHandle
export function createExitNodeCsr(deviceId: string): DeviceCsr

/** Compatibility aliases for code that already targets client-napi. */
export const startClient: typeof startExitNode
export const createDeviceCsr: typeof createExitNodeCsr
export const EVENT_QUEUE_CAPACITY: number
export const version: string
