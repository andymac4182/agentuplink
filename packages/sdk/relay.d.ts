import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Http2ServerRequest, Http2ServerResponse } from 'node:http2'
import type { Duplex } from 'node:stream'

export type StartErrorCode = 'MEMBERSHIP_NOT_READY' | 'CATALOG_UNAVAILABLE' | 'CONFIG_ERROR' | 'START_FAILED'

export type Stopped =
  | { reason: 'shutdown'; error?: string }
  | { reason: 'failed'; error: string }

export interface ForwardOptions {
  headers?: Record<string, string | readonly string[]>
  removeHeaders?: readonly string[]
}

export interface DeviceCredentialUpdate {
  tenantId: string
  ownerUserId: string
  deviceId: string
  previousCredentialId: string
  credentialId: string
  certificatePem: string
  overlapUntil: string
}

export interface DeviceCredentialLookup {
  tenantId: string
  deviceId: string
  ownerUserId: string
  certificatePem: string
  credentialId: string
}

export interface DeviceCredentialReceipt {
  credentialId: string
  spkiSha256: string
  expiresAt: string
  overlapUntil: string
}

export interface StagedPeerKey {
  spkiSha256: string
  convergenceHoldSeconds: number
}

export class EmbeddedRelay {
  private constructor()
  static start(configPath: string): Promise<EmbeddedRelay>
  static isDeviceCredentialError(error: unknown): boolean
  readonly pathPrefix: string
  readonly wellKnownPath: string
  readonly stopped: Promise<Stopped>
  ready(): Promise<boolean>
  handleRequest(
    request: IncomingMessage | Http2ServerRequest,
    response: ServerResponse | Http2ServerResponse,
    options?: ForwardOptions,
  ): Promise<void>
  handleUpgrade(request: IncomingMessage, socket: Duplex, head: Uint8Array, options?: ForwardOptions): Promise<void>
  shutdown(): Promise<void>
  metrics(): Promise<string>
  addDeviceCredential(input: DeviceCredentialUpdate): Promise<DeviceCredentialReceipt>
  isDeviceCredentialActive(input: DeviceCredentialLookup): Promise<boolean>
  reloadPeerKeys(): Promise<StagedPeerKey>
}

export function startRelay(configPath: string): Promise<EmbeddedRelay>
export function initLogging(): void
export function getVersion(): string
export const version: string
