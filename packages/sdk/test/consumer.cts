// Compile against a fresh install of the tarball, including every export.
import { createRelayCallPool, createRelayClient } from '@agentuplink/sdk'
import type { RelayCall, RelayCallPool, RelayClient, RelayResponse } from '@agentuplink/sdk/client'
import { createExitNodeCsr, startExitNode, type ExitNodeOptions } from '@agentuplink/sdk/exit-node'
import { EmbeddedRelay, startRelay } from '@agentuplink/sdk/relay'

const relay: RelayClient = createRelayClient({
  origin: 'https://relay.example.test',
  token: async () => 'synthetic',
  requireHybrid: true,
})
const group = { exitNodeGroupId: 'group', serviceId: 'svc', path: '/status' }
const response: Promise<RelayResponse> = relay.call(group)
const direct: RelayCall = { exitNodeId: 'node', serviceId: 'svc', path: '/status' }
const pool: RelayCallPool = createRelayCallPool(relay, 2)
const pooled: Promise<RelayResponse> = pool.call(group)
pool.close()
// @ts-expect-error Only one selector can be sent on a request.
relay.call({ ...group, exitNodeId: 'node' })
// @ts-expect-error A request must choose a node or group.
relay.call({ serviceId: 'svc', path: '/' })

declare const profile: ExitNodeOptions
const { csrPem }: { csrPem: string } = createExitNodeCsr('device')
const exitNode = startExitNode(profile, (event) => {
  if (event.type === 'ready') event.sessionId.toLowerCase()
})
exitNode.preflightCredentials(profile)
// @ts-expect-error The candidate must include the profile and all PEMs.
exitNode.preflightCredentials({ profileToml: profile.profileToml })
const stopped: Promise<void> = exitNode.stop()
const started: Promise<EmbeddedRelay> = startRelay('relay.toml')
