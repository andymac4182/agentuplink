import { EVENT_QUEUE_CAPACITY, createDeviceCsr, startClient, version as clientVersion } from '@agentuplink/client-napi'
import type { Client, ClientEvent, ClientOptions, DeviceCsr } from '@agentuplink/client-napi'
import { EmbeddedRelay, version as relayVersion } from '@agentuplink/relay-napi'
import type { DeviceCredentialError } from '@agentuplink/relay-napi'

const options: ClientOptions = {
  profileToml: 'profile',
  certificatePem: 'certificate',
  privateKeyPem: 'private key',
  serverCaPem: 'server CA',
}

const eventHandler = (event: ClientEvent): void => {
  void event.type
}

const client: Client = startClient(options, eventHandler)
client.preflightCredentials(options)
const relay: Promise<EmbeddedRelay> = EmbeddedRelay.start('relay.toml')
const csr: DeviceCsr = createDeviceCsr('11111111-1111-4111-8111-111111111111')

void client
void relay
void EVENT_QUEUE_CAPACITY
void clientVersion
void relayVersion
void csr.privateKeyPem
void csr.csrPem

const update = {
  tenantId: 'tenant', ownerUserId: 'owner', deviceId: 'device',
  previousCredentialId: 'old', credentialId: 'new', certificatePem: 'certificate',
  overlapUntil: new Date().toISOString(),
}
const receipt = await (await relay).addDeviceCredential(update)
const active: boolean = await (await relay).isDeviceCredentialActive({ ...update, credentialId: receipt.credentialId })
void active

async function reconcileAfterUnknown(relayInstance: EmbeddedRelay): Promise<boolean> {
  try {
    await relayInstance.addDeviceCredential(update)
    return true
  } catch (caught: unknown) {
    // Promise rejection values are unknown; the package's error contract is a
    // discriminated union, so non-preflight branches expose the saved ID.
    if (!EmbeddedRelay.isDeviceCredentialError(caught)) throw caught
    const error: DeviceCredentialError = caught
    if (error.code === 'CREDENTIAL_OUTCOME_UNKNOWN') {
      const savedCredentialId: string = error.credentialId
      return relayInstance.isDeviceCredentialActive({ ...update, credentialId: savedCredentialId })
    }
    if (error.code !== 'INVALID_CREDENTIAL') {
      const savedCredentialId: string = error.credentialId
      void savedCredentialId
    }
    return false
  }
}

void reconcileAfterUnknown
