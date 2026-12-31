# WebSocket connections through an authenticated gateway

The `key-proof` device profile supports a separate client certificate for a
TLS-terminating gateway. The certificate authenticates the outer WebSocket TLS
connection. After each WebSocket upgrade, the exit still proves its device key
with the existing challenge and signature exchange described in
[`protocol.md`](protocol.md#key-proof-in-protocol).

## Configure the viewer TLS identity

Keep the device certificate and signing key in the existing `[credentials]`
configuration. The `[connection]` section holds the separate viewer certificate and key.

```toml
[connection]
device_auth = "key-proof"
tls_client_certificate = "viewer-client-cert.pem"
tls_client_key = "viewer-client-key.pem"
```

The two paths must be set together and name different files. They are accepted
only with WebSocket `device_auth = "key-proof"`. The exit loads this TLS
identity separately from the device proof identity. Its configured `server_ca`
continues to verify the TLS server, and `relay_url` continues to supply the
TLS hostname and SNI.

The certificate is sent only when the WebSocket TLS origin matches the
configured `relay_url` scheme, host and effective port. Control,
initial data, and replacement data paths may differ. A different host, scheme,
or port uses the ordinary key-proof TLS configuration without this certificate.
The client does not follow HTTP redirects.

## Select the data ticket header

By default, data attachment tickets continue to use
`Authorization: Bearer <ticket>`. A gateway can use a dedicated custom header
by setting `attachment_ticket_header` on both ends.

```toml
[connection]
device_auth = "key-proof"
attachment_ticket_header = "x-session-ticket"
```

This option is independent of the viewer TLS certificate. It can be used with
the ordinary mTLS profile too. It affects data WebSocket upgrades that carry a
ticket. The key proof, ticket contents and control socket stay the same.
The selected header replaces the default `Authorization` ticket field on the
client request. The ticket value is marked sensitive for request formatting.

The name must be a valid custom `x-` header. Names used for forwarding,
original request metadata, proxy routing, caller authorization, or identity
are rejected. The gateway and exit must select the same name. An ingress
adapter should remove the custom field and pass the ticket through its existing
ticket verifier without exposing it to logging or caller-authentication code.
For an embedded ingress, configure the matching attachment-ticket field before
installing any separate caller authentication filter.

The core library also exposes an opt-in
`DeviceTransport::with_gateway_credential_callback` for deployments that need
a fresh gateway credential on each WebSocket handshake. The synchronous
callback receives the request URL and whether it is a control or data socket,
then returns a custom header name and value or no credential. It runs again for
each replacement data socket and only for the configured relay origin. The
callback must be fast and non-blocking. Return a dedicated custom field
distinct from the ticket header, with a value between 1 and 8192 bytes.
The gateway must enforce its own credential requirement. See the
[relay configuration](embedded-ingress-policy.md).

No alternate header is configured by default, so existing deployments keep
their current ticket format and request headers.
