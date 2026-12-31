# Embedded ingress request policy

`EmbeddedIngress::with_request_filter` adds one caller-owned, synchronous
policy hook to the relay's embedded router. The hook receives request
`Parts` (method, URI, headers and extensions) without the body. It can refuse
with a status code or sanitize metadata before the relay's routes run. The
same router is used by `router()`, `admit_request()` and `serve_io()`, so the
hook runs on each of those dispatch paths. It does not alter listener
deadlines or replace device key proof.

For the configured embedded header-drop list, the policy hook runs first.
This lets a policy consume and verify an authenticated proxy field, then
remove it before the relay route can see it. Fields left in place are still
subject to the configured drop list before route dispatch.

Keep the callback fast and non-blocking. The relay's connection semaphore
bounds `admit_request()` and `serve_io()`. Calling
`router()` directly does not take a permit. Host servers should also enforce
their own header count and size limits before dispatching requests.

## Authenticated proxy or origin hop

The relay has no provider-specific default headers or proxy identity rules.
The host should authenticate the upstream hop using its TLS or another
deployment-specific mechanism, then insert a typed request extension that
only its authenticated transport path can create. The filter can require
that extension before applying any policy based on forwarded information.
Never infer hop trust from a header that arrived with the request.

For a trusted CloudFront origin that escapes base64 payloads, select
`EmbeddedIngress::parse_cloudfront_viewer_certificate_chain` explicitly.
It uses the built-in listener's parser. Choose one wire format for each
authenticated hop. Never retry malformed input with a more permissive parser.

For a host that receives [RFC 9440](https://www.rfc-editor.org/rfc/rfc9440.html)
viewer-certificate fields, the parser is bounded and provider-neutral:

```rust,ignore
let verifier = Arc::new(KeyProofVerifier::from_client_ca_pem(device_ca_pem)?);
let ingress = ingress.with_request_filter(move |parts| {
    if parts.extensions.get::<AuthenticatedOrigin>().is_none() {
        return Err(StatusCode::FORBIDDEN);
    }

    let chain = EmbeddedIngress::parse_rfc9440_viewer_certificate_chain(&parts.headers)
        .map_err(|_| StatusCode::FORBIDDEN)?;
    let identity = verifier
        .verify_device_certificate_chain(&chain, SystemTime::now())
        .map_err(|_| StatusCode::FORBIDDEN)?;

    if !deployment_policy_allows(identity.spki_sha256()) {
        return Err(StatusCode::FORBIDDEN);
    }

    EmbeddedIngress::remove_rfc9440_viewer_certificate_headers(&mut parts.headers);
    Ok(())
});
```

`AuthenticatedOrigin` above is a host-defined marker inserted only after the
host verifies its upstream peer. The example's CA, identity policy and status
handling belong to the host. Trust the hop before parsing. Verify the
resulting chain against the intended CA and check the viewer against the
host’s device policy. The embedded router discards transport `TlsIdentity`
extensions before dispatch.
Embedded device routes still require their configured protocol key proof.

The parser requires exactly one `Client-Cert` byte sequence and accepts zero
or more `Client-Cert-Chain` list values, including a list split across
repeated field lines. As the RFC specifies, `Client-Cert-Chain` contains the
validation chain after the end-entity certificate. The parser returns that
chain with the leaf first. An empty optional chain list is equivalent to no
intermediate certificates. It accepts only the
standard padded base64 form, permits structured-field whitespace around list
items, and rejects parameters, empty members, duplicate leaves, malformed
framing, excess certificates, and encoded or decoded data above the
certificate-chain budgets. Parsing errors carry no header contents and must
fail closed. The helper to remove the two standard fields should be called
after the filter has verified and authorized them.

The callback is synchronous and sees no body, so it cannot await a network
lookup or hold the relay's request open waiting on one. Resolve deployment
policy ahead of time or use a host-owned bounded cache. If authorization
requires an async lookup, perform it in the host middleware with its own
deadline and concurrency limit, then dispatch only the authenticated result
to the embedded router.

## A gateway that owns Authorization

Configure a dedicated ticket field such as `x-example-attachment` on the
exit client and call `ingress.with_attachment_ticket_header("x-example-attachment")?`
on the relay. This is an explicit change at both ends. The default remains
`Authorization`. The value uses the same Bearer scheme and single-use ticket.
Configure intermediaries to treat both fields as secrets and to reject
duplicates before combining them.

Add the gateway authentication filter last so that it runs first. Verify
the origin, consume its credentials and remove its raw assertions. The
adapter requires exactly one ticket on the data socket and refuses any
remaining Authorization field there. It rejects the custom field on other
routes. It cannot bypass the signed data proof or ticket redemption.
Issuing a ticket is independent of authenticating an HTTP caller through
[request context](caller-authentication.md).
