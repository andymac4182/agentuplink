use super::*;

/// The bounds an embedded relay's options must meet before anything starts.
pub(super) fn validate_embedded_options(embedded: &EmbeddedOptions) -> Result<(), RelayError> {
    if embedded.max_connections == 0
        || embedded.max_connections > 2 * tunnel_transport::MAX_LISTENER_CONNECTIONS
    {
        return Err(RelayError::Config(
            "embedded max_connections must be 1..=8192".to_owned(),
        ));
    }
    if let Some(prefix) = &embedded.path_prefix
        && !crate::embedded_rules::embedded_path_prefix_is_valid(prefix)
    {
        return Err(RelayError::Config(
            "embedded path_prefix must be 1..=128 bytes of `/segment` parts using ASCII letters, digits, `.`, `-`, `_` or `~`".to_owned(),
        ));
    }
    if let Some(refusal) =
        crate::embedded_rules::embedded_drop_request_headers_refusal(&embedded.drop_request_headers)
    {
        return Err(RelayError::Config(refusal.to_owned()));
    }
    Ok(())
}

/// Remove `names` from every request `router` is given
/// (`embedded.drop_request_headers`).  Only names are read; no value is
/// inspected or logged.
pub(super) fn drop_embedded_request_headers(router: Router, names: &[String]) -> Router {
    // Validated lower-case tokens; one that is not a header name after all
    // could match no request header and is left out.
    let names: Arc<[axum::http::HeaderName]> = names
        .iter()
        .filter_map(|name| axum::http::HeaderName::from_bytes(name.as_bytes()).ok())
        .collect();
    router.layer(axum::middleware::map_request(
        move |mut request: axum::extract::Request| {
            let names = Arc::clone(&names);
            async move {
                // An outer transport can attach its own peer identity. It is
                // never the embedded device's proof of possession.
                request
                    .extensions_mut()
                    .remove::<tunnel_transport::TlsIdentity>();
                for name in names.iter() {
                    request.headers_mut().remove(name);
                }
                request
            }
        },
    ))
}

/// Supervise one public listener and propagate an unexpected exit to every
/// relay task.  A listener returning while the shared token is still live is
/// itself a failure: keeping sibling listeners alive would leave a partially
/// serving relay with inconsistent ownership state.
///
/// `fault` is marked first, so that the actor knows such a stop from one that
/// was asked for.
pub(super) fn spawn_transport_listener<F>(
    cancel: CancellationToken,
    fault: CancellationToken,
    serve: F,
) -> JoinHandle<Result<(), tunnel_transport::TransportError>>
where
    F: Future<Output = Result<(), tunnel_transport::TransportError>> + Send + 'static,
{
    tokio::spawn(async move {
        let result = match AssertUnwindSafe(serve).catch_unwind().await {
            Ok(result) => result,
            Err(_) => Err(tunnel_transport::TransportError::Http(
                "listener task panicked".to_owned(),
            )),
        };
        let result = if result.is_ok() && !cancel.is_cancelled() {
            Err(tunnel_transport::TransportError::Http(
                "listener stopped unexpectedly".to_owned(),
            ))
        } else {
            result
        };
        if !cancel.is_cancelled() {
            fault.cancel();
            cancel.cancel();
        }
        result
    })
}

/// Whether a stopping relay may announce its departure (task row E1-33).
///
/// The precondition is the actor's own: `close_all` ran to its end with no
/// owner or claim release abandoned, refused or unjoined, which is what
/// `owner_release_complete` records.  How the actor was asked does not
/// matter: `RelayError::Shutdown` is the answer when a cancellation reached
/// the actor before the explicit request did, and `close_all` runs on that
/// path too.  A typed failure or an expired deadline never announces.
pub(super) fn departure_may_be_published(
    actor_shutdown: &Result<Result<(), RelayError>, tokio::time::error::Elapsed>,
    owner_release_complete: bool,
) -> bool {
    owner_release_complete && matches!(actor_shutdown, Ok(Ok(()) | Err(RelayError::Shutdown)))
}

pub(super) fn record_first_error(slot: &mut Option<RelayError>, error: RelayError) {
    if slot.is_none() {
        *slot = Some(error);
    }
}

/// Tie the private peer listener's stop to the relay's shared shutdown
/// token without making it a child of that token (task row E1-39).
///
/// `RunningRelay::shutdown` and `Drop` cancel `peer_stop` themselves, after
/// the departure marker and at once respectively; this returns as soon as
/// either has.  When the shared token is cancelled first (the actor's
/// `close_all` in an ordered stop, or a relay task that failed and stopped
/// the relay), `on_relay_stopping` runs once, synchronously -- the relay is
/// unready from that instant, as it was when the listener ended there --
/// and the listener is then stopped after `grace` at the latest, so a relay
/// whose owner never calls `shutdown` and never drops it cannot go on
/// answering its peers.
pub(super) async fn stop_peer_listener_with_relay(
    shared: CancellationToken,
    peer_stop: CancellationToken,
    grace: Duration,
    on_relay_stopping: impl FnOnce(),
) {
    tokio::select! {
        biased;
        () = peer_stop.cancelled() => return,
        () = shared.cancelled() => {}
    }
    on_relay_stopping();
    let _ = tokio::time::timeout(grace, peer_stop.cancelled()).await;
    peer_stop.cancel();
}

pub(super) async fn join_relay_task<E: std::fmt::Display>(
    task: &mut JoinHandle<Result<(), E>>,
    deadline: tokio::time::Instant,
    role: &str,
) -> Option<RelayError> {
    match tokio::time::timeout_at(deadline, &mut *task).await {
        Ok(Ok(Ok(()))) => None,
        Ok(Ok(Err(error))) => Some(RelayError::Transport(error.to_string())),
        Ok(Err(error)) => Some(RelayError::Transport(format!(
            "{role} listener task failed: {error}"
        ))),
        Err(_) => {
            task.abort();
            let _ = task.await;
            Some(RelayError::Transport(format!(
                "{role} listener shutdown timed out"
            )))
        }
    }
}

/// A running relay owns its two transport listener tasks and actor.  Dropping
/// a running value requests cancellation; callers should prefer `shutdown`
/// to observe all joins and catalog lease cleanup.
pub struct RunningRelay {
    pub(crate) handle: RelayHandle,
    /// For the node boot fence release at shutdown (M6-C40).
    pub(super) catalog: SharedCatalog,
    pub(super) cancel: CancellationToken,
    /// Closes the two public listening sockets without ending the serving
    /// of accepted connections (E1-33).  Cancelled first in `shutdown`, so
    /// no new device or consumer connection is accepted while the actor is
    /// still to dequeue its shutdown command; `cancel` stays live until the
    /// actor has closed its sessions and the departure is announced.  An
    /// embedded relay has no listener: its host stops accepting.
    pub(super) stop_accepting: CancellationToken,
    /// The same for the device listener alone.
    pub(super) stop_devices: CancellationToken,
    pub(super) consumer_task: JoinHandle<Result<(), tunnel_transport::TransportError>>,
    pub(super) device_task: JoinHandle<Result<(), tunnel_transport::TransportError>>,
    pub(super) peer_task: Option<JoinHandle<Result<(), PeerTransportError>>>,
    pub(super) peer_runtime: Option<Arc<crate::PeerRuntime>>,
    pub(super) peer_diagnostics: Option<Arc<PeerServerDiagnostics>>,
    pub(super) peer_planned_cancel: Option<CancellationToken>,
    /// Stops the private peer listener (task row E1-39).  It is not a child
    /// of `cancel`: the actor's `close_all` cancels `cancel` before it
    /// closes sessions and releases owners, and a peer listener that stopped
    /// there was gone, to every other relay, before the departure marker
    /// could be written.  `shutdown` cancels it only after the marker is
    /// written (or was not to be written), `Drop` cancels it at once, and
    /// [`stop_peer_listener_with_relay`] bounds how long it can outlive
    /// `cancel` when neither runs.
    pub(super) peer_stop: Option<CancellationToken>,
    /// A single relay's Redis authority state (M6-C67) and the clock-offset
    /// state (M7-C175), for the private metrics listener.
    pub(super) readiness: crate::health::ReadinessChecks,
    /// The device listener's `device_tcp_slow_start` counters, for the same.
    pub(super) device_tcp_start: tunnel_tcp_start::TcpStart,
    /// What the program around this relay adds to its scrape.
    pub(super) extension: Arc<dyn crate::RelayExtension>,
    /// The consumer listener's address.  Unspecified (`0.0.0.0:0`) for an
    /// embedded relay, which opens no public listener.
    pub consumer_addr: std::net::SocketAddr,
    /// The device listener's address.  Unspecified (`0.0.0.0:0`) for an
    /// embedded relay, which opens no public listener.
    pub device_addr: std::net::SocketAddr,
    /// Present only for an embedded relay (task row E1-05).
    pub(super) embedded: Option<EmbeddedIngress>,
}

/// The public surface of a relay embedded in a host web server (task row
/// E1-05): the consumer and device routes as one router, and a bounded way to
/// serve it over byte streams the host hands in.
///
/// The host terminates TLS and owns the listener.  It passes each plain HTTP
/// request to [`Self::router`] as a tower service and each connection that
/// must be upgraded (the device and consumer WebSockets) to
/// [`Self::serve_io`].  No stream carries a TLS identity, so device sockets
/// authenticate with the key proof in protocol.
#[derive(Clone)]
pub struct EmbeddedIngress {
    pub(super) router: Router,
    pub(super) peer_tunnels: Option<crate::peer_tunnel::Tunnels>,
    /// The configured path prefix; empty when the relay is mounted at the
    /// root.
    pub(super) path_prefix: Arc<str>,
    pub(super) cancel: CancellationToken,
    pub(super) connections: Arc<tokio::sync::Semaphore>,
    pub(super) timeouts: tunnel_transport::ListenerTimeouts,
}

/// Why [`EmbeddedIngress::serve_io`] did not serve a stream to its end.
#[derive(Debug)]
pub enum EmbeddedServeError {
    /// Every connection permit is in use; the stream was not served.
    ConnectionLimit,
    /// The relay is shutting down; the stream was not served.
    Shutdown,
    /// The HTTP connection ended with an error.
    Transport(tunnel_transport::TransportError),
}

/// Why the RFC 9440 viewer-certificate fields on an embedded request could
/// not be parsed as one bounded leaf-first certificate chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EmbeddedViewerCertificateError {
    /// No `Client-Cert` field was present.
    MissingLeaf,
    /// More than one `Client-Cert` field was present.
    DuplicateLeaf,
    /// A field was not a strict RFC 9440 byte sequence or byte-sequence list.
    MalformedField,
    /// The field values exceeded the encoded or decoded byte budget.
    TooLarge,
    /// The chain had more certificates than the protocol accepts.
    TooManyCertificates,
}

impl std::fmt::Display for EmbeddedViewerCertificateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid viewer certificate fields ({self:?})")
    }
}

impl std::error::Error for EmbeddedViewerCertificateError {}

impl std::fmt::Display for EmbeddedServeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ConnectionLimit => {
                formatter.write_str("the embedded relay's connection limit is reached")
            }
            Self::Shutdown => formatter.write_str("the embedded relay is shutting down"),
            Self::Transport(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for EmbeddedServeError {}

/// One plain request admitted by [`EmbeddedIngress::admit_request`].  It
/// holds one of the relay's connection permits until it is dropped: keep it
/// until the response body has been read to its end or given up.
pub struct EmbeddedRequest {
    pub(super) router: Router,
    pub(super) _permit: tokio::sync::OwnedSemaphorePermit,
}

impl EmbeddedRequest {
    /// The router to call, once, with the admitted request.
    pub fn router(&self) -> Router {
        self.router.clone()
    }
}

impl EmbeddedIngress {
    /// Add the opt-in inbound peer tunnel route.
    ///
    /// The route authenticates and resolves each request through `options`,
    /// then carries binary WebSocket payloads to the resolved private peer
    /// listener. It shares this ingress's shutdown token and is bounded to a
    /// fixed number of simultaneous tunnels.
    #[must_use]
    pub fn with_peer_tunnel(mut self, options: crate::peer_tunnel::PeerTunnelOptions) -> Self {
        if self.peer_tunnels.is_none() {
            let (router, tunnels) = crate::peer_tunnel::router(options, self.cancel.clone());
            self.router = self.router.merge(router);
            self.peer_tunnels = Some(tunnels);
        }
        self
    }

    /// Return whether the dedicated peer tunnel route was enabled.
    #[must_use]
    pub const fn has_peer_tunnel(&self) -> bool {
        self.peer_tunnels.is_some()
    }

    /// Permanently withdraw this generation's landing route. After closing
    /// new admissions, wait up to `window` for upgraded streams, including
    /// those carrying another relay's requests. Run concurrently with exit
    /// drain, then shut down the relay to cancel any remaining idle links.
    pub async fn drain_peer_tunnels(&self, window: Duration) {
        if let Some(tunnels) = &self.peer_tunnels {
            tunnels.withdraw(window).await;
        }
    }

    /// Require a fresh device key proof for `device_id` on this request.
    ///
    /// A trusted host request filter can call this after it has authenticated
    /// its own caller and resolved the intended device. The inserted typed
    /// extension is only an expected identity: the device route still
    /// requires the `+keyproof` WebSocket subprotocol, verifies the proof
    /// against the configured device CA, and compares the proven certificate
    /// role ID with this value before accepting the socket. It never treats a
    /// TLS identity or a request header as a substitute for that proof.
    ///
    /// Requiring a different device ID on the same request is refused so a
    /// later filter cannot silently replace an earlier policy decision.
    pub fn require_device_key_proof_for(
        parts: &mut axum::http::request::Parts,
        device_id: uuid::Uuid,
    ) -> Result<(), axum::http::StatusCode> {
        use crate::http::device_proof::ExpectedDeviceId;

        if parts
            .extensions
            .get::<ExpectedDeviceId>()
            .is_some_and(|expected| expected.0 != device_id)
        {
            return Err(axum::http::StatusCode::FORBIDDEN);
        }
        parts.extensions.insert(ExpectedDeviceId(device_id));
        Ok(())
    }

    /// Add a synchronous request policy before the relay's route handlers.
    ///
    /// The policy sees request metadata and extensions, but not the body. A
    /// refusal returns the supplied status without dispatching the request.
    /// This hook is intended for fast checks and sanitization; it must not
    /// block. It is applied to both plain requests and requests served through
    /// [`Self::serve_io`]. It does not establish device identity or replace
    /// the device key proof; a host can require a fresh proof for one target
    /// by calling [`Self::require_device_key_proof_for`].
    /// For an embedded relay, this hook runs before the configured header-drop
    /// layer; remove any fields it consumes before returning `Ok(())`.
    ///
    /// A host may insert its own typed origin-authentication extension before
    /// dispatching into this router, then check that extension here. Raw
    /// headers, including RFC 9440 certificate fields, do not authenticate a
    /// hop or a device by themselves.
    #[must_use]
    pub fn with_request_filter<F>(mut self, filter: F) -> Self
    where
        F: Fn(&mut axum::http::request::Parts) -> Result<(), axum::http::StatusCode>
            + Clone
            + Send
            + Sync
            + 'static,
    {
        self.router = self.router.layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let filter = filter.clone();
                async move {
                    use axum::response::IntoResponse as _;

                    let (mut parts, body) = request.into_parts();
                    let method = parts.method.clone();
                    let uri = parts.uri.clone();
                    if let Err(status) = filter(&mut parts) {
                        if status.is_client_error() || status.is_server_error() {
                            return status.into_response();
                        }
                        return axum::http::StatusCode::FORBIDDEN.into_response();
                    }
                    if parts.method != method || parts.uri != uri {
                        return axum::http::StatusCode::BAD_REQUEST.into_response();
                    }
                    next.run(axum::extract::Request::from_parts(parts, body))
                        .await
                }
            },
        ));
        self
    }

    /// Gate a request asynchronously before entering any existing filters.
    /// The gate receives only the method and URI. It cannot consume or change
    /// the request, and admission still requires the normal authorization.
    /// Return false to refuse with 503. Bound any wait within the listener
    /// deadline. The connection permit is held throughout.
    #[must_use]
    pub fn with_request_gate<F, Fut>(mut self, gate: F) -> Self
    where
        F: Fn(axum::http::Method, axum::http::Uri) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        self.router = self.router.layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let admitted = gate(request.method().clone(), request.uri().clone());
                async move {
                    use axum::response::IntoResponse as _;
                    if admitted.await {
                        next.run(request).await
                    } else {
                        axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response()
                    }
                }
            },
        ));
        self
    }

    /// Parse the standard RFC 9440 `Client-Cert` and `Client-Cert-Chain`
    /// fields into a bounded, leaf-first DER chain.
    ///
    /// Parsing does not authenticate the origin hop, verify the certificate
    /// chain, establish device identity, or replace the embedded device key
    /// proof. Call this only after the host's own origin-authentication check,
    /// verify the returned chain against the intended CA, match the verified
    /// identity to deployment policy, and remove the raw fields before any
    /// downstream handler can observe them. Malformed or oversized input is
    /// an error and must fail closed.
    pub fn parse_rfc9440_viewer_certificate_chain(
        headers: &axum::http::HeaderMap,
    ) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, EmbeddedViewerCertificateError>
    {
        crate::http::cloudfront::parse_rfc9440_certificate_chain(headers)
    }

    /// Remove the standard RFC 9440 viewer-certificate fields from a request
    /// after the host has parsed, verified and authorized them.
    pub fn remove_rfc9440_viewer_certificate_headers(headers: &mut axum::http::HeaderMap) {
        headers.remove("client-cert");
        headers.remove("client-cert-chain");
    }

    /// The path prefix every route of [`Self::router`] is mounted under
    /// (`embedded.path_prefix`), for example `/tunnel`; empty when the relay
    /// is mounted at the root.  It never ends with `/`, so
    /// `{path_prefix}/v1/...` is a route either way.
    #[must_use]
    pub fn path_prefix(&self) -> &str {
        &self.path_prefix
    }

    /// The one path family this relay answers outside its prefix: the RFC
    /// 9728 protected-resource metadata of its `http-forward` resources,
    /// `/.well-known/oauth-protected-resource{path_prefix}`.  The host hands
    /// requests under `{this}/` to the relay without its own authentication;
    /// the metadata is public.
    #[must_use]
    pub fn protected_resource_metadata_path(&self) -> String {
        format!(
            "{}{}",
            crate::http::forward::authorization::PROTECTED_RESOURCE_WELL_KNOWN,
            self.path_prefix
        )
    }

    /// The relay's consumer and device routes, under the configured path
    /// prefix when there is one.  Cloning is cheap.
    ///
    /// Calling this router directly is **not bounded** by the relay: no
    /// connection permit is taken and a relay that is shutting down is not
    /// refused.  A host that forwards requests it does not bound itself
    /// uses [`Self::admit_request`].
    pub fn router(&self) -> Router {
        self.router.clone()
    }

    /// Admit one plain request the host has already parsed, under the same
    /// bound as [`Self::serve_io`]: it takes one of the same connection
    /// permits, so plain requests in flight and handed-in streams in their
    /// HTTP phase together never exceed the configured number.  One more is
    /// refused, not queued.  The permit is held by the returned value.
    ///
    /// The relay's listener deadlines (handshake, first request, request
    /// head) all end when a request is dispatched, and the host's own server
    /// has already parsed this one: none of them applies here, and none
    /// applies after dispatch on the relay's own listeners either.  The
    /// request's body and response are bounded by the route that serves it.
    ///
    /// # Errors
    /// [`EmbeddedServeError::ConnectionLimit`] or
    /// [`EmbeddedServeError::Shutdown`]; never
    /// [`EmbeddedServeError::Transport`].
    pub fn admit_request(&self) -> Result<EmbeddedRequest, EmbeddedServeError> {
        if self.cancel.is_cancelled() {
            return Err(EmbeddedServeError::Shutdown);
        }
        let Ok(permit) = self.connections.clone().try_acquire_owned() else {
            return Err(EmbeddedServeError::ConnectionLimit);
        };
        Ok(EmbeddedRequest {
            router: self.router.clone(),
            _permit: permit,
        })
    }

    /// Serve the router over one byte stream, with the HTTP limits and
    /// deadlines of the relay's own listeners and upgrades enabled.
    ///
    /// The returned future completes when the HTTP connection ends: the peer
    /// closed it, the relay shut down, or the connection was upgraded.  An
    /// upgraded WebSocket lives on after that, owned by its handler; it ends
    /// with its peer, its session or the relay.  The caller must therefore
    /// not treat completion as "the stream is finished".
    ///
    /// A stream carries one request.  The host hands a stream over because
    /// of one request it inspected, so a request that is not upgraded is
    /// answered once, with `Connection: close`, and the stream is closed:
    /// HTTP/1.1 keep-alive is off and HTTP/2 is not spoken here.  Anything
    /// further the peer wrote is never read.
    ///
    /// At most the configured number of streams are in their HTTP phase at
    /// once; one more is refused, not queued.  As on the relay's own
    /// listeners, an upgraded socket no longer counts toward that number:
    /// device and consumer sockets are bounded by the relay's own limits.
    ///
    /// # Errors
    /// [`EmbeddedServeError::ConnectionLimit`] or
    /// [`EmbeddedServeError::Shutdown`] before serving, or the connection's
    /// own transport error.
    pub async fn serve_io<IO>(&self, io: IO) -> Result<(), EmbeddedServeError>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        if self.cancel.is_cancelled() {
            return Err(EmbeddedServeError::Shutdown);
        }
        let Ok(_permit) = self.connections.clone().try_acquire_owned() else {
            return Err(EmbeddedServeError::ConnectionLimit);
        };
        // The host handed this stream over for the one request it inspected.
        // If that request is not upgraded, the stream is answered once and
        // closed: a keep-alive connection would carry further requests that
        // never passed the host's own routing, authentication or limits.
        tunnel_transport::serve_io_with_options(
            io,
            self.router.clone(),
            None,
            self.cancel.child_token(),
            self.timeouts,
            tunnel_transport::ServeIoOptions {
                single_request: true,
            },
        )
        .await
        .map_err(EmbeddedServeError::Transport)
    }
}

/// What a starting relay serves its public routes on.
/// The embedded router under `prefix`, plus the one location RFC 9728 fixes
/// at the origin root (task row E1-12): metadata for the resource
/// `{prefix}/v1/...` lives at `/.well-known/oauth-protected-resource{prefix}/v1/...`,
/// which is outside the prefix.  The host hands that path to the relay as it
/// hands the prefix; the request is answered by the same route.
pub(super) fn embedded_prefixed_router(prefix: &str, merged: Router) -> Router {
    use crate::http::forward::authorization::PROTECTED_RESOURCE_WELL_KNOWN;
    let inner = merged.clone();
    let mounted = format!("{PROTECTED_RESOURCE_WELL_KNOWN}{prefix}");
    let root_metadata = move |mut request: axum::extract::Request| {
        let inner = inner.clone();
        let mounted = mounted.clone();
        async move {
            // `/.well-known/oauth-protected-resource{prefix}/v1/...` is the
            // unprefixed route's `/.well-known/oauth-protected-resource/v1/...`.
            let rewritten = request
                .uri()
                .path()
                .strip_prefix(mounted.as_str())
                .map(|rest| format!("{PROTECTED_RESOURCE_WELL_KNOWN}{rest}"))
                .and_then(|path| path.parse::<axum::http::Uri>().ok());
            let Some(uri) = rewritten else {
                return axum::response::IntoResponse::into_response(
                    axum::http::StatusCode::NOT_FOUND,
                );
            };
            *request.uri_mut() = uri;
            // The outer route's captured parameters would be read by the
            // inner route's extractor as its own; the metadata route needs
            // nothing else from the extensions.
            request.extensions_mut().clear();
            match tower::ServiceExt::oneshot(inner, request).await {
                Ok(response) => response,
                Err(never) => match never {},
            }
        }
    };
    Router::new().nest(prefix, merged).route(
        &format!("{PROTECTED_RESOURCE_WELL_KNOWN}{prefix}/{{*rest}}"),
        // Every method goes to the inner route, so a method it does not
        // serve (`OPTIONS`, `POST`) gets that route's own typed `405`, the
        // answer the unprefixed relay gives, not this outer route's bare one.
        axum::routing::any(root_metadata),
    )
}

/// What a relay serves its public routes on.
pub enum PublicListeners {
    /// The relay's own TLS listeners.
    Sockets {
        consumer_listener: TcpListener,
        device_listener: TcpListener,
        consumer_tls: Arc<rustls::ServerConfig>,
        device_tls: Arc<rustls::ServerConfig>,
        device_quiet_tls: bool,
    },
    /// No listener: the host serves [`EmbeddedIngress`].
    Embedded(EmbeddedOptions),
}

/// How an embedded relay exposes its routes.
#[derive(Clone, Debug)]
pub struct EmbeddedOptions {
    /// Key proof in protocol for device sockets.  An embedded relay sees no
    /// TLS identity, so without this no device can attach.
    pub device_key_proof: crate::http::DeviceKeyProofConfig,
    /// Mount every route under this prefix, for example `/tunnel`.  It must
    /// start with `/`, must not end with `/` and must not be `/` itself.
    pub path_prefix: Option<String>,
    /// Streams in their HTTP phase at once through
    /// [`EmbeddedIngress::serve_io`]; an upgraded socket no longer counts.
    pub max_connections: usize,
    /// Request headers removed from every request, plain or handed in as a
    /// stream, before any route sees it: what the host's own infrastructure
    /// adds (`x-forwarded-for`, `traceparent`).  Empty drops nothing.  The
    /// names are bounded and checked as `embedded.drop_request_headers` is:
    /// at most 32 lower-case names, none the relay reads or decides on.
    pub drop_request_headers: Vec<String>,
}

/// Payload-free record of a receive cursor that sits above the connector's
/// attested fence for the same stream.
#[derive(Clone, Copy, Debug)]
pub(super) struct BeyondFenceObservation {
    pub(super) stream_id: u64,
    pub(super) attested_fence: u64,
    pub(super) observed_recv_contiguous: u64,
}

impl RunningRelay {
    /// Allow this much time for the actor, the optional boot fence release
    /// and departure publication in [`Self::shutdown`]. Reserve the leave
    /// window, host work and scheduling overhead separately.
    pub const SHUTDOWN_BUDGET: Duration = RUNNING_RELAY_SHUTDOWN_TIMEOUT
        .saturating_add(crate::node_fence::NODE_FENCE_OPERATION_DEADLINE)
        .saturating_add(crate::relay_beacon::RELAY_BEACON_OPERATION_DEADLINE);

    /// Resolve when this instance begins stopping, including a listener
    /// failure. Supervisors can observe several instances without gaining
    /// cancellation authority. Call [`Self::shutdown`] to join and drain.
    pub fn shutdown_requested(&self) -> tokio_util::sync::WaitForCancellationFutureOwned {
        self.cancel.clone().cancelled_owned()
    }

    /// The routes of an embedded relay; `None` for a relay with its own
    /// public listeners.
    #[must_use]
    pub fn embedded(&self) -> Option<&EmbeddedIngress> {
        self.embedded.as_ref()
    }

    /// The actor's handle: what a router of the caller's own is built over.
    #[must_use]
    pub fn handle(&self) -> &RelayHandle {
        &self.handle
    }

    /// The runtime that reaches the other relays of a cluster.
    #[must_use]
    pub fn peer_runtime(&self) -> Option<Arc<crate::PeerRuntime>> {
        self.peer_runtime.clone()
    }

    /// A handle on this relay's readiness: what its `GET /readyz` answers,
    /// read from the same state by the same function.  It stays valid, and
    /// keeps answering, for as long as it is held.
    #[must_use]
    pub fn readiness(&self) -> crate::RelayReadiness {
        crate::RelayReadiness::new(self.peer_runtime.clone(), self.readiness.clone())
    }

    /// Serve the private metrics listener (task row M6-C24) on `listener`
    /// until this relay is cancelled.  Plain HTTP, `GET /metrics` only, with
    /// aggregate, payload-free series (see `metrics.rs`); it shares no route
    /// with the public consumer or device listeners.  The caller decides the
    /// address; `serve` accepts only a loopback or private one.  Connections
    /// are capped, and each has a request-head and a lifetime deadline
    /// (`crate::metrics::serve_bounded`).
    pub fn serve_metrics(&self, listener: TcpListener) -> JoinHandle<Result<(), std::io::Error>> {
        let router = self.metrics_router();
        let cancel = self.cancel.child_token();
        tokio::spawn(crate::metrics::serve_bounded(listener, router, cancel))
    }

    /// The private metrics router [`Self::serve_metrics`] serves: `GET
    /// /metrics` only, the same aggregate, payload-free series from the same
    /// counters.  For a host that embeds the relay, which has no metrics
    /// listener of the relay's and serves the scrape itself.
    ///
    /// It has no authentication and is in none of the relay's public
    /// routers ([`EmbeddedIngress::router`] answers `/metrics` `404`): the
    /// caller must keep it off any public surface.  One scrape runs at a
    /// time; a concurrent one is answered `503`.
    pub fn metrics_router(&self) -> Router {
        crate::metrics::router(
            self.handle.clone(),
            self.peer_runtime.clone(),
            self.readiness.clone(),
            self.device_tcp_start.clone(),
            Arc::clone(&self.extension),
        )
    }

    /// Start the ownership surrender watcher for this relay (task rows
    /// M7-C181, M7-C182, M7-C184): while `membership` reports a surrender
    /// cause, every owned device session is closed with that cause's typed
    /// reason and its owner lease released through the fenced cleanup path.
    /// The task stops when this relay is cancelled.
    pub fn spawn_ownership_surrender(
        &self,
        membership: Arc<crate::membership_runtime::MembershipRuntime>,
    ) -> JoinHandle<()> {
        tokio::spawn(crate::ownership_surrender::ownership_surrender_loop(
            membership,
            self.handle.clone(),
            crate::ownership_surrender::OWNERSHIP_SURRENDER_POLL,
            self.cancel.child_token(),
        ))
    }

    /// Return the same redacted, in-process diagnostics as [`RelayHandle`].
    /// The listener wrapper intentionally adds no unauthenticated debug
    /// route; harnesses holding the running value can inspect counters
    /// directly.
    pub async fn snapshot(&self) -> Result<RelaySnapshot, RelayError> {
        self.handle.snapshot().await
    }

    /// A bounded, payload-free status snapshot for an opt-in local operator
    /// endpoint. This does not expose the broader in-process diagnostics.
    pub async fn relay_status_snapshot(&self) -> Result<RelayStatusSnapshot, RelayError> {
        self.handle.relay_status_snapshot().await
    }

    /// Return bounded target-side diagnostics for the authenticated peer
    /// listener, when this relay was started with a peer listener.
    pub fn peer_server_diagnostics(&self) -> Option<Arc<PeerServerDiagnostics>> {
        self.peer_diagnostics.clone()
    }

    /// Request the explicit planned private-listener drain while leaving the
    /// public/device listeners and relay actor alive.  Emergency relay
    /// shutdown still uses the existing parent cancellation path.
    pub fn request_peer_planned_drain(&self) -> Result<(), RelayError> {
        let planned = self
            .peer_planned_cancel
            .as_ref()
            .ok_or_else(|| RelayError::Transport("relay has no peer listener".to_owned()))?;
        // Withdraw readiness at the same linearization point as the planned
        // drain request.  Existing admitted streams may finish through the
        // bounded GOAWAY path, while new peer selection cannot race ahead of
        // the listener's admission boundary.
        if let Some(peer_runtime) = &self.peer_runtime {
            peer_runtime.set_peer_listener_state(PeerListenerState::Draining);
        }
        planned.cancel();
        Ok(())
    }

    /// Let the exits go to other relays before [`Self::shutdown`], for up to
    /// `window` (task row M7-C266). The device listener closes at once, and
    /// the actor lets go of each exit when nothing is open on it. Callers are
    /// still served, though `/readyz` already answers not ready so a balancer
    /// sends new ones elsewhere.
    pub async fn let_exits_go(&self, window: Duration) {
        let _ = self.start_exit_drain(window).await;
    }

    /// The last complete actor observation, without queueing an actor command
    /// or consulting the catalog. Returns `None` until the actor sees the
    /// request. Zero remaining exits can still leave peer responses in flight.
    #[must_use]
    pub fn drain_progress(&self) -> Option<ExitDrainProgress> {
        self.handle.drain.progress()
    }

    /// Withdraw readiness, close device admission and stagger exit release.
    ///
    /// The first poll closes admission, including on previously cloned
    /// embedded routers. Existing sessions, callers and peer listeners stay
    /// live during the leave window. Set a nonzero `cluster.leave_seconds`
    /// before startup to track forwarded peer responses during this window.
    /// Use [`Self::drain_progress`] while waiting.
    ///
    /// The window includes actor queueing, peer writers and forwarded
    /// device sockets, even if this relay owns no sessions. A missed
    /// deadline yields `all_gone = false`. A started drain is irreversible,
    /// even if the future is dropped. Always follow it with [`Self::shutdown`]
    /// to finish fenced cleanup. Start a fresh relay to resume serving.
    ///
    /// # Errors
    /// A zero window or one longer than 30 seconds is invalid. Another
    /// request cannot restart a drain or extend its deadline.
    pub async fn drain_exits(&self, window: Duration) -> Result<ExitDrainReport, RelayError> {
        let max = Duration::from_secs(tunnel_cluster_runtime::config::MAX_LEAVE_SECONDS);
        if window.is_zero() || window > max {
            return Err(RelayError::Config(
                "exit drain window must be positive and at most 30 seconds".into(),
            ));
        }
        self.start_exit_drain(window).await
    }

    async fn start_exit_drain(&self, window: Duration) -> Result<ExitDrainReport, RelayError> {
        let began = tokio::time::Instant::now();
        if !self.handle.drain.start() {
            return Err(RelayError::Conflict("exit drain already started"));
        }
        let peers = self.handle.http_hop_aggregates();
        let before = peers.response_failures();
        if let Some(peer_runtime) = &self.peer_runtime {
            peer_runtime.begin_leaving();
        }
        self.stop_devices.cancel();
        let went = self.handle.let_exits_go_since(began, window).await;
        let pending = peers.responses().map(|responses| responses.len());
        let failed = peers
            .response_failures()
            .zip(before)
            .map(|(after, before)| after.saturating_sub(before));
        let progress = self.drain_progress().unwrap_or_default();
        let report = ExitDrainReport {
            all_gone: went.is_some(),
            idle: progress.idle,
            cut: progress.cut,
            elapsed: began.elapsed(),
            peer_responses_pending: pending,
            peer_writer_failures: failed,
        };
        tracing::info!(
            peer_responses_pending = pending,
            peer_writer_failures = failed,
            idle = report.idle,
            cut = report.cut,
            all_gone = report.all_gone,
            phase = "exits_let_go",
            "relay let its exits go before it stops"
        );
        Ok(report)
    }

    /// Stop in order.
    ///
    /// The order, and what another relay sees in each step (task rows E1-33
    /// and E1-39; `docs/cluster.md`, "Graceful departure"):
    ///
    /// 1. This relay is unready (`Draining`) and its public listening
    ///    sockets are closed.  The private peer listener keeps serving and
    ///    a peer's probe is still answered.
    /// 2. The actor's `close_all` cancels the shared token, ends every
    ///    session and releases every owner.  The peer listener is not on
    ///    that token: probes are answered, and a forwarded request is
    ///    refused by the owner checks of its own route.
    /// 3. The departure marker is written (when the release was complete).
    /// 4. Only then is the peer listener stopped.  The first probe a peer
    ///    finds unanswered therefore finds the marker beside it.
    ///
    /// [`Self::SHUTDOWN_BUDGET`] includes the actor deadline and one
    /// operation each for the optional node fence release and departure
    /// publication. Later joins still use the original actor deadline.
    pub async fn shutdown(mut self) -> Result<(), RelayError> {
        self.handle.drain.start();
        if let Some(peer_runtime) = &self.peer_runtime {
            peer_runtime.begin_ordered_stop();
        }
        let deadline = tokio::time::Instant::now() + RUNNING_RELAY_SHUTDOWN_TIMEOUT;
        let mut first_error = None;

        // E1-33: close the public listening sockets now.  The shared token
        // stays live until the actor answers (below), and the actor answers
        // only once it has dequeued the shutdown command; without this the
        // listeners went on accepting new device and consumer connections
        // for that long.  Accepted connections are still served.
        self.stop_accepting.cancel();

        // Ask the actor to shut down *before* cancelling the shared token.
        // Cancelling first tears the device listener down while a session's
        // terminal FIN may still be queued on its carrier, so the frame is
        // handed to a socket task that is already draining.  Requesting the
        // actor shutdown first lets `close_all` reach the terminal drain and
        // `close_session` while the listener is still serving.
        //
        // This is bounded on purpose: the request is awaited only until the
        // existing shutdown deadline, and the cancel below runs on every
        // path -- clean reply, typed error, or expired deadline -- so an
        // actor that never answers cannot hang shutdown.  The actor task
        // also cancels the same token itself when `run` returns, and `Drop`
        // remains the emergency cancellation path.
        let actor_shutdown = tokio::time::timeout_at(deadline, self.handle.shutdown()).await;

        // M6-C40: give the node's boot fence back, so a process of this
        // node that this one fenced serves again at its next check -- but
        // only on the departure marker's evidence: the actor answered and
        // recorded that every session is closed and every owner release
        // ran.  After a timed-out, failed or incomplete shutdown the fence
        // stays and lapses with its lifetime: this process may still hold
        // sessions or live owner records, and a fenced sibling must not be
        // let in beside them.  Compare-and-delete of this boot's own fence,
        // bounded, best effort.
        if departure_may_be_published(&actor_shutdown, self.handle.owner_release_complete()) {
            self.handle.node_fence().release(&self.catalog).await;
        }

        // E1-33: a graceful stop is announced here, and only here: the
        // first point at which the actor has closed every session and run
        // every owner release.  E1-39: the private peer listener is still
        // serving (`close_all` cancelled the shared token, which no longer
        // stops it), so no peer has yet found this relay's probe
        // unanswered; it is stopped below, after the marker is written.
        // One bounded authority call; `Drop` never reaches this.
        //
        // `ClusterRelay::shutdown` no longer cancels the shared token
        // before calling this.  When something else does (a cancelled token
        // also makes the actor run `close_all`), the request above answers
        // `Err(RelayError::Shutdown)` after that `close_all` has finished,
        // and `departure_may_be_published` accepts it on the same evidence:
        // the recorded complete owner release.
        if departure_may_be_published(&actor_shutdown, self.handle.owner_release_complete())
            && let Some(liveness) = self
                .peer_runtime
                .as_ref()
                .and_then(|peer_runtime| peer_runtime.relay_liveness())
        {
            let _ = liveness.publish_departure().await;
        }
        // The shared token first, so the peer listener task sees a relay
        // that is stopping and does not report an unexpected end.
        self.cancel.cancel();
        // E1-39: the peer listener stops here on every path: the marker is
        // written, or it could not be (a failed or timed-out publication,
        // an incomplete release, an actor that did not answer) and peers
        // fall back to the missed-beacon confirmations.
        if let Some(peer_stop) = &self.peer_stop {
            peer_stop.cancel();
        }

        // Cancellation can still win the actor's select before the explicit
        // shutdown command is received (an earlier listener failure, a panic
        // boundary, or `Drop`).  In that expected race, Shutdown is not a
        // listener failure; the actor still runs its close_all path.
        match actor_shutdown {
            Ok(Ok(())) | Ok(Err(RelayError::Shutdown)) => {}
            Ok(Err(error)) => record_first_error(&mut first_error, error),
            Err(_) => {
                self.handle.abort_actor_task().await;
                self.handle.abort_maintenance_task().await;
                record_first_error(
                    &mut first_error,
                    RelayError::Transport("relay actor shutdown timed out".to_owned()),
                );
            }
        }

        if let Some(error) = join_relay_task(&mut self.consumer_task, deadline, "consumer").await {
            record_first_error(&mut first_error, error);
        }
        if let Some(error) = join_relay_task(&mut self.device_task, deadline, "device").await {
            record_first_error(&mut first_error, error);
        }
        if let Some(peer_task) = self.peer_task.as_mut()
            && let Some(error) = join_relay_task(peer_task, deadline, "peer").await
        {
            record_first_error(&mut first_error, error);
        }
        if let Some(peer_runtime) = self.peer_runtime.as_ref() {
            match tokio::time::timeout_at(deadline, peer_runtime.shutdown()).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    record_first_error(&mut first_error, RelayError::Transport(error.to_string()));
                }
                Err(_) => record_first_error(
                    &mut first_error,
                    RelayError::Transport("peer runtime shutdown timed out".to_owned()),
                ),
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

impl Drop for RunningRelay {
    fn drop(&mut self) {
        self.handle.drain.start();
        if let Some(peer_runtime) = &self.peer_runtime {
            peer_runtime.set_peer_listener_state(PeerListenerState::Draining);
        }
        self.cancel.cancel();
        // A dropped relay announces nothing and answers nothing: its peer
        // listener stops at once, as it did when it hung off `cancel`.
        if let Some(peer_stop) = &self.peer_stop {
            peer_stop.cancel();
        }
    }
}

/// Inputs required to run the private relay-to-relay listener. The
/// endpoint and peer mTLS configuration are constructed by the deployment
/// boundary; dynamic pins come only from verified membership reconciliation.
pub struct PeerListenerConfig {
    /// Accepts HTTP/3. An endpoint without a server configuration accepts
    /// none, for a relay that takes only TCP carriers.
    #[cfg(feature = "http3")]
    pub endpoint: quinn::Endpoint,
    /// Accepts HTTP/2 and HTTP/1.1, when this relay takes either.
    pub tcp: Option<PeerTcpListener>,
    pub pins: SharedPeerPins,
    pub limits: PeerTransportLimits,
}

/// Relay construction and listener startup.
pub struct Relay;

/// Explicit options for the public listener socket boundary.
///
/// Production callers use the default, which preserves operating-system
/// accepted-socket defaults.  The optioned cluster-harness path uses the
/// consumer setting to make a physical writer-stall fixture deterministic.
#[derive(Clone, Debug, Default)]
pub struct ListenerSocketOptions {
    /// Admit the MASQUE device carriers over HTTP/3 and HTTP/2 on the mTLS
    /// device listener's address. WebSockets remain available on TCP.
    pub device_masque: bool,
    /// The relay's HTTP/3 MASQUE sender. The exit chooses its own.
    pub device_masque_congestion: tunnel_protocol::congestion::MasqueCongestion,
    /// Let an HTTP/3 device connection move to another address.
    pub device_follow_network: bool,
    /// Lets devices over HTTP/3 hear at once that this relay has restarted.
    #[cfg(feature = "http3")]
    pub device_masque_restart: Option<tunnel_masque::RestartSecret>,
    /// Require a pinned CloudFront TLS peer and authenticate the viewer
    /// certificate on every device WebSocket request.
    pub cloudfront: Option<crate::CloudFrontOptions>,
    /// Only a consumer proxy with one of these client SPKI pins may reach
    /// the HTTP router. Configure the consumer TLS server for mandatory mTLS.
    pub consumer_proxy_pins: Option<Arc<[tunnel_transport::SpkiSha256]>>,
    /// Require a pinned final proxy TLS peer and authenticate the viewer
    /// certificate on every device WebSocket request.
    pub protected_proxy: Option<crate::ProtectedProxyOptions>,
    /// Options applied to each accepted public consumer TCP socket.
    pub consumer: tunnel_transport::AcceptedSocketOptions,
    /// Options applied to each accepted device TCP socket. Empty in
    /// production; the queue-saturation harness gate pins the send buffer so
    /// the kernel's autotuned buffer (large on Linux) cannot absorb frames
    /// the bounded data channel is meant to hold (task row M7-C101).
    pub device: tunnel_transport::AcceptedSocketOptions,
    /// Optional one-shot fixture gate after authenticated consumer admission
    /// and before Axum constructs the public WebSocket upgrade response.
    pub consumer_upgrade_barrier: Option<Arc<crate::http::ConsumerUpgradeBarrier>>,
    /// Optional fixture-only hold immediately before remote H3 admission.
    pub consumer_peer_admission_barrier: Option<Arc<crate::http::PeerAdmissionBarrier>>,
    /// Optional one-shot fixture gate on an owner-local or forwarded control socket,
    /// after the device's HELLO and before the WELCOME-producing registration.
    pub device_control_attach_barrier: Option<Arc<crate::http::ControlAttachBarrier>>,
    /// The `http-forward/1` profiles served on the public HTTP routes and
    /// validated on the owner relay (gate 5).  `ServeConfig` fills it from
    /// its `[http_forward]` table; `None` answers 404.
    pub http_forward: Option<crate::http::forward::HttpForwardExports>,
    /// Task row M6-C67: follow the Redis authority in `/readyz` on a relay
    /// without a peer runtime.  A bounded background check
    /// (`crate::authority_readiness`) publishes the authority's state and
    /// `/readyz` reads it.  `ServeConfig` sets it for every relay without
    /// `[cluster]`; a relay with a peer runtime ignores it, so cluster
    /// readiness is unchanged.  Library callers default to `false`.
    pub authority_readiness: bool,
    /// Task row M7-C175: measure this relay's wall-clock offset from the
    /// Redis server clock in the background (`crate::clock_offset`),
    /// publish it on the metrics listener, warn above 2 s and answer
    /// `/readyz` not ready above the cluster clock-skew bound.  `ServeConfig`
    /// sets it for every relay, with or without `[cluster]`.  Library callers
    /// default to `false`.
    pub clock_offset_health: bool,
    /// Task row M6-C40: take the node's boot fence before the relay serves
    /// anything, keep it refreshed, and answer `/readyz` not ready once a
    /// newer process of the node holds it ([`crate::node_fence`]).
    /// `ServeConfig` sets it for every relay, with or without `[cluster]`.
    /// Library callers default to `false`: such a relay never writes a
    /// fence and never reclaims a live owner record.  It is still refused
    /// its owner writes while another process of its node holds one, and
    /// then ends its sessions and answers `/readyz` not ready like any
    /// other, until that fence is gone.
    pub node_boot_fence: bool,
    /// Test seam: fail the start right after the node fence was taken.
    #[cfg(test)]
    pub(crate) fail_start_after_node_fence: bool,
}

impl Relay {
    pub async fn start(
        options: RelayOptions,
        catalog: SharedCatalog,
        consumer_listener: TcpListener,
        device_listener: TcpListener,
        consumer_tls: Arc<rustls::ServerConfig>,
        device_tls: Arc<rustls::ServerConfig>,
    ) -> Result<RunningRelay, RelayError> {
        Self::start_on(
            options,
            catalog,
            PublicListeners::Sockets {
                consumer_listener,
                device_listener,
                consumer_tls,
                device_tls,
                device_quiet_tls: false,
            },
            None,
            ListenerSocketOptions::default(),
        )
        .await
    }

    /// [`Self::start`] with explicit ingress profiles and listener options.
    pub async fn start_with_listener_options(
        options: RelayOptions,
        catalog: SharedCatalog,
        consumer_listener: TcpListener,
        device_listener: TcpListener,
        consumer_tls: Arc<rustls::ServerConfig>,
        device_tls: Arc<rustls::ServerConfig>,
        listener_options: ListenerSocketOptions,
    ) -> Result<RunningRelay, RelayError> {
        Self::start_on(
            options,
            catalog,
            PublicListeners::Sockets {
                consumer_listener,
                device_listener,
                consumer_tls,
                device_tls,
                device_quiet_tls: false,
            },
            None,
            listener_options,
        )
        .await
    }

    /// Start the public listeners and an authenticated private HTTP/3 peer
    /// listener. The caller owns construction and membership-driven updates
    /// of the peer endpoint and SPKI pin snapshot.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_with_peer(
        options: RelayOptions,
        catalog: SharedCatalog,
        consumer_listener: TcpListener,
        device_listener: TcpListener,
        consumer_tls: Arc<rustls::ServerConfig>,
        device_tls: Arc<rustls::ServerConfig>,
        peer: PeerListenerConfig,
        peer_runtime: Arc<crate::PeerRuntime>,
    ) -> Result<RunningRelay, RelayError> {
        Self::start_with_peer_and_listener_options(
            options,
            catalog,
            consumer_listener,
            device_listener,
            consumer_tls,
            device_tls,
            peer,
            peer_runtime,
            ListenerSocketOptions::default(),
        )
        .await
    }

    /// Start the public listeners and private peer listener with explicit
    /// accepted-socket options.
    ///
    /// The default [`Self::start_with_peer`] path retains platform socket
    /// defaults.  This narrow extension is used by the production harness to
    /// configure the accepted consumer socket itself; setting a prebound
    /// listener alone is not portable because accepted-socket option
    /// inheritance differs by platform.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_with_peer_and_listener_options(
        options: RelayOptions,
        catalog: SharedCatalog,
        consumer_listener: TcpListener,
        device_listener: TcpListener,
        consumer_tls: Arc<rustls::ServerConfig>,
        device_tls: Arc<rustls::ServerConfig>,
        peer: PeerListenerConfig,
        peer_runtime: Arc<crate::PeerRuntime>,
        listener_options: ListenerSocketOptions,
    ) -> Result<RunningRelay, RelayError> {
        Self::start_on(
            options,
            catalog,
            PublicListeners::Sockets {
                consumer_listener,
                device_listener,
                consumer_tls,
                device_tls,
                device_quiet_tls: false,
            },
            Some((peer, peer_runtime)),
            listener_options,
        )
        .await
    }

    /// Start a relay with no public listener (task row E1-05).  The host
    /// process serves the returned relay's [`RunningRelay::embedded`] routes.
    /// With `peer`, the private HTTP/3 peer listener starts exactly as it
    /// does in [`Self::start_with_peer_and_listener_options`].
    pub async fn start_embedded(
        options: RelayOptions,
        catalog: SharedCatalog,
        peer: Option<(PeerListenerConfig, Arc<crate::PeerRuntime>)>,
        listener_options: ListenerSocketOptions,
        embedded: EmbeddedOptions,
    ) -> Result<RunningRelay, RelayError> {
        Self::start_on(
            options,
            catalog,
            PublicListeners::Embedded(embedded),
            peer,
            listener_options,
        )
        .await
    }

    /// Start a relay on `listeners`.  Every other start is this one with some
    /// of its inputs chosen.
    ///
    /// # Errors
    /// Options outside their bounds, listener options that contradict each
    /// other, or a peer or listener that cannot start.
    pub async fn start_on(
        options: RelayOptions,
        catalog: SharedCatalog,
        listeners: PublicListeners,
        peer: Option<(PeerListenerConfig, Arc<crate::PeerRuntime>)>,
        listener_options: ListenerSocketOptions,
    ) -> Result<RunningRelay, RelayError> {
        options
            .validate()
            .map_err(|error| RelayError::Config(error.to_string()))?;
        #[cfg(not(feature = "http3"))]
        if listener_options.device_masque_congestion
            != tunnel_protocol::congestion::MasqueCongestion::Cubic
        {
            return Err(RelayError::Config(
                "device_masque_congestion requires the http3 build feature".into(),
            ));
        }
        if let Some(exports) = &listener_options.http_forward {
            if exports.is_empty() {
                return Err(RelayError::Config(
                    "an http-forward export set must serve at least one profile".to_owned(),
                ));
            }
            // Library callers can supply an export set without ServeConfig.
            // Refuse an ambiguous catch-all before taking an owner fence.
            let proxy_profile = exports
                .profile_ids()
                .any(|id| id == tunnel_http_forward::proxy::PROFILE_ID);
            let embedded = matches!(&listeners, PublicListeners::Embedded(_));
            let has_mounts =
                !exports.proxy_mounts().is_empty() || !exports.embedded_http_mounts().is_empty();
            if (proxy_profile && !http::forward::is_http_proxy_only(exports))
                || (proxy_profile && embedded != has_mounts)
                || (has_mounts && !proxy_profile)
            {
                return Err(RelayError::Config(
                    "http-proxy-v1 requires a dedicated consumer listener, or fixed mounts on an embedded listener, with no other profiles".into(),
                ));
            }
        }
        let mut listener_options = listener_options;
        if listener_options.cloudfront.is_some() {
            if listener_options.protected_proxy.is_some() {
                return Err(RelayError::Config(
                    "[cloudfront] and [protected_proxy] are separate device ingress profiles"
                        .into(),
                ));
            }
            let PublicListeners::Sockets { device_tls, .. } = &listeners else {
                return Err(RelayError::Config(
                    "CloudFront requires a dedicated device listener".into(),
                ));
            };
            if listener_options.device_masque
                || device_tls.alpn_protocols.as_slice() != [b"http/1.1"]
            {
                return Err(RelayError::Config(
                    "CloudFront requires an HTTP/1.1 WebSocket origin without device_masque".into(),
                ));
            }
        }
        if listener_options.protected_proxy.is_some() {
            let PublicListeners::Sockets { device_tls, .. } = &listeners else {
                return Err(RelayError::Config(
                    "[protected_proxy] requires a dedicated device listener".into(),
                ));
            };
            if listener_options.device_masque
                || device_tls.alpn_protocols.as_slice() != [b"http/1.1"]
            {
                return Err(RelayError::Config(
                    "[protected_proxy] requires an HTTP/1.1 WebSocket origin without device_masque"
                        .into(),
                ));
            }
        }
        if let PublicListeners::Embedded(embedded) = &listeners {
            if listener_options.device_masque {
                return Err(RelayError::Config(
                    "device_masque requires a direct device listener".into(),
                ));
            }
            validate_embedded_options(embedded)?;
            // An embedded relay always runs the key proof, and a control
            // socket's message limit is fixed at its upgrade, before the
            // proof.  A limit below the proof bound would drop proofs the
            // relay must read.  Refuse it here rather than widen the limit
            // for the proof: a wider limit would stay in force for every
            // control message after the proof.
            // The router constructor applies the same rule; it is applied
            // here first so nothing has been spawned when it refuses.
            http::require_key_proof_control_limit(&options.limits)?;
            // E1-12: the router sees paths with the prefix stripped, so the
            // resource identifiers it publishes need it put back.
            if let Some(prefix) = &embedded.path_prefix {
                listener_options.http_forward = listener_options
                    .http_forward
                    .take()
                    .map(|exports| exports.with_mount_prefix(prefix));
            }
        }
        // M6-C40: take the node's boot fence before the actor exists, so
        // nothing this process could claim precedes it.  A relay that cannot
        // take it does not start.
        let node_fence = crate::node_fence::NodeFence::new(
            &options.deployment_incarnation,
            &options.node_id,
            &options.boot_id,
        );
        if listener_options.node_boot_fence
            && let Err(error) = node_fence.establish(&catalog).await
        {
            // An attempt that timed out may still have written.
            node_fence.release(&catalog).await;
            return Err(RelayError::NodeFence(error));
        }
        // From here a failed start gives the fence back, so a relay of this
        // node that this start fenced is free at its next check.
        let started = Self::start_with_node_fence(
            options,
            catalog.clone(),
            listeners,
            peer,
            listener_options,
            Arc::clone(&node_fence),
        )
        .await;
        if started.is_err() {
            node_fence.release(&catalog).await;
        }
        started
    }

    pub(super) async fn start_with_node_fence(
        options: RelayOptions,
        catalog: SharedCatalog,
        listeners: PublicListeners,
        peer: Option<(PeerListenerConfig, Arc<crate::PeerRuntime>)>,
        listener_options: ListenerSocketOptions,
        node_fence: Arc<crate::node_fence::NodeFence>,
    ) -> Result<RunningRelay, RelayError> {
        let peer_public_edge = match (&peer, &options.public_edge) {
            (Some(_), Some(edge)) => {
                let caller_auth = tunnel_catalog::CallerAuth::oidc(Arc::clone(&edge.verifier))
                    .map_err(|error| RelayError::Config(error.to_string()))?;
                Some((edge.clone(), Arc::new(caller_auth)))
            }
            _ => None,
        };
        let handle =
            RelayHandle::spawn_with_node_fence(options.clone(), catalog.clone(), node_fence);
        let cancel = options.shutdown.clone();
        let extension = Arc::clone(&options.extension);
        #[cfg(test)]
        if listener_options.fail_start_after_node_fence {
            cancel.cancel();
            return Err(RelayError::Config(
                "test: start failed after the node fence was taken".to_owned(),
            ));
        }
        let unspecified = std::net::SocketAddr::from(([0, 0, 0, 0], 0));
        let (consumer_addr, device_addr) = match &listeners {
            PublicListeners::Sockets {
                consumer_listener,
                device_listener,
                ..
            } => {
                let consumer_addr = consumer_listener.local_addr().map_err(|error| {
                    cancel.cancel();
                    RelayError::Transport(error.to_string())
                })?;
                let device_addr = device_listener.local_addr().map_err(|error| {
                    cancel.cancel();
                    RelayError::Transport(error.to_string())
                })?;
                (consumer_addr, device_addr)
            }
            PublicListeners::Embedded(_) => (unspecified, unspecified),
        };
        // Bind the device UDP port before starting any public or private
        // listener task. The boot-fence startup path owns failure cleanup.
        #[cfg(feature = "http3")]
        let masque_server = match &listeners {
            PublicListeners::Sockets { device_tls, .. } if listener_options.device_masque => Some(
                tunnel_masque::Server::bind_after_restart(
                    device_addr,
                    device_tls.clone(),
                    listener_options.device.capacity.max_connections,
                    tunnel_masque::QuicProfile {
                        windows: if options.limits.http_window_large_pool {
                            tunnel_masque::WindowProfile::Large
                        } else {
                            tunnel_masque::WindowProfile::Standard
                        },
                        congestion: listener_options.device_masque_congestion,
                        follow_network: listener_options.device_follow_network,
                    },
                    listener_options.device_masque_restart.as_ref(),
                )
                .map_err(|error| {
                    cancel.cancel();
                    RelayError::Transport(format!("device MASQUE listener unavailable: {error}"))
                })?,
            ),
            _ => None,
        };
        let (peer_runtime, peer_task, peer_diagnostics, peer_planned_cancel, peer_stop) =
            if let Some((peer, peer_runtime)) = peer {
                let owner_callback = http::peer_ingress_handler_with_control_attach_barrier(
                    handle.clone(),
                    catalog.clone(),
                    options.caller_auth.clone(),
                    options.node_id.clone(),
                    options.boot_id.clone(),
                    listener_options.http_forward.clone(),
                    listener_options
                        .device_control_attach_barrier
                        .clone()
                        .map(|barrier| (barrier, options.limits.operation_timeout)),
                    peer_public_edge,
                );
                let (policy, handler) = peer_runtime.server_components(owner_callback);
                #[cfg(feature = "http3")]
                let server = PeerServer::new_with_pin_provider(
                    peer.endpoint,
                    peer.pins,
                    peer.limits,
                    policy,
                    handler,
                )
                .map(|server| match peer.tcp {
                    Some(listener) => server.with_tcp(listener),
                    None => server,
                });
                #[cfg(not(feature = "http3"))]
                let server = PeerServer::new_http2_with_pin_provider(
                    peer.tcp.ok_or_else(|| {
                        cancel.cancel();
                        RelayError::Config("peer TCP listener required without http3".into())
                    })?,
                    peer.pins,
                    peer.limits,
                    policy,
                    handler,
                );
                let server = server
                    .map_err(|error| {
                        cancel.cancel();
                        RelayError::Transport(error.to_string())
                    })?
                    .with_admission_directory(peer_runtime.admission_directory());
                let peer_diagnostics = server.diagnostics();
                // E1-33: a departure marker this node's previous boot left is
                // deleted before the peer listener accepts, so no peer can
                // read it beside a process that answers.  Bounded; a relay
                // that cannot delete it does not start.  Nothing after this
                // can refuse the start: until it serves, the node is as gone
                // as its last process said, and without the marker every peer
                // would wait for confirmations and be unready until it has
                // them (task row M7-C262).
                if crate::relay_beacon::ROLLING_UPDATE
                    && let Some(liveness) = peer_runtime.relay_liveness()
                {
                    match liveness.clear_departure_before_serving().await {
                        Ok(true) => {
                            tracing::info!(
                                "the departure of this node's last process is withdrawn"
                            );
                        }
                        Ok(false) => {}
                        Err(error) => {
                            cancel.cancel();
                            return Err(RelayError::Transport(error.to_string()));
                        }
                    }
                }
                // The endpoint has already been constructed and validated by the
                // caller.  Publish Bound from the library lifecycle itself so
                // readiness cannot depend on an executable-specific setter.
                peer_runtime.set_peer_listener_state(PeerListenerState::Bound);
                // E1-39: the listener's own stop signal, deliberately not a
                // child of the shared token (see `RunningRelay::peer_stop`).
                let peer_stop = CancellationToken::new();
                let peer_stop_for_task = peer_stop.clone();
                let peer_planned_cancel = CancellationToken::new();
                let peer_planned_for_task = peer_planned_cancel.clone();
                let peer_state = peer_runtime.clone();
                let peer_shared_cancel = cancel.clone();
                let peer_fault = handle.fault.clone();
                let task = tokio::spawn(async move {
                    let serve = async {
                        // Catch a supervisor panic in this task so the
                        // readiness transition and sibling cancellation
                        // still run.
                        let result = match AssertUnwindSafe(server.serve_with_planned_shutdown(
                            peer_stop_for_task.clone(),
                            peer_planned_for_task.clone(),
                        ))
                        .catch_unwind()
                        .await
                        {
                            Ok(result) => result,
                            Err(_) => Err(PeerTransportError::H3(
                                "peer listener task panicked".to_owned(),
                            )),
                        };
                        // The listener has ended, however it ended: nothing
                        // is left to stop, and the watcher below ends.
                        peer_stop_for_task.cancel();
                        result
                    };
                    let stopping_state = peer_state.clone();
                    let (result, ()) = tokio::join!(
                        serve,
                        stop_peer_listener_with_relay(
                            peer_shared_cancel.clone(),
                            peer_stop_for_task.clone(),
                            RunningRelay::SHUTDOWN_BUDGET,
                            move || stopping_state.begin_ordered_stop(),
                        ),
                    );
                    let planned = peer_planned_for_task.is_cancelled();
                    let result = if result.is_ok() && !peer_shared_cancel.is_cancelled() && !planned
                    {
                        Err(PeerTransportError::H3(
                            "peer listener stopped unexpectedly".to_owned(),
                        ))
                    } else {
                        result
                    };
                    peer_state.set_peer_listener_state(PeerListenerState::Draining);
                    if !peer_shared_cancel.is_cancelled() && !planned {
                        peer_fault.cancel();
                        peer_shared_cancel.cancel();
                    }
                    result
                });
                (
                    Some(peer_runtime),
                    Some(task),
                    Some(peer_diagnostics),
                    Some(peer_planned_cancel),
                    Some(peer_stop),
                )
            } else {
                (None, None, None, None, None)
            };
        let authority =
            (listener_options.authority_readiness && peer_runtime.is_none()).then(|| {
                crate::authority_readiness::AuthorityReadiness::spawn(
                    catalog.clone(),
                    cancel.child_token(),
                )
            });
        let clock = listener_options.clock_offset_health.then(|| {
            crate::clock_offset::ClockOffsetHealth::spawn(catalog.clone(), cancel.child_token())
        });
        // Every relay: one that took the fence refreshes it; one that did
        // not can still be refused its owner writes by another process's
        // fence, and then reads until that fence is gone.  Readiness follows
        // the same state either way.
        let node_fence = handle.node_fence();
        node_fence.spawn_checks(catalog.clone(), cancel.child_token());
        let readiness = crate::health::ReadinessChecks {
            drain: Some(handle.drain.clone()),
            authority,
            clock,
            node_fence: Some(node_fence),
        };
        let consumer_router = http::consumer_router_with_caller_auth_and_peer_and_barriers(
            handle.clone(),
            catalog.clone(),
            options.caller_auth.clone(),
            options.limits.clone(),
            peer_runtime.clone(),
            listener_options.consumer_upgrade_barrier.clone(),
            listener_options.consumer_peer_admission_barrier.clone(),
            listener_options.http_forward.clone(),
            readiness.clone(),
        );
        let device_key_proof = match &listeners {
            PublicListeners::Embedded(embedded) => Some(embedded.device_key_proof.clone()),
            PublicListeners::Sockets { .. } => listener_options
                .protected_proxy
                .as_ref()
                .and_then(|proxy| proxy.key_proof.clone()),
        };
        let (device_router, masque_handler) = http::device_router_and_masque(
            handle.clone(),
            Some(catalog.clone()),
            options.limits.clone(),
            peer_runtime.clone(),
            listener_options.device_control_attach_barrier.clone(),
            device_key_proof,
        )?;
        let stop_accepting = CancellationToken::new();
        let device_tcp_start = listener_options.device.tcp_start.clone();
        let stop_devices = stop_accepting.child_token();
        let (consumer_task, device_task, embedded) = match listeners {
            PublicListeners::Sockets {
                consumer_listener,
                device_listener,
                consumer_tls,
                device_tls,
                device_quiet_tls,
            } => {
                let consumer_cancel = cancel.child_token();
                let device_cancel = cancel.child_token();
                let mut consumer_socket_options = listener_options.consumer;
                consumer_socket_options.listener.get_or_insert("consumer");
                consumer_socket_options.stop_accepting = Some(stop_accepting.clone());
                let mut device_socket_options = listener_options.device;
                device_socket_options.listener.get_or_insert("device");
                device_socket_options.stop_accepting = Some(stop_devices.clone());
                let request_window = http_stream::HttpWindows::caller_window(
                    &options.limits,
                    listener_options
                        .http_forward
                        .as_ref()
                        .is_some_and(http::forward::is_http_proxy_only),
                );
                let consumer_task =
                    spawn_transport_listener(cancel.clone(), handle.fault.clone(), async move {
                        if let Some(pins) = listener_options.consumer_proxy_pins {
                            return tunnel_transport::serve_with_pinned_consumer_proxy(
                                consumer_listener,
                                consumer_router,
                                consumer_tls,
                                consumer_cancel,
                                consumer_socket_options,
                                request_window,
                                pins,
                            )
                            .await;
                        }
                        tunnel_transport::serve_with_http2_window(
                            consumer_listener,
                            consumer_router,
                            consumer_tls,
                            consumer_cancel,
                            consumer_socket_options,
                            request_window,
                        )
                        .await
                    });
                #[cfg(feature = "http3")]
                let stop_masque = stop_devices.clone();
                let device_task =
                    spawn_transport_listener(cancel.clone(), handle.fault.clone(), async move {
                        let acceptor =
                            tunnel_transport::DeviceTlsAcceptor::new(device_tls, device_quiet_tls);
                        if let Some(origin) = listener_options.cloudfront {
                            return acceptor
                                .serve_with_pinned_origin(
                                    device_listener,
                                    http::cloudfront::with_cloudfront_viewer(
                                        device_router,
                                        origin.viewer,
                                    ),
                                    device_cancel,
                                    device_socket_options,
                                    origin.pins,
                                )
                                .await;
                        }
                        if let Some(proxy) = listener_options.protected_proxy {
                            return acceptor
                                .serve_with_pinned_origin(
                                    device_listener,
                                    http::cloudfront::with_protected_proxy_viewer(
                                        device_router,
                                        proxy.clone(),
                                    ),
                                    device_cancel,
                                    device_socket_options,
                                    proxy.pins,
                                )
                                .await;
                        }
                        let h2 = listener_options.device_masque.then(|| {
                            let handler = masque_handler.clone();
                            let serve: tunnel_transport::DeviceH2 =
                                Arc::new(move |io, identity, place| {
                                    let handler = handler.clone();
                                    Box::pin(async move {
                                        let _ = tunnel_masque::serve_h2(
                                            io,
                                            identity,
                                            device_addr,
                                            handler,
                                            Box::new(place),
                                        )
                                        .await;
                                    })
                                });
                            serve
                        });
                        let tcp = acceptor.serve_with_authenticated_h2(
                            device_listener,
                            device_router,
                            device_cancel.clone(),
                            device_socket_options,
                            h2,
                        );
                        #[cfg(feature = "http3")]
                        if let Some(server) = masque_server {
                            let udp = async move {
                                server
                                    .serve(masque_handler, stop_masque, device_cancel)
                                    .await
                                    .map_err(|error| {
                                        tunnel_transport::TransportError::Http(error.to_string())
                                    })
                            };
                            tokio::try_join!(tcp, udp)?;
                            return Ok(());
                        }
                        tcp.await
                    });
                (consumer_task, device_task, None)
            }
            PublicListeners::Embedded(embedded) => {
                // The two routers share no path, so one router carries both
                // roles; the host has one listener, not two.
                let merged = consumer_router.merge(device_router);
                let router = match &embedded.path_prefix {
                    Some(prefix) => embedded_prefixed_router(prefix, merged),
                    None => merged,
                };
                let router = drop_embedded_request_headers(router, &embedded.drop_request_headers);
                // There is no listener to supervise.  These stand in for the
                // listener tasks so shutdown joins the same shape: each ends
                // when the relay is cancelled.
                let consumer_wait = cancel.clone();
                let device_wait = cancel.clone();
                let consumer_task = tokio::spawn(async move {
                    consumer_wait.cancelled().await;
                    Ok(())
                });
                let device_task = tokio::spawn(async move {
                    device_wait.cancelled().await;
                    Ok(())
                });
                let ingress = EmbeddedIngress {
                    router,
                    peer_tunnels: None,
                    path_prefix: Arc::from(embedded.path_prefix.as_deref().unwrap_or_default()),
                    cancel: cancel.clone(),
                    connections: Arc::new(tokio::sync::Semaphore::new(embedded.max_connections)),
                    timeouts: tunnel_transport::ListenerTimeouts::default(),
                };
                (consumer_task, device_task, Some(ingress))
            }
        };
        Ok(RunningRelay {
            handle,
            catalog,
            cancel,
            stop_accepting,
            stop_devices,
            consumer_task,
            device_task,
            peer_task,
            peer_runtime,
            peer_diagnostics,
            peer_planned_cancel,
            peer_stop,
            readiness,
            device_tcp_start,
            extension,
            consumer_addr,
            device_addr,
            embedded,
        })
    }

    pub async fn spawn(
        options: RelayOptions,
        catalog: SharedCatalog,
    ) -> Result<RelayHandle, RelayError> {
        options
            .validate()
            .map_err(|error| RelayError::Config(error.to_string()))?;
        Ok(RelayHandle::spawn(options, catalog))
    }

    pub fn router(
        handle: RelayHandle,
        catalog: SharedCatalog,
        oidc: Arc<tunnel_catalog::OidcVerifier>,
        limits: RelayLimits,
    ) -> Router {
        http::router(handle, catalog, oidc, limits)
    }
}

#[cfg(test)]
mod embedded_ingress_policy_tests {
    use super::*;
    use axum::{body::Body, http::Request, routing::get};
    use tower::ServiceExt as _;

    fn ingress() -> EmbeddedIngress {
        EmbeddedIngress {
            router: Router::new().route("/test", get(|| async { "reached" })),
            peer_tunnels: None,
            path_prefix: Arc::from(""),
            cancel: CancellationToken::new(),
            connections: Arc::new(tokio::sync::Semaphore::new(2)),
            timeouts: tunnel_transport::ListenerTimeouts::default(),
        }
    }

    #[tokio::test]
    async fn request_gate_preserves_the_inner_filter_and_dispatches_once() {
        use axum::http::StatusCode;
        use std::sync::atomic::AtomicUsize;
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let active = CancellationToken::new();
        let signal = active.clone();
        let router = ingress()
            .with_request_filter(move |parts| {
                observed.fetch_add(1, Ordering::SeqCst);
                if parts.headers.contains_key("x-deny") {
                    Err(StatusCode::FORBIDDEN)
                } else {
                    Ok(())
                }
            })
            .with_request_gate(move |_, uri| {
                let signal = signal.clone();
                async move {
                    if uri.query() == Some("reject") {
                        return false;
                    }
                    signal.cancelled().await;
                    true
                }
            })
            .router();
        let request = |path| Request::builder().uri(path).body(Body::empty()).unwrap();
        let refused = router
            .clone()
            .oneshot(request("/test?reject"))
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        let call = router.clone().oneshot(request("/test"));
        tokio::pin!(call);
        assert!(futures_util::poll!(&mut call).is_pending());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        active.cancel();
        assert_eq!(call.await.unwrap().status(), StatusCode::OK);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let mut denied = request("/test");
        denied.headers_mut().insert("x-deny", "1".parse().unwrap());
        assert_eq!(
            router.oneshot(denied).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn request_filter_refuses_before_the_relay_route() {
        let ingress = ingress().with_request_filter(|parts| {
            if parts.headers.contains_key("x-deny") {
                Err(axum::http::StatusCode::FORBIDDEN)
            } else {
                Ok(())
            }
        });
        let request = Request::builder()
            .uri("/test")
            .header("x-deny", "present")
            .body(Body::empty())
            .unwrap();

        let response = ingress.router().oneshot(request).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn request_filter_allows_a_request_after_sanitizing_parts() {
        let ingress = ingress().with_request_filter(|parts| {
            parts.headers.remove("x-untrusted");
            Ok(())
        });
        let request = Request::builder()
            .uri("/test")
            .header("x-untrusted", "ignored")
            .body(Body::empty())
            .unwrap();

        let response = ingress.router().oneshot(request).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
    }

    #[test]
    fn expected_device_key_proof_policy_is_typed_and_cannot_be_rebound() {
        use crate::http::device_proof::ExpectedDeviceId;

        let device_id = uuid::Uuid::new_v4();
        let request = Request::builder().uri("/test").body(Body::empty()).unwrap();
        let (mut parts, _) = request.into_parts();

        EmbeddedIngress::require_device_key_proof_for(&mut parts, device_id)
            .expect("initial expected device policy");
        assert_eq!(
            parts.extensions.get::<ExpectedDeviceId>(),
            Some(&ExpectedDeviceId(device_id)),
        );
        EmbeddedIngress::require_device_key_proof_for(&mut parts, device_id)
            .expect("same expected device policy is idempotent");
        assert_eq!(
            EmbeddedIngress::require_device_key_proof_for(&mut parts, uuid::Uuid::new_v4()),
            Err(axum::http::StatusCode::FORBIDDEN),
        );
    }
}
