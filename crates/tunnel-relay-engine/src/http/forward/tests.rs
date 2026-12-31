use super::*;
use tunnel_cluster::peer_frame::StreamBudget;
use tunnel_http_bridge::begin_paused;

/// What the caller of a call to a silent exit leaves behind.
#[derive(Clone, Copy, Debug)]
enum Left {
    BeforeAnyAnswer,
    DuringItsUpload,
    DuringTheAnswer,
}

/// A call that has begun, with what its silent exit holds of it.
type Silent = (tunnel_http_bridge::FrameReceiver, FrameSender);

async fn call_and_leave(left: Left) -> (tunnel_http_bridge::ExchangeHandle, Silent) {
    use futures_util::StreamExt as _;
    let (to_device, unread, _) = channel(HANDOFF_CAPACITY);
    let (answer, from_device, _) = channel(HANDOFF_CAPACITY);
    let limit = 8 * 1024 * 1024;
    let profile = Arc::new(proxy::policies(limit, limit).expect("the proxy profile"));
    let request = match left {
        Left::DuringItsUpload => {
            let some = Ok::<_, std::convert::Infallible>(Bytes::from(vec![1; 256 * 1024]));
            let body = futures_util::stream::iter([some]).chain(futures_util::stream::pending());
            http::Request::post("/call").body(axum::body::Body::from_stream(body))
        }
        _ => http::Request::get("/call").body(axum::body::Body::empty()),
    };
    let (exchange, head) = begin_paused(
        request.expect("request"),
        Arc::clone(&profile),
        BridgeConfig::default(),
        to_device,
        from_device,
        PauseSignal::never(),
    );
    if let Left::DuringTheAnswer = left {
        let head_of_answer = tunnel_http_forward::ResponseHead {
            status: 200,
            headers: Vec::new(),
            body_length: None,
        };
        let mut bytes = Vec::new();
        tunnel_http_forward::encode_response_head(
            &head_of_answer,
            &profile.response,
            tunnel_http_forward::Method::Get,
            &mut bytes,
        )
        .expect("a head");
        tunnel_http_forward::encode_body(&[1; 1000], &mut bytes);
        answer.send_data(bytes.into()).await.expect("room");
        let response = head.await;
        assert_eq!(response.status(), StatusCode::OK);
        drop(response);
    } else {
        tokio::task::yield_now().await;
        drop(head);
    }
    (exchange, (unread, answer))
}

/// LOSS-08: callers of twelve silent exits leave. Their calls free the
/// relay-wide permits, and their share if they had waited, at once. What
/// they still hold is counted to the end, and not one is left over.
#[tokio::test(start_paused = true)]
async fn calls_to_silent_exits_keep_only_places_of_their_own() {
    const CALLS: usize = 12 * 64;
    const PLACES: usize = 512;
    let relay = Arc::new(Semaphore::new(CALLS));
    let shares = Arc::new(Semaphore::new(CALLS));
    let abandoned = Arc::new(Semaphore::new(PLACES));
    let kept = |pool: &Arc<Semaphore>| CALLS - pool.available_permits();
    for left in [
        Left::BeforeAnyAnswer,
        Left::DuringItsUpload,
        Left::DuringTheAnswer,
    ] {
        let began = tokio::time::Instant::now();
        let mut calls = tokio::task::JoinSet::new();
        let mut silent = Vec::new();
        for call in 1..=CALLS {
            let permits = (
                Arc::clone(&relay).try_acquire_owned().expect("a permit"),
                Arc::clone(&shares).try_acquire_owned().expect("a share"),
            );
            let (exchange, exit) = call_and_leave(left).await;
            silent.push(exit);
            let pumps = (
                tokio::spawn(async { OutboundEnd::Finished }),
                tokio::spawn(async { InboundEnd::Finished }),
            );
            calls.spawn(until_over(exchange, pumps, Arc::clone(&abandoned), permits));
            if call == PLACES {
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert_eq!((kept(&relay), kept(&shares)), (0, 0), "{left:?}");
                assert_eq!(abandoned.available_permits(), 0, "{left:?}");
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let rest = CALLS - PLACES;
        assert_eq!((kept(&relay), kept(&shares)), (rest, rest), "{left:?}");
        let bound = BridgeConfig::default().discard_bound();
        tokio::time::sleep_until(began + bound - Duration::from_millis(1)).await;
        assert_eq!(kept(&relay), rest, "{left:?}: not before the deadline");
        let all = tokio::time::timeout(Duration::from_secs(1), calls.join_all());
        assert_eq!(all.await.expect("by the deadline").len(), CALLS, "{left:?}");
        assert_eq!((kept(&relay), kept(&shares)), (0, 0), "{left:?}");
        assert_eq!(abandoned.available_permits(), PLACES, "{left:?}");
    }
}

/// The exit is behind another relay, which takes nothing more either.
struct Stalled;

#[allow(clippy::manual_async_fn)]
impl PeerSendHalf for Stalled {
    fn send_record<'a>(
        &'a mut self,
        _: &'a [&'a [u8]],
    ) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + 'a {
        async {
            tokio::time::sleep(tunnel_cluster::peer_frame::RECORD_SEND_BUDGET).await;
            Err(PeerRuntimeError::Closed)
        }
    }

    fn finish(&mut self) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + '_ {
        std::future::pending()
    }

    fn cancel(&mut self) {}
}

#[allow(clippy::manual_async_fn)]
impl PeerRecvHalf for Stalled {
    fn recv_record(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> impl Future<Output = Result<Option<PeerRecord>, PeerRuntimeError>> + Send + '_ {
        async move {
            tokio::time::sleep_until(deadline).await;
            Ok(None)
        }
    }

    fn cancel(&mut self) {}
}

/// LOSS-08: a call through a relay that has stopped reading ends too.
#[tokio::test(start_paused = true)]
async fn a_call_through_a_stalled_relay_gives_its_place_back() {
    let abandoned = Arc::new(Semaphore::new(1));
    for post in [false, true] {
        let began = tokio::time::Instant::now();
        let config = BridgeConfig::default();
        let (to_device, to_hop, _) = channel(HANDOFF_CAPACITY);
        let (from_hop, from_device, _) = channel(HANDOFF_CAPACITY);
        let (writer, reader, hop) = spawn_peer_hop(
            Stalled,
            Stalled,
            began + config.discard_bound(),
            HopAggregate::new(HOP_AGGREGATE_BYTES),
        );
        let pumps = (
            tokio::spawn(pump_outbound(to_hop, writer)),
            tokio::spawn(pump_inbound(reader, from_hop)),
        );
        let limit = 8 * 1024 * 1024;
        let request = if post {
            http::Request::post("/call").body(axum::body::Body::from(vec![1; 1024 * 1024]))
        } else {
            http::Request::get("/call").body(axum::body::Body::empty())
        };
        let (exchange, head) = begin_paused(
            request.expect("request"),
            Arc::new(proxy::policies(limit, limit).expect("the proxy profile")),
            config,
            to_device,
            from_device,
            PauseSignal::never(),
        );
        let call = tokio::spawn(until_over(exchange, pumps, Arc::clone(&abandoned), ()));
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(head);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(abandoned.available_permits(), 0);
        let most = config.discard_bound() + tunnel_cluster::peer_frame::RECORD_SEND_BUDGET;
        let ended = tokio::time::timeout_at(began + most + Duration::from_secs(1), call)
            .await
            .expect("bounded")
            .expect("the call");
        hop.finish(Duration::from_secs(1)).await;
        drop(ended);
        assert_eq!(abandoned.available_permits(), 1);
    }
}

/// A 4006 alone cannot tell us if an earlier grant let the handler
/// run. Only the exit's correlated status can supply that evidence.
#[tokio::test(start_paused = true)]
async fn m6_c426_stale_reset_requires_timely_dispatch_evidence() {
    let stale = reset_reason::AUTHORIZATION_STALE;
    let proof = ResultDetail {
        code: HttpErrorCode::StreamInterrupted.as_str().to_owned(),
        execution: Execution::NotDispatched.as_str().to_owned(),
    };
    let refusal = crate::actor::StreamOpenRefusal::default();
    let (tx, mut status) = watch::channel(None);
    let (detail, ()) = tokio::join!(detail_with_status(stale, &mut status, &refusal), async {
        tokio::time::sleep(RESULT_STATUS_GRACE / 2).await;
        tx.send(Some(proof.clone())).expect("late control");
    });
    assert_eq!(detail.code, HttpErrorCode::StreamInterrupted);
    assert_eq!(detail.execution, Execution::NotDispatched);
    assert_eq!(reset_reason_for(detail), reset_reason::ADAPTER_FAILURE);
    assert_eq!(
        detail_with_status(stale, &mut status, &refusal).await,
        detail
    );

    let refusal = crate::actor::StreamOpenRefusal::default();
    let (tx, mut status) = watch::channel(None);
    let (missing, ()) = tokio::join!(detail_with_status(stale, &mut status, &refusal), async {
        tokio::time::sleep(RESULT_STATUS_GRACE * 2).await;
        tx.send(Some(proof)).expect("too late");
    });
    assert_eq!(missing.code, HttpErrorCode::StreamInterrupted);
    assert_eq!(missing.execution, Execution::Unknown);
    tx.send(Some(ResultDetail {
        code: "UNRECOGNIZED".to_owned(),
        execution: Execution::NotDispatched.as_str().to_owned(),
    }))
    .expect("unknown status");
    assert_eq!(
        detail_with_status(stale, &mut status, &refusal).await,
        missing
    );
    // The owner translates a device reset into a peer hop record.
    // Preserve dispatch knowledge exactly in both directions.
    for verdict in [detail, missing] {
        let (mut writer, mut pair) = refusal_hop_pair();
        writer.reset(verdict).await;
        assert_eq!(
            pair.receiver_reader.next().await,
            CarrierEvent::Reset(verdict)
        );
        assert!(pair._receiver.open_refusal_handle().get().is_none());
    }
}

#[test]
fn only_declared_proxy_uploads_larger_than_the_handoff_join_ready_writes() {
    let full = HANDOFF_CAPACITY as u64;
    for length in [None, Some(0), Some(full - 1), Some(full)] {
        assert_eq!(
            ActorWriteMode::for_request(true, length),
            ActorWriteMode::Http
        );
    }
    assert_eq!(
        ActorWriteMode::for_request(false, Some(full + 1)),
        ActorWriteMode::Http
    );
    assert_eq!(
        ActorWriteMode::for_request(true, Some(full + 1)),
        ActorWriteMode::LargeProxyUpload
    );
}

/// M6-C210: a local `http-forward/1` stream whose OPEN the connector
/// refused `GOAWAY` during a rotation freeze is answered the retryable
/// `503 ROTATION_FREEZE`/`not_dispatched` with its retry hint, not the
/// bridge's `502 HTTP_STREAM_INTERRUPTED`/`unknown`.  Any other refusal,
/// or none, keeps the bridge's answer.
#[tokio::test]
async fn m6c210_an_open_refused_by_a_rotation_freeze_is_a_retryable_rotation_answer() {
    let response = refused_open_response(Some(crate::actor::ROTATION_FREEZE_ECHO_CODE))
        .expect("a rotation refusal replaces the bridge answer");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .expect("bounded body");
    let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
    assert_eq!(body["code"], "ROTATION_FREEZE");
    assert_eq!(body["execution"], "not_dispatched");
    assert_eq!(body["retryable"], true);
    assert_eq!(body["retry_after_ms"], 250);
    for other in [None, Some("AUTHORIZATION_REVOKED")] {
        assert!(refused_open_response(other).is_none(), "{other:?}");
    }
}

/// M6-C215: a refusal outside a freeze replaces the bridge's answer too:
/// the retryable `503 RESOURCE_EXHAUSTED` with its hint for capacity,
/// `503 DEVICE_REJECTED` without one otherwise, both `not_dispatched`.
#[tokio::test]
async fn m6c215_an_open_refused_outside_a_freeze_is_answered_with_its_code() {
    for (refusal, retry_after) in [("RESOURCE_EXHAUSTED", Some("1")), ("DEVICE_REJECTED", None)] {
        let response = refused_open_response(Some(refusal)).expect("replaced");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            retry_after,
            "{refusal}"
        );
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("bounded body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(body["code"], refusal);
        assert_eq!(body["execution"], "not_dispatched");
    }
}

/// M6-C190: a chunk the owner actor refuses must not end the outbound
/// pump silently.  Before this, the ingress's pump returned
/// `CarrierClosed` with nothing sent to the device, which then held a
/// truncated request for its 10 s record budget or 30 s operation
/// deadline before the consumer was answered `HTTP_DEADLINE_EXCEEDED`.
/// The writer now resets the stream, so both ends stop at once and the
/// consumer gets an explicit interrupted outcome.
#[tokio::test]
async fn m6c190_a_refused_actor_write_resets_the_stream() {
    use crate::actor::ScriptedHttpOp;
    let (handle, mut ops) =
        RelayHandle::refusing_http_writes_for_test("REVERSE_CHANNEL_UNAVAILABLE");
    let writer = ActorWriter {
        handle: Arc::new(handle),
        key: Arc::new(crate::actor::SessionIdentity {
            tenant_id: Uuid::from_u128(1),
            device_id: Uuid::from_u128(2),
            session_id: "m6c190-session".to_owned(),
            epoch: 1,
        }),
        stream_id: 7,
        operation_id: "m6c190-operation".to_owned(),
        mode: ActorWriteMode::Http,
    };
    let (to_writer, from_bridge, _) = channel(HANDOFF_CAPACITY);
    let pump = tokio::spawn(pump_outbound(from_bridge, writer));
    to_writer
        .send_data(Bytes::from_static(b"synthetic-record"))
        .await
        .expect("handoff accepts the chunk");
    let end = tokio::time::timeout(Duration::from_secs(5), pump)
        .await
        .expect("the pump ends")
        .expect("join");
    assert_eq!(end, OutboundEnd::CarrierClosed);
    assert_eq!(ops.recv().await, Some(ScriptedHttpOp::Write));
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), ops.recv())
            .await
            .ok()
            .flatten(),
        Some(ScriptedHttpOp::Reset(reset_reason_for(ResetDetail {
            code: HttpErrorCode::StreamInterrupted,
            execution: Execution::Unknown,
        }))),
        "the refused write is followed by a RESET of the stream"
    );
}

fn export() -> HttpForwardExport {
    let profile = tunnel_mcp::McpProfile::V2026_07_28
        .policies(tunnel_mcp::McpLimits::default())
        .unwrap();
    HttpForwardExport::new(Arc::new(profile), BridgeConfig::default())
}

/// M6-C190 review: the refusal reset is `http-forward/1` only.  A
/// filesystem session's writer ends without a relay RESET when the actor
/// refuses a write (here `AUTHORIZATION_EXPIRED`), so its reader still
/// ends on the device's own RESET reason or the grant timer and the
/// consumer still gets 1008 for an expired authorization, not a close
/// with no code.
#[tokio::test]
async fn m6c190_a_filesystem_writer_does_not_reset_on_a_refused_write() {
    use crate::actor::ScriptedHttpOp;
    let (handle, mut ops) = RelayHandle::refusing_http_writes_for_test("AUTHORIZATION_EXPIRED");
    let registration_writer = ActorWriter {
        handle: Arc::new(handle),
        key: Arc::new(crate::actor::SessionIdentity {
            tenant_id: Uuid::from_u128(1),
            device_id: Uuid::from_u128(2),
            session_id: "m6c190-fs-session".to_owned(),
            epoch: 1,
        }),
        stream_id: 9,
        operation_id: "m6c190-fs-operation".to_owned(),
        mode: ActorWriteMode::Filesystem,
    };
    let mut writer = registration_writer;
    assert!(
        writer
            .data(Bytes::from_static(b"synthetic-9p"))
            .await
            .is_err(),
        "the refused write still ends the consumer direction"
    );
    assert_eq!(ops.recv().await, Some(ScriptedHttpOp::Write));
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(300), ops.recv())
            .await
            .ok()
            .flatten(),
        None,
        "no relay RESET follows a refused filesystem write"
    );
    // The mapping the filesystem reader applies to the device's RESET is
    // unchanged: an expired authorization is 1008, anything else 1011.
    assert_eq!(
        crate::http::fs::session_close_code_for_reset(Some(reset_reason::AUTHORIZATION_EXPIRED)),
        Some(1008)
    );
    assert_eq!(
        crate::http::fs::session_close_code_for_reset(Some(reset_reason::CANCELLED)),
        Some(1011)
    );
}

/// M3-04.  The binding an ingress derives is a stable, opaque function of
/// exactly the tenant, principal, device and service; every other
/// consumer, device or service gets a different value, and the value
/// reveals none of its inputs.
#[test]
fn the_principal_binding_is_stable_scoped_and_opaque() {
    let ids: [Uuid; 4] = [
        Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap(),
        Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap(),
        Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap(),
        Uuid::parse_str("44444444-4444-4444-8444-444444444444").unwrap(),
    ];
    let other = Uuid::parse_str("55555555-5555-4555-8555-555555555555").unwrap();
    let base = principal_binding(ids[0], ids[1], ids[2], ids[3]);
    // Stable: a second ingress, or the same one later, derives it again.
    assert_eq!(base, principal_binding(ids[0], ids[1], ids[2], ids[3]));
    assert_eq!(base.len(), PRINCIPAL_BINDING_BYTES * 2);
    assert!(base.bytes().all(|byte| byte.is_ascii_hexdigit()));
    // Scoped: changing any single input changes the value, so one
    // principal's binding on one export is useless anywhere else.
    let mut seen = std::collections::BTreeSet::from([base.clone()]);
    for position in 0..ids.len() {
        let mut inputs = ids;
        inputs[position] = other;
        let derived = principal_binding(inputs[0], inputs[1], inputs[2], inputs[3]);
        assert!(seen.insert(derived), "input {position} changed nothing");
    }
    // Opaque: no identifier, in any spelling, survives into the value.
    for id in ids {
        assert!(!base.contains(&id.simple().to_string()));
        assert!(!base.contains(&id.hyphenated().to_string()));
    }
    // The header the value travels in is exactly the profile's, and it is
    // never confused with a swapped argument order.
    assert_eq!(
        principal_binding_header().as_str(),
        tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING
    );
    assert_ne!(base, principal_binding(ids[1], ids[0], ids[2], ids[3]));
}

/// M3-04.  Only the session profile carries the binding, so the ingress
/// adds it to a 2025 request and to nothing else.
#[test]
fn only_the_session_profile_admits_the_principal_binding() {
    let name = tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING;
    let legacy = tunnel_mcp::McpProfile::V2025_11_25
        .policies(tunnel_mcp::McpLimits::default())
        .unwrap();
    assert!(legacy.request.headers.allows(name));
    assert!(!export().profile.request.headers.allows(name));
}

/// M3-04.  A consumer can never supply the binding: every spelling and a
/// repeat are refused with the same opaque `400`, whatever the profile.
/// The gate case `binding-forgery` is the regression for the handler
/// actually calling this; this test pins what it answers.
#[test]
fn a_consumer_supplied_principal_binding_is_refused() {
    let name = tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING;
    let forged = "0a1b2c3d4e5f60718a7f2c9a1b4d6e8f";
    // The HTTP parser lowercases names, so every spelling a consumer can
    // put on the wire arrives as the same key.
    for spelling in [name, "Tunnel-Principal-Binding", "TUNNEL-PRINCIPAL-BINDING"] {
        let mut headers = http::HeaderMap::new();
        headers.append(
            http::HeaderName::from_bytes(spelling.as_bytes()).unwrap(),
            http::HeaderValue::from_static("0a1b2c3d4e5f60718a7f2c9a1b4d6e8f"),
        );
        let refusal = refuse_consumer_principal_binding(&headers)
            .unwrap_or_else(|| panic!("{spelling} was admitted"));
        assert_eq!(refusal.status(), StatusCode::BAD_REQUEST, "{spelling}");
    }
    // A repeat is refused too, and so is a repeat of an empty value.
    let mut headers = http::HeaderMap::new();
    for value in [forged, ""] {
        headers.append(
            principal_binding_header(),
            http::HeaderValue::from_str(value).unwrap(),
        );
    }
    assert!(refuse_consumer_principal_binding(&headers).is_some());
    // Control: an ordinary MCP request presents none and is admitted.
    let mut headers = http::HeaderMap::new();
    headers.append("mcp-session-id", http::HeaderValue::from_static("0123abcd"));
    assert!(refuse_consumer_principal_binding(&headers).is_none());
    // The value the ingress inserts is the derived digest, verbatim.
    let ids = [Uuid::nil(), Uuid::max(), Uuid::nil(), Uuid::max()];
    let derived = principal_binding(ids[0], ids[1], ids[2], ids[3]);
    assert_eq!(principal_binding_value(&derived).to_str().unwrap(), derived);
}

/// M6-C58: a stock HTTP client's default request headers.  Every MCP
/// profile admits the request once the ingress has dropped `user-agent`
/// and `accept-encoding`, and refused it before; a header neither
/// dropped nor allowlisted is still refused, now with its name in the
/// body.
#[tokio::test]
async fn a_stock_clients_default_headers_reach_an_mcp_export() {
    // Review of M6-C58: the two stacks MCP clients are most often built
    // on, with the headers they add by default.  Node `fetch` (undici):
    // the exact header list captured on the wire from Node 24.21.0 /
    // undici 7.29.1 for a `fetch` that set only `content-type` and
    // `accept`.  Python `httpx`: `BaseClient.headers` defaults in
    // `httpx/_client.py` (`Accept: */*` is replaced by the MCP SDK's own
    // `accept`).
    let node_fetch: &[(&str, &str)] = &[
        ("host", "127.0.0.1"),
        ("connection", "keep-alive"),
        ("content-type", "application/json"),
        ("accept", "application/json, text/event-stream"),
        ("accept-language", "*"),
        ("sec-fetch-mode", "cors"),
        ("user-agent", "node"),
        ("accept-encoding", "gzip, deflate"),
        ("content-length", "2"),
    ];
    let httpx: &[(&str, &str)] = &[
        ("host", "127.0.0.1"),
        ("accept", "application/json, text/event-stream"),
        ("accept-encoding", "gzip, deflate"),
        ("connection", "keep-alive"),
        ("user-agent", "python-httpx/0.28.1"),
        ("content-type", "application/json"),
        ("content-length", "2"),
    ];
    for profile in tunnel_mcp::McpProfile::ALL {
        let policies = profile
            .policies(tunnel_mcp::McpLimits::default())
            .expect("MCP profile");
        for (client, headers) in [("node fetch", node_fetch), ("httpx", httpx)] {
            let mut request = http::Request::post("/mcp").version(http::Version::HTTP_11);
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            request = request.header("mcp-protocol-version", profile.protocol_version());
            if profile == tunnel_mcp::McpProfile::V2026_07_28 {
                request = request.header("mcp-method", "tools/list");
            }
            let mut parts = request.body(()).expect("request").into_parts().0;
            strip_default_client_headers(&mut parts.headers, &policies.request.headers);
            tunnel_http_bridge::normalize::request_head(&parts, &policies.request).unwrap_or_else(
                |error| {
                    panic!(
                        "{}: {client}'s default head was refused: {error:?}",
                        profile.id()
                    )
                },
            );
        }
    }
    // M3-46: the official MCP Python SDK (mcp 2.2.0) opens the 2025-11-25
    // standalone GET stream through httpx2's SSE helper, which adds
    // `Cache-Control: no-store` (`httpx2/_client.py`).  Captured on the
    // wire through a real relay by scripts/m3-sdk-conformance.sh.
    let python_sdk_get: &[(&str, &str)] = &[
        ("host", "127.0.0.1"),
        ("accept", "text/event-stream"),
        ("cache-control", "no-store"),
        ("accept-encoding", "gzip, deflate"),
        ("connection", "keep-alive"),
        ("user-agent", "python-httpx2/2.13.1"),
        ("mcp-session-id", "0123abcd"),
        ("mcp-protocol-version", "2025-11-25"),
    ];
    let policies = tunnel_mcp::McpProfile::V2025_11_25
        .policies(tunnel_mcp::McpLimits::default())
        .expect("MCP profile");
    let mut request = http::Request::get("/mcp").version(http::Version::HTTP_11);
    for (name, value) in python_sdk_get {
        request = request.header(*name, *value);
    }
    let mut parts = request.body(()).expect("request").into_parts().0;
    strip_default_client_headers(&mut parts.headers, &policies.request.headers);
    tunnel_http_bridge::normalize::request_head(&parts, &policies.request).unwrap_or_else(
        |error| panic!("the Python SDK's standalone GET head was refused: {error:?}"),
    );
    // Nit: a header over the name bound is skipped, and the next
    // unlisted one is named instead of none.
    let policies = tunnel_mcp::McpProfile::V2025_11_25
        .policies(tunnel_mcp::McpLimits::default())
        .expect("MCP profile");
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::HeaderName::from_bytes(format!("x-{}", "a".repeat(200)).as_bytes()).unwrap(),
        http::HeaderValue::from_static("1"),
    );
    headers.insert("x-short", http::HeaderValue::from_static("1"));
    assert_eq!(
        first_unlisted_request_header(&headers, &policies.request.headers).as_deref(),
        Some("x-short")
    );
}

/// M5-C26: a stock client's default `accept` reaches `computer-v1`, which
/// does not allowlist it, as a dropped header rather than a refusal --
/// and MCP, which does allowlist it, still receives it.
#[test]
fn a_stock_accept_is_dropped_for_computer_v1_and_kept_where_allowlisted() {
    let cua = tunnel_cua::CuaProfile::ComputerV1
        .policies(tunnel_cua::CuaLimits::default())
        .expect("computer-v1 profile");
    let stock = || {
        http::Request::post("/computer")
            .version(http::Version::HTTP_2)
            .header("user-agent", "curl/8.7.1")
            .header("accept", "*/*")
            .header("content-type", "application/json")
            .header("content-length", "2")
            .body(())
            .expect("request")
            .into_parts()
            .0
    };
    assert!(
        tunnel_http_bridge::normalize::request_head(&stock(), &cua.request).is_err(),
        "the codec refuses an unlisted accept itself"
    );
    let mut stripped = stock();
    strip_default_client_headers(&mut stripped.headers, &cua.request.headers);
    assert!(!stripped.headers.contains_key("accept"));
    tunnel_http_bridge::normalize::request_head(&stripped, &cua.request)
        .unwrap_or_else(|error| panic!("a stock client's head was refused: {error:?}"));

    let mcp = tunnel_mcp::McpProfile::ALL[0]
        .policies(tunnel_mcp::McpLimits::default())
        .expect("MCP profile");
    let mut kept = stock();
    strip_default_client_headers(&mut kept.headers, &mcp.request.headers);
    assert!(
        kept.headers.contains_key("accept"),
        "a profile that allowlists accept still receives it"
    );
}

#[tokio::test]
async fn curl_style_default_headers_reach_an_mcp_export() {
    for profile in tunnel_mcp::McpProfile::ALL {
        let policies = profile
            .policies(tunnel_mcp::McpLimits::default())
            .expect("MCP profile");
        let stock = || {
            let mut request = http::Request::post("/mcp")
                .version(http::Version::HTTP_11)
                .header("host", "relay.example.test")
                .header("user-agent", "curl/8.7.1")
                .header("accept", "application/json, text/event-stream")
                .header("accept-encoding", "gzip, deflate, br, zstd")
                .header("content-type", "application/json")
                .header("content-length", "2")
                .header("mcp-protocol-version", profile.protocol_version());
            if profile == tunnel_mcp::McpProfile::V2026_07_28 {
                request = request.header("mcp-method", "tools/list");
            }
            request.body(()).expect("request").into_parts().0
        };
        let unstripped = stock();
        assert!(
            tunnel_http_bridge::normalize::request_head(&unstripped, &policies.request).is_err(),
            "{}: the codec refuses user-agent and accept-encoding themselves",
            profile.id()
        );
        let mut stripped = stock();
        strip_default_client_headers(&mut stripped.headers, &policies.request.headers);
        assert!(!stripped.headers.contains_key("user-agent"));
        assert!(!stripped.headers.contains_key("accept-encoding"));
        tunnel_http_bridge::normalize::request_head(&stripped, &policies.request).unwrap_or_else(
            |error| {
                panic!(
                    "{}: a stock client's head was refused: {error:?}",
                    profile.id()
                )
            },
        );

        // Anything else unlisted is still refused, and named.
        let mut extra = stock();
        strip_default_client_headers(&mut extra.headers, &policies.request.headers);
        extra
            .headers
            .insert("x-m6c58-probe", http::HeaderValue::from_static("synthetic"));
        let error = tunnel_http_bridge::normalize::request_head(&extra, &policies.request)
            .expect_err("an unlisted header is refused");
        let response = ingress_head_rejection(error, &extra.headers, &policies.request.headers);
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("bounded body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(body["error"]["code"], "HTTP_INVALID_HEAD", "{body}");
        assert_eq!(body["error"]["execution"], "not_dispatched", "{body}");
        assert_eq!(body["error"]["header"], "x-m6c58-probe", "{body}");
        assert!(
            !body.to_string().contains("synthetic"),
            "the value is never echoed: {body}"
        );
    }
}

/// M6-C58, the ACP profile (HTTP/2 only): the same two stock headers
/// are dropped rather than refusing the request.
#[test]
fn a_stock_clients_default_headers_reach_an_acp_export() {
    let policies = tunnel_acp::AcpProfile::HttpV1
        .policies(tunnel_acp::AcpLimits::default())
        .expect("ACP profile");
    let stock = || {
        http::Request::post(tunnel_acp::ACP_ENDPOINT_PATH)
            .version(http::Version::HTTP_2)
            .header("user-agent", "stock-client/1.0")
            .header("accept", "application/json, text/event-stream")
            .header("accept-encoding", "gzip")
            .header("content-type", "application/json")
            .header("content-length", "2")
            .body(())
            .expect("request")
            .into_parts()
            .0
    };
    assert!(tunnel_http_bridge::normalize::request_head(&stock(), &policies.request).is_err());
    let mut stripped = stock();
    strip_default_client_headers(&mut stripped.headers, &policies.request.headers);
    tunnel_http_bridge::normalize::request_head(&stripped, &policies.request)
        .unwrap_or_else(|error| panic!("a stock ACP client's head was refused: {error:?}"));
}

/// M3-46: `cache-control` is dropped for **every** http-forward profile,
/// not only the MCP 2025-11-25 one whose Python SDK client sends it: a
/// request carrying it is refused by each profile's codec on its own and
/// admitted once the ingress has dropped it.
#[test]
fn cache_control_is_dropped_for_every_http_forward_profile() {
    let mut cases: Vec<(String, tunnel_http_bridge::Profile, http::request::Parts)> = Vec::new();
    for profile in tunnel_mcp::McpProfile::ALL {
        let policies = profile
            .policies(tunnel_mcp::McpLimits::default())
            .expect("MCP profile");
        let mut request = http::Request::post("/mcp")
            .version(http::Version::HTTP_11)
            .header("accept", "application/json, text/event-stream")
            .header("content-type", "application/json")
            .header("content-length", "2")
            .header("cache-control", "no-store")
            .header("mcp-protocol-version", profile.protocol_version());
        if profile == tunnel_mcp::McpProfile::V2026_07_28 {
            request = request.header("mcp-method", "tools/list");
        }
        let parts = request.body(()).expect("request").into_parts().0;
        cases.push((profile.id().to_owned(), policies, parts));
    }
    let acp = tunnel_acp::AcpProfile::HttpV1
        .policies(tunnel_acp::AcpLimits::default())
        .expect("ACP profile");
    let parts = http::Request::post(tunnel_acp::ACP_ENDPOINT_PATH)
        .version(http::Version::HTTP_2)
        .header("accept", "application/json, text/event-stream")
        .header("content-type", "application/json")
        .header("content-length", "2")
        .header("cache-control", "no-store")
        .body(())
        .expect("request")
        .into_parts()
        .0;
    cases.push(("acp-http-v1".to_owned(), acp, parts));
    assert_eq!(cases.len(), 3, "both MCP profiles and the ACP profile");
    for (id, policies, parts) in cases {
        assert!(
            tunnel_http_bridge::normalize::request_head(&parts, &policies.request).is_err(),
            "{id}: the codec refuses cache-control on its own"
        );
        let mut stripped = parts;
        strip_default_client_headers(&mut stripped.headers, &policies.request.headers);
        assert!(!stripped.headers.contains_key("cache-control"), "{id}");
        tunnel_http_bridge::normalize::request_head(&stripped, &policies.request)
            .unwrap_or_else(|error| panic!("{id}: refused after the drop: {error:?}"));
    }
}

/// Gate 5: a service selects its profile only through the catalog
/// capability, and anything unlisted selects nothing.
#[test]
fn profiles_are_selected_only_by_a_listed_catalog_capability() {
    let exports = HttpForwardExports::new()
        .with_profile("mcp-2026-07-28", export())
        .unwrap();
    assert!(
        exports
            .select(&serde_json::json!({"http_forward_profile": "mcp-2026-07-28"}))
            .is_some()
    );
    for capabilities in [
        serde_json::json!({}),
        serde_json::json!({"operations": ["http:invoke"]}),
        serde_json::json!({"http_forward_profile": "mcp-2025-11-25"}),
        serde_json::json!({"http_forward_profile": "MCP-2026-07-28"}),
        serde_json::json!({"http_forward_profile": ["mcp-2026-07-28"]}),
        serde_json::json!({"http_forward_profile": null}),
        serde_json::json!("mcp-2026-07-28"),
    ] {
        assert!(exports.select(&capabilities).is_none(), "{capabilities}");
    }
    assert!(
        HttpForwardExports::new()
            .select(&serde_json::json!({"http_forward_profile": "mcp-2026-07-28"}))
            .is_none()
    );
    for id in ["", "MCP", "mcp 2026", "a/b", &"x".repeat(65)] {
        assert!(
            HttpForwardExports::new()
                .with_profile(id, export())
                .is_err(),
            "{id}"
        );
    }
    assert!(
        exports
            .clone()
            .with_profile("mcp-2026-07-28", export())
            .is_err()
    );
}

/// Review item 6 (resolved in gate 5): no interposer implementation
/// exists in this crate, so exports carry none unless a caller attaches
/// one explicitly, and the fixture hold is not a cargo feature that
/// workspace feature unification could enable.
#[test]
fn exports_carry_no_interposer_unless_a_fixture_attaches_one() {
    let exports = HttpForwardExports::new()
        .with_profile("mcp-2026-07-28", export())
        .unwrap();
    assert!(!exports.has_fixture_interposer());
    let selected = exports
        .select(&serde_json::json!({"http_forward_profile": "mcp-2026-07-28"}))
        .unwrap();
    assert!(!selected.has_interposer());
    let manifest = include_str!("../../../Cargo.toml");
    assert!(!manifest.contains("test-fixtures"), "the feature is gone");
}

/// A peer whose own terminal never comes, and a stream that says how it was
/// ended.
struct Unanswered {
    ended: Arc<std::sync::OnceLock<HopWriterEnd>>,
}

#[allow(clippy::manual_async_fn)]
impl PeerSendHalf for Unanswered {
    fn send_record<'a>(
        &'a mut self,
        _: &'a [&'a [u8]],
    ) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + 'a {
        async { Ok(()) }
    }

    fn finish(&mut self) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + '_ {
        async {
            let _ = self.ended.set(HopWriterEnd::Finish);
            Ok(())
        }
    }

    fn cancel(&mut self) {
        let _ = self.ended.set(HopWriterEnd::Cancel);
    }
}

#[tokio::test]
async fn owner_requires_both_fins_even_when_the_pumps_have_exited() {
    for (request, response) in [(false, false), (false, true), (true, false), (true, true)] {
        let (up, mut up_rx) = watch::channel(false);
        let (down, mut down_rx) = watch::channel(false);
        if request {
            up.send_replace(true);
        }
        if response {
            down.send_replace(true);
        }
        drop((up, down));
        assert_eq!(
            both_finished(&mut up_rx, &mut down_rx).await,
            request && response
        );
    }
    assert_eq!(owner_outcome(None, false), Outcome::Aborted);
    assert_eq!(owner_outcome(None, true), Outcome::Complete);
    assert_eq!(
        owner_outcome(Some(OutboundEnd::CarrierClosed), true),
        Outcome::Aborted
    );
}

#[tokio::test(start_paused = true)]
async fn dropping_a_peer_hop_releases_credit_even_during_flush() {
    for during_flush in [false, true] {
        let ended = Arc::default();
        let send = Unanswered {
            ended: Arc::clone(&ended),
        };
        let aggregate = unshared_aggregate();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
        let (mut writer, reader, hop) =
            spawn_peer_hop(send, Stalled, deadline, Arc::clone(&aggregate));
        writer
            .data(Bytes::from_static(b"held"))
            .await
            .expect("data");
        assert!(aggregate.current().0 > 0);
        // The owner's pause relay keeps the command channel open.
        let _pauser = writer.pauser();
        drop((writer, reader));

        if during_flush {
            assert!(
                tokio::time::timeout(
                    Duration::from_millis(1),
                    hop.finish(Duration::from_secs(10)),
                )
                .await
                .is_err()
            );
        } else {
            drop(hop);
        }

        // A sibling must be able to use the entire budget again.
        let budget = HOP_AGGREGATE_BYTES as u64;
        assert!(
            aggregate
                .acquire_send(budget, tokio::time::sleep(Duration::from_secs(1)))
                .await
        );
        aggregate.release_send(budget);
        assert_eq!(ended.get(), Some(&HopWriterEnd::Cancel));
        assert_eq!(aggregate.current(), (0, 0));
    }
}

/// A queued application FIN can still fail at the writer or in the
/// transport's local finish. Neither proves delivery at the other end.
#[tokio::test(start_paused = true)]
async fn leaving_peer_writers_report_local_send_finish_and_timeout_failures() {
    #[derive(Clone, Copy)]
    enum Fault {
        Record,
        Finish,
        Stalled,
    }

    #[allow(clippy::manual_async_fn)]
    impl PeerSendHalf for Fault {
        fn send_record<'a>(
            &'a mut self,
            _: &'a [&'a [u8]],
        ) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + 'a {
            async move {
                if matches!(self, Self::Record) {
                    Err(PeerRuntimeError::Transport(PeerTransportError::Cancelled))
                } else {
                    Ok(())
                }
            }
        }

        fn finish(&mut self) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + '_ {
            async move {
                match self {
                    Self::Record => panic!("a failed record must cancel the stream"),
                    Self::Finish => Err(PeerRuntimeError::Transport(PeerTransportError::GoAway)),
                    Self::Stalled => std::future::pending().await,
                }
            }
        }

        fn cancel(&mut self) {}
    }

    for tracked in [false, true] {
        let peers = HopAggregates::default();
        if tracked {
            peers.track_responses();
        }
        for (fault, expected) in [
            (Fault::Record, PeerFaultCause::TransportCancelled),
            (Fault::Finish, PeerFaultCause::TransportGoAway),
            (Fault::Stalled, PeerFaultCause::TransportTimeout),
        ] {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
            let (mut writer, _reader, hop) =
                spawn_peer_hop(fault, Stalled, deadline, unshared_aggregate());
            writer.finish().await.expect("queue terminal");
            drop(writer);
            let result = timeout(RELAY_TERMINAL_GRACE * 3, hop.finish_owner(&peers))
                .await
                .expect("existing finish bound");
            assert_eq!(result, tracked.then_some(expected));
        }
        assert_eq!(peers.response_failures(), tracked.then_some(3));
    }
}

#[tokio::test(start_paused = true)]
async fn a_whole_direction_is_finished_though_its_peer_never_ends_the_other() {
    for whole in [true, false] {
        let ended = Arc::default();
        let send = Unanswered {
            ended: Arc::clone(&ended),
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
        let (mut writer, _reader, hop) =
            spawn_peer_hop(send, Stalled, deadline, unshared_aggregate());
        if whole {
            writer.finish().await.expect("fin");
            drop(writer);
        } else {
            // Still held by whoever writes, and not done.
            std::mem::forget(writer);
        }
        hop.finish(RELAY_TERMINAL_GRACE).await;
        let expected = [HopWriterEnd::Cancel, HopWriterEnd::Finish][usize::from(whole)];
        assert_eq!(ended.get(), Some(&expected));
    }
}

/// An in-memory peer request direction.  The "network" is unbounded:
/// only the hop credit and the per-peer aggregate may bound it.
struct FakeSend {
    tx: mpsc::UnboundedSender<Vec<u8>>,
}

#[allow(clippy::manual_async_fn)]
impl PeerSendHalf for FakeSend {
    fn send_record<'a>(
        &'a mut self,
        parts: &'a [&'a [u8]],
    ) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + 'a {
        let sent = self.tx.send(parts.concat());
        async move { sent.map_err(|_| PeerRuntimeError::Closed) }
    }

    fn finish(&mut self) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + '_ {
        async { Ok(()) }
    }

    fn cancel(&mut self) {}
}

struct FakeRecv {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    budget: StreamBudget,
}

#[allow(clippy::manual_async_fn)]
impl PeerRecvHalf for FakeRecv {
    fn recv_record(
        &mut self,
        _deadline: tokio::time::Instant,
    ) -> impl Future<Output = Result<Option<PeerRecord>, PeerRuntimeError>> + Send + '_ {
        async move {
            match self.rx.recv().await {
                Some(body) => Ok(Some(
                    self.budget
                        .record_from_slice(PeerRecordKind::ConsumerChunk, &body)?,
                )),
                None => Ok(None),
            }
        }
    }

    fn cancel(&mut self) {}
}

struct HopPair {
    receiver_reader: PeerHopReader,
    _sender: PeerHop,
    _receiver: PeerHop,
    _sender_reader: PeerHopReader,
    _receiver_writer: PeerHopWriter,
}

fn hop_pair(
    send_aggregate: &Arc<HopAggregate>,
    receive_aggregate: &Arc<HopAggregate>,
) -> (PeerHopWriter, HopPair) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3_600);
    let (forward_tx, forward_rx) = mpsc::unbounded_channel();
    let (back_tx, back_rx) = mpsc::unbounded_channel();
    let connection = tunnel_cluster::peer_frame::ConnectionBudget::new();
    let (sender_writer, sender_reader, sender) = spawn_peer_hop(
        FakeSend { tx: forward_tx },
        FakeRecv {
            rx: back_rx,
            budget: connection.open_stream().expect("stream"),
        },
        deadline,
        Arc::clone(send_aggregate),
    );
    let (receiver_writer, receiver_reader, receiver) = spawn_peer_hop(
        FakeSend { tx: back_tx },
        FakeRecv {
            rx: forward_rx,
            budget: connection.open_stream().expect("stream"),
        },
        deadline,
        Arc::clone(receive_aggregate),
    );
    (
        sender_writer,
        HopPair {
            receiver_reader,
            _sender: sender,
            _receiver: receiver,
            _sender_reader: sender_reader,
            _receiver_writer: receiver_writer,
        },
    )
}

const STREAMS: usize = 40;
const CHUNKS: usize = 8;
const CHUNK: usize = 65_528;

/// Saturate `STREAMS` hops to one peer whose receivers do not read, and
/// return the peak in-flight and queued aggregate bytes.
async fn saturate(limit: usize) -> (u64, u64, Vec<HopPair>, Vec<JoinHandle<bool>>) {
    let send_aggregate = HopAggregate::new(limit);
    let receive_aggregate = HopAggregate::new(limit);
    let mut pairs = Vec::new();
    let mut writers = Vec::new();
    for _ in 0..STREAMS {
        let (mut writer, pair) = hop_pair(&send_aggregate, &receive_aggregate);
        writers.push(tokio::spawn(async move {
            for _ in 0..CHUNKS {
                if writer.data(Bytes::from(vec![7u8; CHUNK])).await.is_err() {
                    return false;
                }
            }
            writer.finish().await.is_ok()
        }));
        pairs.push(pair);
    }
    // Virtual time: every task is blocked on credit once this elapses.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let (sent, _) = send_aggregate.current();
    let (_, queued) = receive_aggregate.current();
    (sent, queued, pairs, writers)
}

#[tokio::test(start_paused = true)]
async fn many_saturated_http_hops_to_one_peer_share_one_connection_bound() {
    let window = PEER_HOP_WINDOW_BYTES as u64;
    // Red: without the shared bound every stream fills its own window,
    // which on one connection exceeds the per-direction share of the
    // 8 MiB ceiling.
    let (unbounded_sent, _, pairs, writers) = saturate(usize::MAX / 4).await;
    assert!(
        unbounded_sent > HOP_AGGREGATE_BYTES as u64,
        "control run must exceed the aggregate: {unbounded_sent}"
    );
    for writer in writers {
        writer.abort();
    }
    drop(pairs);

    // Green: the shared bound holds for the sender and the receiver.
    let (sent, queued, pairs, writers) = saturate(HOP_AGGREGATE_BYTES).await;
    assert!(sent <= HOP_AGGREGATE_BYTES as u64, "sent {sent}");
    assert!(queued <= HOP_AGGREGATE_BYTES as u64, "queued {queued}");
    assert!(
        sent + window > HOP_AGGREGATE_BYTES as u64,
        "the bound was reached, not met vacuously: {sent}"
    );
    // Draining every receiver lets every blocked writer finish: the
    // bound is backpressure, not failure.
    let mut readers = Vec::new();
    for pair in pairs {
        readers.push(tokio::spawn(async move {
            // Move the whole pair: dropping its other halves would reset
            // the stream.
            let mut pair = pair;
            let mut bytes = 0usize;
            loop {
                match pair.receiver_reader.next().await {
                    CarrierEvent::Data(data) => bytes += data.len(),
                    CarrierEvent::Fin => return bytes,
                    other => panic!("unexpected hop event {other:?}"),
                }
            }
        }));
    }
    for writer in writers {
        assert!(writer.await.expect("join"), "every write completed");
    }
    for reader in readers {
        assert_eq!(reader.await.expect("join"), CHUNKS * CHUNK);
    }
}

#[test]
fn hop_records_round_trip_and_reject_mutations() {
    for record in [
        HopRecord::Data(Bytes::from_static(b"synthetic")),
        HopRecord::Fin,
        HopRecord::Reset(ResetDetail {
            code: HttpErrorCode::Cancelled,
            execution: Execution::Dispatched,
        }),
        HopRecord::Reset(ResetDetail {
            code: HttpErrorCode::DeadlineExceeded,
            execution: Execution::NotDispatched,
        }),
        HopRecord::Credit {
            bytes: 196_608,
            records: 3,
        },
    ] {
        assert_eq!(decode_hop(encode_hop(&record)), Some(record));
    }
    assert_eq!(decode_hop(Vec::new()), None);
    assert_eq!(decode_hop(vec![TAG_DATA]), None);
    assert_eq!(decode_hop(vec![TAG_FIN, 0]), None);
    assert_eq!(decode_hop(vec![9]), None);
    // An unregistered reason, or one that disagrees with the detail, is
    // not a private extension: it is rejected.
    let mut reset = encode_hop(&HopRecord::Reset(ResetDetail {
        code: HttpErrorCode::Cancelled,
        execution: Execution::Unknown,
    }));
    reset[1..3].copy_from_slice(&reset_reason::ADAPTER_FAILURE.to_be_bytes());
    assert_eq!(decode_hop(reset.clone()), None);
    reset[1..3].copy_from_slice(&9_999u16.to_be_bytes());
    assert_eq!(decode_hop(reset.clone()), None);
    let oversized = vec![TAG_DATA; MAX_CONSUMER_PEER_BODY + 1];
    assert_eq!(decode_hop(oversized), None);
}

/// M6-C213: the owner's `Refused` hop record round-trips each code the
/// actor publishes; an index outside the table, a missing or extra byte,
/// or a code the table does not name does not decode (the receiving
/// relay then treats the hop as lost, the pre-M6-C213 answer).
#[test]
fn m6c213_refused_hop_records_round_trip_only_known_codes() {
    for code in HOP_REFUSAL_CODES {
        let record = HopRecord::Refused(code);
        assert_eq!(decode_hop(encode_hop(&record)), Some(record));
    }
    assert_eq!(decode_hop(vec![TAG_REFUSED]), None);
    assert_eq!(decode_hop(vec![TAG_REFUSED, 4]), None);
    assert_eq!(decode_hop(vec![TAG_REFUSED, 0, 0]), None);
    assert_eq!(
        decode_hop(encode_hop(&HopRecord::Refused("AUTHORIZATION_REVOKED"))),
        None
    );
}

/// Two in-memory hops: the sending writer, and the receiving pair.
fn refusal_hop_pair() -> (PeerHopWriter, HopPair) {
    let aggregate = HopAggregate::new(HOP_AGGREGATE_BYTES);
    hop_pair(&aggregate, &aggregate)
}

/// M6-C213: an owner writer that holds a published refusal sends it before
/// its RESET, and the receiving hop records it before the RESET reaches
/// its reader; without a refusal the RESET goes alone.
#[tokio::test]
async fn m6c213_an_owner_reset_of_a_refused_stream_carries_the_refusal() {
    for refusal in [Some("DEVICE_REJECTED"), None] {
        let (writer, mut pair) = refusal_hop_pair();
        let published = crate::actor::StreamOpenRefusal::default();
        if let Some(code) = refusal {
            published.set(code).expect("set once");
        }
        let mut writer = writer.with_open_refusal(published);
        writer
            .reset(ResetDetail {
                code: HttpErrorCode::StreamInterrupted,
                execution: Execution::Unknown,
            })
            .await;
        assert!(matches!(
            pair.receiver_reader.next().await,
            CarrierEvent::Reset(_)
        ));
        assert_eq!(
            pair._receiver.open_refusal_handle().get().copied(),
            refusal,
            "{refusal:?}"
        );
    }
}

/// An ingress of an older version, or one that does not open a call once
/// more, gets the refusal that it knows.
#[tokio::test]
async fn wait05_only_an_ingress_that_reopens_hears_of_a_late_offer() {
    use crate::actor::OFFER_EXPIRED_CODE;
    for (reopens, told) in [(true, OFFER_EXPIRED_CODE), (false, "DEVICE_REJECTED")] {
        let (writer, mut pair) = refusal_hop_pair();
        let published = crate::actor::StreamOpenRefusal::default();
        published.set(OFFER_EXPIRED_CODE).expect("set once");
        let writer = writer.with_open_refusal(published);
        let mut writer = writer.with_peer_reopens(reopens);
        writer
            .reset(ResetDetail {
                code: HttpErrorCode::StreamInterrupted,
                execution: Execution::Unknown,
            })
            .await;
        let _ = pair.receiver_reader.next().await;
        let heard = pair._receiver.open_refusal_handle().get().copied();
        assert_eq!(heard, Some(told));
    }
    // The consumer reads the same answer for both.
    for code in [OFFER_EXPIRED_CODE, "DEVICE_REJECTED"] {
        let answer = open_refusal_response(Some(code)).expect("an answer");
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        let late = answer.extensions().get::<OfferExpired>().is_some();
        assert_eq!(late, code == OFFER_EXPIRED_CODE);
        assert_eq!(
            crate::http::open_refusal_close(Some(code)).map(|close| close.1),
            Some("DEVICE_REJECTED")
        );
    }
}

/// A forwarded request can leave before its OPENED, so the exit's reset
/// of the early bytes can come before the refusal that explains it. The
/// owner waits for that refusal only while the OPENED has yet to come,
/// and with one deadline for all its waits.
#[tokio::test(start_paused = true)]
async fn wait02_only_an_undecided_early_request_waits_for_its_refusal() {
    use crate::actor::{StreamOpenRefusal, UndecidedOpen};
    #[derive(Clone, Copy, Debug)]
    enum Then {
        Refused,
        Opened,
        Nothing,
    }
    let half = RESULT_STATUS_GRACE / 2;
    let told = Some("DEVICE_REJECTED");
    for (early, status_wait, then, expected, waited) in [
        // Reservations off, or no offer: no early bytes, so no wait.
        (false, Duration::ZERO, Then::Nothing, None, Duration::ZERO),
        // A real late refusal.
        (true, Duration::ZERO, Then::Refused, told, half),
        // The OPENED comes meanwhile: the reset had another cause.
        (true, Duration::ZERO, Then::Opened, None, half),
        (
            true,
            Duration::ZERO,
            Then::Nothing,
            None,
            RESULT_STATUS_GRACE,
        ),
        // The wait for a status before it has used up some of the time.
        (true, half, Then::Nothing, None, half),
    ] {
        let case = format!("early {early}, {status_wait:?} used, {then:?}");
        let (writer, mut pair) = refusal_hop_pair();
        let refusal = StreamOpenRefusal::default();
        let undecided = early.then(|| UndecidedOpen::new(&refusal));
        let _ = refusal.grace_ends();
        tokio::time::sleep(status_wait).await;
        let later = Arc::clone(&refusal);
        let decision = tokio::spawn(async move {
            tokio::time::sleep(half).await;
            match then {
                Then::Refused => later.set("DEVICE_REJECTED").expect("set once"),
                Then::Opened => drop(undecided),
                // As when the session still knows nothing.
                Then::Nothing => std::mem::forget(undecided),
            }
        });
        let started = tokio::time::Instant::now();
        let mut writer = writer.with_open_refusal(refusal);
        writer
            .reset(ResetDetail {
                code: HttpErrorCode::StreamInterrupted,
                execution: Execution::Unknown,
            })
            .await;
        assert!(
            started.elapsed().abs_diff(waited) < Duration::from_millis(5),
            "{case}"
        );
        assert!(matches!(
            pair.receiver_reader.next().await,
            CarrierEvent::Reset(_)
        ));
        let sent = pair._receiver.open_refusal_handle().get().copied();
        assert_eq!(sent, expected, "{case}");
        decision.await.expect("join");
    }
    // Already open when the reset comes.
    let refusal = StreamOpenRefusal::default();
    drop(UndecidedOpen::new(&refusal));
    let started = tokio::time::Instant::now();
    assert_eq!(refusal.wait().await, None);
    assert_eq!(started.elapsed(), Duration::ZERO);
}

/// The refusal also ends the wait for a status that will not come.
#[tokio::test(start_paused = true)]
async fn wait02_a_refusal_ends_the_wait_for_a_status() {
    let (_tx, mut status) = watch::channel(None);
    let refusal = crate::actor::StreamOpenRefusal::default();
    let started = tokio::time::Instant::now();
    let reason = reset_reason::PROTOCOL;
    let _ = tokio::join!(detail_with_status(reason, &mut status, &refusal), async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        refusal.set("DEVICE_REJECTED").expect("set once");
    });
    assert!(started.elapsed() < Duration::from_millis(30));
}

/// M6-C213 control (Opus review of #237): DATA or FIN after a `Refused`
/// record is a protocol violation too.  The receiving hop delivers no
/// DATA and ends `Closed`, so a device head can never follow a recorded
/// refusal to the consumer.
#[tokio::test]
async fn m6c213_data_or_fin_after_a_refusal_is_a_violation() {
    for then_fin in [false, true] {
        let (mut writer, mut pair) = refusal_hop_pair();
        let _ = writer
            .commands
            .send(HopCommand::Record(encode_hop(&HopRecord::Refused(
                "DEVICE_REJECTED",
            ))))
            .await;
        if then_fin {
            writer.finish().await.expect("fin");
        } else {
            writer
                .data(Bytes::from_static(b"synthetic"))
                .await
                .expect("data");
        }
        let event = tokio::time::timeout(Duration::from_secs(2), pair.receiver_reader.next()).await;
        assert!(
            matches!(event, Ok(CarrierEvent::Closed)),
            "then_fin={then_fin}: {event:?}"
        );
    }
}

/// M6-C213 compatibility: a relay built before M6-C213 does not decode
/// tag 6.  Its reader treats an undecodable record as a lost hop and ends
/// `Closed`, which its bridge answers `HTTP_STREAM_INTERRUPTED`/`unknown`
/// -- the answer it gave a refused stream anyway.  Simulated with a tag
/// this build does not decode either.
#[tokio::test]
async fn m6c213_an_undecodable_hop_record_is_a_lost_hop() {
    let (writer, mut pair) = refusal_hop_pair();
    let _ = writer.commands.send(HopCommand::Record(vec![7, 0])).await;
    let event = tokio::time::timeout(Duration::from_secs(2), pair.receiver_reader.next()).await;
    assert!(matches!(event, Ok(CarrierEvent::Closed)), "{event:?}");
}

/// M6-C213 control (Opus review of #237): a recorded refusal replaces
/// only the bridge's own failure head, never a device head.
#[test]
fn m6c213_a_refusal_never_replaces_a_device_head() {
    let device_head = axum::http::Response::builder()
        .status(StatusCode::OK)
        .body(())
        .expect("head");
    assert!(forwarded_refusal_response(&device_head, Some("DEVICE_REJECTED")).is_none());
    let mut bridge_failure = axum::http::Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .body(())
        .expect("head");
    bridge_failure.extensions_mut().insert(GatewayError {
        code: HttpErrorCode::StreamInterrupted,
        execution: Execution::Unknown,
    });
    assert!(forwarded_refusal_response(&bridge_failure, Some("DEVICE_REJECTED")).is_some());
    assert!(forwarded_refusal_response(&bridge_failure, None).is_none());
}

/// M6-C213 control: a `Refused` record after DATA is a protocol violation,
/// not a refusal: the receiving hop ends `Closed` and records nothing, so
/// a device head that already reached the consumer is never replaced.
#[tokio::test]
async fn m6c213_a_refusal_after_data_is_not_recorded() {
    let (mut writer, mut pair) = refusal_hop_pair();
    writer
        .data(Bytes::from_static(b"synthetic"))
        .await
        .expect("data");
    let _ = writer
        .commands
        .send(HopCommand::Record(encode_hop(&HopRecord::Refused(
            "DEVICE_REJECTED",
        ))))
        .await;
    assert!(matches!(
        pair.receiver_reader.next().await,
        CarrierEvent::Data(_)
    ));
    // Bounded: a reader that accepted the late refusal would wait for
    // an event that never comes.
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), pair.receiver_reader.next()).await,
        Ok(CarrierEvent::Closed)
    ));
    assert_eq!(pair._receiver.open_refusal_handle().get(), None);
}

#[test]
fn export_path_uses_the_raw_target_after_the_http_segment() {
    let uri = http::Uri::from_static("/v1/devices/d/services/s/http/upload?x=1");
    assert_eq!(export_path(&uri).as_deref(), Some("/upload"));
    let encoded = http::Uri::from_static("/v1/devices/d/services/s/http/a%2Fb");
    assert_eq!(export_path(&encoded).as_deref(), Some("/a%2Fb"));
    let other = http::Uri::from_static("/v1/devices/d/services/s/httpx/upload");
    assert_eq!(export_path(&other), None);
}

fn proxy_headers(exit_node_id: Uuid, service_id: Uuid) -> http::HeaderMap {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        tunnel_http_forward::proxy::EXIT_NODE_ID,
        http::HeaderValue::from_str(&exit_node_id.to_string()).unwrap(),
    );
    headers.insert(
        tunnel_http_forward::proxy::SERVICE_ID,
        http::HeaderValue::from_str(&service_id.to_string()).unwrap(),
    );
    headers
}

fn proxy_group_headers(group_id: Uuid, service_id: Uuid) -> http::HeaderMap {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID,
        http::HeaderValue::from_str(&group_id.to_string()).unwrap(),
    );
    headers.insert(
        tunnel_http_forward::proxy::SERVICE_ID,
        http::HeaderValue::from_str(&service_id.to_string()).unwrap(),
    );
    headers
}

#[test]
fn http_proxy_target_requires_exact_ids_and_preserves_path_query() {
    let exit_node_id = Uuid::from_u128(0x1111);
    let service_id = Uuid::from_u128(0x2222);
    let target = parse_http_proxy_target(
        &http::Method::GET,
        http::Version::HTTP_11,
        &http::Uri::from_static("/original/path?foo=bar&foo=baz"),
        &proxy_headers(exit_node_id, service_id),
    )
    .expect("valid proxy target");
    assert_eq!(target.selector, HttpProxySelector::ExitNode(exit_node_id));
    assert_eq!(target.service_id, service_id);
    assert_eq!(target.path_and_query, "/original/path?foo=bar&foo=baz");
}

#[test]
fn http_proxy_target_accepts_one_group_selector() {
    let group_id = Uuid::from_u128(0x1111);
    let service_id = Uuid::from_u128(0x2222);
    let target = parse_http_proxy_target(
        &http::Method::GET,
        http::Version::HTTP_11,
        &http::Uri::from_static("/original/path"),
        &proxy_group_headers(group_id, service_id),
    )
    .expect("valid group proxy target");
    assert_eq!(target.selector, HttpProxySelector::Group(group_id));
    assert_eq!(target.service_id, service_id);
}

#[test]
fn http2_proxy_target_ignores_pseudo_field_authority_and_scheme() {
    let exit_node_id = Uuid::from_u128(0x1111);
    let service_id = Uuid::from_u128(0x2222);
    let target = parse_http_proxy_target(
        &http::Method::GET,
        http::Version::HTTP_2,
        &http::Uri::from_static("https://relay.example/original/path?foo=bar"),
        &proxy_headers(exit_node_id, service_id),
    )
    .expect("HTTP/2 pseudo-fields are not an upstream override");
    assert_eq!(target.path_and_query, "/original/path?foo=bar");
}

#[test]
fn http_proxy_target_rejects_missing_duplicate_and_malformed_ids() {
    let exit_node_id = Uuid::from_u128(0x1111);
    let service_id = Uuid::from_u128(0x2222);
    let uri = http::Uri::from_static("/");

    let mut missing = http::HeaderMap::new();
    missing.insert(
        tunnel_http_forward::proxy::EXIT_NODE_ID,
        http::HeaderValue::from_str(&exit_node_id.to_string()).unwrap(),
    );
    assert_eq!(
        parse_http_proxy_target(&http::Method::GET, http::Version::HTTP_11, &uri, &missing),
        Err(HttpProxyTargetError::MissingHeader)
    );

    let mut duplicate_client = proxy_headers(exit_node_id, service_id);
    duplicate_client.append(
        tunnel_http_forward::proxy::EXIT_NODE_ID,
        http::HeaderValue::from_str(&exit_node_id.to_string()).unwrap(),
    );
    assert_eq!(
        parse_http_proxy_target(
            &http::Method::GET,
            http::Version::HTTP_11,
            &uri,
            &duplicate_client,
        ),
        Err(HttpProxyTargetError::DuplicateHeader)
    );

    let mut duplicate_service = proxy_headers(exit_node_id, service_id);
    duplicate_service.append(
        tunnel_http_forward::proxy::SERVICE_ID,
        http::HeaderValue::from_str(&service_id.to_string()).unwrap(),
    );
    assert_eq!(
        parse_http_proxy_target(
            &http::Method::GET,
            http::Version::HTTP_11,
            &uri,
            &duplicate_service,
        ),
        Err(HttpProxyTargetError::DuplicateHeader)
    );

    let mut malformed_client = proxy_headers(exit_node_id, service_id);
    malformed_client.insert(
        tunnel_http_forward::proxy::EXIT_NODE_ID,
        http::HeaderValue::from_static("not-a-uuid"),
    );
    assert_eq!(
        parse_http_proxy_target(
            &http::Method::GET,
            http::Version::HTTP_11,
            &uri,
            &malformed_client,
        ),
        Err(HttpProxyTargetError::MalformedHeader)
    );

    let mut malformed_service = proxy_headers(exit_node_id, service_id);
    malformed_service.insert(
        tunnel_http_forward::proxy::SERVICE_ID,
        http::HeaderValue::from_static("not-a-uuid"),
    );
    assert_eq!(
        parse_http_proxy_target(
            &http::Method::GET,
            http::Version::HTTP_11,
            &uri,
            &malformed_service,
        ),
        Err(HttpProxyTargetError::MalformedHeader)
    );
}

#[test]
fn http_proxy_target_rejects_destination_overrides_and_non_origin_requests() {
    let exit_node_id = Uuid::from_u128(0x1111);
    let service_id = Uuid::from_u128(0x2222);
    let uri = http::Uri::from_static("/");

    for name in ["x-destination-host", "x-destination-scheme"] {
        let mut headers = proxy_headers(exit_node_id, service_id);
        headers.insert(name, http::HeaderValue::from_static("override"));
        assert_eq!(
            parse_http_proxy_target(&http::Method::GET, http::Version::HTTP_11, &uri, &headers,),
            Err(HttpProxyTargetError::InvalidTarget),
            "unsupported override {name} must be rejected"
        );
    }

    let mut upgrade = proxy_headers(exit_node_id, service_id);
    upgrade.insert(
        http::header::UPGRADE,
        http::HeaderValue::from_static("websocket"),
    );
    assert_eq!(
        parse_http_proxy_target(&http::Method::GET, http::Version::HTTP_11, &uri, &upgrade,),
        Err(HttpProxyTargetError::InvalidTarget)
    );

    let mut connection_upgrade = proxy_headers(exit_node_id, service_id);
    connection_upgrade.insert(
        http::header::CONNECTION,
        http::HeaderValue::from_static("keep-alive, Upgrade"),
    );
    assert_eq!(
        parse_http_proxy_target(
            &http::Method::GET,
            http::Version::HTTP_11,
            &uri,
            &connection_upgrade,
        ),
        Err(HttpProxyTargetError::InvalidTarget)
    );

    assert_eq!(
        parse_http_proxy_target(
            &http::Method::CONNECT,
            http::Version::HTTP_11,
            &uri,
            &proxy_headers(exit_node_id, service_id),
        ),
        Err(HttpProxyTargetError::InvalidTarget)
    );
    assert_eq!(
        parse_http_proxy_target(
            &http::Method::GET,
            http::Version::HTTP_11,
            &http::Uri::from_static("http://upstream.example/path"),
            &proxy_headers(exit_node_id, service_id),
        ),
        Err(HttpProxyTargetError::InvalidTarget)
    );
    assert_eq!(
        parse_http_proxy_target(
            &http::Method::GET,
            http::Version::HTTP_11,
            &http::Uri::from_static("*"),
            &proxy_headers(exit_node_id, service_id),
        ),
        Err(HttpProxyTargetError::InvalidTarget)
    );
}

#[test]
fn http_proxy_target_rejects_group_selector_conflicts_duplicates_and_nil() {
    let exit_node_id = Uuid::from_u128(0x1111);
    let group_id = Uuid::from_u128(0x2222);
    let service_id = Uuid::from_u128(0x3333);
    let uri = http::Uri::from_static("/");

    let mut both = proxy_headers(exit_node_id, service_id);
    both.insert(
        tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID,
        http::HeaderValue::from_str(&group_id.to_string()).unwrap(),
    );
    assert_eq!(
        parse_http_proxy_target(&http::Method::GET, http::Version::HTTP_11, &uri, &both),
        Err(HttpProxyTargetError::InvalidTarget)
    );

    let mut duplicate_group = proxy_group_headers(group_id, service_id);
    duplicate_group.append(
        tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID,
        http::HeaderValue::from_str(&group_id.to_string()).unwrap(),
    );
    assert_eq!(
        parse_http_proxy_target(
            &http::Method::GET,
            http::Version::HTTP_11,
            &uri,
            &duplicate_group,
        ),
        Err(HttpProxyTargetError::DuplicateHeader)
    );

    let mut malformed_group = proxy_group_headers(group_id, service_id);
    malformed_group.insert(
        tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID,
        http::HeaderValue::from_static("not-a-uuid"),
    );
    assert_eq!(
        parse_http_proxy_target(
            &http::Method::GET,
            http::Version::HTTP_11,
            &uri,
            &malformed_group,
        ),
        Err(HttpProxyTargetError::MalformedHeader)
    );

    let nil_group = proxy_group_headers(Uuid::nil(), service_id);
    assert_eq!(
        parse_http_proxy_target(&http::Method::GET, http::Version::HTTP_11, &uri, &nil_group,),
        Err(HttpProxyTargetError::InvalidTarget)
    );
}

#[test]
fn http_proxy_mode_is_exactly_one_profile_and_headers_are_detected() {
    let proxy = HttpForwardExports::new()
        .with_profile(tunnel_http_forward::proxy::PROFILE_ID, export())
        .expect("valid proxy profile");
    assert!(is_http_proxy_only(&proxy));

    let normal = HttpForwardExports::new()
        .with_profile("mcp-2026-07-28", export())
        .expect("valid normal profile");
    assert!(!is_http_proxy_only(&normal));

    let mixed = HttpForwardExports::new()
        .with_profile(tunnel_http_forward::proxy::PROFILE_ID, export())
        .and_then(|exports| exports.with_profile("mcp-2026-07-28", export()))
        .expect("valid mixed profile set");
    assert!(!is_http_proxy_only(&mixed));

    let exit_node_id = Uuid::from_u128(0x1111);
    let service_id = Uuid::from_u128(0x2222);
    assert!(has_http_proxy_headers(&proxy_headers(
        exit_node_id,
        service_id
    )));
    assert!(has_http_proxy_headers(&proxy_group_headers(
        Uuid::from_u128(0x3333),
        service_id,
    )));
    assert!(!has_http_proxy_headers(&http::HeaderMap::new()));
    let mut old_override = http::HeaderMap::new();
    old_override.insert("x-destination-host", http::HeaderValue::from_static("host"));
    assert!(has_http_proxy_headers(&old_override));
}

#[test]
fn fixed_proxy_mounts_are_disjoint_from_reserved_routes_and_each_other() {
    use tunnel_http_forward::proxy::{PROFILE_ID, policies};
    let export = HttpForwardExport::new(
        Arc::new(policies(1024, 2048).unwrap()),
        BridgeConfig::default(),
    );
    let exports = HttpForwardExports::new()
        .with_profile(PROFILE_ID, export)
        .unwrap();
    let first = HttpProxyMount::new(
        "/internal/services/",
        Uuid::from_u128(1),
        Uuid::from_u128(2),
    )
    .unwrap();
    let exports = exports.with_proxy_mount(first.clone()).unwrap();
    assert_eq!(exports.proxy_mounts().len(), 1);

    for prefix in [
        "/v1/devices/",
        "/readyz/",
        "/.well-known/oauth/",
        "/internal//services/",
        "/internal/../services/",
        "/internal%2fservices/",
    ] {
        assert!(
            HttpProxyMount::new(prefix, Uuid::from_u128(3), Uuid::from_u128(4)).is_err(),
            "{prefix} must not be a mount"
        );
    }
    for prefix in ["/internal/services/private/", "/internal/"] {
        let overlap = HttpProxyMount::new(prefix, Uuid::from_u128(3), Uuid::from_u128(4))
            .expect("a valid prefix before checking overlaps");
        assert!(exports.clone().with_proxy_mount(overlap).is_err());
    }
    assert!(HttpProxyMount::new("/safe/", Uuid::nil(), Uuid::from_u128(5)).is_err());
}

#[test]
fn fixed_proxy_mount_strips_once_and_refuses_ambiguous_or_overridden_paths() {
    let mount = HttpProxyMount::new(
        "/internal/services/",
        Uuid::from_u128(1),
        Uuid::from_u128(2),
    )
    .unwrap();
    let request = |uri: &str| {
        http::Request::builder()
            .uri(uri)
            .body(axum::body::Body::empty())
            .unwrap()
    };
    assert_eq!(
        fixed_mount_path(&mount, &request("/internal/services/")),
        Ok("/".to_owned())
    );
    assert_eq!(
        fixed_mount_path(
            &mount,
            &request("/internal/services/v1/users?view=compact%2Ffull")
        ),
        Ok("/v1/users?view=compact%2Ffull".to_owned())
    );
    for uri in [
        "/internal/services/../users",
        "/internal/services/%2e%2e/users",
        "/internal/services/.%2E/users",
        "/internal/services/%252e%252e/users",
        "/internal/services/a%2fb",
        "/internal/services/a//b",
        "/internal/services/a%5cb",
        "/other/path",
    ] {
        assert!(fixed_mount_path(&mount, &request(uri)).is_err(), "{uri}");
    }
    for name in [
        tunnel_http_forward::proxy::EXIT_NODE_ID,
        tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID,
        tunnel_http_forward::proxy::SERVICE_ID,
        tunnel_http_forward::proxy::WORKLOAD_AUTHORIZATION,
        "x-destination-host",
        "x-destination-scheme",
        "x-client-id",
        "x-client-group-id",
        "proxy-authorization",
        "sec-websocket-key",
    ] {
        let mut request = request("/internal/services/safe");
        request
            .headers_mut()
            .insert(name, http::HeaderValue::from_static("synthetic"));
        assert!(fixed_mount_path(&mount, &request).is_err(), "{name}");
    }
    let mut addressed = request("/internal/services/safe");
    addressed
        .extensions_mut()
        .insert(tunnel_http_bridge::Addressed {
            device_id: Uuid::from_u128(3).to_string(),
            service_id: Uuid::from_u128(4).to_string(),
            bearer: Arc::from("synthetic-bearer"),
            ended: tokio_util::sync::CancellationToken::new(),
            held: None,
            relays: None,
        });
    assert!(fixed_mount_path(&mount, &addressed).is_err());
    let mut connect = request("/internal/services/safe");
    *connect.method_mut() = http::Method::CONNECT;
    assert!(fixed_mount_path(&mount, &connect).is_err());
    let mut upgraded = request("/internal/services/safe");
    upgraded.headers_mut().insert(
        http::header::CONNECTION,
        http::HeaderValue::from_static("upgrade"),
    );
    assert!(fixed_mount_path(&mount, &upgraded).is_err());
}

#[test]
fn fixed_proxy_policy_ignores_service_credential_and_widening_opt_ins() {
    use tunnel_http_forward::proxy::{Options, PROFILE_ID, policies};
    let export = HttpForwardExport::new(
        Arc::new(policies(1024, 2048).unwrap()),
        BridgeConfig::default()
            .with_deadline(Duration::from_secs(30))
            .unwrap(),
    );
    let exports = HttpForwardExports::new()
        .with_profile(PROFILE_ID, export)
        .unwrap();
    let capabilities = serde_json::json!({
        "http_forward_profile": PROFILE_ID,
        "forward_authorization": true,
        "proxy_options": Options {
            pass_through: true,
            websockets: true,
            connect: true,
            cookies: true,
            request_headers: vec!["x-synthetic".to_owned()],
            response_headers: Vec::new(),
            request_body_bytes: Some(16 * 1024 * 1024),
            response_body_bytes: Some(16 * 1024 * 1024),
            timeout_seconds: Some(900),
        },
    });
    let selected = exports.select_fixed_proxy(&capabilities).unwrap();
    assert_eq!(selected.profile.request.body_limit(), 1024);
    assert_eq!(selected.profile.response.body_limit(), 2048);
    assert!(!selected.profile.request.websockets());
    assert!(!selected.profile.request.connects());
    for credential in [
        "authorization",
        "user-context",
        "cookie",
        "x-authorization",
        "x-synthetic",
    ] {
        assert!(!selected.profile.request.headers.allows(credential));
    }
    assert_eq!(selected.config.deadline(), Duration::from_secs(30));
    assert!(
        exports
            .select_fixed_proxy(&serde_json::json!({"http_forward_profile": "mcp-2026-07-28"}))
            .is_none()
    );
}

#[test]
fn proxy_credentials_are_distinct_singletons() {
    use tunnel_http_forward::proxy::WORKLOAD_AUTHORIZATION;
    let mut headers = http::HeaderMap::new();
    headers.insert("authorization", "Bearer caller.test".parse().unwrap());
    assert_eq!(validate_proxy_credentials(&headers), Ok(false));
    for invalid in [
        "Bearer caller.test",
        "Basic caller.test",
        "Bearer ",
        "Bearer multiple,fields",
    ] {
        headers.insert(WORKLOAD_AUTHORIZATION, invalid.parse().unwrap());
        assert!(validate_proxy_credentials(&headers).is_err());
    }
    headers.insert("user-context", "delegation.test".parse().unwrap());
    headers.insert(
        WORKLOAD_AUTHORIZATION,
        "Basic delegation.test".parse().unwrap(),
    );
    assert!(validate_proxy_credentials(&headers).is_err());
    headers.insert("authorization", "bEaReR   caller.test".parse().unwrap());
    headers.insert(WORKLOAD_AUTHORIZATION, "Basic caller.test".parse().unwrap());
    assert!(validate_proxy_credentials(&headers).is_err());
    let workload = http::HeaderValue::from_static("Bearer workload.test");
    headers.insert(WORKLOAD_AUTHORIZATION, workload.clone());
    assert_eq!(validate_proxy_credentials(&headers), Ok(true));
    headers.append(WORKLOAD_AUTHORIZATION, workload.clone());
    assert!(validate_proxy_credentials(&headers).is_err());
    headers.insert(WORKLOAD_AUTHORIZATION, workload);
    headers.append("authorization", "Bearer second.test".parse().unwrap());
    assert!(validate_proxy_credentials(&headers).is_err());
    strip_public_credentials(&mut headers, &tunnel_http_forward::HeaderPolicy::new());
    assert!(has_http_proxy_headers(&headers));
    assert!(headers.get("authorization").is_none());
}

#[test]
fn addressed_proofs_and_service_authorization_are_independent() {
    let mut headers = HeaderMap::new();
    headers.insert("authorization", "DPoP application".parse().unwrap());
    headers.insert("user-context", "untrusted".parse().unwrap());
    let proof = forward_credentials(&headers, Some("Bearer host")).unwrap();
    assert_eq!(proof.authorization, Some("Bearer host"));
    assert!(proof.user_context.is_none());
    assert_eq!(headers["authorization"], "DPoP application");
    headers.insert("authorization", "Basic host".parse().unwrap());
    assert!(forward_credentials(&headers, Some("Bearer host")).is_err());
    headers.append("authorization", "Bearer other".parse().unwrap());
    assert!(forward_credentials(&headers, Some("Bearer host")).is_err());
}

#[test]
fn exit_group_headers_select_the_exact_caller_policy() {
    let headers = http::HeaderMap::new();
    assert_eq!(
        caller_route_for(&PublicForwardTarget::HttpProxy, &headers),
        tunnel_catalog::CallerRoute::HttpForward
    );

    let mut group = http::HeaderMap::new();
    group.insert(
        tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID,
        http::HeaderValue::from_static("malformed-still-selects-group-policy"),
    );
    assert_eq!(
        caller_route_for(&PublicForwardTarget::HttpProxy, &group),
        tunnel_catalog::CallerRoute::ExitGroup
    );
    assert_eq!(
        caller_route_for(
            &PublicForwardTarget::ServicePath {
                device: "device".to_owned(),
                service: "service".to_owned(),
            },
            &group,
        ),
        tunnel_catalog::CallerRoute::HttpForward
    );
    assert_eq!(
        caller_route_for(
            &PublicForwardTarget::FixedHttpProxy {
                mount: HttpProxyMount::new("/fixed/", Uuid::new_v4(), Uuid::new_v4())
                    .expect("valid fixed mount"),
                exit_node_group_id: Some(Uuid::new_v4()),
                path_and_query: "/resource".to_owned(),
            },
            &headers,
        ),
        tunnel_catalog::CallerRoute::ExitGroup
    );
}

#[test]
fn proxy_identity_assertions_are_removed_but_workload_authorization_is_preserved() {
    use tunnel_http_forward::proxy::WORKLOAD_AUTHORIZATION;

    let mut headers = http::HeaderMap::new();
    headers.insert(
        "x-auth-request-user",
        http::HeaderValue::from_static("alice"),
    );
    headers.insert("x-amzn-oidc-data", http::HeaderValue::from_static("opaque"));
    headers.insert(
        "x-ms-client-principal",
        http::HeaderValue::from_static("opaque"),
    );
    headers.insert(
        WORKLOAD_AUTHORIZATION,
        http::HeaderValue::from_static("Bearer app"),
    );

    let private = [
        "client-cert",
        "client-cert-chain",
        "user-context",
        "agent-uplink-actor",
        "x-agent-uplink-gateway-credential",
    ];
    for name in private {
        headers.append(name, http::HeaderValue::from_static("first"));
        headers.append(name, http::HeaderValue::from_static("second"));
    }
    strip_client_claims(&mut headers);
    for name in private {
        assert!(!headers.contains_key(name), "{name}");
    }
    assert!(!headers.contains_key("x-auth-request-user"));
    assert!(!headers.contains_key("x-amzn-oidc-data"));
    assert!(!headers.contains_key("x-ms-client-principal"));
    assert!(
        headers
            .get(WORKLOAD_AUTHORIZATION)
            .is_some_and(|value| value.to_str().is_ok_and(|value| value == "Bearer app"))
    );
}

#[test]
fn owner_and_ingress_select_a_separate_header_policy_for_each_service() {
    use tunnel_http_forward::proxy::{PROFILE_ID, WORKLOAD_AUTHORIZATION, policies};
    let proxy = HttpForwardExport::new(
        Arc::new(policies(1024, 1024).unwrap()),
        BridgeConfig::default(),
    );
    let exports = HttpForwardExports::new()
        .with_profile(PROFILE_ID, proxy)
        .unwrap()
        .with_profile("mcp-2026-07-28", export())
        .unwrap();
    let allows = |caps| {
        let selected = exports.select(&caps).unwrap();
        assert!(
            !selected
                .profile
                .response
                .headers
                .allows(WORKLOAD_AUTHORIZATION)
        );
        selected
            .profile
            .request
            .headers
            .allows(WORKLOAD_AUTHORIZATION)
    };
    let caps = serde_json::json!({"http_forward_profile": PROFILE_ID});
    assert!(!allows(caps.clone()));
    assert!(allows(
        serde_json::json!({"http_forward_profile": PROFILE_ID, "forward_authorization": true})
    ));
    for bad in [
        serde_json::json!(false),
        serde_json::json!("true"),
        serde_json::json!(1),
        serde_json::json!(null),
    ] {
        assert!(!allows(
            serde_json::json!({"http_forward_profile": PROFILE_ID, "forward_authorization": bad})
        ));
    }
    assert!(!allows(
        serde_json::json!({"http_forward_profile": "mcp-2026-07-28", "forward_authorization": true})
    ));
    assert!(!allows(caps));
}

#[test]
fn proxy_options_widen_only_the_service_that_has_them() {
    use tunnel_http_forward::proxy::{PROFILE_ID, policies};
    let proxy = HttpForwardExport::new(
        Arc::new(policies(1024, 1024).unwrap()),
        BridgeConfig::default(),
    );
    let exports = HttpForwardExports::new()
        .with_profile(PROFILE_ID, proxy.clone())
        .unwrap();
    let select = |options| {
        exports.select(&serde_json::json!({
            "http_forward_profile": PROFILE_ID,
            "proxy_options": options,
        }))
    };
    let set = select(serde_json::json!({
        "websockets": true,
        "cookies": true,
        "request_body_bytes": 4096,
        "timeout_seconds": 900,
    }))
    .unwrap();
    let request = &set.profile.request;
    assert!(request.websockets() && request.headers.allows("cookie"));
    assert_eq!(request.body_limit(), 4096);
    assert_eq!(set.config.deadline(), Duration::from_secs(900));

    let plain = exports
        .select(&serde_json::json!({"http_forward_profile": PROFILE_ID}))
        .unwrap();
    let request = &plain.profile.request;
    assert!(!request.websockets() && !request.headers.allows("cookie"));
    assert_eq!(request.body_limit(), 1024);
    assert_eq!(plain.config.deadline(), proxy.config.deadline());

    // A record that this relay does not understand serves nothing.
    for unknown in [
        serde_json::json!({"later": true}),
        serde_json::json!({"timeout_seconds": 0}),
        serde_json::json!(true),
    ] {
        assert!(select(unknown).is_none());
    }
}

#[test]
fn an_http_proxy_service_compresses_bodies_unless_its_record_refuses() {
    use tunnel_http_forward::proxy::{PROFILE_ID, policies};
    // An embedder's own bridge setting must not count for other profiles.
    let preset = || {
        HttpForwardExport::new(
            Arc::new(policies(1024, 1024).unwrap()),
            BridgeConfig::default().with_body_zstd(true),
        )
    };
    let others = [
        "mcp-2026-07-28",
        "mcp-2025-11-25",
        "acp-http-v1",
        "computer-v1",
        "t3-connect-v1",
        "byte-stream-v1",
        "custom",
    ];
    let mut exports = HttpForwardExports::new()
        .with_profile(PROFILE_ID, preset())
        .unwrap();
    for id in others {
        exports = exports.with_profile(id, preset()).unwrap();
    }
    let selected = |profile: &str, value: Option<serde_json::Value>| {
        let mut caps = serde_json::json!({"http_forward_profile": profile});
        if let Some(value) = value {
            caps["http_body_zstd"] = value;
        }
        exports.select(&caps).unwrap().body_zstd
    };
    for on in [None, Some(serde_json::json!(true))] {
        assert!(selected(PROFILE_ID, on.clone()), "{on:?}");
    }
    for off in [
        Some(serde_json::json!(false)),
        Some(serde_json::json!("true")),
        Some(serde_json::json!("v1")),
        Some(serde_json::json!(1)),
        Some(serde_json::json!(null)),
        Some(serde_json::json!([true])),
    ] {
        assert!(!selected(PROFILE_ID, off.clone()), "{off:?}");
    }
    for id in others {
        for value in [None, Some(serde_json::json!(true))] {
            assert!(!selected(id, value), "{id}");
        }
    }
}

#[test]
fn cookies_reach_a_service_that_allows_them_as_one_field() {
    let mut policy = tunnel_http_forward::proxy::policies(1, 1).unwrap();
    let mut headers = http::HeaderMap::new();
    for piece in ["a=1", "b=2"] {
        headers.append("cookie", piece.parse().unwrap());
    }
    let mut dropped = headers.clone();
    strip_public_credentials(&mut dropped, &policy.request.headers);
    assert!(dropped.is_empty());

    let options = proxy::Options {
        cookies: true,
        ..proxy::Options::default()
    };
    options.widen(&mut policy).unwrap();
    strip_public_credentials(&mut headers, &policy.request.headers);
    let kept: Vec<_> = headers.get_all("cookie").iter().collect();
    assert_eq!(kept, ["a=1; b=2"]);
}

#[test]
fn retired_client_selectors_never_select_an_exit_or_fall_through_to_health() {
    let exit = Uuid::from_u128(123);
    for retired in ["x-client-id", "x-client-group-id"] {
        let mut headers = http::HeaderMap::new();
        headers.insert(retired, exit.to_string().parse().unwrap());
        assert!(has_http_proxy_headers(&headers));
        headers.extend(proxy_headers(exit, Uuid::from_u128(456)));
        assert!(
            parse_http_proxy_target(
                &http::Method::GET,
                http::Version::HTTP_11,
                &"/readyz".parse().unwrap(),
                &headers
            )
            .is_err()
        );
    }
}

#[test]
fn proxy_selectors_are_removed_before_normalization() {
    let mut headers = proxy_headers(Uuid::from_u128(0x1111), Uuid::from_u128(0x2222));
    headers.insert(
        tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID,
        http::HeaderValue::from_static("33333333-3333-4333-8333-333333333333"),
    );
    strip_proxy_selectors(&mut headers);
    assert!(!headers.contains_key(tunnel_http_forward::proxy::EXIT_NODE_ID));
    assert!(!headers.contains_key(tunnel_http_forward::proxy::EXIT_NODE_GROUP_ID));
    assert!(!headers.contains_key(tunnel_http_forward::proxy::SERVICE_ID));
}

#[test]
fn group_selector_requires_matching_group_and_proxy_profile_capabilities() {
    let group_id = Uuid::from_u128(0x1111);
    let capabilities = serde_json::json!({
        "exit_node_group_id": group_id.to_string(),
        "http_forward_profile": tunnel_http_forward::proxy::PROFILE_ID,
    });
    assert!(proxy_group_capability_matches(&capabilities, group_id));

    let wrong_group = serde_json::json!({
        "exit_node_group_id": Uuid::from_u128(0x2222).to_string(),
        "http_forward_profile": tunnel_http_forward::proxy::PROFILE_ID,
    });
    assert!(!proxy_group_capability_matches(&wrong_group, group_id));

    let wrong_profile = serde_json::json!({
        "exit_node_group_id": group_id.to_string(),
        "http_forward_profile": "mcp-2026-07-28",
    });
    assert!(!proxy_group_capability_matches(&wrong_profile, group_id));
    assert!(!proxy_group_capability_matches(
        &serde_json::json!({}),
        group_id
    ));
}

#[test]
fn only_verified_public_credentials_are_stripped() {
    let mut headers = http::HeaderMap::new();
    headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer t"));
    headers.insert(header::COOKIE, HeaderValue::from_static("session=s"));
    headers.insert("proxy-authorization", HeaderValue::from_static("Basic x"));
    headers.insert("content-type", HeaderValue::from_static("text/plain"));
    strip_public_credentials(&mut headers, &tunnel_http_forward::HeaderPolicy::new());
    assert!(!headers.contains_key(header::AUTHORIZATION));
    assert!(!headers.contains_key(header::COOKIE));
    // Left for the codec to reject rather than silently laundered.
    assert!(headers.contains_key("proxy-authorization"));
    assert!(headers.contains_key("content-type"));
}

/// A carrier whose only event is an end without FIN or RESET.
struct LostCarrier;

impl CarrierReader for LostCarrier {
    fn next(&mut self) -> impl Future<Output = CarrierEvent> + Send {
        std::future::ready(CarrierEvent::Closed)
    }

    fn reset_signal(&self) -> ResetSignal {
        reset_signal_pair().1
    }
}

/// M8-C14.  On the owner relay each writer holds a clone of the other
/// direction's sender, so a carrier that ends without FIN or RESET must
/// end its direction explicitly.  Dropping the pump's own sender is not
/// enough while the clone lives: the direction stayed open, and the
/// exchange held until membership expiry invalidated the peer admission
/// (~58.7 s in `verify-m8-acp-real-path`).
#[tokio::test]
async fn a_lost_carrier_ends_a_direction_whose_sender_is_shared() {
    let (to_bridge, mut from_carrier, _) = channel(HANDOFF_CAPACITY);
    // The other writer's clone, alive for the whole exchange.
    let _held_by_other_writer = to_bridge.clone();
    let end = pump_inbound_shared(LostCarrier, to_bridge).await;
    assert_eq!(end, InboundEnd::CarrierClosed);
    let frame = tokio::time::timeout(Duration::from_secs(2), from_carrier.recv())
        .await
        .expect("the direction must end, not wait for another sender to drop");
    assert_eq!(
        frame,
        Some(tunnel_http_bridge::Frame::Reset(ResetDetail {
            code: HttpErrorCode::StreamInterrupted,
            execution: Execution::Unknown,
        }))
    );
}

/// M8-C14.  The actor publishes the connector RESET and may release the
/// stream before this relay's signal task runs; both wakeups are then
/// ready at once.  The RESET must win every time, and a read of the
/// released stream must report it rather than a carrier loss.
#[tokio::test]
async fn a_reset_published_before_the_release_is_never_lost() {
    let peer = HttpPeerReset {
        reason: reset_reason::ADAPTER_FAILURE,
        after_fin: false,
    };
    // `tokio::select!` without `biased` starts at a random branch, so a
    // single trial could pass by luck; 64 make that negligible.
    for _ in 0..64 {
        let (reset_tx, reset_rx) = watch::channel(None);
        let closed = CancellationToken::new();
        reset_tx.send_replace(Some(peer));
        closed.cancel();
        assert_eq!(
            accepted_peer_reset(closed, reset_rx.clone()).await,
            Some(peer)
        );
        assert_eq!(
            reset_behind_close(&reset_rx),
            Some(reset_reason::ADAPTER_FAILURE)
        );
    }
    // Released with no RESET: the carrier really was lost.
    let (_reset_tx, reset_rx) = watch::channel(None);
    let closed = CancellationToken::new();
    closed.cancel();
    assert_eq!(accepted_peer_reset(closed, reset_rx.clone()).await, None);
    assert_eq!(reset_behind_close(&reset_rx), None);
}

fn reset_detail() -> ResetDetail {
    ResetDetail {
        code: HttpErrorCode::StreamInterrupted,
        execution: Execution::Unknown,
    }
}

fn sends(record: &HopRecord) -> HopWriterEffect {
    HopWriterEffect::Send(encode_hop(record))
}

/// Every legal transition of the hop writer, with the record it sends.
#[test]
fn the_hop_writer_transition_table_is_exact() {
    use HopWriterEffect::Nothing;
    use HopWriterState::{Completed, Failed, FinDrained, FinSent, Open, ResetSent, Stopped};
    let record = || HopCommand::Record(vec![1, 2, 3]);
    let credit = HopRecord::Credit {
        bytes: 9,
        records: 2,
    };
    let consumed = || HopWriterEvent::Consumed {
        bytes: 9,
        records: 2,
    };
    let interrupted = sends(&HopRecord::Reset(reset_detail()));
    let cases: Vec<(
        HopWriterState,
        HopWriterEvent,
        HopWriterState,
        HopWriterEffect,
    )> = vec![
        (
            Open,
            HopWriterEvent::Command(record()),
            Open,
            HopWriterEffect::Send(vec![1, 2, 3]),
        ),
        (
            Open,
            HopWriterEvent::Command(HopCommand::Fin),
            FinSent,
            sends(&HopRecord::Fin),
        ),
        (
            Open,
            HopWriterEvent::Command(HopCommand::Reset(reset_detail())),
            ResetSent,
            sends(&HopRecord::Reset(reset_detail())),
        ),
        (
            Open,
            HopWriterEvent::Command(HopCommand::Pause(true)),
            Open,
            sends(&HopRecord::Pause(true)),
        ),
        // An abandoned direction is reset, never completed.
        (Open, HopWriterEvent::CommandsClosed, ResetSent, interrupted),
        (Open, consumed(), Open, sends(&credit)),
        (
            Open,
            HopWriterEvent::Stop,
            Stopped { after_fin: false },
            Nothing,
        ),
        (Open, HopWriterEvent::SendFailed, Failed, Nothing),
        // After FIN: DATA and a second FIN are dropped, RESET still goes.
        (FinSent, HopWriterEvent::Command(record()), FinSent, Nothing),
        (
            FinSent,
            HopWriterEvent::Command(HopCommand::Fin),
            FinSent,
            Nothing,
        ),
        (
            FinSent,
            HopWriterEvent::Command(HopCommand::Reset(reset_detail())),
            ResetSent,
            sends(&HopRecord::Reset(reset_detail())),
        ),
        (
            FinSent,
            HopWriterEvent::Command(HopCommand::Pause(false)),
            FinSent,
            sends(&HopRecord::Pause(false)),
        ),
        (FinSent, HopWriterEvent::CommandsClosed, FinDrained, Nothing),
        (FinSent, consumed(), FinSent, sends(&credit)),
        (
            FinSent,
            HopWriterEvent::Stop,
            Stopped { after_fin: true },
            Nothing,
        ),
        (FinSent, HopWriterEvent::SendFailed, Failed, Nothing),
        // Released after FIN: CREDIT until the peer's terminal.
        (FinDrained, consumed(), FinDrained, sends(&credit)),
        (FinDrained, HopWriterEvent::PeerTerminal, Completed, Nothing),
        (
            FinDrained,
            HopWriterEvent::Stop,
            Stopped { after_fin: true },
            Nothing,
        ),
        (FinDrained, HopWriterEvent::SendFailed, Failed, Nothing),
        // The RESET in flight: a stop leaves it sent, a failure does not.
        (ResetSent, HopWriterEvent::Stop, ResetSent, Nothing),
        (ResetSent, HopWriterEvent::SendFailed, Failed, Nothing),
    ];
    for (index, (state, event, next, effect)) in cases.into_iter().enumerate() {
        assert_eq!(state.on_event(event), Ok((next, effect)), "case {index}");
    }
}

/// Events a writer state does not accept are refused and change nothing.
#[test]
fn the_hop_writer_refuses_events_its_state_cannot_receive() {
    use HopWriterState::{Completed, Failed, FinDrained, FinSent, Open, ResetSent, Stopped};
    let refused: Vec<(HopWriterState, HopWriterEvent)> = vec![
        // The peer's terminal is only awaited once the writer is released.
        (Open, HopWriterEvent::PeerTerminal),
        (FinSent, HopWriterEvent::PeerTerminal),
        // The command channel is closed in `FinDrained`.
        (FinDrained, HopWriterEvent::Command(HopCommand::Fin)),
        (
            FinDrained,
            HopWriterEvent::Command(HopCommand::Record(vec![1])),
        ),
        (
            FinDrained,
            HopWriterEvent::Command(HopCommand::Reset(reset_detail())),
        ),
        (FinDrained, HopWriterEvent::Command(HopCommand::Pause(true))),
        (FinDrained, HopWriterEvent::CommandsClosed),
        // Nothing follows a RESET but the end of its own send.
        (ResetSent, HopWriterEvent::Command(HopCommand::Fin)),
        (ResetSent, HopWriterEvent::CommandsClosed),
        (
            ResetSent,
            HopWriterEvent::Consumed {
                bytes: 1,
                records: 1,
            },
        ),
        (ResetSent, HopWriterEvent::PeerTerminal),
    ];
    for (index, (state, event)) in refused.into_iter().enumerate() {
        assert_eq!(
            state.on_event(event),
            Err(HopWriterRefused(state)),
            "case {index}"
        );
    }
    // An ended writer accepts nothing at all.
    for state in [
        Completed,
        Failed,
        Stopped { after_fin: false },
        Stopped { after_fin: true },
    ] {
        let events = [
            HopWriterEvent::Command(HopCommand::Fin),
            HopWriterEvent::CommandsClosed,
            HopWriterEvent::Consumed {
                bytes: 1,
                records: 1,
            },
            HopWriterEvent::PeerTerminal,
            HopWriterEvent::Stop,
            HopWriterEvent::SendFailed,
        ];
        for event in events {
            assert_eq!(state.on_event(event), Err(HopWriterRefused(state)));
        }
    }
}

/// The send half is finished only when this direction reached its own
/// terminal and the transport did not fail.
#[test]
fn the_hop_writer_finishes_only_a_terminated_direction() {
    use HopWriterState::{Completed, Failed, FinDrained, FinSent, Open, ResetSent, Stopped};
    let live = |commands_open| HopWriterPhase::Live { commands_open };
    assert_eq!(Open.phase(), live(true));
    assert_eq!(FinSent.phase(), live(true));
    assert_eq!(FinDrained.phase(), live(false));
    for state in [Completed, ResetSent, Stopped { after_fin: true }] {
        assert_eq!(state.phase(), HopWriterPhase::Ended(HopWriterEnd::Finish));
    }
    for state in [Failed, Stopped { after_fin: false }] {
        assert_eq!(state.phase(), HopWriterPhase::Ended(HopWriterEnd::Cancel));
    }
}

/// Every transition of the hop reader.
#[test]
fn the_hop_reader_transition_table_is_exact() {
    use HopReaderEvent as Event;
    use HopReaderState::{Ended, FinSeen, Open, Refused, Streaming};
    use HopReaderVerdict::{Accept, Closed, Ignore, Quiet, Reset, ResetAfterFin};
    let cases = [
        (Open, Event::Data, Streaming, Accept),
        (Open, Event::Refused, Refused, Accept),
        (Open, Event::Fin, FinSeen, Accept),
        (Open, Event::Reset, Ended, Reset),
        (Open, Event::Control, Open, Accept),
        (Open, Event::ReceiveEnded, Ended, Closed),
        (Open, Event::Violation, Ended, Closed),
        // A refused OPEN ran nothing: only RESET may follow.
        (Refused, Event::Data, Ended, Closed),
        (Refused, Event::Refused, Refused, Ignore),
        (Refused, Event::Fin, Ended, Closed),
        (Refused, Event::Reset, Ended, Reset),
        (Refused, Event::Control, Refused, Accept),
        (Refused, Event::ReceiveEnded, Ended, Closed),
        (Refused, Event::Violation, Ended, Closed),
        // A refusal is only valid before any DATA.
        (Streaming, Event::Data, Streaming, Accept),
        (Streaming, Event::Refused, Ended, Closed),
        (Streaming, Event::Fin, FinSeen, Accept),
        (Streaming, Event::Reset, Ended, Reset),
        (Streaming, Event::Control, Streaming, Accept),
        (Streaming, Event::ReceiveEnded, Ended, Closed),
        (Streaming, Event::Violation, Ended, Closed),
        // After FIN: no DATA, no refusal; a RESET is marked as after FIN
        // and the stream's end is expected.
        (FinSeen, Event::Data, Ended, Closed),
        (FinSeen, Event::Refused, Ended, Closed),
        (FinSeen, Event::Fin, FinSeen, Ignore),
        (FinSeen, Event::Reset, Ended, ResetAfterFin),
        (FinSeen, Event::Control, FinSeen, Accept),
        (FinSeen, Event::ReceiveEnded, Ended, Quiet),
        (FinSeen, Event::Violation, Ended, Closed),
    ];
    for (state, event, next, verdict) in cases {
        assert_eq!(
            state.on_event(event),
            Ok((next, verdict)),
            "{state:?} {event:?}"
        );
    }
    // An ended direction accepts nothing, and `step` leaves it ended.
    for event in [
        Event::Data,
        Event::Refused,
        Event::Fin,
        Event::Reset,
        Event::Control,
        Event::ReceiveEnded,
        Event::Violation,
    ] {
        assert_eq!(Ended.on_event(event), Err(HopReaderRefused(event)));
        let mut state = Ended;
        assert_eq!(state.step(event), None);
        assert_eq!(state, Ended);
    }
}

/// A peer that repeats FIN gets one FIN delivered and cannot grow the
/// receive queue: the repeats are dropped, and a RESET after them still
/// arrives marked as after FIN.
#[tokio::test]
async fn a_repeated_fin_is_delivered_once_and_never_queued_again() {
    let (writer, mut pair) = refusal_hop_pair();
    // Straight onto the wire: the sending writer itself drops a second
    // FIN, so the repeats are sent as raw records.
    for _ in 0..(HOP_QUEUE_EVENTS * 4) {
        writer
            .commands
            .send(HopCommand::Record(encode_hop(&HopRecord::Fin)))
            .await
            .expect("raw FIN");
    }
    writer
        .commands
        .send(HopCommand::Record(encode_hop(&HopRecord::Reset(
            reset_detail(),
        ))))
        .await
        .expect("raw RESET");
    let first = tokio::time::timeout(Duration::from_secs(2), pair.receiver_reader.next()).await;
    assert!(matches!(first, Ok(CarrierEvent::Fin)), "{first:?}");
    let second = tokio::time::timeout(Duration::from_secs(2), pair.receiver_reader.next()).await;
    assert!(matches!(second, Ok(CarrierEvent::Reset(_))), "{second:?}");
}

/// The receive queue's byte and record levels follow every push and pop,
/// and its high-water mark keeps the peak.
#[tokio::test]
async fn the_receive_queue_levels_follow_every_push_and_pop() {
    let (mut writer, mut pair) = refusal_hop_pair();
    for _ in 0..3 {
        writer
            .data(Bytes::from_static(b"12345"))
            .await
            .expect("data");
    }
    let shared = Arc::clone(&pair._receiver.shared);
    tokio::time::timeout(Duration::from_secs(2), async {
        while shared.queue.queued_records.load(Ordering::Acquire) != 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("three records queued");
    assert_eq!(shared.queue.queued_bytes.load(Ordering::Acquire), 15);
    assert_eq!(
        shared.queue.queued_cost.load(Ordering::Acquire),
        3 * hop_cost(5)
    );
    assert_eq!(pair._receiver.receive_queue_high_water(), 15);
    assert_eq!(shared.aggregate.current().1, 3 * hop_cost(5));
    assert!(matches!(
        pair.receiver_reader.next().await,
        CarrierEvent::Data(_)
    ));
    assert_eq!(shared.queue.queued_records.load(Ordering::Acquire), 2);
    assert_eq!(shared.queue.queued_bytes.load(Ordering::Acquire), 10);
    assert_eq!(
        *shared.consumed_tx.borrow(),
        (hop_cost(5), 1),
        "consumption is reported per record"
    );
    assert_eq!(
        pair._receiver.receive_queue_high_water(),
        15,
        "the peak stays"
    );
    assert_eq!(shared.aggregate.current().1, 2 * hop_cost(5));
}

#[cfg(test)]
mod interruption_tests {
    use super::super::*;

    fn interrupted(execution: Execution) -> axum::http::Response<()> {
        let mut response = axum::http::Response::new(());
        *response.status_mut() = StatusCode::BAD_GATEWAY;
        response.extensions_mut().insert(GatewayError {
            code: HttpErrorCode::StreamInterrupted,
            execution,
        });
        response
    }

    fn status(execution: Execution) -> Option<ResultDetail> {
        Some(ResultDetail {
            code: HttpErrorCode::StreamInterrupted.as_str().to_owned(),
            execution: execution.as_str().to_owned(),
        })
    }

    async fn body(response: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn proof_within_the_grace_answers_an_uncertain_write_and_later_proof_does_not() {
        for (delay_ms, explained) in [(0, true), (100, true), (600, false)] {
            let refusal = crate::actor::StreamOpenRefusal::default();
            let (publish, result_status) = watch::channel(None);
            let head = interrupted(Execution::Unknown);
            let answer = explain_interruption(&head, true, &refusal, &result_status);
            let (answer, ()) = tokio::join!(answer, async {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                publish.send_replace(status(Execution::NotDispatched));
            });
            assert_eq!(answer.is_some(), explained, "{delay_ms} ms");
            if let Some(answer) = answer {
                assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
                let body = body(answer).await;
                assert_eq!(body["code"], "HTTP_STREAM_INTERRUPTED");
                assert_eq!(body["execution"], "not_dispatched");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_proof_changes_an_uncertain_answer() {
        let refusal = crate::actor::StreamOpenRefusal::default();
        for (head, reported) in [
            // The exit knows no more than the relay does.
            (interrupted(Execution::Unknown), Execution::Unknown),
            (interrupted(Execution::Unknown), Execution::Dispatched),
            // The answer already says that a handler started.
            (interrupted(Execution::Dispatched), Execution::NotDispatched),
            // The device's own head is never replaced.
            (axum::http::Response::new(()), Execution::NotDispatched),
        ] {
            let (_publish, result_status) = watch::channel(status(reported));
            assert!(
                explain_interruption(&head, true, &refusal, &result_status)
                    .await
                    .is_none()
            );
        }
    }

    #[test]
    fn a_closed_stream_keeps_the_proof_that_nothing_ran() {
        let (publish, result_status) = watch::channel(None);
        assert_eq!(closed_event(&result_status), CarrierEvent::Closed);
        publish.send_replace(status(Execution::Unknown));
        assert_eq!(closed_event(&result_status), CarrierEvent::Closed);
        publish.send_replace(status(Execution::NotDispatched));
        assert_eq!(
            closed_event(&result_status),
            CarrierEvent::Reset(ResetDetail {
                code: HttpErrorCode::StreamInterrupted,
                execution: Execution::NotDispatched,
            })
        );
    }
}

#[cfg(test)]
mod waiting_size_tests {
    use super::super::*;

    fn size2<A, B, R>(_: impl Fn(A, B) -> R) -> usize {
        size_of::<R>()
    }

    fn size3<A, B, C, R>(_: impl Fn(A, B, C) -> R) -> usize {
        size_of::<R>()
    }

    fn size4<A, B, C, D, R>(_: impl Fn(A, B, C, D) -> R) -> usize {
        size_of::<R>()
    }

    fn size5<A, B, C, D, E, R>(_: impl Fn(A, B, C, D, E) -> R) -> usize {
        size_of::<R>()
    }

    fn size6<A, B, C, D, E, F, R>(_: impl Fn(A, B, C, D, E, F) -> R) -> usize {
        size_of::<R>()
    }

    fn size7<A, B, C, D, E, F, G, R>(_: impl Fn(A, B, C, D, E, F, G) -> R) -> usize {
        size_of::<R>()
    }

    /// A handler is allocated whole when its request comes in, and a thousand
    /// may wait for a place. What only a running call needs comes later.
    #[test]
    fn a_waiting_call_is_small() {
        let sizes = [
            ("proxy", size2(http_proxy_route)),
            ("service", size3(http_forward_route)),
            ("devices", size4(super::super::list_devices)),
            ("services", size5(super::super::list_services)),
            ("echo", size4(super::super::echo)),
            ("stream", size6(super::super::echo_stream)),
            ("descriptor", size6(super::super::fs::serve_descriptor)),
            ("session", size7(super::super::fs::upgrade_session)),
        ];
        println!("{sizes:?}, running {}", size3(forward_with_place));
        for (name, size) in sizes {
            assert!(size <= 4_096, "{name} takes {size} bytes");
        }
    }
}
