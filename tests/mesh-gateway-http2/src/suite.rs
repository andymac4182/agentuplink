//! End-to-end rollout, fault and rollback checks using synthetic credentials.
use crate::{
    BLACKHOLE_TIMEOUT, DIAL_TIMEOUT, FixtureError, FixtureResult, MAX_STREAMS, Report,
    SIBLING_LIMIT,
    adapter::{
        Http2Link, PeerDestination, Route, Routes, checkout, exchange, limits, open_pool_stream,
        pin_updates, start_pool,
    },
    record,
    servers::{
        PeerMetrics, PeerRole, bind_loopback, direct_h2_echo, spawn_direct_server,
        spawn_gateway_server, tls_server_config,
    },
    tls::{Credential, SyntheticPki},
};
use bytes::Bytes;
use http::Method;
use mesh_transport::{
    http2,
    pool::{Handle, PoolError, PoolLink},
};
use rcgen::ExtendedKeyUsagePurpose;
use rustls::ClientConfig;
use serde_json::json;
use std::{
    collections::HashMap,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::time::{Instant, sleep, timeout};

async fn direct_path(
    pki: &SyntheticPki,
    client: &Credential,
    ordinary: &Credential,
    tls_config: Arc<ClientConfig>,
    report: &mut Report,
    case: &'static str,
) -> FixtureResult<()> {
    let expected_client = client.certificate.clone();
    let (ordinary_listener, ordinary_address) = bind_loopback().await?;
    let ordinary_metrics = Arc::new(PeerMetrics::default());
    let ordinary_server = spawn_direct_server(
        ordinary_listener,
        tls_server_config(pki.server_config(ordinary)?, true),
        expected_client.clone(),
        Arc::clone(&ordinary_metrics),
    );
    let ordinary_started = Instant::now();
    let ordinary_body = direct_h2_echo(
        ordinary_address,
        "ordinary.fixture.test",
        Arc::clone(&tls_config),
    )
    .await?;
    let ordinary_elapsed = ordinary_started.elapsed();
    ensure!(
        ordinary_body == b"synthetic response",
        "direct_echo_mismatch"
    );
    ensure!(
        ordinary_metrics.echo.load(Ordering::Acquire) == 1,
        "direct_dispatch_count"
    );
    ensure!(
        ordinary_metrics.connections.load(Ordering::Acquire) == 1,
        "direct_connection_count"
    );
    record(
        report,
        case,
        json!({"transport": "direct_h2", "mutual_tls": true, "status": 200, "connections": 1, "dispatches": 1, "setup_and_echo_micros": ordinary_elapsed.as_micros()}),
    );

    ordinary_server.abort();
    let _ = ordinary_server.await;
    Ok(())
}

/// The server never drains this stream. Fill its advertised window, poll
/// another write and keep it pending while an RPC uses the same connection.
/// Dropping the write must release one stream slot and reset only that stream.
async fn cancel_blocked_bulk(
    report: &mut Report,
    successor_handle: &Handle<Http2Link>,
    new_metrics: &PeerMetrics,
) -> FixtureResult<()> {
    let usage = successor_handle.link().usage();
    ensure!(
        usage.streams().available_permits() == MAX_STREAMS,
        "busy_before_bulk"
    );
    let window = limits().stream_window_bytes as usize;
    let chunk = Bytes::from(vec![b'x'; limits().max_chunk_bytes]);
    let deadline = Instant::now() + DIAL_TIMEOUT;
    let (bulk_stream, slot) = open_pool_stream(successor_handle, Method::POST, "/bulk").await?;
    let (mut send, recv) = bulk_stream.split();
    timeout(DIAL_TIMEOUT, new_metrics.bulk_started.notified())
        .await
        .map_err(|_| FixtureError::Code("bulk_not_admitted"))?;
    for _ in 0..window / chunk.len() {
        send.send_chunk_until(chunk.clone(), deadline).await?;
    }
    let started = Instant::now();
    let sibling_body = tokio::select! {
        biased;
        _ = send.send_chunk_until(chunk, deadline) => return Err(FixtureError::Code("bulk_not_backpressured")),
        result = exchange(successor_handle, Method::GET, "/health", b"") => result?,
    };
    let sibling_elapsed = started.elapsed();
    ensure!(sibling_body == b"ok", "healthy_sibling_body");
    ensure!(sibling_elapsed <= SIBLING_LIMIT, "healthy_sibling_too_slow");
    ensure!(
        usage.streams().available_permits() + 1 == MAX_STREAMS,
        "bulk_slot_mismatch"
    );
    drop((send, recv, slot));
    ensure!(
        usage.streams().available_permits() == MAX_STREAMS,
        "cancelled_slot_retained"
    );
    let cancel_deadline = Instant::now() + DIAL_TIMEOUT;
    while new_metrics.bulk_cancelled.load(Ordering::Acquire) == 0
        && Instant::now() < cancel_deadline
    {
        sleep(Duration::from_millis(5)).await;
    }
    ensure!(
        new_metrics.bulk_admitted.load(Ordering::Acquire) == 1,
        "bulk_dispatch_count"
    );
    ensure!(
        new_metrics.bulk_cancelled.load(Ordering::Acquire) == 1,
        "bulk_reset_not_observed"
    );
    record(
        report,
        "cancelled_bulk_backpressure",
        json!({"admitted": 1, "sender_blocked": true, "cancel_observed": true, "client_send_accepted_bytes": window, "stream_permit_returned": true}),
    );
    record(
        report,
        "healthy_sibling_latency",
        json!({"elapsed_micros": sibling_elapsed.as_micros(), "limit_micros": SIBLING_LIMIT.as_micros(), "same_http2_connection": true}),
    );

    Ok(())
}

pub(super) async fn run(report: &mut Report) -> FixtureResult<()> {
    let pki = SyntheticPki::new()?;
    let client = pki.issue("consumer.fixture.test", ExtendedKeyUsagePurpose::ClientAuth)?;
    let ordinary = pki.issue("ordinary.fixture.test", ExtendedKeyUsagePurpose::ServerAuth)?;
    let predecessor = pki.issue("gateway.fixture.test", ExtendedKeyUsagePurpose::ServerAuth)?;
    let successor = pki.issue("gateway.fixture.test", ExtendedKeyUsagePurpose::ServerAuth)?;
    let effect_peer = pki.issue("effect.fixture.test", ExtendedKeyUsagePurpose::ServerAuth)?;
    let blackhole_peer = pki.issue(
        "blackhole.fixture.test",
        ExtendedKeyUsagePurpose::ServerAuth,
    )?;
    let tls_config = pki.client_config(&client)?;
    let expected_client = client.certificate.clone();

    direct_path(
        &pki,
        &client,
        &ordinary,
        Arc::clone(&tls_config),
        report,
        "direct_h2_baseline",
    )
    .await?;

    let (old_listener, old_address) = bind_loopback().await?;
    let (new_listener, new_address) = bind_loopback().await?;
    let (effect_listener, effect_address) = bind_loopback().await?;
    let (blackhole_listener, blackhole_address) = bind_loopback().await?;
    let old_metrics = Arc::new(PeerMetrics::default());
    let new_metrics = Arc::new(PeerMetrics::default());
    let effect_metrics = Arc::new(PeerMetrics::default());
    let old_server = spawn_gateway_server(
        old_listener,
        pki.server_config(&predecessor)?,
        expected_client.clone(),
        Arc::clone(&old_metrics),
        PeerRole::Gateway,
    );
    let new_server = spawn_gateway_server(
        new_listener,
        pki.server_config(&successor)?,
        expected_client.clone(),
        Arc::clone(&new_metrics),
        PeerRole::Gateway,
    );
    let effect_server = spawn_gateway_server(
        effect_listener,
        pki.server_config(&effect_peer)?,
        expected_client,
        Arc::clone(&effect_metrics),
        PeerRole::LoseEffectReply,
    );
    let blackhole_server = tokio::spawn(async move {
        if let Ok((socket, _)) = blackhole_listener.accept().await {
            let _socket = socket;
            sleep(Duration::from_secs(10)).await;
        }
    });
    let gateway_route = Route::new(vec![old_address, new_address]);
    let routes: Routes = Arc::new(HashMap::from([
        ("gateway", gateway_route.clone()),
        ("effect", Route::new(vec![effect_address])),
        ("blackhole", Route::new(vec![blackhole_address])),
    ]));
    let pool = start_pool()?;
    let gateway_destination = PeerDestination {
        id: "gateway",
        server_name: "gateway.fixture.test",
    };
    let gateway_pins = pin_updates(&[&predecessor])?;
    let pooled_started = Instant::now();
    let first = checkout(
        &pool,
        gateway_destination,
        0,
        gateway_pins.clone(),
        Arc::clone(&routes),
        Arc::clone(&tls_config),
        Instant::now() + DIAL_TIMEOUT,
    )
    .await?;
    let old_handle = first.handle;
    let first_body = exchange(&old_handle, Method::POST, "/echo", b"synthetic request").await?;
    let pooled_first_elapsed = pooled_started.elapsed();
    let reuse_started = Instant::now();
    let reused_body = exchange(&old_handle, Method::GET, "/health", b"").await?;
    let pooled_reuse_elapsed = reuse_started.elapsed();
    ensure!(first_body == b"synthetic response", "pooled_echo_mismatch");
    ensure!(reused_body == b"ok", "pooled_health_mismatch");
    ensure!(
        old_metrics.connections.load(Ordering::Acquire) == 1,
        "pool_connection_not_reused"
    );
    ensure!(
        old_metrics.echo.load(Ordering::Acquire) == 1,
        "pool_echo_dispatch_count"
    );
    ensure!(
        old_metrics.health.load(Ordering::Acquire) == 1,
        "pool_health_dispatch_count"
    );
    record(
        report,
        "pooled_http2_adapter",
        json!({"transport": "mesh_transport_http2", "shared_pool": true, "connections": 1, "requests": 2, "mutual_tls": true, "setup_and_echo_micros": pooled_first_elapsed.as_micros(), "reused_health_micros": pooled_reuse_elapsed.as_micros()}),
    );

    gateway_pins
        .replace([predecessor.pin(), successor.pin()])
        .map_err(|_| FixtureError::Code("pin_overlap_publish"))?;
    gateway_route.select(1);
    let second = checkout(
        &pool,
        gateway_destination,
        1,
        gateway_pins.clone(),
        Arc::clone(&routes),
        Arc::clone(&tls_config),
        Instant::now() + DIAL_TIMEOUT,
    )
    .await?;
    let successor_handle = second.handle;
    let successor_body = exchange(
        &successor_handle,
        Method::POST,
        "/echo",
        b"synthetic request",
    )
    .await?;
    ensure!(
        successor_body == b"synthetic response",
        "successor_echo_mismatch"
    );
    ensure!(
        pool.links().await.len() == 2,
        "pin_overlap_links_not_retained"
    );
    ensure!(
        new_metrics.echo.load(Ordering::Acquire) == 1,
        "successor_dispatch_count"
    );
    record(
        report,
        "pin_rotation_overlap",
        json!({"pin_revision": gateway_pins.snapshot().revision(), "predecessor_admitted": true, "successor_admitted": true, "live_links": 2}),
    );

    gateway_pins
        .replace([successor.pin()])
        .map_err(|_| FixtureError::Code("pin_withdraw_publish"))?;
    ensure!(
        matches!(
            open_pool_stream(&old_handle, Method::POST, "/echo").await,
            Err(FixtureError::Code("withdrawn_peer"))
        ),
        "retained_handle_accepted_withdrawn_pin"
    );
    let replacement = checkout(
        &pool,
        gateway_destination,
        0,
        gateway_pins.clone(),
        Arc::clone(&routes),
        Arc::clone(&tls_config),
        Instant::now() + DIAL_TIMEOUT,
    )
    .await?;
    let replacement_body = exchange(&replacement.handle, Method::GET, "/health", b"").await?;
    ensure!(replacement_body == b"ok", "withdrawal_replacement_failed");
    ensure!(
        old_metrics.echo.load(Ordering::Acquire) == 1,
        "withdrawn_pin_dispatched"
    );
    ensure!(
        new_metrics.echo.load(Ordering::Acquire) == 1,
        "withdrawal_replayed_request"
    );
    record(
        report,
        "pin_withdrawal",
        json!({"pin_revision": gateway_pins.snapshot().revision(), "predecessor_admitted": false, "retained_handle_rejected": true, "old_peer_dispatches": 1, "successor_health": true}),
    );

    let blackhole_pins = pin_updates(&[&blackhole_peer])?;
    let blackhole = checkout(
        &pool,
        PeerDestination {
            id: "blackhole",
            server_name: "blackhole.fixture.test",
        },
        0,
        blackhole_pins,
        Arc::clone(&routes),
        Arc::clone(&tls_config),
        Instant::now() + BLACKHOLE_TIMEOUT,
    )
    .await;
    ensure!(
        matches!(
            blackhole,
            Err(FixtureError::Adapter(http2::Error::Timeout)
                | FixtureError::Pool(PoolError::Timeout)
                | FixtureError::Code("tcp_dial_timeout"))
        ),
        "blackhole_not_timed_out"
    );
    ensure!(
        exchange(&successor_handle, Method::GET, "/health", b"").await? == b"ok",
        "blackhole_affected_sibling"
    );
    record(
        report,
        "blackhole_isolation",
        json!({"outcome": "timeout", "healthy_sibling": true, "external_services": 0}),
    );

    cancel_blocked_bulk(report, &successor_handle, &new_metrics).await?;
    let effect_pins = pin_updates(&[&effect_peer])?;
    let effect_checkout = checkout(
        &pool,
        PeerDestination {
            id: "effect",
            server_name: "effect.fixture.test",
        },
        0,
        effect_pins.clone(),
        Arc::clone(&routes),
        Arc::clone(&tls_config),
        Instant::now() + DIAL_TIMEOUT,
    )
    .await?;
    let effect_handle = effect_checkout.handle;
    let (effect_stream, effect_slot) =
        open_pool_stream(&effect_handle, Method::POST, "/effect").await?;
    let (mut effect_send, mut effect_recv) = effect_stream.split();
    // Force separate HEADERS and DATA delivery. If the server awaits the
    // body without polling its connection, this case must fail.
    timeout(DIAL_TIMEOUT, effect_metrics.effect_ready.notified())
        .await
        .map_err(|_| FixtureError::Code("effect_headers_not_admitted"))?;
    effect_send
        .send_chunk_until(
            Bytes::from_static(b"synthetic write"),
            Instant::now() + DIAL_TIMEOUT,
        )
        .await?;
    // The peer counts only a complete body. A close may race finish, but
    // neither a failed send nor a timeout is evidence of an applied write.
    let _ = effect_send.finish().await;
    timeout(DIAL_TIMEOUT, effect_metrics.dispatch_seen.notified())
        .await
        .map_err(|_| FixtureError::Code("effect_not_dispatched"))?;
    let response = timeout(DIAL_TIMEOUT, effect_recv.recv_response())
        .await
        .map_err(|_| FixtureError::Code("lost_effect_connection_stalled"))?;
    ensure!(response.is_err(), "effect_reply_was_not_lost");
    drop((effect_recv, effect_send, effect_slot));
    ensure!(
        effect_metrics.dispatched.load(Ordering::Acquire) == 1,
        "effect_applied_count"
    );

    let close_deadline = Instant::now() + DIAL_TIMEOUT;
    while !effect_handle.link().is_closed() && Instant::now() < close_deadline {
        sleep(Duration::from_millis(5)).await;
    }
    ensure!(
        effect_handle.link().is_closed(),
        "lost_connection_stayed_open"
    );
    let recovered = checkout(
        &pool,
        PeerDestination {
            id: "effect",
            server_name: "effect.fixture.test",
        },
        0,
        effect_pins,
        Arc::clone(&routes),
        Arc::clone(&tls_config),
        Instant::now() + DIAL_TIMEOUT,
    )
    .await?;
    let recovered_body = exchange(&recovered.handle, Method::GET, "/health", b"").await?;
    ensure!(recovered_body == b"ok", "effect_peer_recovery_failed");
    ensure!(
        effect_metrics.dispatched.load(Ordering::Acquire) == 1,
        "effect_replayed_after_recovery"
    );
    ensure!(
        effect_metrics.attempts.load(Ordering::Acquire) == 1,
        "effect_retried"
    );
    ensure!(
        effect_metrics.connections.load(Ordering::Acquire) == 2,
        "effect_reconnect_count"
    );
    ensure!(
        effect_metrics.health.load(Ordering::Acquire) == 1,
        "effect_health_count"
    );
    record(
        report,
        "possible_dispatch_no_replay",
        json!({"client_outcome": "unknown", "request_attempts": 1, "server_effects": 1, "automatic_replays": 0, "later_health": true, "headers_before_body": true, "connections": 2}),
    );

    drop(old_handle);
    drop(successor_handle);
    drop(replacement.handle);
    drop(effect_handle);
    drop(recovered.handle);
    pool.shutdown()
        .await
        .map_err(|_| FixtureError::Code("pool_shutdown"))?;
    for task in [old_server, new_server, effect_server, blackhole_server] {
        task.abort();
        let _ = task.await;
    }
    direct_path(
        &pki,
        &client,
        &ordinary,
        tls_config,
        report,
        "rollback_to_direct",
    )
    .await
}
