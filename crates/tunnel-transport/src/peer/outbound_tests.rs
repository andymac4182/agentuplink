//! Keep HTTP/2 drivers parked after the request head is admitted. No socket
//! timing or kernel send-buffer size determines when the queued DATA drains.
use super::*;
use http::Request;
use mesh_transport::{
    admission::{AdmissionBudgetDirectory, AdmissionLimits},
    http2::{self, PeerIdentity},
};
use std::sync::atomic::AtomicUsize;

#[tokio::test]
async fn accepted_h2_data_keeps_both_directions_charged_until_the_drivers_drain() {
    let deadline = Instant::now() + Duration::from_secs(10);
    let identity = PeerIdentity::from_verified_certificates(&[vec![1].into()]).unwrap();
    let limits = http2::Limits::default();
    let (near, far) = tokio::io::duplex(32 * 1024);
    let (mut client, mut server) = tokio::try_join!(
        http2::client_handshake(near, identity.clone(), limits, deadline),
        http2::server_handshake(far, identity, limits, deadline)
    )
    .unwrap();
    let request = Request::post("https://peer.test/transfer")
        .body(())
        .unwrap();
    let (tx, mut reply) = client.client.open(request).await.unwrap().split();
    let pending = tokio::select! {
        next = server.accept() => next.unwrap().expect("one open request"),
        closed = &mut client.driver => panic!("client closed during setup: {closed:?}"),
        () = tokio::time::sleep_until(deadline) => panic!("request head timed out"),
    };
    let (_, accepted) = pending.admit();
    let (mut response, mut body) = accepted.split();
    response.send_response(Response::new(())).await.unwrap();
    let mut client_tx = ClientTx::H2(tx);
    let mut server_tx = ServerTx::H2(response);

    // One shared directory models the aggregate limit on two outbound
    // directions. Local byte windows still have room for an extra write.
    const N: usize = 4096;
    let limits = AdmissionLimits::new(2, 2, 2, 2 * N);
    let directory = AdmissionBudgetDirectory::new(limits, limits, 1).unwrap();
    let admission = directory.budget_for("relay").unwrap();
    let budget = || {
        BodyBudget::new_with_shared_bytes(
            Arc::new(AtomicUsize::new(0)),
            2 * N,
            2 * N,
            N,
            Some(admission.shared_byte_budget()),
        )
    };
    let request_bytes = budget();
    let response_bytes = budget();
    let check_usage = |client_used, server_used| {
        assert_eq!(request_bytes.stream_bytes(), client_used);
        assert_eq!(request_bytes.connection_bytes(), client_used);
        assert_eq!(response_bytes.stream_bytes(), server_used);
        assert_eq!(response_bytes.connection_bytes(), server_used);
        let usage = admission.usage();
        assert_eq!(usage.peer.charged_bytes.used, client_used + server_used);
        assert_eq!(usage.global.charged_bytes.used, client_used + server_used);
    };

    // Both calls return while neither connection driver is being polled.
    send_chunk_until(
        &mut client_tx,
        &request_bytes,
        deadline,
        Bytes::from(vec![1; N]),
    )
    .await
    .unwrap();
    check_usage(N, 0);
    send_chunk_until(
        &mut server_tx,
        &response_bytes,
        deadline,
        Bytes::from(vec![2; N]),
    )
    .await
    .unwrap();
    check_usage(N, N);
    let refused = send_chunk_until(
        &mut client_tx,
        &request_bytes,
        deadline,
        Bytes::from_static(b"x"),
    )
    .await;
    assert!(
        matches!(refused, Err(PeerTransportError::BodyTooLarge { maximum, .. }) if maximum == 2 * N)
    );
    check_usage(N, N);

    // Poll both connections again. The application can still read all
    // previously accepted DATA after the shared admission refusal.
    let read = async {
        reply.recv_response().await.unwrap();
        assert_eq!(reply.recv_chunk().await.unwrap().unwrap().as_ref(), &[2; N]);
        assert_eq!(body.recv_chunk().await.unwrap().unwrap().as_ref(), &[1; N]);
    };
    tokio::select! {
        () = read => {},
        next = server.accept() => panic!("unexpected request or disconnect: {}", next.is_ok()),
        closed = &mut client.driver => panic!("client closed while draining: {closed:?}"),
        () = tokio::time::sleep_until(deadline) => panic!("queued DATA did not drain"),
    }
    check_usage(0, 0);
    assert_eq!(admission.usage().global.charged_bytes.high_water, 2 * N);
}
