//! Carrier pumps (implementation gate 3): the gate-2 bridge running over a
//! separate carrier through bounded handoffs, with the RESET ordering rules a
//! real carrier must keep.

use std::time::Duration;

use bytes::Bytes;
use tunnel_http_bridge::{
    CarrierClosed, CarrierEvent, CarrierReader, CarrierWriter, Execution, Frame, FrameReceiver,
    FrameSender, HANDOFF_CAPACITY, InboundEnd, OutboundEnd, ResetDetail, ResetSignal, channel,
    detail_from_reason, detail_from_status, pump_inbound, pump_outbound, reset_reason_for,
    result_outcome,
};
use tunnel_http_forward::HttpErrorCode;
use tunnel_protocol::reset_reason;

/// A fake carrier built from the stand-in channel, so its credit can be
/// exhausted deterministically.
struct ChannelWriter(FrameSender);

impl CarrierWriter for ChannelWriter {
    fn data(
        &mut self,
        data: Bytes,
    ) -> impl std::future::Future<Output = Result<(), CarrierClosed>> + Send {
        let sender = self.0.clone();
        async move { sender.send_data(data).await.map_err(|_| CarrierClosed) }
    }

    fn finish(&mut self) -> impl std::future::Future<Output = Result<(), CarrierClosed>> + Send {
        let result = self.0.finish().map_err(|_| CarrierClosed);
        async move { result }
    }

    fn reset(&mut self, detail: ResetDetail) -> impl std::future::Future<Output = ()> + Send {
        self.0.reset(detail);
        async {}
    }
}

struct ChannelReader(FrameReceiver);

impl CarrierReader for ChannelReader {
    #[allow(clippy::manual_async_fn)]
    fn next(&mut self) -> impl std::future::Future<Output = CarrierEvent> + Send {
        async move {
            match self.0.recv().await {
                Some(Frame::Data(data)) => CarrierEvent::Data(data),
                Some(Frame::Fin) => CarrierEvent::Fin,
                Some(Frame::Reset(detail)) => CarrierEvent::Reset(detail),
                None => CarrierEvent::Closed,
            }
        }
    }

    fn reset_signal(&self) -> ResetSignal {
        self.0.reset_signal()
    }
}

const CANCELLED: ResetDetail = ResetDetail {
    code: HttpErrorCode::Cancelled,
    execution: Execution::Unknown,
};

struct JoinedWriter<const LIMIT: usize> {
    output: FrameSender,
    entered: tokio::sync::mpsc::Sender<usize>,
}

impl<const LIMIT: usize> CarrierWriter for JoinedWriter<LIMIT> {
    fn hold_handoff_credit(&self) -> bool {
        true
    }

    fn ready_data_limit(&self) -> usize {
        LIMIT
    }

    async fn data(&mut self, data: Bytes) -> Result<(), CarrierClosed> {
        self.entered.try_send(data.len()).unwrap();
        self.output.send_data(data).await.map_err(|_| CarrierClosed)
    }

    async fn finish(&mut self) -> Result<(), CarrierClosed> {
        self.output.finish().map_err(|_| CarrierClosed)
    }

    async fn reset(&mut self, detail: ResetDetail) {
        self.output.reset(detail);
    }
}

#[tokio::test]
async fn ready_writes_stop_before_oversize_and_preserve_fin_then_reset() {
    let (tx, rx, stats) = channel(32);
    for part in ["one", "two", "three", "four", "123456789", "end"] {
        tx.send_data(Bytes::from_static(part.as_bytes()))
            .await
            .unwrap();
    }
    tx.finish().unwrap();
    assert!(tx.reset(CANCELLED));
    let (output, mut peer, _) = channel(32);
    let (entered, _events) = tokio::sync::mpsc::channel(6);
    let result = pump_outbound(rx, JoinedWriter::<8> { output, entered }).await;
    assert_eq!(result, OutboundEnd::Reset(CANCELLED));
    for part in ["onetwo", "three", "four", "123456789", "end"] {
        assert_eq!(
            peer.recv().await,
            Some(Frame::Data(Bytes::from_static(part.as_bytes())))
        );
    }
    assert_eq!(peer.recv().await, Some(Frame::Fin));
    assert_eq!(peer.recv().await, Some(Frame::Reset(CANCELLED)));
    assert_eq!(stats.queued(), 0);
    assert_eq!(tx.available_credit(), 32);
}

/// A carrier that holds the handoff's credit for DATA, and whose FIN waits
/// until all of that credit is back.
struct FinAfterCredit(FrameSender);

impl CarrierWriter for FinAfterCredit {
    fn hold_handoff_credit(&self) -> bool {
        true
    }

    async fn data(&mut self, _data: Bytes) -> Result<(), CarrierClosed> {
        Ok(())
    }

    async fn finish(&mut self) -> Result<(), CarrierClosed> {
        while self.0.available_credit() < 8 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        Ok(())
    }

    async fn reset(&mut self, _detail: ResetDetail) {}
}

/// The last DATA goes with its FIN, but its credit never waits for that FIN:
/// nothing can follow, so there is nothing to hold back.
#[tokio::test(start_paused = true)]
async fn a_fin_never_waits_for_the_credit_of_the_data_before_it() {
    let (tx, rx, _) = channel(8);
    tx.send_data(Bytes::from_static(b"the last")).await.unwrap();
    tx.finish().unwrap();
    let pump = tokio::spawn(pump_outbound(rx, FinAfterCredit(tx.clone())));
    // The pump ends once every sender is gone, its writer's included.
    tokio::time::timeout(Duration::from_secs(5), async {
        while tx.available_credit() < 8 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the credit comes back before the FIN is out");
    pump.abort();
}

/// Records each call that a carrier would answer in a turn of its own.
struct TurnWriter(tokio::sync::mpsc::UnboundedSender<(&'static str, Bytes)>);

impl CarrierWriter for TurnWriter {
    fn ready_data_limit(&self) -> usize {
        HANDOFF_CAPACITY
    }

    async fn data(&mut self, data: Bytes) -> Result<(), CarrierClosed> {
        self.0.send(("data", data)).map_err(|_| CarrierClosed)
    }

    async fn last(&mut self, data: Bytes) -> Result<(), CarrierClosed> {
        self.0.send(("last", data)).map_err(|_| CarrierClosed)
    }

    async fn finish(&mut self) -> Result<(), CarrierClosed> {
        self.0
            .send(("finish", Bytes::new()))
            .map_err(|_| CarrierClosed)
    }

    async fn reset(&mut self, _: ResetDetail) {
        let _ = self.0.send(("reset", Bytes::new()));
    }
}

/// An answer that is ready as a whole is one write with its FIN. One whose
/// FIN isn't there yet goes out at once, and a RESET after the FIN follows it.
#[tokio::test]
async fn a_whole_answer_is_one_write_with_its_fin() {
    let (tx, rx, stats) = channel(32);
    for part in ["head", "body", "end"] {
        tx.send_data(Bytes::from_static(part.as_bytes()))
            .await
            .unwrap();
    }
    tx.finish().unwrap();
    assert!(tx.reset(CANCELLED));
    let (turns, mut taken) = tokio::sync::mpsc::unbounded_channel();
    let end = pump_outbound(rx, TurnWriter(turns)).await;
    assert_eq!(end, OutboundEnd::Reset(CANCELLED));
    assert_eq!(
        taken.recv().await,
        Some(("last", Bytes::from_static(b"headbodyend")))
    );
    assert_eq!(taken.recv().await, Some(("reset", Bytes::new())));
    assert_eq!(taken.recv().await, None);
    assert_eq!((stats.queued(), tx.available_credit()), (0, 32));

    let (tx, rx, _) = channel(32);
    let (turns, mut taken) = tokio::sync::mpsc::unbounded_channel();
    let pump = tokio::spawn(pump_outbound(rx, TurnWriter(turns)));
    tx.send_data(Bytes::from_static(b"event")).await.unwrap();
    assert_eq!(
        taken.recv().await,
        Some(("data", Bytes::from_static(b"event")))
    );
    tx.finish().unwrap();
    drop(tx);
    assert_eq!(taken.recv().await, Some(("finish", Bytes::new())));
    assert_eq!(pump.await.unwrap(), OutboundEnd::Finished);
}

#[tokio::test]
async fn ready_writes_hold_all_charges_until_admission_or_reset() {
    let (tx, rx, stats) = channel(10);
    let (output, mut peer, _) = channel(8);
    output
        .send_data(Bytes::from_static(b"occupied"))
        .await
        .unwrap();
    let (entered, mut events) = tokio::sync::mpsc::channel(2);
    for part in ["ab", "cd", "ef", "gh", "ij"] {
        tx.send_data(Bytes::from_static(part.as_bytes()))
            .await
            .unwrap();
    }
    let pump = tokio::spawn(pump_outbound(rx, JoinedWriter::<8> { output, entered }));
    assert_eq!(events.recv().await, Some(8));
    assert_eq!(stats.queued(), 10);
    assert_eq!(tx.available_credit(), 0);
    assert!(tx.reset(CANCELLED));
    let result = tokio::time::timeout(Duration::from_secs(2), pump)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result, OutboundEnd::Reset(CANCELLED));
    assert_eq!(stats.queued(), 0);
    assert_eq!(tx.available_credit(), 10);
    assert_eq!(
        peer.recv().await,
        Some(Frame::Data(Bytes::from_static(b"occupied")))
    );
    assert_eq!(peer.recv().await, Some(Frame::Reset(CANCELLED)));
}

#[tokio::test]
async fn ready_writes_never_wait_for_another_chunk_or_take_more_than_four() {
    let (tx, rx, _) = channel(8);
    let (output, mut peer, _) = channel(8);
    let (entered, _events) = tokio::sync::mpsc::channel(4);
    for byte in b"abcde" {
        tx.send_data(Bytes::copy_from_slice(&[*byte]))
            .await
            .unwrap();
    }
    let pump = tokio::spawn(pump_outbound(rx, JoinedWriter::<8> { output, entered }));
    for expected in ["abcd", "e"] {
        let received = tokio::time::timeout(Duration::from_secs(2), peer.recv())
            .await
            .unwrap();
        assert_eq!(
            received,
            Some(Frame::Data(Bytes::from_static(expected.as_bytes())))
        );
    }
    tx.finish().unwrap();
    drop(tx);
    assert_eq!(pump.await.unwrap(), OutboundEnd::Finished);
}

#[tokio::test]
async fn combining_ready_fragments_cannot_exceed_the_smaller_handoff() {
    // Minimum queue with negotiated splitting, then the legacy window with
    // room reserved for the wire header and the encoded copy of the DATA.
    for capacity in [8192, (128 * 1024 - tunnel_protocol::HEADER_LEN) / 2] {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (tx, rx, stats) = channel(capacity);
            let (output, mut peer, _) = channel(HANDOFF_CAPACITY);
            let filler = Bytes::from(vec![0; HANDOFF_CAPACITY]);
            output.send_data(filler.clone()).await.unwrap();
            let (entered, mut events) = tokio::sync::mpsc::channel(2);
            let mut expected = Vec::with_capacity(capacity);
            for byte in [1, 2] {
                let part = Bytes::from(vec![byte; capacity / 2]);
                expected.extend_from_slice(&part);
                tx.send_data(part).await.unwrap();
            }
            let sender = tokio::spawn(async move {
                tx.send_data(Bytes::from_static(&[3; 32])).await.unwrap();
                tx.finish().unwrap();
            });
            let pump = tokio::spawn(pump_outbound(
                rx,
                JoinedWriter::<HANDOFF_CAPACITY> { output, entered },
            ));
            assert_eq!(events.recv().await, Some(capacity));
            assert_eq!(stats.queued(), capacity);
            assert_eq!(peer.recv().await, Some(Frame::Data(filler)));
            assert_eq!(peer.recv().await, Some(Frame::Data(Bytes::from(expected))));
            assert_eq!(events.recv().await, Some(32));
            assert_eq!(
                peer.recv().await,
                Some(Frame::Data(Bytes::from_static(&[3; 32])))
            );
            assert_eq!(peer.recv().await, Some(Frame::Fin));
            sender.await.unwrap();
            assert_eq!(pump.await.unwrap(), OutboundEnd::Finished);
            assert_eq!(stats.high_water(), capacity);
            assert_eq!(stats.queued(), 0);
        })
        .await
        .expect("the tail should follow the first write as soon as its credit returns");
    }
}

#[tokio::test]
async fn bytes_cross_two_handoffs_and_a_carrier_in_order() {
    let (bridge_tx, bridge_rx, _) = channel(HANDOFF_CAPACITY);
    let (carrier_tx, carrier_rx, _) = channel(1024);
    let (peer_tx, mut peer_rx, peer_stats) = channel(HANDOFF_CAPACITY);
    let outbound = tokio::spawn(pump_outbound(bridge_rx, ChannelWriter(carrier_tx)));
    let inbound = tokio::spawn(pump_inbound(ChannelReader(carrier_rx), peer_tx));
    let payload: Vec<u8> = (0..200_000u32).map(|index| (index % 251) as u8).collect();
    // More than every bounded queue on the path holds, so the writer must
    // run concurrently with the reader.
    let sent = payload.clone();
    let writer = tokio::spawn(async move {
        for chunk in sent.chunks(10_000) {
            bridge_tx
                .send_data(Bytes::copy_from_slice(chunk))
                .await
                .unwrap();
        }
        bridge_tx.finish().unwrap();
    });
    let mut received = Vec::new();
    loop {
        match peer_rx.recv().await {
            Some(Frame::Data(data)) => received.extend_from_slice(&data),
            Some(Frame::Fin) => break,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(received, payload);
    writer.await.unwrap();
    assert!(peer_stats.high_water() <= HANDOFF_CAPACITY);
    drop(peer_rx);
    assert_eq!(outbound.await.unwrap(), OutboundEnd::Finished);
    assert!(matches!(
        inbound.await.unwrap(),
        InboundEnd::Finished | InboundEnd::BridgeClosed
    ));
}

#[tokio::test]
async fn reset_before_fin_preempts_a_write_stalled_on_carrier_credit() {
    let (bridge_tx, bridge_rx, _) = channel(HANDOFF_CAPACITY);
    // A carrier with 16 bytes of credit that nobody reads.
    let (carrier_tx, mut carrier_rx, _) = channel(16);
    let outbound = tokio::spawn(pump_outbound(bridge_rx, ChannelWriter(carrier_tx)));
    bridge_tx
        .send_data(Bytes::from_static(&[7; 64]))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!outbound.is_finished(), "the write is stalled on credit");
    assert!(bridge_tx.reset(CANCELLED));
    let end = tokio::time::timeout(Duration::from_secs(1), outbound)
        .await
        .expect("RESET must not wait for carrier credit")
        .unwrap();
    assert_eq!(end, OutboundEnd::Reset(CANCELLED));
    // The carrier saw only whole chunks it had credit for, then RESET.
    let mut data = 0;
    loop {
        match carrier_rx.recv().await {
            Some(Frame::Data(chunk)) => data += chunk.len(),
            Some(Frame::Reset(detail)) => {
                assert_eq!(detail, CANCELLED);
                break;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(data <= 16);
}

#[tokio::test]
async fn reset_after_fin_is_sent_in_order_and_never_truncates() {
    let (bridge_tx, bridge_rx, _) = channel(HANDOFF_CAPACITY);
    let (carrier_tx, mut carrier_rx, _) = channel(HANDOFF_CAPACITY);
    let outbound = tokio::spawn(pump_outbound(bridge_rx, ChannelWriter(carrier_tx)));
    bridge_tx
        .send_data(Bytes::from_static(b"complete"))
        .await
        .unwrap();
    bridge_tx.finish().unwrap();
    bridge_tx.reset(CANCELLED);
    assert_eq!(
        carrier_rx.recv().await,
        Some(Frame::Data(Bytes::from_static(b"complete")))
    );
    assert_eq!(carrier_rx.recv().await, Some(Frame::Fin));
    assert_eq!(carrier_rx.recv().await, Some(Frame::Reset(CANCELLED)));
    assert_eq!(outbound.await.unwrap(), OutboundEnd::Reset(CANCELLED));
}

#[tokio::test]
async fn abandoned_direction_is_reset_never_finished() {
    let (bridge_tx, bridge_rx, _) = channel(HANDOFF_CAPACITY);
    let (carrier_tx, mut carrier_rx, _) = channel(HANDOFF_CAPACITY);
    let outbound = tokio::spawn(pump_outbound(bridge_rx, ChannelWriter(carrier_tx)));
    bridge_tx
        .send_data(Bytes::from_static(b"part"))
        .await
        .unwrap();
    drop(bridge_tx);
    assert_eq!(outbound.await.unwrap(), OutboundEnd::Abandoned);
    assert!(matches!(carrier_rx.recv().await, Some(Frame::Data(_))));
    assert!(matches!(carrier_rx.recv().await, Some(Frame::Reset(_))));
}

#[tokio::test]
async fn peer_reset_reaches_a_bridge_stalled_on_handoff_credit() {
    let (carrier_tx, carrier_rx, _) = channel(HANDOFF_CAPACITY);
    // A one-byte handoff the bridge never reads.
    let (bridge_tx, bridge_rx, _) = channel(1);
    let mut signal = bridge_rx.reset_signal();
    let inbound = tokio::spawn(pump_inbound(ChannelReader(carrier_rx), bridge_tx));
    carrier_tx
        .send_data(Bytes::from_static(b"first"))
        .await
        .unwrap();
    carrier_tx
        .send_data(Bytes::from_static(b"second"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    carrier_tx.reset(CANCELLED);
    let reset = tokio::time::timeout(Duration::from_secs(1), signal.wait())
        .await
        .expect("the stalled bridge learns of the RESET");
    assert_eq!(reset.detail, CANCELLED);
    assert!(!reset.after_fin);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), inbound)
            .await
            .unwrap()
            .unwrap(),
        InboundEnd::Reset(CANCELLED)
    );
}

#[tokio::test]
async fn peer_reset_after_fin_only_signals_and_keeps_ordered_delivery() {
    let (carrier_tx, carrier_rx, _) = channel(HANDOFF_CAPACITY);
    let (bridge_tx, mut bridge_rx, _) = channel(4);
    let mut signal = bridge_rx.reset_signal();
    let inbound = tokio::spawn(pump_inbound(ChannelReader(carrier_rx), bridge_tx));
    carrier_tx
        .send_data(Bytes::from_static(b"12345678"))
        .await
        .unwrap();
    carrier_tx.finish().unwrap();
    carrier_tx.reset(CANCELLED);
    let reset = tokio::time::timeout(Duration::from_secs(1), signal.wait())
        .await
        .unwrap();
    assert!(reset.after_fin);
    let mut data = Vec::new();
    loop {
        match bridge_rx.recv().await {
            Some(Frame::Data(chunk)) => data.extend_from_slice(&chunk),
            Some(Frame::Fin) => break,
            other => panic!("ordered delivery lost: {other:?}"),
        }
    }
    assert_eq!(data, b"12345678");
    assert_eq!(bridge_rx.recv().await, Some(Frame::Reset(CANCELLED)));
    assert_eq!(inbound.await.unwrap(), InboundEnd::Reset(CANCELLED));
}

#[test]
fn reset_mapping_uses_the_shared_registry_and_bounded_status() {
    assert_eq!(reset_reason_for(CANCELLED), reset_reason::CANCELLED);
    for code in HttpErrorCode::ALL {
        let detail = ResetDetail {
            code,
            execution: Execution::Dispatched,
        };
        let reason = reset_reason_for(detail);
        assert!(reset_reason::is_registered(reason));
        assert_eq!(
            reason == reset_reason::CANCELLED,
            code == HttpErrorCode::Cancelled
        );
        assert_eq!(
            detail_from_status(code.as_str(), Execution::Dispatched.as_str()),
            Some(detail)
        );
    }
    assert_eq!(result_outcome(CANCELLED), "cancelled");
    assert_eq!(
        result_outcome(ResetDetail {
            code: HttpErrorCode::DeadlineExceeded,
            execution: Execution::Unknown,
        }),
        "outcome_unknown"
    );
    assert_eq!(
        result_outcome(ResetDetail {
            code: HttpErrorCode::InvalidHead,
            execution: Execution::NotDispatched,
        }),
        "failed"
    );
    assert_eq!(detail_from_status("HTTP_NOPE", "unknown"), None);
    assert_eq!(detail_from_status("HTTP_CANCELLED", "maybe"), None);
    assert_eq!(
        detail_from_reason(reset_reason::CANCELLED).code,
        HttpErrorCode::Cancelled
    );
    assert_eq!(
        detail_from_reason(reset_reason::ADAPTER_FAILURE),
        ResetDetail {
            code: HttpErrorCode::StreamInterrupted,
            execution: Execution::Unknown,
        }
    );
}
