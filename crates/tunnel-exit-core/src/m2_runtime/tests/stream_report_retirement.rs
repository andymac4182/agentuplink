//! Stream exporter completion racing ordinary FIN/ACK/STREAM_FORGET retirement.
//! Exercises the bounded `StreamExporter` + `StatusProjection` path inside
//! `tunnel-exit-core` without coupling the core crate to concrete filesystem
//! provider crates.

use super::*;
use crate::http_forward::{
    HttpActorRequest, PreparedStreamExchange, ServiceHandlers, StreamAuthorityHandle,
    StreamExchangeReport, StreamExchangeStats, StreamExportCounters, StreamExporter,
};
use futures_util::FutureExt;
use std::sync::atomic::{AtomicBool, AtomicU64};

const STREAM: u64 = 1;
const WINDOW: u64 = 65_536;
const BOUND: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct SyntheticAuthority {
    revision: AtomicU64,
    fresh: AtomicBool,
}

impl StreamAuthorityHandle for SyntheticAuthority {
    fn confirm(&self, revision: u64) {
        self.revision.store(revision, Ordering::Release);
        self.fresh.store(true, Ordering::Release);
    }

    fn invalidate(&self) {
        self.fresh.store(false, Ordering::Release);
    }
}

/// A synthetic stream exporter that echoes one reply frame on the first
/// inbound payload and finishes cleanly once the inbound channel closes,
/// returning a deterministic `StreamExchangeReport` with `mutations_refused: 1`.
#[derive(Debug)]
struct SyntheticStreamExporter;

impl StreamExporter for SyntheticStreamExporter {
    fn operation(&self) -> &str {
        FS_STREAM_OPERATION
    }

    fn prepare(&self, _open: &Open, grant_revision: u64) -> Option<PreparedStreamExchange> {
        let authority = Arc::new(SyntheticAuthority {
            revision: AtomicU64::new(grant_revision),
            fresh: AtomicBool::new(true),
        });
        let run = Box::new(
            move |mut inbound: tunnel_http_bridge::FrameReceiver,
                  outbound: tunnel_http_bridge::FrameSender| {
                Box::pin(async move {
                    let mut saw_request = false;
                    while let Some(frame) = inbound.recv().await {
                        match frame {
                            tunnel_http_bridge::Frame::Data(bytes) if !bytes.is_empty() => {
                                saw_request = true;
                                if outbound
                                    .send_data(bytes::Bytes::from_static(b"reply"))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            tunnel_http_bridge::Frame::Fin => break,
                            tunnel_http_bridge::Frame::Reset(_) => {
                                return StreamExchangeReport::default();
                            }
                            tunnel_http_bridge::Frame::Data(_) => {}
                        }
                    }
                    let _ = outbound.finish();
                    StreamExchangeReport {
                        stats: StreamExchangeStats {
                            mutations_refused: u64::from(saw_request),
                            ..StreamExchangeStats::default()
                        },
                        ..StreamExchangeReport::default()
                    }
                })
                    as std::pin::Pin<
                        Box<dyn std::future::Future<Output = StreamExchangeReport> + Send>,
                    >
            },
        );
        Some(PreparedStreamExchange { authority, run })
    }
}

struct Exchange {
    actor: M2Actor,
    key: CarrierKey,
    carrier: mpsc::Receiver<CarrierCommand>,
    requests: mpsc::Receiver<HttpActorRequest>,
    _control: mpsc::Receiver<crate::QueuedMessage>,
    _status: watch::Receiver<ConnectionStatus>,
    owner: StreamState,
}

impl Exchange {
    async fn open() -> Self {
        let (mut actor, key, carrier, mut control) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let status = actor.status.subscribe();
        actor
            .config
            .services
            .insert("fs".to_owned(), LocalServiceDescriptor::fs());
        actor.service_registry = Box::new(
            ServiceHandlers::new().with_stream_exporter("fs", Arc::new(SyntheticStreamExporter)),
        );
        let (sender, requests) = mpsc::channel(1);
        actor.http_requests = sender;
        let open = Open::new(
            "fs-open",
            "session",
            1,
            STREAM,
            "fs-operation",
            "fs",
            FS_STREAM_OPERATION,
            WINDOW,
            WINDOW,
        );
        actor.handle_open(open).expect("actual stream OPEN");
        let challenge = drain_control_messages(&mut control)
            .into_iter()
            .find_map(|message| match message {
                ControlMessage::AuthorizationChallenge(challenge) => Some(challenge),
                _ => None,
            })
            .expect("actual admission challenge");
        actor
            .handle_authorization_confirmed(AuthorizationConfirmed::new(
                "fs-confirmed",
                challenge.message_id,
                "session",
                1,
                STREAM,
                challenge.challenge_id,
                challenge.nonce,
                challenge.permission_digest,
                challenge.grant_revision,
                5_000,
            ))
            .await
            .expect("actual matching confirmation");
        assert!(actor.streams[&STREAM].auth.confirmed());
        assert_eq!(
            actor.status_projection.snapshot(),
            StreamExportCounters::default()
        );
        Self {
            actor,
            key,
            carrier,
            requests,
            _control: control,
            _status: status,
            owner: StreamState::new(STREAM, WINDOW).expect("owner sequence"),
        }
    }

    fn receive_carrier(&mut self) -> Vec<Frame> {
        let mut received = Vec::new();
        while let Ok(command) = self.carrier.try_recv() {
            let CarrierCommand::Frame(queued) = command else {
                panic!("unexpected command before FORGET");
            };
            let frame = Frame::decode(&queued.bytes).expect("actual emitted frame");
            self.owner
                .receive_frame(Direction::ConnectorToRelay, &frame)
                .expect("owner receives actual connector frame");
            if matches!(
                frame.kind,
                FrameKind::Data | FrameKind::Fin | FrameKind::Reset
            ) {
                self.owner
                    .mark_delivered(Direction::ConnectorToRelay, frame.sequence)
                    .expect("owner delivers frame");
            }
            received.push(frame);
        }
        received
    }

    fn send_without_yield(&mut self, frame: Frame) {
        self.owner
            .send_frame(Direction::RelayToConnector, &frame)
            .expect("owner sequences actual outbound frame");
        self.actor
            .handle_frame(self.key.clone(), frame)
            .now_or_never()
            .expect("unsaturated actor frame handler completes without task polling")
            .expect("connector accepts owner frame");
    }

    fn ack(&mut self) {
        let received = self
            .owner
            .direction(Direction::ConnectorToRelay)
            .recv_contiguous();
        self.send_without_yield(Frame::ack(1, 1, STREAM, received));
    }

    async fn exercise_exporter(&mut self) {
        let sequence = self
            .owner
            .direction(Direction::RelayToConnector)
            .last_emitted()
            + 1;
        let ack = self
            .owner
            .direction(Direction::ConnectorToRelay)
            .recv_contiguous();
        self.send_without_yield(Frame::data(
            1,
            1,
            STREAM,
            sequence,
            ack,
            b"request".to_vec(),
        ));
        timeout(BOUND, async {
            loop {
                self.actor
                    .serve_due_readers()
                    .await
                    .expect("serve due readers");
                let frames = self.receive_carrier();
                if frames
                    .iter()
                    .any(|f| f.kind == FrameKind::Data && !f.payload.is_empty())
                {
                    self.ack();
                    return;
                }
                let request = self.requests.recv().await.expect("actor request");
                self.actor
                    .handle_http_request(request)
                    .await
                    .expect("actor handles request");
            }
        })
        .await
        .expect("exporter replied");
    }

    async fn finish_before_done(&mut self) {
        let sequence = self
            .owner
            .direction(Direction::RelayToConnector)
            .last_emitted()
            + 1;
        let ack = self
            .owner
            .direction(Direction::ConnectorToRelay)
            .recv_contiguous();
        self.send_without_yield(Frame::fin(1, 1, STREAM, sequence, ack));
        self.actor
            .serve_due_readers()
            .now_or_never()
            .expect("actor reply needs no scheduling")
            .expect("a waiting reader gets the FIN");
        timeout(BOUND, async {
            loop {
                let request = self.requests.recv().await.expect("live exchange task");
                let finish = matches!(request, HttpActorRequest::Finish { .. });
                assert!(!matches!(request, HttpActorRequest::Done { .. }));
                self.actor
                    .handle_http_request(request)
                    .now_or_never()
                    .expect("actor reply needs no scheduling")
                    .expect("actual actor request");
                if finish {
                    return;
                }
            }
        })
        .await
        .expect("bounded normal exporter FIN");
        self.receive_carrier();
        assert!(self.actor.streams[&STREAM].output.fin());
        assert!(!self.actor.streams[&STREAM].output.reset());
        self.ack();
        assert_eq!(self.actor.status_projection.snapshot().exchanges, 0);
        assert!(
            self.actor
                .service_registry
                .diagnostics()
                .snapshot()
                .is_empty()
        );
    }

    fn retire_without_yield(&mut self) {
        self.receive_carrier();
        let final_state = ResumeDirectionState::from_sequence_snapshot(
            STREAM,
            self.owner.snapshot().direction(Direction::RelayToConnector),
        )
        .expect("actual owner proof");
        let forget = tunnel_protocol::rotation_control::StreamForget {
            message_id: "fs-forget".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: STREAM,
            operation_id: "fs-operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state,
        };
        self.actor
            .validate_stream_forget(&forget)
            .expect("all ordinary proof predicates");
        self.actor
            .handle_stream_forget(forget)
            .expect("stream forget accepted");
        assert!(self.actor.streams.contains_key(&STREAM));
        assert!(matches!(
            self.carrier.try_recv(),
            Ok(CarrierCommand::Barrier)
        ));
        let key = self.key.clone();
        self.actor
            .handle_barrier_complete(&key)
            .expect("forget completes");
        assert!(!self.actor.streams.contains_key(&STREAM));
    }

    async fn done(&mut self) -> HttpActorRequest {
        timeout(BOUND, async {
            loop {
                let request = self.requests.recv().await.expect("Done request");
                if matches!(request, HttpActorRequest::Done { .. }) {
                    return request;
                }
                self.actor
                    .handle_http_request(request)
                    .await
                    .expect("remaining request");
            }
        })
        .await
        .expect("bounded exchange Done")
    }

    fn assert_ledger(&self) {
        let expected = StreamExportCounters {
            exchanges: 1,
            mutations_refused: 1,
            ..StreamExportCounters::default()
        };
        assert_eq!(self.actor.status_projection.snapshot(), expected);
        assert_eq!(self.actor.status.borrow().fs, expected);
    }

    async fn task_released(&self) {
        timeout(BOUND, async {
            while self.actor.http_requests.strong_count() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("owned exchange future and pumps released");
    }
}

#[tokio::test]
async fn stream_completed_report_survives_forget_before_done() {
    let mut exchange = Exchange::open().await;
    exchange.exercise_exporter().await;
    exchange.finish_before_done().await;
    exchange.retire_without_yield();
    exchange.task_released().await;
    exchange.assert_ledger();
    assert!(
        exchange
            .actor
            .service_registry
            .diagnostics()
            .snapshot()
            .is_empty(),
        "Done did not run: retirement retained the actual completed report"
    );
}

#[tokio::test]
async fn stream_completed_report_done_before_forget_counts_once() {
    let mut exchange = Exchange::open().await;
    exchange.exercise_exporter().await;
    exchange.finish_before_done().await;
    let done = exchange.done().await;
    exchange
        .actor
        .handle_http_request(done)
        .await
        .expect("Done first");
    exchange.assert_ledger();
    exchange.retire_without_yield();
    exchange.task_released().await;
    exchange.assert_ledger();
}

#[tokio::test]
async fn stream_completed_report_queued_done_after_forget_counts_once() {
    let mut exchange = Exchange::open().await;
    exchange.exercise_exporter().await;
    exchange.finish_before_done().await;
    let done = exchange.done().await;
    exchange.retire_without_yield();
    exchange.assert_ledger();
    exchange
        .actor
        .handle_http_request(done)
        .await
        .expect("late actual Done");
    exchange.task_released().await;
    exchange.assert_ledger();
    let records = exchange.actor.service_registry.diagnostics().snapshot();
    assert_eq!(records.len(), 1);
    let report = records[0]
        .fs
        .as_ref()
        .expect("original stream report retained");
    assert_eq!(report.stats.mutations_refused, 1);
    assert!(!report.root_unavailable);
    assert!(!report.empty_grant);
}

#[tokio::test]
async fn stream_completed_report_survives_full_done_channel() {
    let mut exchange = Exchange::open().await;
    exchange.exercise_exporter().await;
    exchange.finish_before_done().await;
    while let Ok(request) = exchange.requests.try_recv() {
        assert!(matches!(request, HttpActorRequest::Read { .. }));
        exchange
            .actor
            .handle_http_request(request)
            .await
            .expect("drain read");
    }
    let held_sender = exchange.actor.http_requests.clone();
    let permit = held_sender
        .try_reserve()
        .expect("hold the single actor request slot");
    exchange.retire_without_yield();
    exchange.assert_ledger();
    drop(permit);
    drop(held_sender);
    exchange.task_released().await;
    assert!(exchange.requests.try_recv().is_err());
    assert!(
        exchange
            .actor
            .service_registry
            .diagnostics()
            .snapshot()
            .is_empty()
    );
}

#[tokio::test]
async fn peer_reset_retires_incomplete_stream_without_inventing_report() {
    let mut exchange = Exchange::open().await;
    let sequence = exchange
        .owner
        .direction(Direction::RelayToConnector)
        .last_emitted()
        + 1;
    let ack = exchange
        .owner
        .direction(Direction::ConnectorToRelay)
        .recv_contiguous();
    exchange.send_without_yield(Frame::reset(
        1,
        1,
        STREAM,
        sequence,
        ack,
        tunnel_protocol::reset_reason::CANCELLED,
    ));
    exchange.receive_carrier();
    exchange.ack();
    exchange.retire_without_yield();
    exchange.task_released().await;
    while let Some(request) = exchange.requests.recv().now_or_never().flatten() {
        exchange
            .actor
            .handle_http_request(request)
            .await
            .expect("drain queued request");
    }
    assert_eq!(
        exchange.actor.status_projection.snapshot(),
        StreamExportCounters::default()
    );
}
