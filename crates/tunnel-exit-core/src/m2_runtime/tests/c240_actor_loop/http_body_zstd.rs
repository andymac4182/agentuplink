//! Compressed HTTP bodies through the real session loop and loopback
//! sockets. The owner is the shared bridge, driven by the test; the real
//! relay is covered by the harness.
use super::e1_34_candidate_redial::stop;
use super::*;
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use tunnel_http_bridge::{
    BridgeConfig, Frame as Handoff, HttpErrorCode, Profile, channel, forward,
};
use tunnel_http_forward as wire;
use tunnel_protocol::{HTTP_BODY_ZSTD_FEATURE, HTTP_BODY_ZSTD_KEY};

const WITHIN: Duration = Duration::from_secs(30);
const SERVICE: &str = "zstd-service";
const BODY_LIMIT: u64 = 1024 * 1024;

fn profile() -> Arc<Profile> {
    let mut request = wire::RequestPolicy::new(BODY_LIMIT).expect("policy");
    request
        .allow_route(wire::Method::Post, "/echo")
        .expect("route");
    request.allow_http_version(wire::HttpVersion::Http11);
    let response = wire::ResponsePolicy::new(BODY_LIMIT).expect("policy");
    Arc::new(Profile { request, response })
}

/// Synthetic JSON lines, different at every position.
fn json(len: usize) -> Bytes {
    let mut out = Vec::with_capacity(len + 80);
    for id in 0_u32.. {
        if out.len() >= len {
            break;
        }
        let mark = id.wrapping_mul(0x9e37_79b1);
        out.extend_from_slice(format!("{{\"id\":{id},\"text\":\"line {mark}\"}}\n").as_bytes());
    }
    out.truncate(len);
    out.into()
}

/// What the handler has seen of its request body.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Seen {
    Nothing,
    /// It is running and has read this much.
    Reading(Vec<u8>),
    CleanEnd(Vec<u8>),
}

type Received = watch::Receiver<Seen>;

/// Echoes a body that ended cleanly.
fn echo() -> (ServiceHandlers, Received) {
    let (seen, received) = watch::channel(Seen::Nothing);
    let handler = move |request: http::Request<tunnel_http_bridge::ChannelBody>|
          -> crate::http_forward::HttpHandlerFuture {
        let seen = seen.clone();
        Box::pin(async move {
            let mut body = request.into_body();
            let mut read = Vec::new();
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(|_| crate::http_forward::HttpHandlerError)?;
                read.extend_from_slice(frame.data_ref().expect("no trailers"));
                seen.send_replace(Seen::Reading(read.clone()));
            }
            seen.send_replace(Seen::CleanEnd(read.clone()));
            let body = Full::new(read.into()).map_err(|never| match never {});
            Ok(http::Response::new(body.boxed()))
        })
    };
    let export = crate::http_forward::HttpExport {
        profile: profile(),
        config: BridgeConfig::default(),
        handler: Arc::new(handler),
    };
    (
        ServiceHandlers::new().with_http_export(SERVICE, export),
        received,
    )
}

#[derive(Clone, Copy, Debug)]
struct Case {
    offered: bool,
    selected: bool,
    marker: Option<&'static str>,
}

const ON: Case = Case {
    offered: true,
    selected: true,
    marker: Some("v1"),
};

struct Call {
    fixture: Fixture,
    received: Received,
    diagnostics: crate::http_forward::DeviceHttpDiagnostics,
}

/// The records of one direction, as (kind byte, payload length).
fn records(mut bytes: &[u8]) -> Proof<Vec<(u8, usize)>> {
    let mut found = Vec::new();
    while !bytes.is_empty() {
        let header: [u8; wire::RECORD_HEADER_LEN] = bytes
            .get(..wire::RECORD_HEADER_LEN)
            .and_then(|header| header.try_into().ok())
            .ok_or("truncated record header")?;
        let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
        found.push((header[0], len));
        bytes = bytes
            .get(wire::RECORD_HEADER_LEN + len..)
            .ok_or("truncated record payload")?;
    }
    Ok(found)
}

const BODY: u8 = wire::RecordKind::Body as u8;
const BODY_ZSTD: u8 = wire::RecordKind::BodyZstd as u8;

fn body_kinds(bytes: &[u8]) -> Proof<Vec<u8>> {
    let kinds = records(bytes)?.into_iter().map(|(kind, _)| kind);
    Ok(kinds.filter(|k| matches!(*k, BODY | BODY_ZSTD)).collect())
}

impl Call {
    async fn open(case: Case) -> Proof<Self> {
        let (handlers, received) = echo();
        let diagnostics = handlers.diagnostics();
        let adjust = move |config: &mut SessionConfig, welcome: &mut tunnel_protocol::Welcome| {
            config.limits.max_queue_bytes = crate::config::DEFAULT_QUEUE_BYTES;
            config.limits.http_body_zstd = case.offered;
            config
                .services
                .insert(SERVICE.to_owned(), LocalServiceDescriptor::http_forward());
            if case.selected {
                let features = &mut welcome.supported_features;
                features.push(HTTP_BODY_ZSTD_FEATURE.to_owned());
            }
        };
        let mut fixture = Fixture::assemble(None, false, adjust, handlers).await?;
        let mut open = test_open(1);
        open.service_id = SERVICE.to_owned();
        open.operation = HTTP_FORWARD_OPERATION.to_owned();
        if let Some(marker) = case.marker {
            open.metadata
                .insert(HTTP_BODY_ZSTD_KEY.to_owned(), marker.to_owned());
        }
        let opened = async {
            fixture.open_with(open).await?;
            fixture.confirmation(1).await
        };
        let opened = opened.await;
        if opened.is_err() {
            return Err(combine(opened, stop(&mut fixture).await).unwrap_err());
        }
        Ok(Self {
            fixture,
            received,
            diagnostics,
        })
    }

    async fn send(&mut self, bytes: &[u8]) -> Proof {
        for chunk in bytes.chunks(MAX_PAYLOAD_LEN) {
            let frame = self.fixture.assign(1, chunk.to_vec())?;
            self.fixture.data.frame(&frame).await?;
        }
        Ok(())
    }

    async fn finish_request(&mut self) -> Proof {
        let sender = self.fixture.senders.get_mut(&1).ok_or("no sender")?;
        let sequence = sender.direction(Direction::RelayToConnector).last_emitted() + 1;
        let fin = Frame::fin(1, 1, 1, sequence, 0);
        sender
            .send_frame(Direction::RelayToConnector, &fin)
            .map_err(|e| e.to_string())?;
        self.fixture.data.frame(&fin).await
    }

    /// The exit's whole output, and whether it ended with FIN.
    async fn response(&self) -> Proof<(Vec<u8>, bool)> {
        self.fixture
            .data
            .wait(|log| {
                let mut bytes = Vec::new();
                for wire in log {
                    let Wire::Frame(frame) = wire else { continue };
                    match frame.kind {
                        FrameKind::Data => bytes.extend_from_slice(&frame.payload),
                        FrameKind::Fin => return Some((bytes, true)),
                        FrameKind::Reset => return Some((bytes, false)),
                        _ => {}
                    }
                }
                None
            })
            .await
    }

    /// One POST through the owner's half of the bridge. Returns the reply
    /// and both directions as they crossed the data socket.
    async fn post(&mut self, owner: BridgeConfig, body: Bytes) -> Proof<(Bytes, Vec<u8>, Vec<u8>)> {
        let (to_device, mut requests, _) = channel(MAX_PAYLOAD_LEN);
        let (responses, from_device, _) = channel(BODY_LIMIT as usize);
        let request = http::Request::post("/echo")
            .body(Full::new(body))
            .map_err(|e| e.to_string())?;
        let caller = tokio::spawn(async move {
            let (response, _exchange) =
                forward(request, profile(), owner, to_device, from_device).await;
            let status = response.status();
            let body = response.into_body().collect().await;
            (status, body.map(|body| body.to_bytes()))
        });
        let mut sent = Vec::new();
        while let Some(frame) = requests.recv().await {
            match frame {
                Handoff::Data(bytes) => {
                    sent.extend_from_slice(&bytes);
                    self.send(&bytes).await?;
                }
                Handoff::Fin => {
                    self.finish_request().await?;
                    break;
                }
                Handoff::Reset(detail) => return Err(format!("owner reset {:?}", detail.code)),
            }
        }
        let (bytes, clean) = self.response().await?;
        require!(clean, "the exit reset the response");
        responses
            .send_data(bytes.clone().into())
            .await
            .map_err(|_| "the owner stopped reading")?;
        responses
            .finish()
            .map_err(|_| "the owner stopped reading")?;
        let (status, reply) = caller.await.map_err(|e| e.to_string())?;
        require!(status == http::StatusCode::OK, "status {status}");
        let reply = reply.map_err(|_| "the reply failed")?;
        Ok((reply, sent, bytes))
    }

    /// The exchange's own report, once its task has finished.
    async fn record(&self) -> Proof<crate::http_forward::DeviceHttpExchangeRecord> {
        for _ in 0..500 {
            if let Some(record) = self.diagnostics.snapshot().pop() {
                return Ok(record);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Err("no exchange record".to_owned())
    }

    /// The status, once the session has counted its stream.
    async fn counts(&self) -> Proof<crate::HttpBodyZstdCounts> {
        let mut status = self.fixture.status.clone();
        let status = status
            .wait_for(|status| {
                let counts = status.http_body_zstd;
                counts.streams_on
                    + counts.streams_off
                    + counts.markers_not_selected
                    + counts.markers_unknown
                    > 0
            })
            .await
            .map_err(|_| "status ended")?;
        Ok(status.http_body_zstd)
    }
}

async fn run(case: Case, scenario: impl AsyncFnOnce(&mut Call) -> Proof) {
    let mut call = Call::open(case).await.expect("open");
    let outcome = timeout(WITHIN, scenario(&mut call))
        .await
        .unwrap_or_else(|_| Err("scenario exceeded its bound".to_owned()));
    let cleanup = stop(&mut call.fixture).await;
    if let Err(error) = combine(outcome, cleanup) {
        panic!("{case:?}: {error}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_bodies_cross_the_socket_compressed_and_arrive_unchanged() {
    run(ON, async |call| {
        let body = json(60_000);
        let owner = BridgeConfig::default().with_body_zstd(true);
        let (reply, sent, returned) = call.post(owner, body.clone()).await?;
        require!(reply == body, "the reply changed");
        require!(
            *call.received.borrow() == Seen::CleanEnd(body.to_vec()),
            "the handler saw other bytes"
        );
        for (direction, bytes) in [("request", sent), ("response", returned)] {
            let kinds = body_kinds(&bytes)?;
            require!(
                !kinds.is_empty() && kinds.iter().all(|kind| *kind == BODY_ZSTD),
                "{direction} records {kinds:?}"
            );
            require!(
                bytes.len() < body.len() / 2,
                "{direction} took {} bytes",
                bytes.len()
            );
        }
        let counts = call.counts().await?;
        require!(
            counts.offered && counts.selected && counts.streams_on == 1,
            "{counts:?}"
        );
        require!(
            counts.expanded_records > 0 && counts.compressed_records > 0,
            "{counts:?}"
        );
        let record = call.record().await?;
        require!(record.body_zstd.as_str() == "on", "{record:?}");
        // Record sizes on the wire, not original sizes.
        require!(
            record.request_body_bytes < body.len() as u64 / 2,
            "{record:?}"
        );
        Ok(())
    })
    .await;
}

/// Each way of not agreeing leaves the plain format of older versions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_an_agreement_every_record_is_plain() {
    for (case, label) in [
        // An older relay, or a relay with its switch off.
        (
            Case {
                selected: false,
                marker: None,
                ..ON
            },
            "off",
        ),
        // This exit's switch.
        (
            Case {
                offered: false,
                selected: false,
                marker: None,
            },
            "off",
        ),
        // A service that did not ask.
        (Case { marker: None, ..ON }, "off"),
        // Markers this exit must not act on.
        (
            Case {
                selected: false,
                ..ON
            },
            "marker_not_selected",
        ),
        (
            Case {
                marker: Some("v2"),
                ..ON
            },
            "marker_unknown",
        ),
    ] {
        run(case, async |call| {
            let body = json(60_000);
            let (reply, sent, returned) = call.post(BridgeConfig::default(), body.clone()).await?;
            require!(reply == body, "the reply changed");
            for bytes in [&sent, &returned] {
                let kinds = body_kinds(bytes)?;
                require!(
                    !kinds.is_empty() && kinds.iter().all(|kind| *kind == BODY),
                    "records {kinds:?}"
                );
            }
            let record = call.record().await?;
            require!(record.body_zstd.as_str() == label, "{record:?}");
            let counts = call.counts().await?;
            let counted = match label {
                "off" => counts.streams_off,
                "marker_unknown" => counts.markers_unknown,
                _ => counts.markers_not_selected,
            };
            require!(counted == 1 && counts.streams_on == 0, "{counts:?}");
            require!(
                counts.offered == case.offered && counts.selected == case.selected,
                "{counts:?}"
            );
            Ok(())
        })
        .await;
    }
}

fn head() -> Vec<u8> {
    let head = wire::RequestHead {
        method: wire::Method::Post,
        path: "/echo".into(),
        query: String::new(),
        http_version: wire::HttpVersion::Http11,
        headers: Vec::new(),
        body_length: None,
    };
    let mut bytes = Vec::new();
    wire::encode_request_head(&head, &profile().request, &mut bytes).expect("head");
    bytes
}

/// A record whose header and prefix are right and whose content is not.
fn corrupt_record() -> Vec<u8> {
    let header = wire::RecordHeader::new_body_zstd(4_096, 300).expect("header");
    let mut bytes = header.encode().to_vec();
    bytes.extend(wire::zstd_frame_prefix(4_096, 300));
    bytes.resize(wire::RECORD_HEADER_LEN + 300, 0xff);
    bytes
}

/// The handler has started and has read plain bytes. Whether the record is
/// corrupt or was never agreed, its body must fail and not end cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_compressed_record_fails_the_call_and_never_ends_the_body() {
    for case in [ON, Case { marker: None, ..ON }] {
        run(case, async |call| {
            let refused = || {
                let totals = tunnel_http_bridge::body_zstd_totals();
                match case.marker {
                    Some(_) => totals.corrupt_failures,
                    None => totals.not_negotiated_failures,
                }
            };
            let refused_before = refused();
            let mut bytes = head();
            wire::encode_body(b"first", &mut bytes);
            call.send(&bytes).await?;
            call.received
                .wait_for(|seen| *seen == Seen::Reading(b"first".to_vec()))
                .await
                .map_err(|_| "the handler ended early")?;
            // The end of the body follows, so only the record can stop it.
            let mut bytes = corrupt_record();
            bytes.extend_from_slice(&wire::END_RECORD);
            call.send(&bytes).await?;
            call.finish_request().await?;
            let (_, clean) = call.response().await?;
            require!(!clean, "the exit answered a bad request");
            let record = call.record().await?;
            let report = record.report.ok_or("no report")?;
            require!(
                report.error == Some(HttpErrorCode::BadRecord),
                "error {:?}",
                report.error
            );
            let refusal = report.body_zstd.map(|refusal| refusal.as_str());
            let expected = match case.marker {
                Some(_) => "corrupt",
                None => "not_negotiated",
            };
            require!(refusal == Some(expected), "refusal {refusal:?}");
            require!(
                report.execution.as_str() == "dispatched",
                "execution {:?}",
                report.execution
            );
            require!(
                *call.received.borrow() == Seen::Reading(b"first".to_vec()),
                "the handler saw more than the good bytes"
            );
            require!(refused() > refused_before, "the record was not counted");
            Ok(())
        })
        .await;
    }
}

/// The production connect path over mTLS: what HELLO offers, and that a bad
/// selection ends the attempt before a data socket is dialled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_checks_the_selection_before_it_dials_the_data_socket() {
    for (offered, listed, refusal) in [
        (true, 1, None),
        (false, 0, None),
        (true, 2, Some("more than once")),
        (false, 1, Some("did not offer")),
    ] {
        let script = Script {
            // The refused data dial ends an accepted attempt.
            steps: vec![Step::Refuse {
                status: 503,
                retry_after_seconds: None,
            }],
            ..Script::default()
        };
        let mut config = SessionConfig::default();
        config.limits.http_body_zstd = offered;
        let (listener, router, tls, transport, candidate) =
            Candidate::prepare(&mut config, Arc::new(script))
                .await
                .expect("listener");
        let (hello_tx, hello) = watch::channel(None);
        let control = move |ws: axum::extract::ws::WebSocketUpgrade| {
            let hello_tx = hello_tx.clone();
            async move {
                ws.protocols([crate::CONTROL_SUBPROTOCOL])
                    .on_upgrade(move |socket| answer_hello(socket, listed, hello_tx))
            }
        };
        let router = router.route("/v1/device/control", axum::routing::get(control));
        let mut candidate = candidate.serve(listener, router, tls);
        let options = crate::SessionConnectOptions::new(config, transport);
        let error = timeout(
            WITHIN,
            connect_m2(
                options,
                Box::new(ServiceHandlers::default()),
                Box::new(DefaultStatusProjection::default()),
                &AtomicBool::new(false),
            ),
        )
        .await
        .expect("connect is bounded")
        .expect_err("no attempt can succeed");
        let dials = candidate.script.dials.load(Ordering::SeqCst);
        match refusal {
            Some(part) => {
                assert!(matches!(error, ClientError::Protocol(_)), "{error:?}");
                assert!(error.safe_message().contains(part), "{error:?}");
                assert_eq!(dials, 0, "a data socket was dialled");
            }
            None => assert!(dials > 0, "the data socket was never dialled: {error:?}"),
        }
        assert_eq!(*hello.borrow(), Some(offered), "offered in HELLO");
        candidate.finish().await.expect("listener stops");
    }
}

/// Record whether HELLO offers the feature, then select it `listed` times.
pub(super) async fn answer_hello(
    mut socket: axum::extract::ws::WebSocket,
    listed: usize,
    offered: watch::Sender<Option<bool>>,
) {
    use axum::extract::ws::Message as AxumMessage;
    let Some(Ok(AxumMessage::Text(text))) = socket.recv().await else {
        return;
    };
    let Ok(ControlMessage::Hello(hello)) = decode_control(text.as_bytes()) else {
        return;
    };
    let once = tunnel_protocol::http_open::advertised_once(&hello.features, HTTP_BODY_ZSTD_FEATURE);
    offered.send_replace(Some(once));
    let mut welcome = runtime_welcome();
    welcome.reply_to = hello.message_id;
    welcome.owner_id = Some(TEST_OWNER_ID.to_owned());
    welcome.attachment_ticket = "c240-synthetic-ticket".to_owned();
    for _ in 0..listed {
        let features = &mut welcome.supported_features;
        features.push(HTTP_BODY_ZSTD_FEATURE.to_owned());
    }
    let welcome = encode_control(&ControlMessage::Welcome(welcome)).expect("welcome");
    let welcome = String::from_utf8(welcome).expect("UTF-8");
    let _ = socket.send(AxumMessage::Text(welcome.into())).await;
    // Hold the control socket until the exit gives up on this attempt.
    while let Some(Ok(_)) = socket.recv().await {}
}
