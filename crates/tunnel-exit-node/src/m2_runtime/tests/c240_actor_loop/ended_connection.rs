//! A connection that has ended starts no further call at a service
//! (M6-C964). Closing a carrier whose peer reads nothing takes seconds, and
//! a call that still waited for its service used to run in that time,
//! although nobody could read its answer any more.
use super::e1_34_candidate_redial::stop;
use super::*;
use crate::http_forward::{HttpExport, HttpHandlerFuture, HttpHandlers};
use http_body_util::{BodyExt as _, Full};
use tokio::net::TcpSocket;
use tunnel_http_bridge::{BridgeConfig, ChannelBody, Profile};
use tunnel_http_forward as wire;

const WITHIN: Duration = Duration::from_secs(40);
const SERVICE: &str = "ended-service";
const BODY_LIMIT: u64 = 4 * 1024 * 1024;
/// These calls answer with more than a stalled carrier takes, so that its
/// writer waits.
const FILLS: std::ops::RangeInclusive<u64> = 2..=17;
/// What dropping a call may take. The closing takes far longer.
const PROMPT: Duration = Duration::from_millis(500);

fn profile() -> Arc<Profile> {
    let mut request = wire::RequestPolicy::new(BODY_LIMIT).expect("policy");
    for path in ["/fill", "/order"] {
        request
            .allow_route(wire::Method::Post, path)
            .expect("route");
    }
    request.allow_http_version(wire::HttpVersion::Http11);
    let response = wire::ResponsePolicy::new(BODY_LIMIT).expect("policy");
    Arc::new(Profile { request, response })
}

/// A whole POST without a body.
fn post(path: &str) -> Vec<u8> {
    let head = wire::RequestHead {
        method: wire::Method::Post,
        path: path.into(),
        query: String::new(),
        http_version: wire::HttpVersion::Http11,
        headers: Vec::new(),
        body_length: None,
    };
    let mut bytes = Vec::new();
    wire::encode_request_head(&head, &profile().request, &mut bytes).expect("head");
    bytes.extend_from_slice(&wire::END_RECORD);
    bytes
}

#[derive(Clone, Debug, Default)]
struct Order {
    /// The call waits for its service, for example for a connection to it.
    waiting: bool,
    /// It was given up before the service had it.
    given_up: Option<Instant>,
    /// The service has it.
    placed: bool,
}

struct GiveUp(watch::Sender<Order>);

impl Drop for GiveUp {
    fn drop(&mut self) {
        self.0.send_if_modified(|order| {
            let gone = !order.placed;
            if gone {
                order.given_up = Some(Instant::now());
            }
            gone
        });
    }
}

struct Service {
    order: watch::Receiver<Order>,
    /// Lets the service take what waits for it.
    accepts: Arc<Notify>,
}

fn service() -> (HttpHandlers, Service) {
    let (sender, order) = watch::channel(Order::default());
    let accepts = Arc::new(Notify::new());
    let accept = accepts.clone();
    let handler = move |request: http::Request<ChannelBody>| -> HttpHandlerFuture {
        let (sender, accept) = (sender.clone(), accept.clone());
        Box::pin(async move {
            let body = if request.uri().path() == "/fill" {
                vec![7; WINDOW as usize]
            } else {
                let waiting = GiveUp(sender.clone());
                sender.send_modify(|order| order.waiting = true);
                accept.notified().await;
                sender.send_modify(|order| order.placed = true);
                drop(waiting);
                Vec::new()
            };
            let body = Full::new(body.into()).map_err(|never| match never {});
            Ok(http::Response::new(body.boxed()))
        })
    };
    let export = HttpExport {
        profile: profile(),
        config: BridgeConfig::default(),
        handler: Arc::new(handler),
    };
    let handlers = HttpHandlers::new().with_export(SERVICE, export);
    (handlers, Service { order, accepts })
}

/// A WebSocket whose kernel buffers hold little of what nobody reads.
async fn websocket() -> Proof<(ClientWebSocket, Peer)> {
    let text = |error: std::io::Error| error.to_string();
    let listener = TcpSocket::new_v4().map_err(text)?;
    listener.set_recv_buffer_size(4_096).map_err(text)?;
    listener.bind(([127, 0, 0, 1], 0).into()).map_err(text)?;
    let listener = listener.listen(1).map_err(text)?;
    let address = listener.local_addr().map_err(text)?;
    let far = async {
        let (socket, _) = listener.accept().await.map_err(text)?;
        accept_async(socket)
            .await
            .map_err(|error| error.to_string())
    };
    let near = async {
        let near = TcpSocket::new_v4().map_err(text)?;
        near.set_send_buffer_size(4_096).map_err(text)?;
        let near = near.connect(address).await.map_err(text)?;
        crate::plain_test_socket_on(near)
            .await
            .map_err(|error| error.to_string())
    };
    let (near, far) = tokio::try_join!(near, far)?;
    Ok((near, Peer::spawn(far)))
}

/// Some calls fill the carrier, one waits for its service. The control
/// connection then ends while the data carrier can't be closed quickly.
async fn case((near, far): (ClientWebSocket, Peer)) -> Proof {
    let (handlers, mut service) = service();
    let adjust = |config: &mut RuntimeConfig, _: &mut tunnel_protocol::Welcome| {
        config.limits.max_queue_bytes = crate::config::DEFAULT_QUEUE_BYTES;
        config.limits.max_streams = 32;
        config.exports.insert(
            SERVICE.to_owned(),
            crate::ExportConfig {
                kind: crate::ExportKind::HttpForward,
                ..crate::ExportConfig::default()
            },
        );
    };
    let mut fixture = Fixture::assemble_on((near, far), None, false, adjust, handlers).await?;
    let scenario = timeout(WITHIN, async {
        for id in std::iter::once(1).chain(FILLS) {
            let mut open = test_open(id);
            open.service_id = SERVICE.to_owned();
            open.operation = HTTP_FORWARD_OPERATION.to_owned();
            fixture.open_with(open).await?;
            fixture.confirmation(id).await?;
        }
        let order = fixture.assign(1, post("/order"))?;
        fixture.data.frame(&order).await?;
        service
            .order
            .wait_for(|order| order.waiting)
            .await
            .map_err(|_| "the handler ended early")?;
        fixture.data.stalled.send_replace(true);
        for id in FILLS {
            let fill = fixture.assign(id, post("/fill"))?;
            fixture.data.frame(&fill).await?;
        }
        // Its writer is stuck once the carrier's queue stops moving.
        fixture.probe.wait(|state| state.carrier > 0).await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let held = fixture
            .probe
            .evidence
            .borrow()
            .last
            .as_ref()
            .map(|state| state.carrier);
        require!(held.is_some_and(|held| held > 0), "the carrier took it all");

        if let Some(control) = &fixture.control.task {
            control.abort();
        }
        let mut evidence = fixture.probe.evidence.subscribe();
        let stopping = evidence
            .wait_for(|evidence| evidence.stopping_at.is_some())
            .await
            .map_err(|_| "no session")?
            .stopping_at
            .ok_or("no stop")?;
        // The service has room again while the session is still closing.
        tokio::time::sleep(PROMPT).await;
        require!(
            fixture.probe.evidence.borrow().closed_at.is_none(),
            "the closing was not held up, so this shows nothing"
        );
        service.accepts.notify_one();
        let mut actor = fixture.actor.take().ok_or("no actor")?;
        let ended = (&mut actor).await.map_err(|error| error.to_string())?;
        require!(ended.is_err(), "a lost connection ended as a stop");
        let order = service.order.borrow().clone();
        require!(!order.placed, "the call reached its service after the end");
        let given_up = order.given_up.ok_or("the call was never given up")?;
        require!(
            given_up.duration_since(stopping) < PROMPT,
            "given up {:?} after the end",
            given_up.duration_since(stopping)
        );
        Ok(())
    })
    .await
    .unwrap_or_else(|_| Err("scenario exceeded its bound".to_owned()));
    if let Some(data) = &fixture.data.task {
        data.abort();
    }
    let _ = stop(&mut fixture).await;
    scenario
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_websocket_that_ended_starts_no_waiting_call() {
    let carrier = websocket().await.expect("carrier");
    case(carrier).await.expect("no call after the end");
}

#[cfg(feature = "masque")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_http2_or_http3_carrier_that_ended_starts_no_waiting_call() {
    use crate::ConnectionTransport::{Masque, MasqueH2};
    for mode in [MasqueH2, Masque] {
        let (near, far, _driver) = crate::device_transport::masque_tests::data_pair(mode).await;
        case((near, Peer::spawn(far)))
            .await
            .unwrap_or_else(|error| panic!("{mode:?}: {error}"));
    }
}
