//! A slow reader on one stream of an established sealed connection.

use http::{Response, Version, header};
use http_body_util::StreamBody;
use hyper::{
    body::{Body as HttpBody, Frame, Incoming},
    server::conn::http1,
    service::service_fn,
};
use tokio::{
    net::TcpSocket,
    sync::{oneshot, watch},
    task::JoinSet,
    time::timeout,
};
use tokio_util::io::StreamReader;

use super::*;

mod early;
mod probe;

const MIB: usize = 1 << 20;
const WINDOW: usize = 8 * MIB;
const PIECE: usize = 32 * 1024;
const LENGTH: usize = 18 * MIB + 17;
// Both producers are outside HTTP/2. Allow for Hyper's send buffer, HTTP/1
// staging and the loopback TCP queues, which vary by platform.
const MOST_AHEAD: usize = WINDOW + 8 * MIB;
const MAX_UPLOAD_LEAD: usize = 2 * MIB;
const LIMIT: Duration = Duration::from_secs(15);

// Keep only the HTTP upgrade head, never a recording of the transfer.
// A read can contain a partial head or the head followed by binary frames.
#[derive(Default)]
struct Traffic {
    head: Vec<u8>,
    bytes: usize,
}

impl Traffic {
    fn count(&mut self, bytes: &[u8]) {
        self.bytes += bytes.len();
        for &byte in bytes {
            if self.head.ends_with(b"\r\n\r\n") || self.head.len() == 16 * 1024 {
                break;
            }
            self.head.push(byte);
        }
    }

    fn check_upgrade(&self, start: &str) {
        let head = std::str::from_utf8(&self.head).unwrap();
        assert!(head.starts_with(start) && head.ends_with("\r\n\r\n"));
        assert!(
            !head
                .to_ascii_lowercase()
                .contains("sec-websocket-extensions:")
        );
    }
}

fn piece(at: usize) -> Bytes {
    // Distinguish even adjacent pieces and end part way through the last one.
    let mut bytes = Vec::with_capacity(PIECE);
    for offset in (at..at + PIECE).step_by(8) {
        bytes.extend_from_slice(&(offset as u64).to_le_bytes());
    }
    bytes.truncate(LENGTH - at);
    bytes.into()
}

#[derive(Clone, Copy, Default)]
struct Progress {
    produced: usize,
    peak_lead: usize,
}

impl Progress {
    fn upload_within_limit(&self) -> bool {
        self.peak_lead <= MAX_UPLOAD_LEAD
    }
}

/// The lead can only grow when Hyper asks for another piece. Record it
/// before yielding that piece, even if the observer misses a watch update.
/// Dropping the body closes the watch.
fn producer(wire: &watch::Receiver<Traffic>, before: usize) -> (Body, watch::Receiver<Progress>) {
    let wire = wire.clone();
    let (made, seen) = watch::channel(Progress::default());
    let pieces = (0..LENGTH).step_by(PIECE).map(move |at| {
        let data = piece(at);
        let carried = wire.borrow().bytes - before;
        made.send_modify(|progress| {
            progress.produced = at + data.len();
            let lead = progress.produced.saturating_sub(carried);
            progress.peak_lead = progress.peak_lead.max(lead);
        });
        Ok::<_, io::Error>(Frame::data(data))
    });
    (
        StreamBody::new(futures_util::stream::iter(pieces)).boxed(),
        seen,
    )
}

#[tokio::test]
async fn an_upload_spike_survives_the_carrier_catching_up() {
    async fn pull(body: &mut Body) {
        let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(data.len(), PIECE);
    }

    // Exclude earlier traffic on this connection. No socket, timers or
    // scheduler interleaving are needed to drive the real body producer.
    let before = 3 * MIB;
    let (carrier, wire) = watch::channel(Traffic {
        bytes: before,
        ..Traffic::default()
    });
    let (mut body, made) = producer(&wire, before);
    for _ in 0..MAX_UPLOAD_LEAD / PIECE {
        pull(&mut body).await;
    }
    assert_eq!(made.borrow().peak_lead, MAX_UPLOAD_LEAD);
    assert!(made.borrow().upload_within_limit());

    // Go one piece over, drain it all, then publish a smaller lead before
    // observing either update. A check of the final difference would pass.
    pull(&mut body).await;
    carrier.send_modify(|seen| seen.bytes += MAX_UPLOAD_LEAD + PIECE);
    pull(&mut body).await;
    let progress = made.borrow();
    assert_eq!(progress.produced - (wire.borrow().bytes - before), PIECE);
    assert_eq!(progress.peak_lead, MAX_UPLOAD_LEAD + PIECE);
    assert!(!progress.upload_within_limit());
}

async fn check_order<B>(body: B)
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let mut read = StreamReader::new(body.map_err(io::Error::other).into_data_stream());
    check_range(&mut read, 0..LENGTH).await;
}

async fn check_range(
    read: &mut (impl tokio::io::AsyncRead + Unpin),
    offsets: std::ops::Range<usize>,
) {
    let last = offsets.end == LENGTH;
    let mut received = vec![0; PIECE];
    for at in offsets.step_by(PIECE) {
        let expected = piece(at);
        let next = &mut received[..expected.len()];
        read.read_exact(next).await.unwrap();
        assert!(next == expected.as_ref(), "wrong bytes at offset {at}");
    }
    if last {
        assert_eq!(read.read(&mut received).await.unwrap(), 0, "extra bytes");
    }
}

type Reply = oneshot::Sender<Response<Body>>;
type Answer = JoinHandle<io::Result<Response<Body>>>;

/// Only one outer WebSocket and one HTTP/2 handshake. Ordinary requests
/// close their HTTP/1 socket unless a test explicitly exercises the pool.
struct Session {
    _directory: tempfile::TempDir,
    app: Connection,
    machine: JoinHandle<Ended>,
    up: watch::Receiver<Traffic>,
    down: watch::Receiver<Traffic>,
    origin: TcpListener,
    serving: JoinSet<()>,
}

impl Session {
    async fn open(files: u64) -> Self {
        let mut session = Self::connecting(files, None).await;
        // Complete welcome and the initial HTTP/2 exchange before measuring.
        session.small().await;
        session
    }

    async fn connecting(files: u64, before_settings: Option<Arc<tokio::sync::Notify>>) -> Self {
        let listener = TcpSocket::new_v4().unwrap();
        listener.set_recv_buffer_size(64 * 1024).unwrap();
        listener.set_send_buffer_size(64 * 1024).unwrap();
        listener.bind(([127, 0, 0, 1], 0).into()).unwrap();
        let origin = listener.listen(4).unwrap();
        let port = origin.local_addr().unwrap().port();
        let address = LoopbackOrigin::new("127.0.0.1", port).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let store = Store::in_state(directory.path());
        let mut machine = Machine::open(store.clone(), address, |_| {})
            .unwrap()
            .with_files(Some(files));
        machine.before_settings = before_settings;
        machine.at(HOST).await.unwrap();
        let invite = store.invite(HOUR).unwrap().unwrap();
        let key = AppKey::generate().unwrap();
        let (app, near) = duplex(1 << 16);
        let (far, end) = duplex(1 << 16);
        let (sent, up) = watch::channel(Traffic::default());
        let (received, down) = watch::channel(Traffic::default());
        between(near, far, move |from_app, bytes| {
            let traffic = if from_app { &sent } else { &received };
            traffic.send_modify(|seen| seen.count(&bytes));
            Some(bytes)
        });
        let served = tokio::spawn(async move { machine.serve_websocket(end, HOST).await });
        let app = open(app, invite.machine, &key, Some(&invite))
            .await
            .unwrap();
        Self {
            _directory: directory,
            app,
            machine: served,
            up,
            down,
            origin,
            serving: JoinSet::new(),
        }
    }

    /// Give the test the service's request and control of its response.
    async fn start(&mut self, request: Request<Body>) -> (Request<Incoming>, Reply, Answer) {
        let upgrade = request.method() == http::Method::CONNECT;
        let (mut requests, answer) = self.new_socket(request, upgrade).await;
        let (request, reply) = requests.recv().await.expect("no request at the service");
        (request, reply, answer)
    }

    fn send(&self, request: Request<Body>) -> Answer {
        let mut app = self.app.clone();
        tokio::spawn(async move { app.send(request).await })
    }

    async fn new_socket(
        &mut self,
        request: Request<Body>,
        keep_alive: bool,
    ) -> (mpsc::Receiver<(Request<Incoming>, Reply)>, Answer) {
        let mut answer = self.send(request);
        let socket = tokio::select! {
            accepted = self.origin.accept() => accepted.unwrap().0,
            early = &mut answer => panic!("no service connection, status {:?}", early.unwrap().unwrap().status()),
        };
        let (send, requests) = mpsc::channel(1);
        self.serving.spawn(async move {
            let service = service_fn(move |request| {
                let send = send.clone();
                async move {
                    let (reply, response) = oneshot::channel();
                    send.send((request, reply))
                        .await
                        .map_err(|_| io::ErrorKind::BrokenPipe)?;
                    response.await.map_err(io::Error::other)
                }
            });
            // A cancelled transfer can close this socket mid-body.
            let _ = http1::Builder::new()
                .keep_alive(keep_alive)
                .serve_connection(TokioIo::new(socket), service)
                .with_upgrades()
                .await;
        });
        (requests, answer)
    }

    async fn small(&mut self) {
        let request = Request::post(format!("https://{HOST}/small"))
            .header(header::CONTENT_LENGTH, "4")
            .body(body("ping"))
            .unwrap();
        let (request, reply, answer) = self.start(request).await;
        assert_eq!(request.method(), http::Method::POST);
        assert_eq!(request.uri().path(), "/small");
        answer_ping(request, reply, answer).await;
    }

    async fn close(mut self) {
        drop(self.app);
        assert!(matches!(self.machine.await.unwrap(), Ended::Closed));
        while let Some(done) = self.serving.join_next().await {
            done.unwrap();
        }
        assert!(!extra_request(self.origin).await.unwrap());
    }
}

/// An idle connection can win a race with a new dial. After the client
/// has gone away only request bytes count as another delivery.
async fn extra_request(origin: TcpListener) -> io::Result<bool> {
    let listener = origin.into_std()?;
    loop {
        let socket = match listener.accept() {
            Ok((socket, _)) => socket,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(error) => return Err(error),
        };
        socket.set_nonblocking(true)?;
        let mut socket = TcpStream::from_std(socket)?;
        if socket.read(&mut [0]).await? != 0 {
            return Ok(true);
        }
    }
}

#[tokio::test]
async fn an_idle_dial_has_no_request_bytes() {
    timeout(LIMIT, async {
        for sent in [false, true] {
            let origin = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let addr = origin.local_addr().unwrap();
            drop(TcpStream::connect(addr).await.unwrap());
            if sent {
                let mut socket = TcpStream::connect(addr).await.unwrap();
                socket
                    .write_all(b"POST /extra HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
            assert_eq!(extra_request(origin).await.unwrap(), sent);
        }
    })
    .await
    .unwrap();
}

async fn answer_ping(request: Request<Incoming>, reply: Reply, answer: Answer) {
    let sent = request.into_body().collect().await.unwrap().to_bytes();
    assert!(sent == "ping");
    reply.send(Response::new(body("pong"))).unwrap();
    check_reply(answer).await;
}

async fn check_reply(answer: Answer) {
    let answer = answer.await.unwrap().unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    assert_eq!(answer.version(), Version::HTTP_2);
    let got = answer.into_body().collect().await.unwrap().to_bytes();
    assert!(got == "pong");
}

#[derive(Clone, Copy)]
enum Finish {
    Resume,
    Cancel,
}

impl Finish {
    async fn session(self) -> Session {
        // Cancellation must release the one and only place at the service.
        let (files, slots) = match self {
            Self::Resume => (16, 3),
            Self::Cancel => (8, 1),
        };
        assert_eq!(crate::share::of_one_app(files), slots);
        Session::open(files as u64).await
    }

    async fn paused(
        self,
        session: &mut Session,
        made: &mut watch::Receiver<Progress>,
        mut wire: watch::Receiver<Traffic>,
        before: usize,
    ) {
        // The reader stays parked. Require a window's worth of bytes both at
        // the producer and over the carrier (the latter includes framing).
        wire.wait_for(|seen| seen.bytes - before >= WINDOW)
            .await
            .expect("carrier closed early");
        made.wait_for(|progress| progress.produced >= WINDOW)
            .await
            .expect("producer ended early");
        // TCP queues vary by platform. Start the quiet interval again on
        // progress. A closed watch means the producer didn't stay blocked.
        loop {
            let ahead = made.borrow_and_update().produced;
            assert!(
                ahead <= MOST_AHEAD,
                "read {ahead} bytes with the reader paused"
            );
            if matches!(self, Self::Resume) {
                session.small().await;
            }
            match timeout(Duration::from_millis(50), made.changed()).await {
                Err(_) => break,
                Ok(changed) => changed.expect("producer finished with the reader paused"),
            }
        }
    }
}

async fn cancelled(made: &mut watch::Receiver<Progress>) {
    while made.changed().await.is_ok() {}
    assert!(
        made.borrow().produced < LENGTH,
        "cancelled producer ran to completion"
    );
}

async fn download(finish: Finish) {
    let mut session = finish.session().await;
    let wire = session.down.clone();
    let before = wire.borrow().bytes;
    let (data, mut made) = producer(&wire, before);
    let request = Request::get(format!("https://{HOST}/download"))
        .body(app::empty())
        .unwrap();
    let (_, reply, answer) = session.start(request).await;
    // Keep the HTTP/2 byte count comparable to the producer's in both tests.
    reply
        .send(
            Response::builder()
                .header(header::CONTENT_ENCODING, "identity")
                .header(header::CONTENT_LENGTH, LENGTH)
                .body(data)
                .unwrap(),
        )
        .unwrap();
    let answer = answer.await.unwrap().unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    assert_eq!(answer.version(), Version::HTTP_2);
    finish.paused(&mut session, &mut made, wire, before).await;
    // No response data was consumed. Allow framing and the small sibling
    // separately from the service's TCP buffers.
    let carried = session.down.borrow().bytes - before;
    assert!(
        carried <= WINDOW + MIB / 2,
        "carried {carried} download bytes"
    );
    match finish {
        Finish::Resume => check_order(answer.into_body()).await,
        Finish::Cancel => {
            drop(answer);
            cancelled(&mut made).await;
        }
    }
    session.small().await;
    session.close().await;
}

fn upload_request(data: Body) -> Request<Body> {
    Request::post(format!("https://{HOST}/upload"))
        .header(header::CONTENT_ENCODING, "identity")
        .header(header::CONTENT_LENGTH, LENGTH)
        .body(data)
        .unwrap()
}

async fn abort_upload(answer: Answer, made: &mut watch::Receiver<Progress>) {
    answer.abort();
    assert!(answer.await.unwrap_err().is_cancelled());
    cancelled(made).await;
}

async fn upload(finish: Finish) {
    let mut session = finish.session().await;
    let wire = session.up.clone();
    let before = wire.borrow().bytes;
    let (data, mut made) = producer(&wire, before);
    let request = upload_request(data);
    let (request, reply, answer) = session.start(request).await;
    finish.paused(&mut session, &mut made, wire, before).await;
    match finish {
        Finish::Resume => {
            check_order(request.into_body()).await;
            reply.send(Response::new(body("pong"))).unwrap();
            check_reply(answer).await;
            session.small().await;
        }
        Finish::Cancel => {
            abort_upload(answer, &mut made).await;
            // Neither reading nor closing the service side may be necessary
            // for the next request to get the app's only place.
            session.small().await;
            drop((request, reply));
        }
    }
    // Include the resumed tail or the last poll before cancellation.
    let progress = *made.borrow();
    assert!(
        progress.upload_within_limit(),
        "app read up to {} bytes ahead of the carrier",
        progress.peak_lead
    );
    session.close().await;
}

#[tokio::test]
async fn a_paused_download_leaves_room_for_a_sibling_and_resumes_in_order() {
    timeout(LIMIT, download(Finish::Resume)).await.unwrap();
}

#[tokio::test]
async fn a_paused_upload_leaves_room_for_a_sibling_and_resumes_in_order() {
    timeout(LIMIT, upload(Finish::Resume)).await.unwrap();
}

#[tokio::test]
async fn cancelling_a_blocked_download_releases_the_service_slot() {
    timeout(LIMIT, download(Finish::Cancel)).await.unwrap();
}

#[tokio::test]
async fn cancelling_a_blocked_upload_releases_the_service_slot() {
    timeout(LIMIT, upload(Finish::Cancel)).await.unwrap();
}

#[tokio::test]
async fn cancelling_a_pooled_upload_leaves_other_uploads_writable() {
    timeout(LIMIT, async {
        let mut session = Finish::Resume.session().await;
        // Hold two of the three places with uploads that still need to write.
        let mut siblings = Vec::new();
        for _ in 0..2 {
            let (resume, wait) = oneshot::channel();
            let data = futures_util::stream::once(async move {
                wait.await.map_err(io::Error::other)?;
                Ok::<_, io::Error>(Frame::data(Bytes::from_static(b"ping")))
            });
            let request = Request::post(format!("https://{HOST}/sibling"))
                .header(header::CONTENT_LENGTH, "4")
                .body(StreamBody::new(data).boxed())
                .unwrap();
            siblings.push((resume, session.start(request).await));
        }

        // Complete an ordinary POST and take the next request from that
        // very same HTTP/1 socket. No further place is available.
        let warm = Request::post(format!("https://{HOST}/warm"))
            .body(body("ping"))
            .unwrap();
        let (mut requests, warm) = session.new_socket(warm, true).await;
        let (request, reply) = requests.recv().await.unwrap();
        answer_ping(request, reply, warm).await;

        let wire = session.up.clone();
        let before = wire.borrow().bytes;
        let (data, mut made) = producer(&wire, before);
        let answer = session.send(upload_request(data));
        let blocked = requests
            .recv()
            .await
            .expect("service socket was not reused");
        assert_eq!(blocked.0.uri().path(), "/upload");
        Finish::Cancel
            .paused(&mut session, &mut made, wire, before)
            .await;
        abort_upload(answer, &mut made).await;
        assert!(made.borrow().upload_within_limit());

        // Demand a new socket before unblocking either sibling or the reader.
        session.small().await;
        drop(blocked);
        for (resume, (request, reply, answer)) in siblings {
            resume.send(()).unwrap();
            answer_ping(request, reply, answer).await;
        }
        session.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_fixed_upload_without_a_length_header_observes_the_zstd_cutoff() {
    timeout(LIMIT, async {
        let mut session = Session::open(16).await;
        for length in [511, 512] {
            // Repetition makes compression unmistakable on either side of
            // the cutoff. Only the body's exact size hint gives its length.
            let text = "x".repeat(length);
            let request = Request::post(format!("https://{HOST}/fixed"))
                .body(body(&text))
                .unwrap();
            let before = session.up.borrow().bytes;
            let (request, reply, answer) = session.start(request).await;
            assert_eq!(
                request.headers()[header::CONTENT_LENGTH],
                length.to_string().as_str()
            );
            let got = request.into_body().collect().await.unwrap().to_bytes();
            assert!(got == text.as_bytes());
            let carried = session.up.borrow().bytes - before;
            assert_eq!(
                carried < length,
                length == 512,
                "{length} body bytes, {carried} on the carrier"
            );
            reply.send(Response::new(body("pong"))).unwrap();
            check_reply(answer).await;
        }
        session.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn only_the_inner_http_bodies_are_compressed() {
    timeout(LIMIT, async {
        let mut session = Session::open(16).await;
        session.up.borrow().check_upgrade(&format!("GET {PATH} "));
        session.down.borrow().check_upgrade("HTTP/1.1 101 ");

        // Both ends know about zstd by now. Count bytes in each direction
        // and check the plain body independently at the service and the app.
        let text = "one synthetic line\n".repeat(4096);
        let up = session.up.borrow().bytes;
        let down = session.down.borrow().bytes;
        let request = Request::post(format!("https://{HOST}/text"))
            .body(body(&text))
            .unwrap();
        let (request, reply, answer) = session.start(request).await;
        assert!(!request.headers().contains_key(crate::packed::PACKED));
        let sent = request.into_body().collect().await.unwrap().to_bytes();
        assert!(sent == text.as_bytes());
        reply.send(Response::new(body(&text))).unwrap();
        let answer = answer.await.unwrap().unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        assert!(!answer.headers().contains_key(crate::packed::PACKED));
        let got = answer.into_body().collect().await.unwrap().to_bytes();
        assert!(got == text.as_bytes());
        for bytes in [
            session.up.borrow().bytes - up,
            session.down.borrow().bytes - down,
        ] {
            assert!(
                bytes > 0 && bytes < text.len() / 10,
                "carried {bytes} bytes"
            );
        }
        session.close().await;
    })
    .await
    .unwrap();
}

async fn check_frame(from: &mut impl link::Io, to: &mut impl link::Io, frame: &[u8]) {
    from.write_all(frame).await.unwrap();
    from.flush().await.unwrap();
    let mut got = vec![0; frame.len()];
    to.read_exact(&mut got).await.unwrap();
    assert!(got == frame);
}

type Socket = TokioIo<hyper::upgrade::Upgraded>;

async fn inner_websocket(session: &mut Session) -> (Socket, Socket) {
    let mut request = app::websocket(&format!("https://{HOST}/live")).unwrap();
    let extension = "permessage-deflate; client_no_context_takeover; server_no_context_takeover";
    request
        .headers_mut()
        .insert(header::SEC_WEBSOCKET_EXTENSIONS, extension.parse().unwrap());
    let (mut request, reply, answer) = session.start(request).await;
    assert_eq!(
        request.headers()[header::SEC_WEBSOCKET_EXTENSIONS],
        extension
    );
    let accept = derive_accept_key(request.headers()[header::SEC_WEBSOCKET_KEY].as_bytes());
    let service = hyper::upgrade::on(&mut request);
    reply
        .send(
            Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header(header::CONNECTION, "upgrade")
                .header(header::UPGRADE, "websocket")
                .header(header::SEC_WEBSOCKET_ACCEPT, accept)
                .header(header::SEC_WEBSOCKET_EXTENSIONS, extension)
                .body(app::empty())
                .unwrap(),
        )
        .unwrap();
    let mut answer = answer.await.unwrap().unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    assert_eq!(
        answer.headers()[header::SEC_WEBSOCKET_EXTENSIONS],
        extension
    );
    let app = TokioIo::new(hyper::upgrade::on(&mut answer).await.unwrap());
    let service = TokioIo::new(service.await.unwrap());
    (app, service)
}

#[tokio::test]
async fn an_inner_websocket_keeps_its_own_deflate_frames() {
    timeout(LIMIT, async {
        let mut session = Session::open(16).await;
        let (mut app, mut service) = inner_websocket(&mut session).await;

        // Raw DEFLATE of "loopback " eight times, with the sync-flush tail
        // omitted. FIN + RSV1 + text, masked only in the app's direction.
        let compressed: [u8; 14] = [
            0xca, 0xc9, 0xcf, 0x2f, 0x48, 0x4a, 0x4c, 0xce, 0x56, 0xc8, 0xa1, 0x8c, 0x01, 0x00,
        ];
        let mask: [u8; 4] = [11, 22, 33, 44];
        let mut up = vec![0xc1, 0x80 | 14];
        up.extend(mask);
        up.extend(
            compressed
                .iter()
                .enumerate()
                .map(|(n, byte)| byte ^ mask[n % 4]),
        );
        let mut down = vec![0xc1, 14];
        down.extend(compressed);
        check_frame(&mut app, &mut service, &up).await;
        check_frame(&mut service, &mut app, &down).await;
        drop((app, service));
        session.close().await;
    })
    .await
    .unwrap();
}
