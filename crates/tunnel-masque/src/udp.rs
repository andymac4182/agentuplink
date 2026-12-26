//! The HTTP/3 socket. One UDP socket carries every association on it (or, for
//! the relay peer transport, every other relay's traffic), and
//! the kernel drops what does not fit while its reader is busy.

use aws_lc_rs::hmac;
use futures_util::task::AtomicWaker;
use quinn_proto::{ConnectionId, ConnectionIdGenerator, InvalidCid};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::{
    fmt, io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use tunnel_rush::threads::FirstTurns;

/// Room for about a third of a second at 100 Mbit/s. The kernel caps this at
/// its own ceiling, `net.core.rmem_max` on Linux.
const BUFFER: usize = 4 * 1024 * 1024;

/// Ask for a larger buffer in each direction. A smaller one still works, so a
/// refusal is not an error. macOS refuses a request above its ceiling and
/// Linux reduces it, so step down until one is accepted.
pub fn grow_udp_buffers(socket: &std::net::UdpSocket) {
    let socket = SockRef::from(socket);
    let sizes = || std::iter::successors(Some(BUFFER), |n| (*n > 512 * 1024).then_some(n / 2));
    if socket.recv_buffer_size().is_ok_and(|now| now < BUFFER) {
        let _ = sizes().any(|size| socket.set_recv_buffer_size(size).is_ok());
    }
    if socket.send_buffer_size().is_ok_and(|now| now < BUFFER) {
        let _ = sizes().any(|size| socket.set_send_buffer_size(size).is_ok());
    }
}

/// What a listener needs to tell devices that its predecessor's connections
/// are gone (RFC 9000, section 10.3).  UDP says nothing when a process ends,
/// so without it a device waits for its own timeout.
///
/// Whoever knows it can end any connection of the listener.  Two listeners
/// that run at the same time must not share it: a packet that reaches the
/// wrong one would end a live connection.
#[derive(Clone)]
pub struct RestartSecret(hmac::Key);

impl RestartSecret {
    /// Derive it from a secret that outlives the process, such as the
    /// listener's private key, and what names this listener among others.
    #[must_use]
    pub fn derive(secret: &[u8], listener: &[u8]) -> Self {
        let mut context = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, secret));
        context.update(b"agentuplink MASQUE restart v1\0");
        context.update(listener);
        Self(hmac::Key::new(hmac::HMAC_SHA256, context.sign().as_ref()))
    }

    fn part(&self, name: &[u8]) -> hmac::Tag {
        hmac::sign(&self.0, name)
    }
}

impl fmt::Debug for RestartSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RestartSecret(..)")
    }
}

/// How many of these answers a listener gives at once, and how many a second
/// after that.  All devices of a full relay ask within a few seconds.  Each
/// answer is smaller than the packet it answers, so whoever asks in another's
/// name sends that other less than it could itself.
const RESETS_AT_ONCE: u64 = 16_384;
const RESETS_A_SECOND: u64 = 8_192;

/// A name is this many random bytes and as many that prove them.
///
/// Quinn's own generator has three random bytes.  A restarted listener soon
/// has so many connections that one of them has the name of an old one, about
/// one in 2,000 of a full relay's.  It then gets that device's packets, drops
/// them, and the device hears nothing.
const ID_PART: usize = 6;

/// Names connections so that the next process knows them for its own, and
/// lets through no more unknown ones than may be answered.  Quinn asks
/// `validate` only of a packet that it would answer with a reset.  Its own
/// limit is one length of time between two answers, which drops nearly all of
/// a burst.
struct AnsweredIds {
    ids: hmac::Key,
    since: Instant,
    /// When the allowance is whole again, in nanoseconds after `since`.
    whole_at: AtomicU64,
}

impl AnsweredIds {
    fn new(ids: hmac::Key) -> Self {
        Self {
            ids,
            since: Instant::now(),
            whole_at: AtomicU64::new(0),
        }
    }

    fn may_answer(&self, now: Instant) -> bool {
        const EACH: u64 = 1_000_000_000 / RESETS_A_SECOND;
        let now = u64::try_from((now - self.since).as_nanos()).unwrap_or(u64::MAX);
        self.whole_at
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |whole_at| {
                let whole_at = whole_at.max(now).saturating_add(EACH);
                (whole_at - now <= RESETS_AT_ONCE * EACH).then_some(whole_at)
            })
            .is_ok()
    }
}

impl ConnectionIdGenerator for AnsweredIds {
    fn generate_cid(&mut self) -> ConnectionId {
        let mut id = [0; 2 * ID_PART];
        let (random, proof) = id.split_at_mut(ID_PART);
        aws_lc_rs::rand::fill(random).expect("the system has random bytes");
        proof.copy_from_slice(&hmac::sign(&self.ids, random).as_ref()[..ID_PART]);
        ConnectionId::new(&id)
    }

    fn validate(&self, cid: &ConnectionId) -> Result<(), InvalidCid> {
        let (random, proof) = cid.split_at_checked(ID_PART).ok_or(InvalidCid)?;
        let own = hmac::sign(&self.ids, random).as_ref()[..ID_PART] == *proof;
        // Nothing secret hangs on the time this takes: whoever finds a name
        // can only use up the allowance, as with one that was given to it.
        (own && self.may_answer(Instant::now()))
            .then_some(())
            .ok_or(InvalidCid)
    }

    fn cid_len(&self) -> usize {
        2 * ID_PART
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

fn endpoint_config(restart: Option<&RestartSecret>) -> quinn::EndpointConfig {
    let Some(secret) = restart else {
        return quinn::EndpointConfig::default();
    };
    let reset = hmac::Key::new(hmac::HMAC_SHA256, secret.part(b"reset").as_ref());
    // The relay knows a connection ID of its own by a hash with this key, and
    // answers no other.
    let ids = hmac::Key::new(hmac::HMAC_SHA256, secret.part(b"connection id").as_ref());
    let mut config = quinn::EndpointConfig::new(Arc::new(reset));
    config
        .cid_generator(move || Box::new(AnsweredIds::new(ids.clone())))
        .min_reset_interval(Duration::ZERO);
    config
}

fn endpoint(
    socket: std::net::UdpSocket,
    server: Option<quinn::ServerConfig>,
    restart: Option<&RestartSecret>,
    runtime: Arc<dyn quinn::Runtime>,
) -> io::Result<quinn::Endpoint> {
    grow_udp_buffers(&socket);
    quinn::Endpoint::new(endpoint_config(restart), server, socket, runtime)
}

/// Like the socket of [`quinn::Endpoint::client`], dual-stack for IPv6.
pub(crate) fn client_socket(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }
    socket.bind(&addr.into())?;
    let socket = socket.into();
    grow_udp_buffers(&socket);
    Ok(socket)
}

pub(crate) fn client(addr: SocketAddr) -> io::Result<quinn::Endpoint> {
    endpoint(client_socket(addr)?, None, None, crate::quic_runtime())
}

pub(crate) fn server(
    config: quinn::ServerConfig,
    addr: SocketAddr,
    restart: Option<&RestartSecret>,
) -> io::Result<quinn::Endpoint> {
    let socket = std::net::UdpSocket::bind(addr)?;
    endpoint(socket, Some(config), restart, Arc::new(OwnThread::start()?))
}

/// Reads a listener's one socket on a thread of its own.
///
/// Quinn reads for 50 microseconds and then lets other tasks run. Among
/// thousands of busy connections its next turn can come after the socket's
/// buffer is full, and then every connection of the listener loses packets.
///
/// The thread ends with the endpoint, which is when its last connection has
/// drained, or with the runtime that the endpoint was made on.
///
/// If it ends before, nothing reads. After an error of the socket Quinn then
/// has no more connections to accept, so the listener ends and the relay with
/// it. A panic while it reads aborts the process: it leaves the endpoint's lock
/// poisoned, and Quinn panics on that once more while it cleans up. Neither
/// leaves a relay that is quiet and says it is ready.
#[derive(Debug)]
struct OwnThread {
    /// For everything but the reader.
    connections: Arc<dyn quinn::Runtime>,
    reads: AtomicBool,
    /// Room for the reader alone.
    reader: mpsc::Sender<Task>,
    /// How far the reader is ahead of the connections.
    ahead: Arc<Ahead>,
    /// Where they are after their handshakes.
    home: tokio::runtime::Handle,
}

type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

impl OwnThread {
    fn start() -> io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        let (reader, mut readers) = mpsc::channel::<Task>(1);
        // Ends with the endpoint, or at once if none comes to be.
        std::thread::Builder::new()
            .name("http3-socket".to_owned())
            .spawn(move || {
                runtime.block_on(async {
                    if let Some(reader) = readers.recv().await {
                        reader.await;
                    }
                });
            })?;
        Ok(Self {
            connections: crate::quic_runtime(),
            reads: AtomicBool::new(false),
            reader,
            ahead: Arc::default(),
            home: tokio::runtime::Handle::current(),
        })
    }
}

impl quinn::Runtime for OwnThread {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        // A timer stays where it was made, and a connection is made where its
        // handshake runs.
        let _home = self.home.enter();
        self.connections.new_timer(at)
    }

    /// An endpoint spawns its reader first, and then a task for each
    /// connection.
    fn spawn(&self, task: Task) {
        let task = if self.reads.swap(true, Ordering::Relaxed) {
            Some(task)
        } else {
            self.reader
                .try_send(task)
                .err()
                .map(mpsc::error::TrySendError::into_inner)
        };
        if let Some(task) = task {
            let (home, connections) = (self.home.clone(), self.connections.clone());
            FirstTurns::spawn(task, move |task| {
                let _home = home.enter();
                connections.spawn(task);
            });
        }
    }

    fn wrap_udp_socket(
        &self,
        socket: std::net::UdpSocket,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        Ok(Arc::new(Paced {
            socket: self.connections.wrap_udp_socket(socket)?,
            connections: self.home.clone(),
            ahead: self.ahead.clone(),
        }))
    }
}

/// The most that the reader takes from the kernel before the connections'
/// runtime has had a turn.
///
/// Quinn queues what it has read for each connection without a limit, and a
/// connection's task empties its queue each time it runs. So what can pile up
/// is what arrives while that task waits for its turn. While both shared a
/// runtime, one that was too busy also read no more, and the kernel dropped
/// what did not fit. This keeps it so.
///
/// It is not a limit on one connection's queue. The turn is asked for once the
/// queues hold the bytes and their tasks are awake, so those tasks come first.
const MAX_AHEAD: usize = 32 * 1024 * 1024;

#[derive(Debug, Default)]
struct Ahead {
    bytes: AtomicUsize,
    reader: AtomicWaker,
    /// Read last, and perhaps not yet in the connections' queues. Only the
    /// reader touches it.
    fresh: AtomicUsize,
}

/// Bytes that count as ahead until the connections' runtime runs or drops this.
struct Turn(Arc<Ahead>, usize);

impl Drop for Turn {
    fn drop(&mut self) {
        self.0.bytes.fetch_sub(self.1, Ordering::AcqRel);
        self.0.reader.wake();
    }
}

#[derive(Debug)]
struct Paced {
    socket: Arc<dyn quinn::AsyncUdpSocket>,
    connections: tokio::runtime::Handle,
    ahead: Arc<Ahead>,
}

impl quinn::AsyncUdpSocket for Paced {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.socket.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        self.socket.try_send(transmit)
    }

    fn poll_recv(
        &self,
        context: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // The endpoint asks for more only once it has queued what it got.
        let queued = self.ahead.fresh.swap(0, Ordering::Relaxed);
        if queued > 0 {
            let turn = Turn(self.ahead.clone(), queued);
            self.connections.spawn(async move { drop(turn) });
        }
        let full = || self.ahead.bytes.load(Ordering::Acquire) >= MAX_AHEAD;
        if full() {
            self.ahead.reader.register(context.waker());
            if full() {
                return Poll::Pending;
            }
        }
        let read = ready!(self.socket.poll_recv(context, bufs, meta))?;
        let bytes = meta[..read].iter().map(|one| one.len).sum();
        self.ahead.bytes.fetch_add(bytes, Ordering::AcqRel);
        self.ahead.fresh.store(bytes, Ordering::Relaxed);
        Poll::Ready(Ok(read))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.socket.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.socket.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    const LONG: Duration = Duration::from_secs(10);

    pub(crate) fn configs() -> (quinn::ServerConfig, quinn::ClientConfig) {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.der().clone()).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into();
        (
            quinn::ServerConfig::with_single_cert(vec![certificate.der().clone()], key).unwrap(),
            quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
        )
    }

    /// A listener with its reader's state, and a client.
    fn listener() -> (quinn::Endpoint, Arc<Ahead>, quinn::Endpoint) {
        let (server, client) = configs();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let own = OwnThread::start().unwrap();
        let ahead = own.ahead.clone();
        let listener = endpoint(socket, Some(server), None, Arc::new(own)).unwrap();
        let mut dialler = super::client("127.0.0.1:0".parse().unwrap()).unwrap();
        dialler.set_default_client_config(client);
        (listener, ahead, dialler)
    }

    async fn connect(
        listener: &quinn::Endpoint,
        dialler: &quinn::Endpoint,
    ) -> (quinn::Connection, quinn::Connection) {
        let address = listener.local_addr().unwrap();
        let accept = async { listener.accept().await.unwrap().await.unwrap() };
        let dial = async {
            dialler
                .connect(address, "localhost")
                .unwrap()
                .await
                .unwrap()
        };
        timeout(LONG, async { tokio::join!(accept, dial) })
            .await
            .expect("a connection")
    }

    #[tokio::test]
    async fn the_first_task_runs_on_a_thread_of_its_own() {
        let runtime = OwnThread::start().unwrap();
        let (tell, mut told) = mpsc::channel(2);
        for _ in 0..2 {
            let tell = tell.clone();
            quinn::Runtime::spawn(
                &runtime,
                Box::pin(async move {
                    let name = std::thread::current().name().map(str::to_owned);
                    let _ = tell.send(name).await;
                }),
            );
        }
        let mut names = Vec::new();
        for _ in 0..2 {
            names.push(timeout(LONG, told.recv()).await.unwrap().unwrap());
        }
        let own = |name: &&Option<String>| name.as_deref() == Some("http3-socket");
        assert_eq!(names.iter().filter(own).count(), 1, "{names:?}");
    }

    /// The reader's state goes with the thread, and the port with the reader.
    #[tokio::test]
    async fn the_thread_ends_once_its_connections_have_drained() {
        let (listener, ahead, dialler) = listener();
        let address = listener.local_addr().unwrap();
        let (served, dialled) = connect(&listener, &dialler).await;
        listener.close(0_u32.into(), b"");
        drop((listener, served));
        assert!(
            std::net::UdpSocket::bind(address).is_err(),
            "it still answers what its peer sends"
        );
        timeout(LONG, dialled.closed()).await.expect("told so");
        timeout(LONG, async {
            while Arc::strong_count(&ahead) > 1 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the thread has ended");
        std::net::UdpSocket::bind(address).expect("the port is free");
    }

    /// A listener whose runtime goes first must not leave its thread behind.
    #[test]
    fn the_thread_ends_with_the_runtime() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (listener, ahead, dialler) = runtime.block_on(async {
            let (listener, ahead, dialler) = listener();
            let _both = connect(&listener, &dialler).await;
            (listener, ahead, dialler)
        });
        drop(runtime);
        drop((listener, dialler));
        let began = Instant::now();
        while Arc::strong_count(&ahead) > 1 {
            assert!(began.elapsed() < LONG, "the thread is still there");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A socket that works until it is told how to end its reader.
    #[derive(Debug)]
    pub(crate) struct Breaking {
        socket: Arc<dyn quinn::AsyncUdpSocket>,
        how: std::sync::OnceLock<End>,
    }

    #[derive(Debug, Clone, Copy)]
    pub(crate) enum End {
        Error,
        /// Only the Unix test of a reader that panics uses it.
        #[cfg(unix)]
        Panic,
    }

    impl Breaking {
        pub(crate) fn end(&self, how: End) {
            self.how.set(how).unwrap();
            // It looks when something comes in.
            let wake = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            wake.send_to(b"now", self.socket.local_addr().unwrap())
                .unwrap();
        }
    }

    impl quinn::AsyncUdpSocket for Breaking {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
            self.socket.clone().create_io_poller()
        }

        fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
            self.socket.try_send(transmit)
        }

        fn poll_recv(
            &self,
            context: &mut Context<'_>,
            bufs: &mut [io::IoSliceMut<'_>],
            meta: &mut [quinn::udp::RecvMeta],
        ) -> Poll<io::Result<usize>> {
            match self.how.get() {
                Some(End::Error) => Poll::Ready(Err(io::Error::other("the socket is gone"))),
                #[cfg(unix)]
                Some(End::Panic) => panic!("the reader dies"),
                None => self.socket.poll_recv(context, bufs, meta),
            }
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            self.socket.local_addr()
        }
    }

    /// A listener as the relay has it, whose reader can be made to die, and a
    /// client's configuration for it.
    pub(crate) fn breaking() -> (quinn::Endpoint, Arc<Breaking>, quinn::ClientConfig) {
        let (server, client) = configs();
        let own = OwnThread::start().unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = Arc::new(Breaking {
            socket: quinn::Runtime::wrap_udp_socket(&own, socket).unwrap(),
            how: std::sync::OnceLock::new(),
        });
        let listener = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server),
            socket.clone(),
            Arc::new(own),
        )
        .unwrap();
        (listener, socket, client)
    }

    /// A socket on a link that can be cut. What is sent then is lost.
    #[derive(Debug)]
    struct Cut {
        socket: Arc<dyn quinn::AsyncUdpSocket>,
        cut: AtomicBool,
    }

    impl quinn::AsyncUdpSocket for Cut {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
            self.socket.clone().create_io_poller()
        }

        fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
            if self.cut.load(Ordering::Acquire) {
                return Ok(());
            }
            self.socket.try_send(transmit)
        }

        fn poll_recv(
            &self,
            context: &mut Context<'_>,
            bufs: &mut [io::IoSliceMut<'_>],
            meta: &mut [quinn::udp::RecvMeta],
        ) -> Poll<io::Result<usize>> {
            self.socket.poll_recv(context, bufs, meta)
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            self.socket.local_addr()
        }
    }

    /// Nobody has acknowledged a full window of data when it closes, and more
    /// data waits. The peer must hear of the close, not wait for its timeout.
    #[tokio::test]
    async fn a_close_is_told_while_the_window_is_full() {
        let (server, client) = configs();
        let bind = || std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let listener = endpoint(bind(), Some(server), None, Arc::new(quinn::TokioRuntime)).unwrap();
        let socket = Arc::new(Cut {
            socket: quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, bind()).unwrap(),
            cut: AtomicBool::new(false),
        });
        let mut dialler = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket.clone(),
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        dialler.set_default_client_config(client);
        let (served, dialled) = connect(&listener, &dialler).await;
        socket.cut.store(true, Ordering::Release);
        let mut stream = dialled.open_uni().await.unwrap();
        stream.write_all(&[0; 256 * 1024]).await.unwrap();
        sleep(Duration::from_millis(20)).await;
        socket.cut.store(false, Ordering::Release);
        dialled.close(7_u32.into(), b"done");
        let why = timeout(LONG, served.closed()).await.expect("told");
        assert!(
            matches!(&why, quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code == 7_u32.into()),
            "{why:?}"
        );
    }

    /// Has 64 KiB more at every turn, as under a flood.
    #[derive(Debug)]
    struct Flooded;

    impl quinn::AsyncUdpSocket for Flooded {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
            unreachable!("nothing is sent")
        }

        fn try_send(&self, _: &quinn::udp::Transmit<'_>) -> io::Result<()> {
            unreachable!("nothing is sent")
        }

        fn poll_recv(
            &self,
            _: &mut Context<'_>,
            _: &mut [io::IoSliceMut<'_>],
            meta: &mut [quinn::udp::RecvMeta],
        ) -> Poll<io::Result<usize>> {
            meta[0].len = FLOOD;
            Poll::Ready(Ok(1))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(([127, 0, 0, 1], 0).into())
        }
    }

    const FLOOD: usize = 64 * 1024;

    /// The test's runtime has one thread. While the test does not wait, no
    /// connection has a turn.
    #[tokio::test]
    async fn the_reader_waits_for_connections_that_have_no_turn() {
        let ahead = Arc::<Ahead>::default();
        let paced = Paced {
            socket: Arc::new(Flooded),
            connections: tokio::runtime::Handle::current(),
            ahead: ahead.clone(),
        };
        let read = |context: &mut Context<'_>| {
            let mut meta = [quinn::udp::RecvMeta::default()];
            quinn::AsyncUdpSocket::poll_recv(&paced, context, &mut [], &mut meta)
                .map(Result::unwrap)
        };
        for _ in 0..2 {
            let mut taken = ahead.bytes.load(Ordering::Acquire);
            std::future::poll_fn(|context| {
                while read(context).is_ready() {
                    taken += FLOOD;
                }
                Poll::Ready(())
            })
            .await;
            assert_eq!(taken, MAX_AHEAD);
            // Woken by the first connection that had its turn.
            let one = std::future::poll_fn(read);
            assert_eq!(timeout(LONG, one).await.expect("woken"), 1);
            // What was read last may not be in a connection's queue yet, so
            // it counts until the endpoint asks for more.
            while ahead.bytes.load(Ordering::Acquire) > FLOOD {
                tokio::task::yield_now().await;
            }
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            assert_eq!(ahead.bytes.load(Ordering::Acquire), FLOOD);
        }
    }

    fn key(byte: u8) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, &[byte])
    }

    /// A packet for an old connection must not reach a new one instead.
    #[test]
    fn a_restarted_relay_gives_no_name_a_second_time() {
        let names = || {
            let mut ids = AnsweredIds::new(key(7));
            let names: std::collections::HashSet<_> =
                (0..50_000).map(|_| ids.generate_cid()).collect();
            assert_eq!(names.len(), 50_000);
            assert!(names.iter().take(100).all(|id| ids.validate(id).is_ok()));
            names
        };
        assert!(names().is_disjoint(&names()));
    }

    #[test]
    fn a_full_relay_is_answered_at_once_and_a_flood_is_not() {
        let mut ids = AnsweredIds::new(key(7));
        let own = ids.generate_cid();
        let stranger = AnsweredIds::new(key(8)).generate_cid();
        // Another relay's names cost none of the allowance.
        for _ in 0..2 * RESETS_AT_ONCE {
            assert!(ids.validate(&stranger).is_err());
        }
        let at = |seconds| ids.since + Duration::from_secs(seconds);
        let answered = |now| {
            (0..4 * RESETS_AT_ONCE)
                .filter(|_| ids.may_answer(now))
                .count() as u64
        };
        assert_eq!(answered(at(1)), RESETS_AT_ONCE);
        assert_eq!(answered(at(2)), RESETS_A_SECOND);
        // Quiet time saves up no more than one burst.
        assert_eq!(answered(at(3_600)), RESETS_AT_ONCE);
        assert!(ids.validate(&own).is_err());
    }

    #[test]
    fn growing_never_shrinks_a_buffer() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let sizes = || {
            let socket = SockRef::from(&socket);
            (
                socket.recv_buffer_size().unwrap(),
                socket.send_buffer_size().unwrap(),
            )
        };
        let before = sizes();
        grow_udp_buffers(&socket);
        let after = sizes();
        assert!(after.0 >= before.0 && after.1 >= before.1);
        assert!(after.0 >= 256 * 1024, "{after:?}");
    }
}
