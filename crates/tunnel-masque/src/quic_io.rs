//! Sends what a QUIC connection has made once its lock is free.
//!
//! Quinn holds a connection's lock while it makes packets and while it hands
//! them to the kernel. The second takes longer than the first, and every call
//! on the connection waits for it. Here a connection's packets go to a buffer
//! while its driver runs, and to the kernel after that. Batches that follow
//! each other then also share a send.
//!
//! What the kernel doesn't take stays with the driver, in order. Until it is
//! sent, Quinn is told that the socket is full and makes no more. That is one
//! connection's own affair: others on the socket have drivers of their own.

use std::{
    cell::RefCell,
    fmt, io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Instant,
};

use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{EcnCodepoint, RecvMeta, Transmit},
};

/// `0` gives Quinn's own way of sending and receiving back. For one release.
const SWITCH: &str = "AGENT_TUNNEL_QUIC_BATCHING";

/// The runtime for every QUIC endpoint of a relay or an exit node.
///
/// On Linux it is the one of this module. Other systems have Quinn's own:
/// they send segments one at a time, or have not been measured.
#[must_use]
pub fn quic_runtime() -> Arc<dyn quinn::Runtime> {
    if cfg!(target_os = "linux") && std::env::var_os(SWITCH).is_none_or(|value| value != "0") {
        Arc::new(Batching)
    } else {
        Arc::new(quinn::TokioRuntime)
    }
}

/// A UDP datagram is shorter than 64 KiB, and the kernel takes a batch as one.
const MOST_BYTES: usize = 65_000;

/// The driver is asked for more until it has made this much.
const ENOUGH_BYTES: usize = 48 * 1024;

/// Quinn on Tokio, with [`Collected`] sockets.
#[derive(Debug)]
pub struct Batching;

impl quinn::Runtime for Batching {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        quinn::TokioRuntime.new_timer(at)
    }

    fn spawn(&self, task: Task) {
        quinn::TokioRuntime.spawn(Box::pin(Driver::new(task)));
    }

    fn wrap_udp_socket(&self, socket: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        Ok(Arc::new(Collected(
            quinn::TokioRuntime.wrap_udp_socket(socket)?,
        )))
    }
}

type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Where a batch goes, and how.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Way {
    destination: SocketAddr,
    ecn: Option<EcnCodepoint>,
    src_ip: Option<IpAddr>,
}

#[derive(Debug)]
struct Batch {
    way: Way,
    segment: usize,
    /// Its place in the queue's bytes.
    begin: usize,
    end: usize,
}

impl Batch {
    /// Whether `length` bytes in segments of `segment` can follow in the same
    /// send. All segments of a send have one size, only the last may be
    /// shorter.
    ///
    /// A packet that is alone in its batch may be a probe for a larger size,
    /// which the kernel or the network may refuse. Nothing shorter goes with
    /// it.
    fn takes(&self, way: Way, segment: usize, length: usize, most: usize) -> bool {
        let so_far = self.end - self.begin;
        self.way == way
            && so_far.is_multiple_of(self.segment)
            && (segment == self.segment
                || (length <= segment && length < self.segment && so_far > self.segment))
            && so_far + length <= MOST_BYTES
            && (so_far + length).div_ceil(self.segment) <= most
    }
}

/// What one driver has made and the kernel has not taken yet.
#[derive(Debug, Default)]
struct Queue {
    socket: Option<Arc<dyn AsyncUdpSocket>>,
    bytes: Vec<u8>,
    batches: Vec<Batch>,
    /// Batches that have gone.
    sent: usize,
}

impl Queue {
    const fn new() -> Self {
        Self {
            socket: None,
            bytes: Vec::new(),
            batches: Vec::new(),
            sent: 0,
        }
    }

    fn push(&mut self, transmit: &Transmit<'_>, most: usize) {
        let way = Way {
            destination: transmit.destination,
            ecn: transmit.ecn,
            src_ip: transmit.src_ip,
        };
        let length = transmit.contents.len();
        let segment = transmit.segment_size.unwrap_or(length).max(1);
        let begin = self.bytes.len();
        self.bytes.extend_from_slice(transmit.contents);
        match self.batches.last_mut() {
            Some(last) if last.takes(way, segment, length, most) => last.end += length,
            _ => self.batches.push(Batch {
                way,
                segment,
                begin,
                end: begin + length,
            }),
        }
    }

    /// Hand everything to the kernel, or as much as it takes: then the error
    /// is [`io::ErrorKind::WouldBlock`], and the rest stays.
    fn flush(&mut self) -> io::Result<()> {
        if let Some(socket) = &self.socket {
            while let Some(batch) = self.batches.get_mut(self.sent) {
                // Fewer than when it was joined, if the kernel has refused a
                // batch since.
                let most = batch.segment * socket.max_transmit_segments().max(1);
                while batch.begin < batch.end {
                    let end = batch.end.min(batch.begin + most);
                    let contents = &self.bytes[batch.begin..end];
                    socket.try_send(&Transmit {
                        destination: batch.way.destination,
                        ecn: batch.way.ecn,
                        contents,
                        segment_size: (contents.len() > batch.segment).then_some(batch.segment),
                        src_ip: batch.way.src_ip,
                    })?;
                    batch.begin = end;
                }
                self.sent += 1;
            }
        }
        self.clear();
        Ok(())
    }

    /// Keeps the room, which the thread's next driver uses.
    fn clear(&mut self) {
        self.socket = None;
        self.bytes.clear();
        self.batches.clear();
        self.sent = 0;
    }
}

/// What a send on this thread means now.
#[derive(Debug, Clone, Copy)]
enum Turn {
    /// No driver runs here: it goes to the kernel at once.
    Direct,
    /// A driver runs, and its packets go to the queue.
    Collecting,
    /// The driver has packets left over from before.
    Full,
    /// The socket has failed.
    Failed(io::ErrorKind),
}

struct Local {
    turn: Turn,
    queue: Queue,
}

thread_local! {
    static LOCAL: RefCell<Local> = const {
        RefCell::new(Local { turn: Turn::Direct, queue: Queue::new() })
    };
}

/// The thread's turn, for as long as a driver runs. One that panics must not
/// leave its packets to the next.
struct Collecting;

impl Collecting {
    fn begin(turn: Turn) -> Self {
        LOCAL.with_borrow_mut(|local| local.turn = turn);
        Self
    }

    fn bytes(&self) -> usize {
        LOCAL.with_borrow(|local| local.queue.bytes.len())
    }

    fn end(self) -> Queue {
        LOCAL.with_borrow_mut(|local| std::mem::take(&mut local.queue))
    }
}

impl Drop for Collecting {
    fn drop(&mut self) {
        LOCAL.with_borrow_mut(|local| {
            local.turn = Turn::Direct;
            local.queue.clear();
        });
    }
}

/// One of Quinn's tasks, with what it has made and could not send.
struct Driver {
    task: Task,
    left: Option<Box<Left>>,
    failed: Option<io::ErrorKind>,
}

struct Left {
    queue: Queue,
    writable: Pin<Box<dyn UdpPoller>>,
}

impl Driver {
    fn new(task: Task) -> Self {
        Self {
            task,
            left: None,
            failed: None,
        }
    }

    /// Send what is left over, and say what the task may do now. After
    /// [`Turn::Full`] the socket wakes this task.
    fn turn(&mut self, context: &mut Context<'_>) -> Turn {
        while let Some(left) = &mut self.left {
            let sent = match left.writable.as_mut().poll_writable(context) {
                Poll::Pending => return Turn::Full,
                Poll::Ready(Ok(())) => left.queue.flush(),
                Poll::Ready(Err(error)) => Err(error),
            };
            match sent {
                // Its readiness was old. Ask again.
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    self.failed = Some(error.kind());
                    self.left = None;
                }
                Ok(()) => self.left = None,
            }
        }
        self.failed.map_or(Turn::Collecting, Turn::Failed)
    }
}

impl Future for Driver {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        let turn = self.turn(context);
        let collecting = Collecting::begin(turn);
        let mut done = self.task.as_mut().poll(context);
        // Quinn makes 20 packets at a time and asks to be polled again. A
        // little more lets them share a send.
        let mut before = 0;
        while done.is_pending() {
            let bytes = collecting.bytes();
            if bytes < before + 20 * 1200 || bytes >= ENOUGH_BYTES {
                break;
            }
            before = bytes;
            done = self.task.as_mut().poll(context);
        }
        let mut queue = collecting.end();
        let sent = queue.flush();
        match (sent, &queue.socket) {
            (Err(error), Some(socket)) if error.kind() == io::ErrorKind::WouldBlock => {
                self.left = Some(Box::new(Left {
                    writable: socket.clone().create_io_poller(),
                    queue,
                }));
                // Registers with the socket. If it has room by now, Quinn may
                // go on at once.
                if !matches!(self.turn(context), Turn::Full) {
                    context.waker().wake_by_ref();
                }
            }
            (Err(error), _) => {
                // The task learns it as if it had sent the packets itself.
                self.failed = Some(error.kind());
                context.waker().wake_by_ref();
            }
            // Keep the room for the thread's next driver.
            (Ok(()), _) => LOCAL.with_borrow_mut(|local| local.queue = queue),
        }
        // A task ends when its connection has drained, long after its last
        // packet. What the socket still has no room for is lost, as with
        // Quinn's own.
        done
    }
}

/// A socket whose sends wait for the end of the driver's turn.
#[derive(Debug)]
struct Collected(Arc<dyn AsyncUdpSocket>);

impl AsyncUdpSocket for Collected {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Room(self.0.clone().create_io_poller()))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let queued = LOCAL.with_borrow_mut(|local| match local.turn {
            Turn::Direct => None,
            Turn::Full => Some(Err(io::ErrorKind::WouldBlock.into())),
            Turn::Failed(kind) => Some(Err(kind.into())),
            Turn::Collecting => {
                let socket = local.queue.socket.get_or_insert_with(|| self.0.clone());
                // A connection has one socket, but for a moment two while its
                // endpoint moves to another.
                Arc::ptr_eq(socket, &self.0).then(|| {
                    local.queue.push(transmit, self.0.max_transmit_segments());
                    Ok(())
                })
            }
        });
        queued.unwrap_or_else(|| self.0.try_send(transmit))
    }

    fn poll_recv(
        &self,
        context: &mut Context<'_>,
        buffers: &mut [io::IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.0.poll_recv(context, buffers, metas)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.0.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.0.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.0.may_fragment()
    }
}

/// Whether a driver may make another packet.
struct Room(Pin<Box<dyn UdpPoller>>);

impl fmt::Debug for Room {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Room")
    }
}

impl UdpPoller for Room {
    fn poll_writable(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match LOCAL.with_borrow(|local| local.turn) {
            Turn::Direct => self.0.as_mut().poll_writable(context),
            // The queue has room, and says so itself when it can't be sent.
            Turn::Collecting => Poll::Ready(Ok(())),
            // The driver around this one is waiting for the socket.
            Turn::Full => Poll::Pending,
            Turn::Failed(kind) => Poll::Ready(Err(kind.into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::udp::tests::configs;
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    use tokio::{sync::mpsc, time::timeout};

    const LONG: Duration = Duration::from_secs(20);

    /// Records every send, and takes only as many as it is told to. With a
    /// socket behind it, what it takes really goes.
    #[derive(Debug)]
    struct Kernel {
        socket: Option<Arc<dyn AsyncUdpSocket>>,
        room: AtomicUsize,
        full: AtomicUsize,
        segments: AtomicUsize,
        fails: Option<io::ErrorKind>,
        taken: mpsc::UnboundedSender<(Vec<u8>, Option<usize>)>,
    }

    type Taken = mpsc::UnboundedReceiver<(Vec<u8>, Option<usize>)>;

    impl Kernel {
        fn new(room: usize, socket: Option<Arc<dyn AsyncUdpSocket>>) -> (Self, Taken) {
            let (taken, sends) = mpsc::unbounded_channel();
            let segments = socket.as_ref().map_or(64, |s| s.max_transmit_segments());
            let kernel = Self {
                socket,
                room: AtomicUsize::new(room),
                full: AtomicUsize::new(0),
                segments: AtomicUsize::new(segments),
                fails: None,
                taken,
            };
            (kernel, sends)
        }

        fn make_room(&self, sends: usize) {
            self.room.fetch_add(sends, Ordering::AcqRel);
        }
    }

    impl AsyncUdpSocket for Kernel {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            let socket = self.socket.clone().map(AsyncUdpSocket::create_io_poller);
            Box::pin(KernelRoom(self, socket))
        }

        fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
            if let Some(kind) = self.fails {
                return Err(kind.into());
            }
            let room = |room: usize| room.checked_sub(1);
            if self
                .room
                .try_update(Ordering::AcqRel, Ordering::Acquire, room)
                .is_err()
            {
                self.full.fetch_add(1, Ordering::AcqRel);
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let _ = self
                .taken
                .send((transmit.contents.to_vec(), transmit.segment_size));
            self.socket
                .as_ref()
                .map_or(Ok(()), |socket| socket.try_send(transmit))
        }

        fn poll_recv(
            &self,
            context: &mut Context<'_>,
            buffers: &mut [io::IoSliceMut<'_>],
            metas: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            self.socket
                .as_ref()
                .map_or(Poll::Pending, |s| s.poll_recv(context, buffers, metas))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            self.socket
                .as_ref()
                .map_or(Ok(([127, 0, 0, 1], 1).into()), |s| s.local_addr())
        }

        fn max_transmit_segments(&self) -> usize {
            self.segments.load(Ordering::Acquire)
        }
    }

    #[derive(Debug)]
    struct KernelRoom(Arc<Kernel>, Option<Pin<Box<dyn UdpPoller>>>);

    impl UdpPoller for KernelRoom {
        fn poll_writable(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            if self.0.room.load(Ordering::Acquire) == 0 {
                // Looks again soon.
                let waker = context.waker().clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    waker.wake();
                });
                return Poll::Pending;
            }
            match &mut self.1 {
                Some(socket) => socket.as_mut().poll_writable(context),
                None => Poll::Ready(Ok(())),
            }
        }
    }

    fn sends(taken: &mut Taken) -> Vec<(usize, Option<usize>)> {
        std::iter::from_fn(|| taken.try_recv().ok())
            .map(|(bytes, segment)| (bytes.len(), segment))
            .collect()
    }

    /// A driver that sends these, each with its segment size, at one turn.
    fn sender(socket: Arc<Collected>, transmits: Vec<(Vec<u8>, Option<usize>)>) -> Driver {
        Driver::new(Box::pin(async move {
            for (contents, segment_size) in transmits {
                socket.try_send(&to(&contents, segment_size)).unwrap();
            }
            std::future::pending::<()>().await;
        }))
    }

    fn to(contents: &[u8], segment_size: Option<usize>) -> Transmit<'_> {
        Transmit {
            destination: ([127, 0, 0, 1], 9).into(),
            ecn: None,
            contents,
            segment_size,
            src_ip: None,
        }
    }

    async fn turn(driver: &mut Driver) {
        std::future::poll_fn(|context| {
            assert!(Pin::new(&mut *driver).poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
    }

    #[tokio::test]
    async fn batches_that_follow_each_other_share_a_send() {
        let (kernel, mut taken) = Kernel::new(100, None);
        let socket = Arc::new(Collected(Arc::new(kernel)));
        let full = || (vec![1; 12_000], Some(1_200));
        let transmits = vec![
            full(),
            full(),
            // Shorter than the others, so it is the last of its send.
            (vec![2; 700], None),
            full(),
            // A probe, and what must not go with it.
            (vec![3; 1_400], None),
            (vec![4; 700], None),
            // More than one datagram can hold.
            (vec![5; 40_000], Some(1_000)),
            (vec![5; 40_000], Some(1_000)),
        ];
        turn(&mut sender(socket, transmits)).await;
        assert_eq!(
            sends(&mut taken),
            [
                (24_700, Some(1_200)),
                (12_000, Some(1_200)),
                (1_400, None),
                (700, None),
                (40_000, Some(1_000)),
                (40_000, Some(1_000)),
            ]
        );
    }

    /// The kernel can lose its segmentation after a batch was joined.
    #[tokio::test]
    async fn a_batch_is_no_longer_than_the_kernel_takes_now() {
        let (kernel, mut taken) = Kernel::new(100, None);
        let kernel = Arc::new(kernel);
        let mut queue = Queue::new();
        queue.socket = Some(kernel.clone());
        queue.push(&to(&[1; 3_000], Some(1_200)), 64);
        kernel.segments.store(1, Ordering::Release);
        queue.flush().unwrap();
        assert_eq!(
            sends(&mut taken),
            [(1_200, None), (1_200, None), (600, None)]
        );
    }

    #[tokio::test]
    async fn what_a_full_socket_refuses_goes_later_and_in_order() {
        let (kernel, mut taken) = Kernel::new(1, None);
        let kernel = Arc::new(kernel);
        let socket = Arc::new(Collected(kernel.clone()));
        // No two of them fit in one send.
        let transmits = (1..=5).map(|n| (vec![n; 100 * usize::from(n)], None));
        let mut driver = tokio::spawn(sender(socket.clone(), transmits.collect()));
        let mut went = vec![timeout(LONG, taken.recv()).await.unwrap().unwrap().0];
        for _ in 0..4 {
            // It waits for room, and doesn't keep asking.
            let asked = kernel.full.load(Ordering::Acquire);
            assert!(
                timeout(Duration::from_millis(20), &mut driver)
                    .await
                    .is_err()
            );
            assert!(taken.try_recv().is_err());
            assert!(kernel.full.load(Ordering::Acquire) <= asked + 1);
            kernel.make_room(1);
            went.push(timeout(LONG, taken.recv()).await.unwrap().unwrap().0);
        }
        let expected: Vec<_> = (1..=5).map(|n| vec![n; 100 * usize::from(n)]).collect();
        assert_eq!(went, expected);
        driver.abort();
    }

    /// Quinn must hear that the socket is full, or it makes packets without
    /// end.
    #[tokio::test]
    async fn a_driver_makes_nothing_more_while_it_has_some_left() {
        let (kernel, _taken) = Kernel::new(0, None);
        let kernel = Arc::new(kernel);
        let socket = Arc::new(Collected(kernel.clone()));
        let (tell, mut told) = mpsc::unbounded_channel();
        let mut poller = socket.clone().create_io_poller();
        let mut driver = Driver::new(Box::pin(std::future::poll_fn(move |context| {
            let room = poller.as_mut().poll_writable(context).is_ready();
            let sent = socket.try_send(&to(&[1; 10], None));
            tell.send((room, sent.map_err(|error| error.kind())))
                .unwrap();
            Poll::Pending
        })));
        turn(&mut driver).await;
        turn(&mut driver).await;
        kernel.make_room(2);
        turn(&mut driver).await;
        let full = (false, Err(io::ErrorKind::WouldBlock));
        assert_eq!(told.recv().await, Some((true, Ok(()))));
        assert_eq!(told.recv().await, Some(full));
        assert_eq!(told.recv().await, Some((true, Ok(()))));
    }

    #[tokio::test]
    async fn a_task_that_panics_leaves_the_next_nothing() {
        let (kernel, mut taken) = Kernel::new(100, None);
        let socket = Arc::new(Collected(Arc::new(kernel)));
        let panics = socket.clone();
        let driver = Driver::new(Box::pin(async move {
            panics.try_send(&to(&[1; 10], None)).unwrap();
            panic!("as a bug would");
        }));
        assert!(tokio::spawn(driver).await.unwrap_err().is_panic());
        // Outside a driver a send goes at once.
        socket.try_send(&to(&[2; 20], None)).unwrap();
        turn(&mut sender(socket, vec![(vec![3; 30], None)])).await;
        assert_eq!(sends(&mut taken), [(20, None), (30, None)]);
    }

    type Pair = (quinn::Connection, quinn::Connection);

    /// Two connections of one endpoint whose socket is a [`Kernel`], each with
    /// its other end.
    async fn connections() -> (Arc<Kernel>, [Pair; 2]) {
        let (server, client) = configs();
        let bind = || std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, bind()).unwrap();
        let (kernel, _) = Kernel::new(usize::MAX / 2, Some(socket));
        let kernel = Arc::new(kernel);
        let mut dialler = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            Arc::new(Collected(kernel.clone())),
            Arc::new(Batching),
        )
        .unwrap();
        dialler.set_default_client_config(client);
        let listener = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server),
            bind(),
            Arc::new(Batching),
        )
        .unwrap();
        let address = listener.local_addr().unwrap();
        let connect = || async {
            let accept = async { listener.accept().await.unwrap().await.unwrap() };
            let dial = async {
                dialler
                    .connect(address, "localhost")
                    .unwrap()
                    .await
                    .unwrap()
            };
            tokio::join!(dial, accept)
        };
        let pairs = [connect().await, connect().await];
        (kernel, pairs)
    }

    /// Answers each stream with a sum of what came, in order.
    async fn sums(connection: quinn::Connection) {
        while let Ok(mut stream) = connection.accept_uni().await {
            let bytes = stream.read_to_end(8 << 20).await.unwrap();
            let right = bytes
                .iter()
                .enumerate()
                .all(|(at, byte)| *byte == (at / 7) as u8);
            let mut answer = connection.open_uni().await.unwrap();
            let text = format!("{} {right}", bytes.len());
            answer.write_all(text.as_bytes()).await.unwrap();
        }
    }

    async fn upload(connection: &quinn::Connection, length: usize) -> String {
        let bytes: Vec<u8> = (0..length).map(|at| (at / 7) as u8).collect();
        let mut stream = connection.open_uni().await.unwrap();
        stream.write_all(&bytes).await.unwrap();
        stream.finish().unwrap();
        let mut answer = connection.accept_uni().await.unwrap();
        String::from_utf8(answer.read_to_end(100).await.unwrap()).unwrap()
    }

    /// The socket has room for a few sends at a time, and then none for a
    /// while. Nothing may be lost: a resend would say so.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_socket_that_is_often_full_loses_nothing() {
        let (kernel, [(one, served), (two, served_too)]) = connections().await;
        tokio::spawn(sums(served));
        tokio::spawn(sums(served_too));
        kernel.room.store(0, Ordering::Release);
        let valve = kernel.clone();
        let valve = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(1)).await;
                valve.make_room(3);
            }
        });
        let both = async { tokio::join!(upload(&one, 3 << 20), upload(&two, 3 << 20)) };
        let (first, second) = timeout(LONG, both).await.expect("both arrive");
        assert_eq!((&*first, &*second), ("3145728 true", "3145728 true"));
        assert!(kernel.full.load(Ordering::Acquire) > 0, "never full");
        valve.abort();
    }

    /// One peer reads nothing. The other connection of the same socket goes on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_peer_that_reads_nothing_holds_up_no_other() {
        let (_kernel, [(stalled, _quiet), (busy, served)]) = connections().await;
        tokio::spawn(sums(served));
        let mut stream = stalled.open_uni().await.unwrap();
        let stuck = tokio::spawn(async move { stream.write_all(&vec![0; 64 << 20]).await });
        let answer = timeout(LONG, upload(&busy, 4 << 20))
            .await
            .expect("it goes on");
        assert_eq!(answer, "4194304 true");
        assert!(!stuck.is_finished());
        stuck.abort();
    }

    /// The peer hears why, though the socket was full when it was closed.
    #[tokio::test]
    async fn a_connection_closed_with_packets_left_still_says_so() {
        let (kernel, [(one, served), _two]) = connections().await;
        kernel.room.store(0, Ordering::Release);
        let mut stream = one.open_uni().await.unwrap();
        stream.write_all(&[7; 100_000]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        one.close(9_u32.into(), b"done");
        tokio::time::sleep(Duration::from_millis(20)).await;
        kernel.make_room(1_000);
        let why = timeout(LONG, served.closed()).await.expect("told");
        assert!(
            matches!(&why, quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code == 9_u32.into() && &close.reason[..] == b"done"),
            "{why:?}"
        );
    }

    #[tokio::test]
    async fn a_task_hears_that_its_socket_has_failed() {
        let (mut kernel, _taken) = Kernel::new(1, None);
        kernel.fails = Some(io::ErrorKind::NetworkDown);
        let socket = Arc::new(Collected(Arc::new(kernel)));
        let mut poller = socket.clone().create_io_poller();
        let driver = Driver::new(Box::pin(async move {
            socket.try_send(&to(&[1; 10], None)).unwrap();
            // As Quinn's own, which ends its connection then.
            while std::future::poll_fn(|context| poller.as_mut().poll_writable(context))
                .await
                .is_ok()
            {
                tokio::task::yield_now().await;
            }
        }));
        timeout(LONG, driver).await.expect("it is told");
    }
}
