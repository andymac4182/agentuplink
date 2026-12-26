//! The HTTP/3 socket. One UDP socket carries every association on it, and
//! the kernel drops what does not fit while its reader is busy.

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use tokio::sync::mpsc;

/// Room for about a third of a second at 100 Mbit/s. The kernel caps this at
/// its own ceiling, `net.core.rmem_max` on Linux.
const BUFFER: usize = 4 * 1024 * 1024;

/// Ask for a larger buffer in each direction. A smaller one still works, so a
/// refusal is not an error. macOS refuses a request above its ceiling and
/// Linux reduces it, so step down until one is accepted.
fn grow(socket: &std::net::UdpSocket) {
    let socket = SockRef::from(socket);
    let sizes = || std::iter::successors(Some(BUFFER), |n| (*n > 512 * 1024).then_some(n / 2));
    if socket.recv_buffer_size().is_ok_and(|now| now < BUFFER) {
        let _ = sizes().any(|size| socket.set_recv_buffer_size(size).is_ok());
    }
    if socket.send_buffer_size().is_ok_and(|now| now < BUFFER) {
        let _ = sizes().any(|size| socket.set_send_buffer_size(size).is_ok());
    }
}

fn endpoint(
    socket: std::net::UdpSocket,
    server: Option<quinn::ServerConfig>,
    runtime: Arc<dyn quinn::Runtime>,
) -> io::Result<quinn::Endpoint> {
    grow(&socket);
    quinn::Endpoint::new(quinn::EndpointConfig::default(), server, socket, runtime)
}

/// Like the socket of [`quinn::Endpoint::client`], dual-stack for IPv6.
pub(crate) fn client_socket(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }
    socket.bind(&addr.into())?;
    let socket = socket.into();
    grow(&socket);
    Ok(socket)
}

pub(crate) fn client(addr: SocketAddr) -> io::Result<quinn::Endpoint> {
    endpoint(client_socket(addr)?, None, Arc::new(quinn::TokioRuntime))
}

pub(crate) fn server(config: quinn::ServerConfig, addr: SocketAddr) -> io::Result<quinn::Endpoint> {
    let socket = std::net::UdpSocket::bind(addr)?;
    endpoint(socket, Some(config), Arc::new(OwnThread::start()?))
}

/// Reads a listener's one socket on a thread of its own.
///
/// Quinn reads for 50 microseconds and then lets other tasks run. Among
/// thousands of busy connections its next turn can come after the socket's
/// buffer is full, and then every connection of the listener loses packets.
#[derive(Debug)]
struct OwnThread {
    reads: AtomicBool,
    /// Room for the reader alone.
    reader: mpsc::Sender<Task>,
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
            reads: AtomicBool::new(false),
            reader,
        })
    }
}

impl quinn::Runtime for OwnThread {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        quinn::TokioRuntime.new_timer(at)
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
            quinn::TokioRuntime.spawn(task);
        }
    }

    fn wrap_udp_socket(
        &self,
        socket: std::net::UdpSocket,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        quinn::TokioRuntime.wrap_udp_socket(socket)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader that shared its thread with this one would never answer.
    #[tokio::test]
    async fn the_first_task_runs_on_a_thread_of_its_own() {
        let runtime = OwnThread::start().unwrap();
        let (tell, told) = std::sync::mpsc::channel();
        for _ in 0..2 {
            let tell = tell.clone();
            quinn::Runtime::spawn(
                &runtime,
                Box::pin(async move {
                    let name = std::thread::current().name().map(str::to_owned);
                    let _ = tell.send(name);
                }),
            );
        }
        // Blocks this runtime, so only the other thread can send.
        let first = told.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(first.unwrap().as_deref(), Some("http3-socket"));
        tokio::task::yield_now().await;
        assert_ne!(told.recv().unwrap().as_deref(), Some("http3-socket"));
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
        grow(&socket);
        let after = sizes();
        assert!(after.0 >= before.0 && after.1 >= before.1);
        assert!(after.0 >= 256 * 1024, "{after:?}");
    }
}
