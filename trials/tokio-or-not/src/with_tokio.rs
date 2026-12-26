//! tokio, in three shapes: its shared workers, one runtime for each core, and
//! the shared workers with the tasks the product has today.
use std::{ops::Deref, thread};

use tokio::{
    net::{
        TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::mpsc::UnboundedSender,
};

use crate::{Door, shared::ToOwner};

include!("body.rs");
include!("hops.rs");

pub struct Rd(OwnedReadHalf);
pub struct Wr(OwnedWriteHalf);

thread_local! { static POOL: std::cell::RefCell<Vec<Vec<u8>>> = const { std::cell::RefCell::new(Vec::new()) }; }

/// A read buffer that goes back to its thread's few when it is dropped, so that
/// a quiet connection holds none.
pub struct Chunk(Vec<u8>, usize);

impl Chunk {
    fn take() -> Self {
        Self(
            POOL.with_borrow_mut(Vec::pop)
                .unwrap_or_else(|| vec![0; wire::READ]),
            0,
        )
    }
}

impl Deref for Chunk {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0[..self.1]
    }
}

impl Drop for Chunk {
    fn drop(&mut self) {
        let it = std::mem::take(&mut self.0);
        POOL.with_borrow_mut(|pool| {
            if pool.len() < 64 {
                pool.push(it)
            }
        });
    }
}

impl Rd {
    async fn read(&mut self) -> io::Result<Chunk> {
        self.0.readable().await?;
        let mut chunk = Chunk::take();
        // Unlike `try_read`, this knows after a short read that the socket is
        // empty, and saves the read that would say so.
        chunk.1 = tokio::io::AsyncReadExt::read(&mut self.0, &mut chunk.0).await?;
        Ok(chunk)
    }
}

impl Wr {
    async fn write(&mut self, mut out: Vec<u8>) -> (Vec<u8>, io::Result<()>) {
        let done = tokio::io::AsyncWriteExt::write_all(&mut self.0, &out).await;
        out.clear();
        if out.capacity() > 4 * wire::PIECE {
            out = Vec::new()
        }
        (out, done)
    }
}

fn sleep(time: std::time::Duration) -> tokio::time::Sleep {
    tokio::time::sleep(time)
}

fn spawn(it: impl Future<Output = ()> + Send + 'static) {
    tokio::spawn(it);
}

fn start(door: Door, socket: std::net::TcpStream, shared: Arc<Shared>) {
    let (rd, wr) = TcpStream::from_std(socket).expect("a socket").into_split();
    match door {
        Door::Caller => drop(tokio::spawn(caller(Rd(rd), Wr(wr), shared))),
        Door::Exit => drop(tokio::spawn(exit(Rd(rd), Wr(wr), shared))),
    }
}

pub fn shared_workers(
    threads: usize,
    as_today: bool,
    tls: Arc<rustls::ServerConfig>,
) -> crate::Start {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()
        .expect("tokio");
    let runtime: &'static _ = Box::leak(Box::new(runtime));
    let (tell, inbox) = unbounded_channel();
    let shared = Shared::new(tls, as_today.then_some(tell));
    if as_today {
        runtime.spawn(owner(inbox, shared.clone()));
    }
    Box::new(move |_, door, socket| {
        let shared = shared.clone();
        runtime.spawn(async move { start(door, socket, shared) });
    })
}

pub fn one_for_each_core(
    threads: usize,
    as_today: bool,
    tls: Arc<rustls::ServerConfig>,
) -> crate::Start {
    let (to_owner, orders) = unbounded_channel();
    let shared = Shared::new(tls, as_today.then_some(to_owner));
    let mut orders = Some(orders);
    let cores: Vec<_> = (0..threads)
        .map(|index| {
            let (tell, mut inbox) = unbounded_channel::<(Door, std::net::TcpStream)>();
            let shared = shared.clone();
            let orders = orders.take();
            let run = move || {
                crate::pin_to(index);
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("tokio");
                runtime.block_on(async move {
                    if let Some(orders) = orders {
                        spawn(owner(orders, shared.clone()))
                    }
                    while let Some((door, socket)) = inbox.recv().await {
                        start(door, socket, shared.clone());
                    }
                });
            };
            thread::Builder::new()
                .name(format!("core-{index}"))
                .spawn(run)
                .expect("a thread");
            tell
        })
        .collect();
    Box::new(move |index, door, socket| drop(cores[index % cores.len()].send((door, socket))))
}
