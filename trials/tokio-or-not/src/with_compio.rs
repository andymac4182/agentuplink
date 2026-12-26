//! compio: one runtime for each core, on io_uring or on epoll.
use std::{ops::Deref, thread};

use compio::{
    BufResult,
    buf::IoBuf,
    driver::{DriverType, ProactorBuilder},
    io::{AsyncReadManaged, AsyncWriteExt},
    net::TcpStream,
};
use tokio::sync::mpsc::UnboundedSender;

use crate::{Door, shared::ToOwner};

include!("body.rs");
include!("hops.rs");

pub struct Rd(TcpStream);
pub struct Wr(TcpStream);

/// A buffer from the kernel's own ring: a quiet connection holds none.
pub struct Chunk(Option<<TcpStream as AsyncReadManaged>::Buffer>);

impl Deref for Chunk {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.0.as_ref().map_or(&[], |it| it.as_init())
    }
}

impl Rd {
    async fn read(&mut self) -> io::Result<Chunk> {
        self.0.read_managed(0).await.map(Chunk)
    }
}

impl Wr {
    async fn write(&mut self, out: Vec<u8>) -> (Vec<u8>, io::Result<()>) {
        let BufResult(done, mut out) = self.0.write_all(out).await;
        out.clear();
        if out.capacity() > 4 * wire::PIECE {
            out = Vec::new()
        }
        (out, done)
    }
}

fn sleep(time: std::time::Duration) -> impl Future<Output = ()> {
    compio::time::sleep(time)
}

fn spawn(it: impl Future<Output = ()> + 'static) {
    compio::runtime::spawn(it).detach();
}

pub fn one_for_each_core(
    threads: usize,
    uring: bool,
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
                let mut driver = ProactorBuilder::new();
                driver.driver_type(if uring {
                    DriverType::IoUring
                } else {
                    DriverType::Poll
                });
                driver
                    .buffer_pool_size(std::num::NonZero::new(128).expect("not none"))
                    .buffer_pool_buffer_len(wire::READ);
                if uring {
                    driver.capacity(4096).coop_taskrun(true).taskrun_flag(true);
                    if std::env::var_os("DEFER").is_some() {
                        driver.single_issuer(true).defer_taskrun(true);
                    }
                }
                let runtime = compio::runtime::RuntimeBuilder::new()
                    .with_proactor(driver)
                    .build()
                    .expect("compio");
                runtime.block_on(async move {
                    if let Some(orders) = orders {
                        spawn(owner(orders, shared.clone()))
                    }
                    while let Some((door, socket)) = inbox.recv().await {
                        let stream = TcpStream::from_std(socket).expect("a socket");
                        let (rd, wr) = (Rd(stream.clone()), Wr(stream));
                        match door {
                            Door::Caller => {
                                compio::runtime::spawn(caller(rd, wr, shared.clone())).detach()
                            }
                            Door::Exit => {
                                compio::runtime::spawn(exit(rd, wr, shared.clone())).detach()
                            }
                        }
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
