//! monoio: io_uring, one runtime for each core.
use std::{net::TcpStream, ops::Deref, thread};

use monoio::{
    io::{AsyncReadRent, AsyncWriteRentExt, Splitable},
    net::{
        TcpStream as Stream,
        tcp::{TcpOwnedReadHalf, TcpOwnedWriteHalf},
    },
};
use tokio::sync::mpsc::UnboundedSender;

use crate::Door;

include!("body.rs");

pub struct Rd(TcpOwnedReadHalf);
pub struct Wr(TcpOwnedWriteHalf);

thread_local! { static POOL: std::cell::RefCell<Vec<Vec<u8>>> = const { std::cell::RefCell::new(Vec::new()) }; }
pub struct Chunk(Vec<u8>, usize);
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
        let buffer = POOL
            .with_borrow_mut(Vec::pop)
            .unwrap_or_else(|| vec![0; wire::READ]);
        let (n, buffer) = self.0.read(buffer).await;
        // monoio sets the length to what came.
        n.map(|n| Chunk(buffer, n))
    }
}

impl Wr {
    async fn write(&mut self, out: Vec<u8>) -> (Vec<u8>, io::Result<()>) {
        let (done, mut out) = self.0.write_all(out).await;
        out.clear();
        if out.capacity() > 4 * wire::PIECE {
            out = Vec::new()
        }
        (out, done.map(drop))
    }
}

fn sleep(time: std::time::Duration) -> monoio::time::Sleep {
    monoio::time::sleep(time)
}

fn exchange(_: u32, _: usize, _: u8, _: bytes::Bytes, _: UnboundedSender<Event>, _: Arc<Shared>) {
    unreachable!("only in tokio's lane")
}

pub fn one_for_each_core(threads: usize, tls: Arc<rustls::ServerConfig>) -> crate::Start {
    let shared = Shared::new(tls, None);
    let cores: Vec<_> = (0..threads)
        .map(|index| {
            let (tell, mut inbox) = unbounded_channel::<(Door, TcpStream)>();
            let shared = shared.clone();
            let run = move || {
                crate::pin_to(index);
                let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
                    .with_entries(4096)
                    .enable_timer()
                    .build()
                    .expect("monoio");
                runtime.block_on(async move {
                    while let Some((door, socket)) = inbox.recv().await {
                        let (rd, wr) = Stream::from_std(socket).expect("a socket").into_split();
                        match door {
                            Door::Caller => {
                                drop(monoio::spawn(caller(Rd(rd), Wr(wr), shared.clone())))
                            }
                            Door::Exit => drop(monoio::spawn(exit(Rd(rd), Wr(wr), shared.clone()))),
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
