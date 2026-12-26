//! smol's parts: async-executor and async-io, one executor for each core. Its
//! one reactor for the whole process is part of the library.
use std::{net::TcpStream, ops::Deref, thread};

use async_io::Async;
use tokio::sync::mpsc::UnboundedSender;

use crate::Door;

include!("body.rs");

pub struct Rd(Arc<Async<TcpStream>>);
pub struct Wr(Arc<Async<TcpStream>>);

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
        loop {
            self.0.readable().await?;
            let mut chunk = Chunk(
                POOL.with_borrow_mut(Vec::pop)
                    .unwrap_or_else(|| vec![0; wire::READ]),
                0,
            );
            match io::Read::read(&mut self.0.get_ref(), &mut chunk.0) {
                Ok(n) => {
                    chunk.1 = n;
                    return Ok(chunk);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
    }
}

impl Wr {
    async fn write(&mut self, mut out: Vec<u8>) -> (Vec<u8>, io::Result<()>) {
        let mut at = 0;
        let done = loop {
            if at == out.len() {
                break Ok(());
            }
            match io::Write::write(&mut self.0.get_ref(), &out[at..]) {
                Ok(n) => at += n,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if let Err(error) = self.0.writable().await {
                        break Err(error);
                    }
                }
                Err(error) => break Err(error),
            }
        };
        out.clear();
        if out.capacity() > 4 * wire::PIECE {
            out = Vec::new()
        }
        (out, done)
    }
}

async fn sleep(time: std::time::Duration) {
    async_io::Timer::after(time).await;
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
                let local = async_executor::LocalExecutor::new();
                async_io::block_on(local.run(async {
                    while let Some((door, socket)) = inbox.recv().await {
                        let stream = Arc::new(Async::new(socket).expect("a socket"));
                        let (rd, wr) = (Rd(stream.clone()), Wr(stream));
                        match door {
                            Door::Caller => local.spawn(caller(rd, wr, shared.clone())).detach(),
                            Door::Exit => local.spawn(exit(rd, wr, shared.clone())).detach(),
                        }
                    }
                }));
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
