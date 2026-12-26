//! `line LISTEN TARGET MILLISECONDS [FILE]`: a TCP connection with a distance
//! each way, and optionally a copy of all that passed.  A new connection also
//! waits the round trip that its handshake would take.  It has no limit on
//! bandwidth and loses nothing.  What it holds is limited, or it would hide
//! what waits behind a large transfer.

use std::{io::Write, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream},
    sync::mpsc,
    time::Instant,
};

type Copy = Option<Arc<std::fs::File>>;

async fn carry(
    mut from: impl AsyncReadExt + Unpin,
    mut to: impl AsyncWriteExt + Unpin,
    later: Duration,
    copy: Copy,
) {
    let (send, mut receive) =
        mpsc::channel::<(Instant, Vec<u8>)>(if later.is_zero() { 1 } else { 256 });
    let read = async move {
        loop {
            let mut part = vec![0; 16_384];
            match from.read(&mut part).await {
                Ok(count) if count > 0 => part.truncate(count),
                _ => break,
            }
            if let Some(file) = &copy {
                let _ = (&**file).write_all(&part);
            }
            if send.send((Instant::now() + later, part)).await.is_err() {
                break;
            }
        }
    };
    let write = async move {
        while let Some((at, part)) = receive.recv().await {
            tokio::time::sleep_until(at).await;
            if to.write_all(&part).await.is_err() {
                return;
            }
        }
        let _ = to.shutdown().await;
    };
    tokio::join!(read, write);
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let later = Duration::from_millis(arguments[2].parse().expect("milliseconds"));
    let copy: Copy = arguments
        .get(3)
        .map(|file| Arc::new(std::fs::File::create(file).expect("file")));
    let socket = TcpSocket::new_v4()?;
    if later.is_zero() {
        socket.set_recv_buffer_size(65_536)?;
        socket.set_send_buffer_size(65_536)?;
    }
    socket.set_reuseaddr(true)?;
    socket.bind(arguments[0].parse().expect("an address"))?;
    let listener = socket.listen(1024)?;
    loop {
        let (near, _) = listener.accept().await?;
        let (target, copy) = (arguments[1].clone(), copy.clone());
        tokio::spawn(async move {
            tokio::time::sleep(later * 2).await;
            let Ok(far) = TcpStream::connect(target).await else {
                return;
            };
            let _ = (near.set_nodelay(true), far.set_nodelay(true));
            let ((near_read, near_write), (far_read, far_write)) =
                (near.into_split(), far.into_split());
            tokio::join!(
                carry(near_read, far_write, later, copy.clone()),
                carry(far_read, near_write, later, copy)
            );
        });
    }
}
