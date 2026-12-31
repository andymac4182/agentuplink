//! Measure the stack span between the caller and inner reader on a
//! synchronous CONNECT-TCP read. See docs/exit-resource-profile.md.
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use tokio::io::{AsyncRead, ReadBuf};
use tunnel_connector::CapsuleIo;

struct Source {
    wire: Vec<u8>,
    at: usize,
    caller: usize,
    span: usize,
}

impl AsyncRead for Source {
    #[inline(never)]
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let marker = 0u8;
        self.span = self
            .caller
            .abs_diff(std::hint::black_box(&marker) as *const u8 as usize);
        let n = out.remaining().min(self.wire.len() - self.at);
        out.put_slice(&self.wire[self.at..self.at + n]);
        self.at = (self.at + n) % self.wire.len();
        Poll::Ready(Ok(()))
    }
}

#[inline(never)]
fn exercise(source: &mut Source, out: &mut [u8]) {
    let mut reader = CapsuleIo::new(source);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..65536 {
        let mut buf = ReadBuf::new(out);
        assert!(matches!(
            Pin::new(&mut reader).poll_read(&mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(std::hint::black_box(buf.filled()).len(), 1024);
    }
    assert_eq!(&out[..1024], &[3; 1024]);
}

fn paused(wire: &[u8]) {
    let mut held = Vec::with_capacity(1024);
    let mut output = vec![0; 16384];
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1024 {
        let mut reader = CapsuleIo::new(wire);
        let mut buf = ReadBuf::new(&mut output);
        assert!(matches!(
            Pin::new(&mut reader).poll_read(&mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled(), &[3; 1024]);
        held.push(reader);
    }
    println!(
        "pid={} readers={} (press enter to release)",
        std::process::id(),
        held.len()
    );
    io::stdin().read_line(&mut String::new()).unwrap();
    drop(held);
}

fn main() {
    let mut wire = vec![8, 0x44, 0];
    wire.extend_from_slice(&[3; 1024]);
    if std::env::args().nth(1).as_deref() == Some("paused") {
        return paused(&wire);
    }
    let marker = 0u8;
    let mut source = Source {
        wire,
        at: 0,
        caller: std::hint::black_box(&marker) as *const u8 as usize,
        span: 0,
    };
    exercise(&mut source, std::hint::black_box(&mut vec![0; 16384]));
    println!("stack_span_bytes={}", source.span);
}
