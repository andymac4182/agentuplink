// Independent in-memory acceptance probes. All time below is Tokio virtual time.
// Each line is a measurement. The binary reports divergences instead of hiding
// the rest of the cases when a comparison implementation fails one of them.
#![forbid(unsafe_code)]
mod adapter;
mod cut_contract;
use adapter::{Error, Value, open};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, duplex},
    task::yield_now,
    time::{Instant, sleep, timeout},
};

const SET: &[u8] = b"*3\r\n$3\r\nSET\r\n$1\r\nx\r\n$3\r\na\0b\r\n";
const GET: &[u8] = b"*2\r\n$3\r\nGET\r\n$1\r\nx\r\n";
const OK: &[u8] = b"+OK\r\n";
const PAYLOAD: &[u8] = b"$12\r\nabcdefghijkl\r\n";
fn get() -> Vec<Vec<u8>> {
    vec![b"GET".to_vec(), b"x".to_vec()]
}
fn set() -> Vec<Vec<u8>> {
    vec![b"SET".to_vec(), b"x".to_vec(), b"a\0b".to_vec()]
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(9)
}
static FAILED: AtomicUsize = AtomicUsize::new(0);
fn emit(case: &str, config: usize, start: Instant, pass: bool) {
    if !pass {
        FAILED.fetch_add(1, Ordering::Relaxed);
    }
    println!(
        "{case},{config},{},{}",
        start.elapsed().as_millis(),
        if pass { "pass" } else { "diverged" }
    );
}
async fn received(r: &mut (impl AsyncRead + Unpin), want: &[u8]) -> bool {
    let mut got = vec![0; want.len()];
    r.read_exact(&mut got).await.is_ok() && got == want
}
struct FailSend {
    written: Arc<AtomicUsize>,
    allowance: usize,
    flush: bool,
}
impl AsyncRead for FailSend {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}
impl AsyncWrite for FailSend {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.allowance == 0 {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let n = buf.len().min(self.allowance);
        self.allowance -= n;
        self.written.fetch_add(n, Ordering::Relaxed);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(if self.flush {
            Err(io::ErrorKind::BrokenPipe.into())
        } else {
            Ok(())
        })
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
async fn write_cuts() {
    for n in 0..=SET.len() {
        let start = Instant::now();
        let written = Arc::new(AtomicUsize::new(0));
        let flush = n == SET.len();
        let c = open(FailSend {
            written: written.clone(),
            allowance: n,
            flush,
        });
        let answer = c.query_before(&set(), deadline()).await;
        let next = c.query_before(&get(), deadline()).await;
        let answer = match answer {
            Err(Error::NotDispatched) => cut_contract::CutAnswer::NotDispatched,
            Err(Error::OutcomeUnknown) => cut_contract::CutAnswer::OutcomeUnknown,
            _ => cut_contract::CutAnswer::Other,
        };
        let pass =
            cut_contract::write_cut_accepted(SET.len(), n, written.load(Ordering::Relaxed), answer)
                && next == Err(Error::NotDispatched);
        emit(
            if flush { "failed_flush" } else { "request_cut" },
            n,
            start,
            pass,
        )
    }
    for n in 0..=OK.len() {
        let (io, mut peer) = duplex(64);
        let c = open(io);
        let start = Instant::now();
        let op = set();
        let (value, valid) = tokio::join!(c.query_before(&op, deadline()), async move {
            let correct = received(&mut peer, SET).await;
            correct && peer.write_all(&OK[..n]).await.is_ok()
        });
        let yes = valid
            && if n == OK.len() {
                value == Ok(Value::Simple(b"OK".to_vec()))
            } else {
                value == Err(Error::OutcomeUnknown)
            };
        emit("reply_cut", n, start, yes)
    }
}
async fn two_way(cap: usize, wait_ms: u64) {
    let (io, mut peer) = duplex(cap);
    let c = open(io);
    let op = get();
    let start = Instant::now();
    let serve = async move {
        for _ in 0..3 {
            if !received(&mut peer, GET).await {
                return false;
            }
            sleep(Duration::from_millis(wait_ms)).await;
            if peer.write_all(PAYLOAD).await.is_err() {
                return false;
            }
        }
        true
    };
    let end = deadline();
    let result = timeout(Duration::from_secs(10), async {
        tokio::join!(biased;
            c.query_before(&op,end),c.query_before(&op,end),c.query_before(&op,end),serve
        )
    })
    .await;
    let pass = matches!(result, Ok((a,b,d,true)) if [&a,&b,&d].into_iter().all(|v|*v==Ok(Value::Bulk(Some(b"abcdefghijkl".to_vec())))));
    emit(
        if wait_ms == 0 {
            "duplex"
        } else {
            "continuous_progress"
        },
        if wait_ms == 0 { cap } else { wait_ms as usize },
        start,
        pass,
    );
}
async fn closed_idle() {
    let (io, peer) = duplex(64);
    let c = open(io);
    let start = Instant::now();
    drop(peer);
    for _ in 0..6 {
        yield_now().await;
    }
    let result = c.query_before(&set(), deadline()).await;
    emit("idle_eof", 0, start, result == Err(Error::NotDispatched));
}
async fn silent_after_write(wait: u64) {
    let (io, mut peer) = duplex(1);
    let c = open(io);
    let start = Instant::now();
    let op = set();
    let (ans, sent) = tokio::join!(c.query_before(&op, deadline()), async {
        sleep(Duration::from_millis(wait)).await;
        received(&mut peer, SET).await
    });
    let ms = start.elapsed().as_millis();
    emit(
        "silent_after_slow_write",
        wait as usize,
        start,
        sent && (1999..=2005).contains(&ms) && ans == Err(Error::OutcomeUnknown),
    )
}
async fn canceled_slot() {
    let (io, mut peer) = duplex(512);
    let c = open(io);
    let start = Instant::now();
    let op = get();
    let mut x = Box::pin(c.query_before(&op, deadline()));
    let mut y = Box::pin(c.query_before(&op, deadline()));
    let mut z = Box::pin(c.query_before(&op, deadline()));
    let end = deadline();
    let requests = GET.repeat(3);
    let sent = tokio::select! {biased;
        _=&mut x=>false,_=&mut y=>false,_=&mut z=>false,
        r=received(&mut peer,&requests)=>r,
    };
    drop(y);
    if !sent {
        emit("abandon_middle", 3, start, false);
        return;
    }
    let write = peer.write_all(b":1\r\n-ERR middle\r\n:3\r\n").await;
    let (a, b) = tokio::join!(x, z);
    let (last, seen) = tokio::join!(c.query_before(&op, end), async {
        received(&mut peer, GET).await && peer.write_all(b":4\r\n").await.is_ok()
    });
    emit(
        "abandon_middle",
        3,
        start,
        write.is_ok()
            && a == Ok(Value::Integer(1))
            && b == Ok(Value::Integer(3))
            && last == Ok(Value::Integer(4))
            && seen,
    );
}
async fn fragmented() {
    let frame = b"*4\r\n$-1\r\n*-1\r\n$4\r\na\0\r\n\r\n:9\r\n";
    for cut in 0..=frame.len() {
        let (io, mut peer) = duplex(512);
        let c = open(io);
        let start = Instant::now();
        let op = get();
        let (first, last, sent) = tokio::join!(biased;c.query_before(&op,deadline()),c.query_before(&op,deadline()),async move{
            if !received(&mut peer,&GET.repeat(2)).await{return false}
            if peer.write_all(&frame[..cut]).await.is_err(){return false}
            yield_now().await;
            peer.write_all(&[&frame[cut..],b":8\r\n"].concat()).await.is_ok()
        });
        let pass = sent
            && first
                == Ok(Value::Array(vec![
                    Value::Bulk(None),
                    Value::NullArray,
                    Value::Bulk(Some(b"a\0\r\n".to_vec())),
                    Value::Integer(9),
                ]))
            && last == Ok(Value::Integer(8));
        emit("fragmented", cut, start, pass)
    }
}
#[tokio::main(flavor = "current_thread")]
async fn main() {
    tokio::time::pause();
    println!("case,parameter,virtual_ms,result");
    write_cuts().await;
    fragmented().await;
    let start = Instant::now();
    if timeout(Duration::from_secs(12), canceled_slot())
        .await
        .is_err()
    {
        emit("abandon_middle", 3, start, false)
    }
    for cap in [1, 4, 8, 16, 32, 128] {
        two_way(cap, 0).await;
    }
    for ms in [500, 900, 1500] {
        two_way(512, ms).await;
    }
    closed_idle().await;
    silent_after_write(0).await;
    silent_after_write(1400).await;
    assert_eq!(
        FAILED.load(Ordering::Relaxed),
        0,
        "regressions in the lane contract"
    );
}
