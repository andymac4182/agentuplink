//! The other client of this repository, `redis-twin`, through its public API.

use redis_twin::{Lane, Session, wire::Frame};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::Instant,
};

use crate::{Case, Client, WAIT, add};

#[derive(Clone)]
pub struct Twin(Lane);

impl Twin {
    pub fn new<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(stream: S) -> Self {
        Self(Session::new(stream).into_lane().unwrap())
    }
}

fn weigh(value: Frame<'_>) -> (usize, usize) {
    match value {
        Frame::Array(values) => values.map(weigh).fold((0, 0), add),
        Frame::Bulk(Some(bytes)) | Frame::Simple(bytes) => (1, bytes.len()),
        Frame::Integer(_) => (1, 1),
        Frame::Bulk(None) | Frame::NullArray => (1, 0),
        Frame::Rejected(code) => panic!("{}", code.escape_ascii()),
    }
}

impl Client for Twin {
    const NAME: &'static str = "redis-twin";

    async fn run(&mut self, case: &Case) -> (usize, usize) {
        let deadline = Instant::now() + WAIT;
        if case.times == 1 {
            // It reads the answer where it lies, as this crate does.
            let reply = self.0.query_view_before(&case.words, deadline).await;
            return weigh(reply.unwrap().view());
        }
        let commands = vec![case.words.iter().map(Vec::as_slice).collect(); case.times];
        let values = self.0.pipeline_before::<&[u8]>(&commands, deadline).await;
        values.unwrap().iter().fold((0, 0), |sum, value| {
            let redis_twin::Value::Bulk(Some(bytes)) = value else {
                panic!("{value:?}")
            };
            add(sum, (1, bytes.len()))
        })
    }
}
