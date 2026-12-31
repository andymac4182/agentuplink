# Independent RESP2 contract oracle

This package keeps the former Redis Twin fixture implementation as an
independent oracle for the redis-transport contract tests. The oracle owns
its RESP2 encoder, parser, lane, and fixture behavior; it does not call
redis-transport to check itself.

Use a session for serialized calls, or turn it into a lane for independent
requests. A borrowed response stays tied to its owning lane until projected.

```rust
use redis_contract_probe::{Error, Lane, wire::Frame};

async fn value_length(lane: &Lane, key: &[u8]) -> Result<Option<usize>, Error> {
    let response = lane.query_view(&[b"GET".as_slice(), key]).await?;
    match response.view() {
        Frame::Bulk(bytes) => Ok(bytes.map(<[u8]>::len)),
        _ => Err(Error::OutcomeUnknown),
    }
}
```

For explicit groups, borrowed argument slices avoid allocating a vector for
each row. Replies remain in command order.

```rust
use redis_contract_probe::{Error, Lane, Response};
use tokio::time::Instant;

async fn fetch_pair(lane: &Lane, first: &[u8], second: &[u8], end: Instant) -> Result<Response, Error> {
    let a = [b"GET".as_slice(), first];
    let b = [b"GET".as_slice(), second];
    let rows = [a.as_slice(), b.as_slice()];
    lane.pipeline_slices_view_before(&rows, end).await
}
```

Both examples are compile-checked as doctests. The optional live oracle cases
start their own disposable Redis server on loopback.
