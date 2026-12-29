//! The owner duplicates before queueing, sizes for diagnostics and batching,
//! then duplicates again for dispatch. Only the caller adds arguments.

use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    time::{Instant, timeout_at},
};

use super::{Place, Request, frame, plain, short_get_key};
use crate::{SharedConfig, share_verified};

#[track_caller]
fn check(mut request: Request, wire: &[u8], commands: usize, place: Place) {
    assert_eq!(request.place(), place);
    let mut queued = request.duplicate().unwrap();
    for _ in 0..3 {
        assert_eq!(queued.encoded_len(), wire.len());
        assert_eq!(queued.command_count(), commands);
        assert_eq!(queued.place(), place);
        let mut attempt = queued.duplicate().unwrap();
        assert_eq!(attempt.encoded_len(), wire.len());
        assert_eq!(attempt.place(), place);
        assert_eq!(frame(attempt), wire);
    }
    assert_eq!(frame(queued), wire);
    assert_eq!(frame(request), wire);
}

#[test]
fn sizing_and_duplication_preserve_each_count_width() {
    let mut words = [b"k".as_slice(); 100];
    words[0] = b"MGET";
    words[1] = b"\0\r\n\xff";
    words[2] = b"";
    let mut growing = Request::new("MGET");
    let mut from = 1;
    for count in [9, 10, 11, 99, 100] {
        let expected = plain(&words[..count]);
        let fresh = Request::new("MGET").args(&words[1..count]);
        check(fresh, &expected, 1, Place::Shared);

        growing = growing.args(&words[from..count]);
        assert_eq!(growing.encoded_len(), expected.len());
        assert_eq!(frame(growing.duplicate().unwrap()), expected);
        from = count;
    }
    assert_eq!(frame(growing), plain(&words));
}

#[test]
fn placement_reads_the_words_after_the_actual_header() {
    for (name, option, place) in [
        ("XUNKNOWN", "BLOCK", Place::Shared),
        ("XREAD", "BLOCK", Place::Leased),
        ("CLIENT", "SETNAME", Place::Setup),
        ("CLIENT", "UNKNOWN", Place::Refused),
    ] {
        let mut words = [b"k".as_slice(); 100];
        words[0] = name.as_bytes();
        words[1] = option.as_bytes();
        for count in [10, 100] {
            let args = &words[1..count];
            let command = plain(&words[..count]);
            check(Request::new(name).args(args), &command, 1, place);
            let pipeline = Request::new("PING").and(name).args(args);
            check(pipeline, &[plain(&[b"PING"]), command].concat(), 2, place);
        }
    }
}

#[test]
fn appending_sized_pipelines_keeps_the_last_command_and_the_source() {
    let mut keys = [b"k".as_slice(); 10];
    keys[0] = b"MGET";
    let mut batch = Request::new("MGET").args(&keys[1..]);
    assert_eq!(batch.encoded_len(), plain(&keys).len());
    batch = batch.and("PING");
    let mut wire = [plain(&keys), plain(&[b"PING"])].concat();
    assert_eq!(batch.encoded_len(), wire.len());

    let mut tail = Request::new("GET").arg("a").and("MGET").args(&keys[1..]);
    let suffix = [plain(&[b"GET", b"a"]), plain(&keys)].concat();
    assert_eq!(tail.encoded_len(), suffix.len());
    assert!(batch.append_request(&mut tail));
    wire.extend_from_slice(&suffix);
    check(tail, &suffix, 2, Place::Shared);
    check(batch.duplicate().unwrap(), &wire, 4, Place::Shared);

    // Extending the batch must now edit the second MGET, not PING.
    batch = batch.arg("z");
    let mut extended = keys.to_vec();
    extended.push(b"z");
    wire.truncate(wire.len() - plain(&keys).len());
    wire.extend_from_slice(&plain(&extended));
    let mut blocking = Request::new("XREAD").args(["BLOCK", "0", "STREAMS", "s", "0"]);
    assert!(batch.append_request(&mut blocking));
    wire.extend_from_slice(&plain(&[b"XREAD", b"BLOCK", b"0", b"STREAMS", b"s", b"0"]));
    check(batch, &wire, 5, Place::Leased);
}

#[test]
fn short_get_reuses_warm_buffers_through_sizing_and_copying() {
    fn storage(request: &mut Request) -> (*const u8, usize) {
        let bytes = &request.parcel().unwrap().bytes;
        (bytes.as_ptr(), bytes.capacity())
    }

    check(Request::new("GET"), &plain(&[b"GET"]), 1, Place::Shared);
    for len in [0, 9, 10, 99] {
        let key = &b"x".repeat(len);
        let wire = plain(&[b"GET", key]);
        let mut request = Request::new("GET").arg(key);
        let original = storage(&mut request);
        let mut spare = request.duplicate().unwrap();
        let recycled = storage(&mut spare);
        drop(spare);
        for _ in 0..3 {
            assert_eq!(request.encoded_len(), wire.len());
            let mut copy = request.duplicate().unwrap();
            assert_eq!(copy.encoded_len(), wire.len());
            assert_eq!(storage(&mut request), original);
            assert_eq!(storage(&mut copy), recycled);
            let mut caller = copy.close().unwrap();
            let bytes = &caller.parcel_mut().unwrap().bytes;
            assert_eq!(short_get_key(bytes), Some(key.as_slice()));
            assert_eq!(bytes, &wire);
            caller.keep();
        }
        assert_eq!(frame(request), wire);
    }
}

#[tokio::test(start_paused = true)]
async fn nine_keys_reach_the_wire_within_the_exact_queue_budget() {
    let mut queued = Request::new("MGET").args(["k"; 9]).duplicate().unwrap();
    let wire = [b"*10\r\n$4\r\nMGET\r\n".to_vec(), b"$1\r\nk\r\n".repeat(9)].concat();
    assert_eq!(queued.encoded_len(), wire.len());
    assert_eq!(queued.encoded_len(), wire.len());
    let attempt = queued.duplicate().unwrap();
    let (client, mut peer) = duplex(128);
    let config = SharedConfig {
        queue_bytes: wire.len(),
        ..SharedConfig::default()
    };
    let shared = share_verified(client, config);
    let deadline = Instant::now() + Duration::from_secs(1);
    timeout_at(deadline, async {
        tokio::join!(
            async {
                shared.run(attempt, deadline).await.unwrap();
                shared.drain(deadline).await.unwrap();
            },
            async {
                let mut got = vec![0; wire.len()];
                peer.read_exact(&mut got).await.unwrap();
                peer.write_all(b"*0\r\n").await.unwrap();
                peer.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, wire);
            }
        );
    })
    .await
    .unwrap();
}
