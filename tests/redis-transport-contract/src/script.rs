//! Prepared scripts for a shared lane or an exclusive session.

use crate::{
    Error, Lane, Lease, Response, Session,
    wire::{Command, Frame, decimal_bytes},
};
use tokio::time::Instant;

/// A script and its caller-supplied Redis cache identifier. Both are borrowed.
/// The caller must supply a matching pair and reserve the top-level `NOSCRIPT`
/// error for Redis itself. A script that produces that error after writing
/// could otherwise run twice.
///
/// Each call sends EVALSHA first. Only a complete top-level `NOSCRIPT`
/// rejection allows one EVAL on the same connection with the original
/// deadline, keys and arguments. A missing script has not run, so if the
/// fallback cannot be dispatched this returns [`Error::NotDispatched`].
/// Other errors, including [`Error::OutcomeUnknown`], are returned as received.
/// Run outside MULTI, since a queued script's result arrives only at EXEC.
#[derive(Clone, Copy)]
pub struct Script<'a> {
    hash: &'a [u8],
    source: &'a [u8],
}

impl<'a> Script<'a> {
    pub const fn new(hash: &'a [u8], source: &'a [u8]) -> Self {
        Self { hash, source }
    }

    /// Retain the checked response for borrowed decoding with [`Response::view`].
    /// Drop it promptly to release the lane's response slot.
    pub async fn query_view_before<K: AsRef<[u8]>, A: AsRef<[u8]>>(
        self,
        lane: &Lane,
        keys: &[K],
        args: &[A],
        deadline: Instant,
    ) -> Result<Response, Error> {
        let mut digits = [0; 20];
        let mut call = Call::new(self, keys, args, &mut digits);
        loop {
            let result = lane.view_command(&call, deadline).await;
            if !call.use_source(&result) {
                return result;
            }
        }
    }

    /// Project the result directly from the session's receive buffer.
    pub async fn execute_with<K: AsRef<[u8]>, A: AsRef<[u8]>, T>(
        self,
        session: &mut Session,
        keys: &[K],
        args: &[A],
        deadline: Instant,
        project: impl FnOnce(Frame<'_>) -> T,
    ) -> Result<T, Error> {
        let mut digits = [0; 20];
        let mut call = Call::new(self, keys, args, &mut digits);
        let mut project = Some(project);
        loop {
            let result = session
                .execute_command(&call, deadline, false, |frame| {
                    project.take().expect("one successful reply")(frame)
                })
                .await;
            if !call.use_source(&result) {
                return result;
            }
        }
    }

    /// As [`Self::execute_with`] on a pool lease. The lease stays with the
    /// caller for subsequent connection-affine commands such as WAIT.
    pub async fn execute_leased_with<K: AsRef<[u8]>, A: AsRef<[u8]>, T>(
        self,
        lease: &mut Lease,
        keys: &[K],
        args: &[A],
        deadline: Instant,
        project: impl FnOnce(Frame<'_>) -> T,
    ) -> Result<T, Error> {
        self.execute_with(lease.session_mut(), keys, args, deadline, project)
            .await
    }
}

// A fixed-size command descriptor even for batched scripts with hundreds of
// keys and arguments. No list of references or intermediate wire buffer.
struct Call<'a, K, A> {
    header: [&'a [u8]; 3],
    source: Option<&'a [u8]>,
    keys: &'a [K],
    args: &'a [A],
}

impl<'a, K, A> Call<'a, K, A> {
    fn new(script: Script<'a>, keys: &'a [K], args: &'a [A], digits: &'a mut [u8; 20]) -> Self {
        Self {
            header: [b"EVALSHA", script.hash, decimal_bytes(keys.len(), digits)],
            source: Some(script.source),
            keys,
            args,
        }
    }

    fn use_source<T>(&mut self, result: &Result<T, Error>) -> bool {
        if matches!(result, Err(Error::Server(code)) if code == "NOSCRIPT")
            && let Some(source) = self.source.take()
        {
            self.header[0] = b"EVAL";
            self.header[1] = source;
            return true;
        }
        false
    }
}

impl<K: AsRef<[u8]>, A: AsRef<[u8]>> Command for Call<'_, K, A> {
    fn count(&self) -> usize {
        self.header
            .len()
            .saturating_add(self.keys.len())
            .saturating_add(self.args.len())
    }

    fn fields(&self) -> impl Iterator<Item = &[u8]> {
        self.header
            .iter()
            .copied()
            .chain(self.keys.iter().map(AsRef::as_ref))
            .chain(self.args.iter().map(AsRef::as_ref))
    }
}

#[cfg(test)]
#[path = "../tests/support/renewal.rs"]
mod renewal;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Config, Pool, Value,
        wire::{self, Limits},
    };
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    // The duplex peer treats the supplied identifier as opaque.
    const SCRIPT: Script<'static> = Script::new(b"abc", b"return ARGV");
    const NONE: &[&[u8]] = &[];
    const HASH: &[u8] = b"*3\r\n$7\r\nEVALSHA\r\n$3\r\nabc\r\n$1\r\n0\r\n";
    const SOURCE: &[u8] = b"*3\r\n$4\r\nEVAL\r\n$11\r\nreturn ARGV\r\n$1\r\n0\r\n";
    const PING: &[u8] = b"*1\r\n$4\r\nPING\r\n";

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(1)
    }

    async fn expect(peer: &mut DuplexStream, wire: &[u8]) {
        let mut got = vec![0; wire.len()];
        tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut got))
            .await
            .expect("command reached peer")
            .unwrap();
        assert_eq!(got, wire);
    }

    #[test]
    fn segmented_arguments_match_the_wire_and_count_toward_limits() {
        // Current and earlier 32-row renewals use 67 and 160 keys.
        // NUMKEYS is a bulk decimal even for zero and three digits.
        for (nk, na) in [(0, 0), (1, 17), (3, 21), (10, 0), (67, 100), (160, 224)] {
            let keys: Vec<_> = (0..nk).map(|i| format!("key:{i}")).collect();
            let args: Vec<_> = (0..na).map(|i| vec![0, i as u8, b'\r', b'\n']).collect();
            let mut digits = [0; 20];
            let mut call = Call::new(SCRIPT, &keys, &args, &mut digits);
            let count = nk.to_string();
            for (command, script) in [
                (b"EVALSHA".as_slice(), SCRIPT.hash),
                (b"EVAL", SCRIPT.source),
            ] {
                let mut flat = vec![command, script, count.as_bytes()];
                flat.extend(keys.iter().map(String::as_bytes));
                flat.extend(args.iter().map(Vec::as_slice));
                let mut expected = Vec::new();
                wire::pack(&flat, &mut expected);
                let mut actual = Vec::new();
                call.encode(&mut actual);
                assert_eq!(actual, expected);
                let mut limits = Limits {
                    request: expected.len(),
                    ..Limits::default()
                };
                assert_eq!(wire::command_len(&call, limits), Ok(expected.len()));
                limits.request -= 1;
                assert_eq!(wire::command_len(&call, limits), Err(Error::NotDispatched));
                assert_eq!(
                    call.use_source::<()>(&Err(Error::Server("NOSCRIPT".into()))),
                    command == b"EVALSHA"
                );
            }
        }
    }

    #[tokio::test]
    async fn cache_miss_preserves_binary_fields_and_borrows_nested_results() {
        let (io, mut peer) = duplex(256);
        let lane = Session::new(io).into_lane().unwrap();
        let keys = ["key", "k\0"];
        let args = [b"\r\n$".as_slice(), b""];
        let run = || SCRIPT.query_view_before(&lane, &keys, &args, deadline());
        let ((), ()) = tokio::join!(
            async {
                let reply = run().await.unwrap();
                let Frame::Array(mut items) = reply.view() else {
                    panic!("expected array")
                };
                assert_eq!(items.next(), Some(Frame::Bulk(Some(b"\r\n$"))));
                assert_eq!(items.next(), Some(Frame::Rejected(b"NOSCRIPT")));
                assert_eq!(items.next(), None);
                drop(reply);
                assert_eq!(run().await.unwrap().view(), Frame::Integer(17));
            },
            async {
                let hash = b"*7\r\n$7\r\nEVALSHA\r\n$3\r\nabc\r\n";
                let eval = b"*7\r\n$4\r\nEVAL\r\n$11\r\nreturn ARGV\r\n";
                let fields = b"$1\r\n2\r\n$3\r\nkey\r\n$2\r\nk\0\r\n$3\r\n\r\n$\r\n$0\r\n\r\n";
                expect(&mut peer, hash).await;
                expect(&mut peer, fields).await;
                peer.write_all(b"-NOSCRIPT missing\r\n").await.unwrap();
                expect(&mut peer, eval).await;
                expect(&mut peer, fields).await;
                peer.write_all(b"*2\r\n$3\r\n\r\n$\r\n-NOSCRIPT nested\r\n")
                    .await
                    .unwrap();
                expect(&mut peer, hash).await;
                expect(&mut peer, fields).await;
                peer.write_all(b":17\r\n").await.unwrap();
            }
        );
    }

    #[tokio::test]
    async fn only_an_exact_cache_miss_falls_back_and_only_once() {
        let (io, mut peer) = duplex(128);
        let lane = Session::new(io).into_lane().unwrap();
        for code in ["ERR", "NOSCRIPTS", "noscript", "BUSY", "NOSCRIPT"] {
            let (reply, ()) = tokio::join!(
                SCRIPT.query_view_before(&lane, NONE, NONE, deadline()),
                async {
                    expect(&mut peer, HASH).await;
                    peer.write_all(format!("-{code} NOSCRIPT\r\n").as_bytes())
                        .await
                        .unwrap();
                    if code == "NOSCRIPT" {
                        expect(&mut peer, SOURCE).await;
                        peer.write_all(b"-NOSCRIPT again\r\n").await.unwrap();
                    }
                }
            );
            assert_eq!(reply.unwrap_err(), Error::Server(code.into()));
        }
        let (reply, ()) = tokio::join!(lane.query_args(&[b"PING"]), async {
            expect(&mut peer, PING).await;
            peer.write_all(b"+PONG\r\n").await.unwrap();
        });
        assert_eq!(reply, Ok(Value::Simple(b"PONG".to_vec())));
    }

    #[tokio::test(start_paused = true)]
    async fn one_deadline_covers_both_attempts_and_late_replies_stay_ordered() {
        for miss in [false, true] {
            let (io, mut peer) = duplex(128);
            let lane = Session::new(io).into_lane().unwrap();
            let end = Instant::now() + Duration::from_millis(100);
            let (reply, ()) =
                tokio::join!(SCRIPT.query_view_before(&lane, NONE, NONE, end), async {
                    expect(&mut peer, HASH).await;
                    if miss {
                        tokio::time::sleep(Duration::from_millis(75)).await;
                        peer.write_all(b"-NOSCRIPT missing\r\n").await.unwrap();
                        expect(&mut peer, SOURCE).await;
                    }
                });
            assert_eq!(reply.unwrap_err(), Error::OutcomeUnknown);
            assert!(Instant::now() >= end && Instant::now() < end + Duration::from_millis(5));
            let (reply, ()) = tokio::join!(lane.query_args(&[b"PING"]), async {
                peer.write_all(b"-NOSCRIPT late\r\n").await.unwrap();
                expect(&mut peer, PING).await;
                peer.write_all(b"+PONG\r\n").await.unwrap();
            });
            assert_eq!(reply, Ok(Value::Simple(b"PONG".to_vec())));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_a_dispatched_script_does_not_replay_a_late_cache_miss() {
        let (io, mut peer) = duplex(128);
        let lane = Session::new(io).into_lane().unwrap();
        tokio::select! {
            result = SCRIPT.query_view_before(&lane, NONE, NONE, deadline()) => {
                panic!("server sent no answer: {result:?}");
            }
            () = expect(&mut peer, HASH) => {}
        }
        peer.write_all(b"-NOSCRIPT missing\r\n").await.unwrap();
        let (reply, ()) = tokio::join!(lane.query_args(&[b"PING"]), async {
            expect(&mut peer, PING).await;
            peer.write_all(b"+PONG\r\n").await.unwrap();
        });
        assert_eq!(reply, Ok(Value::Simple(b"PONG".to_vec())));
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_discards_a_partial_reply_at_the_original_deadline() {
        let (io, mut peer) = duplex(128);
        let mut session = Session::new(io);
        let end = Instant::now() + Duration::from_millis(100);
        let (reply, ()) = tokio::join!(
            SCRIPT.execute_with(&mut session, NONE, NONE, end, |_| ()),
            async {
                expect(&mut peer, HASH).await;
                tokio::time::sleep(Duration::from_millis(75)).await;
                peer.write_all(b"-NOSCRIPT missing\r\n").await.unwrap();
                expect(&mut peer, SOURCE).await;
                peer.write_all(b"-NOSCRIPT incomplete").await.unwrap();
            }
        );
        assert_eq!(reply, Err(Error::OutcomeUnknown));
        assert!(Instant::now() >= end && Instant::now() < end + Duration::from_millis(5));
        assert!(!session.is_reusable());
    }

    #[tokio::test(start_paused = true)]
    async fn oversized_source_is_checked_only_on_a_miss() {
        let (io, mut peer) = duplex(128);
        let config = Config {
            waiting_bytes: HASH.len(),
            ..Config::default()
        };
        let lane = Session::with_config(io, config)
            .unwrap()
            .into_lane()
            .unwrap();
        let expired = SCRIPT
            .query_view_before(&lane, NONE, NONE, Instant::now())
            .await;
        assert_eq!(expired.unwrap_err(), Error::NotDispatched);
        let (reply, ()) = tokio::join!(
            SCRIPT.query_view_before(&lane, NONE, NONE, deadline()),
            async {
                expect(&mut peer, HASH).await;
                peer.write_all(b"-NOSCRIPT missing\r\n").await.unwrap();
            }
        );
        assert_eq!(reply.unwrap_err(), Error::NotDispatched);
        let (reply, ()) = tokio::join!(
            SCRIPT.query_view_before(&lane, NONE, NONE, deadline()),
            async {
                expect(&mut peer, HASH).await;
                peer.write_all(b":1\r\n").await.unwrap();
            }
        );
        assert_eq!(reply.unwrap().view(), Frame::Integer(1));
    }

    #[tokio::test(start_paused = true)]
    async fn leased_renewal_projects_all_rows_and_waits_on_the_same_socket_within_limits() {
        use renewal::{Batch, HASH, MISS, ROWS, SOURCE, WAIT, WAIT_WIRE};
        let batch = Batch::new();
        let script = Script::new(HASH, SOURCE);
        let hit = batch.evalsha.len();
        let miss = batch.eval.len();
        for (cold, limit, items, expected) in [
            (false, hit, ROWS, Ok(())),
            (true, miss, ROWS, Ok(())),
            (false, hit - 1, ROWS, Err(Error::NotDispatched)),
            (true, miss - 1, ROWS, Err(Error::NotDispatched)),
            (false, hit, ROWS - 1, Err(Error::OutcomeUnknown)),
        ] {
            let (io, mut peer) = duplex(256);
            let (spare, _idle) = duplex(256);
            let limits = Limits {
                request: limit,
                frame: batch.reply.len(),
                items,
                ..Limits::default()
            };
            let session = Session::with_config(
                io,
                Config {
                    limits,
                    ..Config::default()
                },
            )
            .unwrap();
            let pool = Pool::new(vec![session, Session::new(spare)]).unwrap();
            let end = deadline();
            let mut lease = pool.lease(end).await.unwrap();
            let mut projected = false;
            let project = |frame: Frame<'_>| {
                let Frame::Array(mut rows) = frame else {
                    panic!("expected renewal rows")
                };
                for result in batch.expected {
                    assert_eq!(rows.next(), Some(Frame::Integer(result)));
                }
                assert_eq!(rows.next(), None);
                projected = true;
            };
            let (answer, ()) = tokio::join!(
                script.execute_leased_with(&mut lease, &batch.keys, &batch.args, end, project),
                async {
                    if limit < hit {
                        return;
                    }
                    expect(&mut peer, &batch.evalsha).await;
                    if cold {
                        peer.write_all(MISS).await.unwrap();
                        if limit < miss {
                            return;
                        }
                        expect(&mut peer, &batch.eval).await;
                    }
                    peer.write_all(&batch.reply).await.unwrap();
                }
            );
            assert_eq!(answer, expected);
            assert_eq!(projected, answer.is_ok());
            match answer {
                Ok(()) => {
                    let (ack, ()) = tokio::join!(lease.execute_args(&WAIT, end), async {
                        expect(&mut peer, WAIT_WIRE).await;
                        peer.write_all(b":1\r\n").await.unwrap();
                    });
                    assert_eq!(ack, Ok(Value::Integer(1)));
                }
                Err(Error::NotDispatched) => {
                    // A command too large for either attempt sent no extra
                    // bytes and leaves this session ready for the next call.
                    let (pong, ()) = tokio::join!(lease.execute_args(&[b"PING"], end), async {
                        expect(&mut peer, PING).await;
                        peer.write_all(b"+PONG\r\n").await.unwrap();
                    });
                    assert_eq!(pong, Ok(Value::Simple(b"PONG".to_vec())));
                }
                Err(Error::OutcomeUnknown) => {
                    assert_eq!(
                        lease.execute_args(&WAIT, end).await,
                        Err(Error::NotDispatched)
                    );
                }
                Err(error) => panic!("unexpected renewal failure {error}"),
            }
            drop(lease);
            assert_eq!(pool.available(), if items == ROWS { 2 } else { 1 });
        }
    }

    #[tokio::test]
    async fn a_lease_projects_once_and_stays_on_its_connection_for_wait() {
        let (io, mut peer) = duplex(128);
        let pool = Pool::new(vec![Session::new(io)]).unwrap();
        let mut lease = pool.lease(deadline()).await.unwrap();
        let project = |frame: Frame<'_>| match frame {
            Frame::Bulk(Some(b"a\0b")) => 3,
            _ => panic!("unexpected reply"),
        };
        let (reply, ()) = tokio::join!(
            SCRIPT.execute_leased_with(&mut lease, NONE, NONE, deadline(), project),
            async {
                expect(&mut peer, HASH).await;
                peer.write_all(b"-NOSCRIPT missing\r\n").await.unwrap();
                expect(&mut peer, SOURCE).await;
                peer.write_all(b"$3\r\na\0b\r\n").await.unwrap();
            }
        );
        assert_eq!(reply, Ok(3));
        let wait = [b"WAIT".as_slice(), b"0", b"10"];
        let (reply, ()) = tokio::join!(lease.execute_args(&wait, deadline()), async {
            expect(&mut peer, b"*3\r\n$4\r\nWAIT\r\n$1\r\n0\r\n$2\r\n10\r\n").await;
            peer.write_all(b":1\r\n").await.unwrap();
        });
        assert_eq!(reply, Ok(Value::Integer(1)));
        drop(lease);
        assert_eq!(pool.available(), 1);
    }
}
