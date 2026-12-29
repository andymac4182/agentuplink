//! A completed batch can be ready before the owner takes it from the join set.
use super::*;

#[tokio::test(start_paused = true)]
async fn read_handoff_rechecks_ready_results_without_changing_failure_evidence() {
    let deadline = Instant::now() + Duration::from_millis(10);
    let handoff = |outcome| {
        let (reply, mut receiver) = oneshot::channel();
        Call {
            seq: 1,
            kind: OpKind::Read,
            request: Request::new("GET").arg("a"),
            script_fallback: None,
            deadline,
            policy: RetryPolicy::Never,
            attempts: 0,
            reply,
        }
        .finish(outcome);
        receiver.try_recv().unwrap()
    };
    let ready = Ok(Reply::from_wire(b":1\r\n".to_vec(), 1));
    let server = Err(Error::answered(crate::ErrorLine::new(b"ERR stale")));
    tokio::time::advance(deadline - Instant::now()).await;
    for outcome in [ready, server] {
        assert_eq!(
            handoff(outcome).unwrap_err(),
            Error::unanswered(Kind::TimedOut)
        );
    }
    for error in [
        Error::unsent(Kind::TimedOut, Stage::Queue),
        Error::unanswered(Kind::TimedOut).with_completed(1),
    ] {
        assert_eq!(handoff(Err(error.clone())).unwrap_err(), error);
    }
}
