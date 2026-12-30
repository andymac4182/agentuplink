
use super::*;

fn settings(isolated: bool) -> Options {
    Options(HashMap::from([
        ("measure".to_owned(), "1".to_owned()),
        ("isolation".to_owned(), u8::from(isolated).to_string()),
        ("streams".to_owned(), "2".to_owned()),
        ("queue-slots".to_owned(), "1".to_owned()),
        ("conn-window".to_owned(), "8192".to_owned()),
    ]))
}

#[test]
fn controls_cannot_bypass_the_shared_pool_or_duplicate_a_class() {
    let opts = settings(true);
    for (mode, peers, phase) in [
        ("h3", 2, "call"),
        ("h1", 1, "call"),
        ("h2", 1, "bulk+bulk"),
        ("h3", 1, "call+drop"),
        ("h3", 1, "call+call"),
    ] {
        assert!(Phase::from_options(&opts, mode, peers, phase).is_err());
    }
    for (key, value) in [
        ("measure", "0"),
        ("isolation", "2"),
        ("conns", "2"),
        ("rpc-slots", "2"),
    ] {
        let mut options = opts.clone();
        options.0.insert(key.to_owned(), value.to_owned());
        assert!(Phase::from_options(&options, "h2", 1, "call+bulk").is_err());
    }
    assert!(
        Phase::from_options(&Options::default(), "h1", 3, "setup")
            .unwrap()
            .is_none()
    );
}

#[test]
fn bulk_payloads_exclude_envelopes_and_only_downloads_can_pause() {
    for (dir, input, output) in [("up", 1024, 0), ("down", 0, 1024)] {
        let mut phase = super::super::parse(&format!("bulk,dir={dir},bytes=1024,k=4"));
        assert!(bulk_config(&mut phase).unwrap().is_zero());
        assert_eq!(number(&phase, "in", 9999), input);
        assert_eq!(number(&phase, "out", 9999), output);
        assert_eq!(number(&phase, "c", 9999), 4);
        assert_eq!(charge(input as usize, output).unwrap(), 1024 + ENVELOPE);
    }
    for spec in [
        "dir=up,bytes=4,pause-ms=1",
        "dir=down,bytes=0",
        "dir=up,bytes=8,in=4",
        "dir=down,bytes=8,pause-ms=60000",
    ] {
        assert!(bulk_config(&mut super::super::parse(spec)).is_err());
    }
    assert!(charge(usize::MAX, 1).is_err());
}

#[tokio::test]
async fn counted_queue_cancellation_and_byte_refusal_restore_both_scopes() {
    for isolated in [false, true] {
        let phase = Phase::from_options(&settings(isolated), "h3", 1, "bulk+call")
            .unwrap()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        let bulk = phase
            .reserve(WorkClass::Bulk, 4096, deadline)
            .await
            .unwrap();
        assert!(phase.reserve(WorkClass::Rpc, 4097, deadline).await.is_err());
        let rpc = phase.reserve(WorkClass::Rpc, 4096, deadline).await.unwrap();
        assert!(phase.report(1, 0).is_err());
        {
            let mut waiting = Box::pin(phase.reserve(WorkClass::Bulk, 1, deadline));
            assert!(
                std::future::poll_fn(|cx| {
                    use std::future::Future;
                    std::task::Poll::Ready(waiting.as_mut().poll(cx).is_pending())
                })
                .await
            );
            assert_eq!(phase.budget.usage().global.queued_work.used, 1);
            let error = phase
                .reserve(WorkClass::Rpc, 1, deadline)
                .await
                .err()
                .unwrap();
            assert_eq!(refusal(&error), OperationOutcome::Rejected);
        }
        assert_eq!(phase.budget.usage().global.queued_work.used, 0);
        drop((bulk, rpc));
        assert!(phase.report(0, 0).is_err());
        assert!(phase.report(2, 0).is_err());
        let report = phase.report(1, 0).unwrap();
        assert!(report.contains("\"peak_active_streams\":2"));
        assert!(report.contains("\"peak_queue\":1"));
        assert!(report.contains("\"peak_charged_bytes\":8192"));
    }
}

#[test]
fn overlap_requires_intersecting_verified_service_intervals_in_the_window() {
    let start = Instant::now();
    let window = Window {
        start,
        end: start + Duration::from_millis(100),
    };
    let op = |submitted, queued, completed| LogicalOperation {
        id: 0,
        submitted_at: (start + Duration::from_millis(submitted)).into_std(),
        completed_at: (start + Duration::from_millis(completed)).into_std(),
        queue_delay: Some(Duration::from_millis(queued)),
        outcome: OperationOutcome::Verified,
        attempts: 1,
        retries: 0,
        duplicate_attempts: 0,
        corrupt_responses: 0,
        attempted_wire_bytes: None,
        useful_bytes: 10,
    };
    let rpc = [op(1, 9, 20), op(70, 5, 85)];
    assert_eq!(
        overlap_count(&rpc, &[op(5, 0, 10), op(2, 18, 75)], window),
        0
    );
    assert_eq!(
        overlap_count(&rpc, &[op(4, 0, 80), op(12, 0, 13)], window),
        2
    );
    assert_eq!(overlap_count(&rpc, &[op(11, 5, 21)], window), 1);
    let mut failed = op(0, 0, 90);
    failed.outcome = OperationOutcome::CorruptResponse;
    assert_eq!(overlap_count(&rpc, &[failed, op(0, 0, 100)], window), 0);
}
