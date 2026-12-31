//! The wire determines order. Concurrent rmcp callbacks must deliver the same
//! (progress number, message) pairs exactly once in any order.
use super::{STREAM_EVENT_BYTES, STREAM_EVENTS, StreamingEvidence, WireCounts, wire};

fn expected_stream_digest(messages: &[String]) -> String {
    use sha2::Digest;
    let mut digest = sha2::Sha256::new();
    for message in messages {
        digest.update(message.as_bytes());
        digest.update(b"\n");
    }
    wire::hex_digest(&digest.finalize())
}

pub(super) fn expected_stream_messages(label: &str) -> Vec<String> {
    (0..STREAM_EVENTS)
        .map(|index| tunnel_mcp_fixture::stream_event_message(label, index, STREAM_EVENT_BYTES))
        .collect()
}

impl StreamingEvidence {
    pub(super) fn observe_progress(
        &mut self,
        mut callbacks: Vec<(f64, Option<String>)>,
        expected: &[String],
        wire: &WireCounts,
    ) {
        self.events_received = callbacks.len() as u64;
        let in_order = callbacks.is_sorted_by(|a, b| a.0 < b.0);
        if !in_order {
            callbacks.sort_unstable_by(|a, b| a.0.total_cmp(&b.0));
        }
        // Keep each number with its payload. Sorting the messages alone
        // would hide swapped IDs and would copy the whole response again.
        let exact = callbacks.len() == expected.len()
            && (1u32..)
                .zip(callbacks)
                .zip(expected)
                .all(|((n, (value, message)), text)| {
                    value.to_bits() == f64::from(n).to_bits()
                        && message.as_deref() == Some(text.as_str())
                });
        self.handler_order_exact = in_order && exact;
        self.events_exact_in_order = exact
            && wire
                .progress_values
                .iter()
                .copied()
                .eq(1..=self.events_received)
            && wire.progress_digest == expected_stream_digest(expected);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callbacks_can_finish_out_of_order_but_preserve_each_number_and_payload() {
        let expected = ["one".to_owned(), "two".to_owned()];
        let mut wire = WireCounts {
            progress_values: vec![1, 2],
            progress_digest: expected_stream_digest(&expected),
            ..WireCounts::default()
        };
        let mut event = StreamingEvidence::default();
        let first = (1.0, Some(expected[0].clone()));
        let second = (2.0, Some(expected[1].clone()));
        let complete = vec![first.clone(), second.clone()];
        event.observe_progress(complete.clone(), &expected, &wire);
        assert!(event.handler_order_exact && event.events_exact_in_order);
        event.observe_progress(vec![second.clone(), first.clone()], &expected, &wire);
        assert!(!event.handler_order_exact && event.events_exact_in_order);
        for bad in [
            vec![first.clone()],
            vec![first.clone(), first.clone()],
            vec![(1.5, first.1.clone()), second.clone()],
            vec![(1.0, second.1), (2.0, first.1)],
        ] {
            event.observe_progress(bad, &expected, &wire);
            assert!(!event.events_exact_in_order);
        }
        wire.progress_values.reverse();
        event.observe_progress(complete.clone(), &expected, &wire);
        assert!(event.handler_order_exact && !event.events_exact_in_order);
        wire.progress_values.reverse();
        wire.progress_digest.clear();
        event.observe_progress(complete, &expected, &wire);
        assert!(!event.events_exact_in_order);
    }
}
