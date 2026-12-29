use super::{IllegalTicketTransition, TicketEvent, TicketKind, TicketPhase};
use tunnel_protocol::rotation_control::DataAttachmentPurpose;

/// Task row M6-C278 item 7: an initial ticket has no attachment purpose
/// and is not a candidate of either kind; a candidate carries exactly the
/// purpose it was issued for.  The initial ticket used to hold
/// `RotationCandidate` as a placeholder, so the first assertion is the
/// one that fails if the placeholder comes back.
#[test]
fn an_initial_ticket_carries_no_attachment_purpose() {
    assert_eq!(TicketKind::Initial.candidate_purpose(), None);
    let recovery = DataAttachmentPurpose::Recovery {
        episode_id: "episode".to_owned(),
        attempt_no: 1,
        closure_digest: "digest".to_owned(),
    };
    for purpose in [DataAttachmentPurpose::RotationCandidate, recovery] {
        let kind = TicketKind::Candidate(purpose.clone());
        assert_eq!(kind.candidate_purpose(), Some(&purpose));
        assert_ne!(kind, TicketKind::Initial);
    }
}

#[test]
fn a_ticket_is_consumed_once_at_a_time_and_only_a_consuming_ticket_rolls_back() {
    assert_eq!(
        TicketPhase::Issued.on_event(TicketEvent::BeginConsume),
        Ok(TicketPhase::Consuming)
    );
    assert_eq!(
        TicketPhase::Consuming.on_event(TicketEvent::RollBack),
        Ok(TicketPhase::Issued)
    );
    assert_eq!(
        TicketPhase::Consuming.on_event(TicketEvent::BeginConsume),
        Err(IllegalTicketTransition {
            phase: TicketPhase::Consuming,
            event: TicketEvent::BeginConsume,
        }),
        "a ticket being consumed was presented a second time"
    );
    assert_eq!(
        TicketPhase::Issued.on_event(TicketEvent::RollBack),
        Err(IllegalTicketTransition {
            phase: TicketPhase::Issued,
            event: TicketEvent::RollBack,
        })
    );
}
