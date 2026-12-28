use super::{ActorLifecycle, IllegalLifecycleTransition, LifecycleEvent, StopCause};

const CAUSES: [StopCause; 4] = [
    StopCause::Requested,
    StopCause::CommandChannelClosed,
    StopCause::BackgroundPanic,
    StopCause::CleanupOverflow,
];

#[test]
fn the_actor_stops_once_then_closes_and_keeps_its_first_cause() {
    for cause in CAUSES {
        let stopping = ActorLifecycle::Running
            .on_event(LifecycleEvent::Stop(cause))
            .expect("a running actor stops");
        assert_eq!(stopping, ActorLifecycle::Stopping(cause));
        assert!(!stopping.is_running());
        for later in CAUSES {
            assert_eq!(
                stopping.on_event(LifecycleEvent::Stop(later)),
                Err(IllegalLifecycleTransition {
                    from: stopping,
                    event: LifecycleEvent::Stop(later),
                }),
                "a second cause replaced {cause:?}"
            );
        }
        let closing = stopping
            .on_event(LifecycleEvent::Close)
            .expect("a stopping actor closes");
        assert_eq!(closing, ActorLifecycle::Closing(cause));
        assert!(!closing.is_running());
        for event in CAUSES
            .into_iter()
            .map(LifecycleEvent::Stop)
            .chain([LifecycleEvent::Close])
        {
            assert_eq!(
                closing.on_event(event),
                Err(IllegalLifecycleTransition {
                    from: closing,
                    event,
                }),
                "a closing actor accepted {event:?}"
            );
        }
    }
}

#[test]
fn a_running_actor_cannot_close_without_a_cause() {
    assert!(ActorLifecycle::Running.is_running());
    assert_eq!(
        ActorLifecycle::Running.on_event(LifecycleEvent::Close),
        Err(IllegalLifecycleTransition {
            from: ActorLifecycle::Running,
            event: LifecycleEvent::Close,
        })
    );
}

#[test]
fn stop_causes_have_distinct_stable_labels() {
    let labels: Vec<_> = CAUSES.into_iter().map(StopCause::label).collect();
    assert_eq!(
        labels,
        [
            "requested",
            "command_channel_closed",
            "background_panic",
            "cleanup_overflow"
        ]
    );
}
