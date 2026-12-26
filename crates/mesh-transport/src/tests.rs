use super::*;

#[test]
fn capacity_and_handshake_deadline_are_bounded() {
    assert_eq!(DEFAULT_MAX_CONCURRENT_HANDSHAKES, 64);
    assert_eq!(DEFAULT_HANDSHAKE_TIMEOUT, Duration::from_secs(10));
}

fn invalid_field(timeouts: ListenerTimeouts) -> &'static str {
    match timeouts.validate() {
        Err(TransportError::InvalidListenerTimeouts { field, .. }) => field,
        other => panic!("expected an invalid listener timeout, got {other:?}"),
    }
}

#[test]
fn listener_timeout_defaults_are_documented_and_valid() {
    let timeouts = ListenerTimeouts::default();
    assert_eq!(timeouts.handshake_timeout, Duration::from_secs(10));
    assert_eq!(timeouts.pre_request_timeout, Duration::from_secs(15));
    assert_eq!(timeouts.http1_header_read_timeout, Duration::from_secs(10));
    assert!(
        timeouts.http1_header_read_timeout <= timeouts.pre_request_timeout,
        "the default values must satisfy the cross-field rule"
    );
    assert!(timeouts.validate().is_ok());
    // A silent connection holds a permit for at most the handshake budget
    // plus the pre-request budget.
    assert_eq!(
        timeouts.handshake_timeout + timeouts.pre_request_timeout,
        Duration::from_secs(25)
    );
}

#[test]
fn listener_timeout_boundaries_are_inclusive() {
    let minimum = ListenerTimeouts {
        handshake_timeout: MIN_LISTENER_TIMEOUT,
        pre_request_timeout: MIN_LISTENER_TIMEOUT,
        http1_header_read_timeout: MIN_LISTENER_TIMEOUT,
    };
    assert!(minimum.validate().is_ok(), "100ms must be accepted");
    let maximum = ListenerTimeouts {
        handshake_timeout: MAX_LISTENER_TIMEOUT,
        pre_request_timeout: MAX_LISTENER_TIMEOUT,
        http1_header_read_timeout: MAX_LISTENER_TIMEOUT,
    };
    assert!(maximum.validate().is_ok(), "300s must be accepted");
}

#[test]
fn listener_timeouts_below_the_minimum_are_rejected_per_field() {
    let below = MIN_LISTENER_TIMEOUT - Duration::from_millis(1);
    assert_eq!(
        invalid_field(ListenerTimeouts {
            handshake_timeout: below,
            ..ListenerTimeouts::default()
        }),
        "handshake_timeout"
    );
    assert_eq!(
        invalid_field(ListenerTimeouts {
            pre_request_timeout: below,
            http1_header_read_timeout: below,
            ..ListenerTimeouts::default()
        }),
        "pre_request_timeout"
    );
    assert_eq!(
        invalid_field(ListenerTimeouts {
            http1_header_read_timeout: below,
            ..ListenerTimeouts::default()
        }),
        "http1_header_read_timeout"
    );
    assert_eq!(
        invalid_field(ListenerTimeouts {
            handshake_timeout: Duration::ZERO,
            pre_request_timeout: Duration::ZERO,
            http1_header_read_timeout: Duration::ZERO,
        }),
        "handshake_timeout",
        "a zero deadline must never disable a bound"
    );
}

#[test]
fn listener_timeouts_above_the_maximum_are_rejected_per_field() {
    let above = MAX_LISTENER_TIMEOUT + Duration::from_millis(1);
    assert_eq!(
        invalid_field(ListenerTimeouts {
            handshake_timeout: above,
            ..ListenerTimeouts::default()
        }),
        "handshake_timeout"
    );
    assert_eq!(
        invalid_field(ListenerTimeouts {
            pre_request_timeout: above,
            ..ListenerTimeouts::default()
        }),
        "pre_request_timeout"
    );
    assert_eq!(
        invalid_field(ListenerTimeouts {
            pre_request_timeout: MAX_LISTENER_TIMEOUT,
            http1_header_read_timeout: above,
            ..ListenerTimeouts::default()
        }),
        "http1_header_read_timeout"
    );
}

#[test]
fn header_read_deadline_may_not_exceed_the_pre_request_deadline() {
    let equal = ListenerTimeouts {
        handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        pre_request_timeout: Duration::from_secs(5),
        http1_header_read_timeout: Duration::from_secs(5),
    };
    assert!(
        equal.validate().is_ok(),
        "an equal header-read deadline is the accepted boundary"
    );
    let above = ListenerTimeouts {
        http1_header_read_timeout: Duration::from_secs(5) + Duration::from_millis(1),
        ..equal
    };
    let error = above
        .validate()
        .expect_err("a header-read deadline above the pre-request deadline must be rejected");
    assert!(matches!(
        error,
        TransportError::InvalidListenerTimeouts {
            field: "http1_header_read_timeout",
            reason: "must not exceed pre_request_timeout",
        }
    ));
}

/// M6-C155: descriptor, buffer and memory exhaustion and an aborted peer
/// are survivable; a broken listening socket is not.
#[cfg(unix)]
#[test]
fn transient_accept_errors_are_classified_and_others_are_fatal() {
    use rustix::io::Errno;
    let io = |errno: Errno| std::io::Error::from_raw_os_error(errno.raw_os_error());
    for (errno, class) in [
        (Errno::MFILE, "process_file_descriptors_exhausted"),
        (Errno::NFILE, "system_file_descriptors_exhausted"),
        (Errno::NOBUFS, "no_buffer_space"),
        (Errno::NOMEM, "out_of_memory"),
        (Errno::CONNABORTED, "connection_aborted"),
    ] {
        assert_eq!(transient_accept_error(&io(errno)), Some(class), "{class}");
    }
    for fatal in [Errno::BADF, Errno::INVAL, Errno::NOTSOCK, Errno::OPNOTSUPP] {
        assert_eq!(transient_accept_error(&io(fatal)), None, "{fatal:?}");
    }
    assert_eq!(
        transient_accept_error(&std::io::Error::other("not an OS error")),
        None
    );
}

/// Review of M6-C155: an aborted or reset accept is peer-caused and must
/// not pause the listener; only descriptor, buffer and memory exhaustion
/// back off.  Red before the fix, which slept 100 ms for every class.
#[test]
fn aborted_accepts_do_not_pause_and_exhaustion_backs_off() {
    for class in ["connection_aborted", "connection_reset"] {
        assert_eq!(accept_error_backoff(class), Duration::ZERO, "{class}");
    }
    for class in [
        "process_file_descriptors_exhausted",
        "system_file_descriptors_exhausted",
        "no_buffer_space",
        "out_of_memory",
    ] {
        assert_eq!(accept_error_backoff(class), ACCEPT_ERROR_BACKOFF, "{class}");
    }
    let aborted = std::io::Error::from(std::io::ErrorKind::ConnectionAborted);
    let class = transient_accept_error(&aborted).expect("aborted is transient");
    assert!(accept_error_backoff(class).is_zero());
    #[cfg(unix)]
    {
        let aborted =
            std::io::Error::from_raw_os_error(rustix::io::Errno::CONNABORTED.raw_os_error());
        let class = transient_accept_error(&aborted).expect("ECONNABORTED is transient");
        assert!(accept_error_backoff(class).is_zero());
    }
}

#[test]
fn turnover_bounds_are_validated() {
    ListenerTurnover::default().validate().expect("default");
    for invalid in [
        ListenerTurnover {
            max_age: Duration::from_millis(999),
            ..ListenerTurnover::default()
        },
        ListenerTurnover {
            max_age: Duration::from_secs(3_601),
            ..ListenerTurnover::default()
        },
        ListenerTurnover {
            max_requests: 0,
            ..ListenerTurnover::default()
        },
        ListenerTurnover {
            max_requests: 1_000_001,
            ..ListenerTurnover::default()
        },
    ] {
        invalid.validate().expect_err("out of range");
    }
}

#[test]
fn capacity_and_socket_limits_accept_the_endpoints_and_reject_out_of_range_values() {
    for (connections, margin, timeout) in [
        (1, 0, MIN_LISTENER_TIMEOUT),
        (4096, 256, MAX_LISTENER_TIMEOUT),
    ] {
        ListenerCapacity {
            max_connections: connections,
            refusal_margin: margin,
            refusal_timeout: timeout,
        }
        .validate()
        .unwrap();
    }
    for (connections, margin, timeout, expected) in [
        (0, 0, DEFAULT_REFUSAL_TIMEOUT, "max_connections"),
        (4097, 0, DEFAULT_REFUSAL_TIMEOUT, "max_connections"),
        (1, 257, DEFAULT_REFUSAL_TIMEOUT, "refusal_margin"),
        (1, 0, Duration::from_millis(99), "refusal_timeout"),
        (1, 0, Duration::from_secs(301), "refusal_timeout"),
    ] {
        let result = ListenerCapacity {
            max_connections: connections,
            refusal_margin: margin,
            refusal_timeout: timeout,
        }
        .validate();
        assert!(
            matches!(result, Err(TransportError::InvalidListenerCapacity { field, .. }) if field == expected)
        );
    }
    for size in [None, Some(1024), Some(1_048_576)] {
        validate_send_buffer(size).unwrap();
    }
    for size in [1023, 1_048_577] {
        assert!(
            matches!(validate_send_buffer(Some(size)), Err(TransportError::InvalidSocketConfiguration { requested_bytes }) if requested_bytes == size)
        );
    }
}

#[test]
fn socket_diagnostics_aggregate_across_connections_and_stay_local_to_the_listener() {
    let diagnostics = AcceptedSocketDiagnostics::new();
    assert_eq!(diagnostics.last_send_buffer_bytes(), None);
    let other = AcceptedSocketDiagnostics::new();
    std::thread::scope(|scope| {
        for set in [true, false, true, false] {
            let connection = diagnostics.clone();
            scope.spawn(move || {
                connection.record_send_buffer_bytes(8192);
                connection.record_nodelay(set);
                for _ in 0..1000 {
                    connection.record_capacity_refusal();
                    connection.record_fairness_handoff();
                    connection.record_fairness_recycle();
                }
            });
        }
    });
    assert_eq!(diagnostics.last_send_buffer_bytes(), Some(8192));
    assert_eq!(diagnostics.nodelay_counts(), (2, 2));
    assert_eq!(diagnostics.capacity_refusals(), 4000);
    assert_eq!(diagnostics.fairness_handoffs(), 4000);
    assert_eq!(diagnostics.fairness_recycles(), 4000);
    assert_eq!(other.capacity_refusals(), 0);
    assert_eq!(other.nodelay_counts(), (0, 0));
}
