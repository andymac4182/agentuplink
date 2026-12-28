pub(crate) use super::test_support::*;
use super::*;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{Catalog, CatalogError, SharedCatalog};

#[test]
fn timing_requires_a_lifetime_of_at_least_two_refresh_periods() {
    let default = RelayBeaconTiming::default();
    assert_eq!(default.ttl(), Duration::from_secs(15));
    assert_eq!(default.refresh(), Duration::from_secs(5));
    assert_eq!(
        RelayBeaconTiming::new(default.ttl(), default.refresh()),
        Ok(default),
        "the defaults are themselves a valid timing"
    );
    assert!(RelayBeaconTiming::new(Duration::from_secs(10), Duration::from_secs(5)).is_ok());
    assert_eq!(
        RelayBeaconTiming::new(Duration::from_millis(9_999), Duration::from_secs(5)),
        Err(RelayBeaconError::TtlShorterThanRefreshPeriods)
    );
    assert_eq!(
        RelayBeaconTiming::new(Duration::from_millis(999), Duration::from_millis(100)),
        Err(RelayBeaconError::InvalidTtl)
    );
    assert_eq!(
        RelayBeaconTiming::new(Duration::from_secs(301), Duration::from_secs(5)),
        Err(RelayBeaconError::InvalidTtl)
    );
    assert_eq!(
        RelayBeaconTiming::new(Duration::from_secs(15), Duration::from_millis(99)),
        Err(RelayBeaconError::InvalidRefresh)
    );
}

#[test]
fn an_empty_identity_is_refused() {
    let catalog = SwitchableBeacons::new();
    for (incarnation, node, boot) in [("", "n", "b"), ("i", " ", "b"), ("i", "n", "")] {
        let shared: SharedCatalog = Arc::clone(&catalog) as SharedCatalog;
        assert_eq!(
            RelayLiveness::new(
                shared,
                incarnation,
                node,
                boot,
                RelayBeaconTiming::default()
            )
            .err(),
            Some(RelayBeaconError::InvalidIdentity)
        );
    }
}

/// The refresh task writes at once and keeps the beacon alive; a failed
/// write is counted and retried, and the next success is recorded.
#[tokio::test]
async fn the_refresh_task_writes_counts_failures_and_recovers() {
    let catalog = SwitchableBeacons::new();
    let shared: SharedCatalog = Arc::clone(&catalog) as SharedCatalog;
    let timing =
        RelayBeaconTiming::new(Duration::from_secs(1), Duration::from_millis(100)).expect("timing");
    let liveness = RelayLiveness::new(shared, TEST_INCARNATION, "relay-a", "boot-1", timing)
        .expect("liveness");
    assert_eq!(
        catalog.stored("relay-a").await,
        None,
        "nothing before spawn"
    );
    assert_eq!(liveness.diagnostics(), RelayLivenessDiagnostics::default());

    let cancel = CancellationToken::new();
    let task = liveness.spawn_refresh(cancel.clone());
    until(|| liveness.diagnostics().beacon_writes >= 2).await;
    assert_eq!(catalog.stored("relay-a").await.as_deref(), Some("boot-1"));
    assert!(liveness.diagnostics().last_write_ok);
    assert_eq!(liveness.diagnostics().beacon_write_failures, 0);

    catalog.set_writes(BeaconFault::Fail);
    until(|| liveness.diagnostics().beacon_write_failures >= 2).await;
    assert!(!liveness.diagnostics().last_write_ok);
    let writes_before = liveness.diagnostics().beacon_writes;

    catalog.set_writes(BeaconFault::None);
    until(|| liveness.diagnostics().beacon_writes > writes_before).await;
    assert!(
        liveness.diagnostics().last_write_ok,
        "the write did not recover"
    );

    // Stopping the task does not delete the beacon; `clear` does, and only
    // for this exact boot.
    cancel.cancel();
    task.await.expect("refresh task");
    assert_eq!(catalog.stored("relay-a").await.as_deref(), Some("boot-1"));
    catalog
        .publish("relay-a", "boot-2", Duration::from_secs(5))
        .await;
    assert!(!liveness.clear().await, "another boot's beacon was deleted");
    assert_eq!(catalog.stored("relay-a").await.as_deref(), Some("boot-2"));
    catalog
        .publish("relay-a", "boot-1", Duration::from_secs(5))
        .await;
    assert!(liveness.clear().await);
    assert_eq!(catalog.stored("relay-a").await, None);
}

/// A beacon that is no longer refreshed lapses on its own: this is what a
/// hard-stopped relay looks like to its peers.
#[tokio::test]
async fn an_unrefreshed_beacon_lapses() {
    let catalog = SwitchableBeacons::new();
    let observer = liveness_for(&catalog, "relay-a");
    catalog
        .publish("relay-b", "boot-b", Duration::from_secs(1))
        .await;
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Present
    );
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Absent
    );
    assert_eq!(observer.diagnostics().beacon_read_failures, 0);
}

/// Only an answered read that finds nothing is absence.  A failed read and
/// a read that never answers are both failures, are counted, and are bounded.
#[tokio::test]
async fn a_failed_or_hung_read_is_never_absence() {
    let catalog = SwitchableBeacons::new();
    let observer = liveness_for(&catalog, "relay-a");
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Absent,
        "control: an answered read with no beacon is absence"
    );
    catalog.set_reads(BeaconFault::Fail);
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::ReadFailed
    );
    assert_eq!(observer.diagnostics().beacon_read_failures, 1);

    catalog.set_reads(BeaconFault::Hang);
    let started = Instant::now();
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::ReadFailed
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed >= RELAY_BEACON_OPERATION_DEADLINE
            && elapsed < RELAY_BEACON_OPERATION_DEADLINE + Duration::from_secs(2),
        "a hung read took {elapsed:?}"
    );
    assert_eq!(observer.diagnostics().beacon_read_failures, 2);

    // A hung write is bounded and counted the same way.
    catalog.set_writes(BeaconFault::Hang);
    let started = Instant::now();
    assert!(!observer.refresh_once().await);
    assert!(started.elapsed() < RELAY_BEACON_OPERATION_DEADLINE + Duration::from_secs(2));
    assert_eq!(observer.diagnostics().beacon_write_failures, 1);
    assert!(!observer.clear().await, "a hung delete reported success");
}

async fn until(mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "condition not reached within ten seconds"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---- E1-33: a graceful stop is announced before the relay is gone ----

/// The excuse decision table over one successful read.  A live beacon wins
/// over everything; a marker counts only with the beacon absent.
#[test]
fn e1_33_departure_decision_table() {
    let presence = |beacon: Option<&str>, departed: Option<&str>| tunnel_catalog::RelayPresence {
        beacon: beacon.map(str::to_owned),
        departed: departed.map(str::to_owned),
    };
    for (beacon, departed, expected) in [
        (None, None, PeerBeaconObservation::Absent),
        (None, Some("boot-1"), PeerBeaconObservation::Departed),
        (Some("boot-1"), None, PeerBeaconObservation::Present),
        // A stale marker beside a live beacon, same boot or a successor.
        (
            Some("boot-1"),
            Some("boot-1"),
            PeerBeaconObservation::Present,
        ),
        (
            Some("boot-2"),
            Some("boot-1"),
            PeerBeaconObservation::Present,
        ),
    ] {
        assert_eq!(
            PeerBeaconObservation::from_presence(&presence(beacon, departed)),
            expected,
            "beacon={beacon:?} departed={departed:?}"
        );
    }
}

/// What a peer reads at each step of a relay's life: running, departed,
/// marker lapsed, restarted.  A failed read is never a departure.
#[tokio::test]
async fn e1_33_a_peer_reads_departure_only_from_a_marker_without_a_beacon() {
    let catalog = SwitchableBeacons::new();
    let observer = liveness_for(&catalog, "relay-a");
    let ttl = Duration::from_secs(1);
    catalog
        .publish("relay-b", "boot-b", Duration::from_secs(60))
        .await;
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Present
    );
    // A superseded boot's marker beside the running boot's beacon.
    catalog.depart("relay-b", "boot-old", ttl).await;
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Present,
        "a stale marker excused a running relay"
    );
    // The running boot departs: marker written, its beacon deleted.
    catalog.depart("relay-b", "boot-b", ttl).await;
    assert_eq!(catalog.stored("relay-b").await, None);
    catalog.set_reads(BeaconFault::Fail);
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::ReadFailed
    );
    catalog.set_reads(BeaconFault::None);
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Departed
    );
    let presence = observer.observe_peer_presence("relay-b").await;
    assert_eq!(presence.departed_boot.as_deref(), Some("boot-b"));
    assert_eq!(presence.beacon_boot, None);
    // The marker is never permanent: once it lapses the read is plain
    // absence, which needs the confirmations.
    tokio::time::sleep(ttl + Duration::from_millis(150)).await;
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Absent
    );
    // A restart clears the marker with its first beacon write.
    catalog
        .depart("relay-b", "boot-b", Duration::from_secs(60))
        .await;
    catalog
        .publish("relay-b", "boot-c", Duration::from_secs(60))
        .await;
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Present
    );
    catalog.withdraw("relay-b", "boot-c").await;
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Absent,
        "the restarted relay's first write left its predecessor's marker"
    );
}

/// The departing process: one step writes the marker and deletes its own
/// beacon, and from then on this process attempts no beacon write at all,
/// also after the marker has lapsed and the authority would accept one.  A
/// failed publication is counted and writes nothing.
#[tokio::test]
async fn e1_33_a_departed_process_never_writes_its_beacon_again() {
    let catalog = SwitchableBeacons::new();
    let shared: SharedCatalog = Arc::clone(&catalog) as SharedCatalog;
    // A one second lifetime, so the marker lapses inside the test.
    let liveness = RelayLiveness::new(
        shared,
        TEST_INCARNATION,
        "relay-a",
        "relay-a-boot",
        RelayBeaconTiming::new(Duration::from_secs(1), Duration::from_millis(200)).expect("timing"),
    )
    .expect("liveness");
    let observer = liveness_for(&catalog, "relay-b");
    assert!(liveness.refresh_once().await);
    assert_eq!(
        observer.observe_peer("relay-a").await,
        PeerBeaconObservation::Present
    );
    catalog.set_writes(BeaconFault::Fail);
    assert!(!liveness.publish_departure().await);
    assert!(liveness.departing());
    assert_eq!(liveness.diagnostics().departure_failures, 1);
    assert_eq!(
        observer.observe_peer("relay-a").await,
        PeerBeaconObservation::Present,
        "a failed publication changed what peers read"
    );
    // The process stops refreshing as soon as it begins to depart, even
    // though this publication failed: with writes still failing, a refresh
    // that reached the authority would be counted as a write failure.
    let before = liveness.diagnostics();
    assert!(!liveness.refresh_once().await);
    assert_eq!(
        liveness.diagnostics().beacon_write_failures,
        before.beacon_write_failures,
        "a departing process attempted a beacon write"
    );
    catalog.set_writes(BeaconFault::None);
    assert!(liveness.publish_departure().await);
    assert_eq!(liveness.diagnostics().departures_published, 1);
    assert_eq!(
        observer.observe_peer("relay-a").await,
        PeerBeaconObservation::Departed
    );
    assert!(
        !liveness.refresh_once().await,
        "a departed process refreshed"
    );
    // A write that was already in flight is refused by the authority.
    assert!(matches!(
        catalog
            .refresh_relay_beacon(&beacon("relay-a", "relay-a-boot"), Duration::from_secs(60))
            .await,
        Err(CatalogError::Conflict(tunnel_catalog::RELAY_DEPARTED))
    ));
    // The marker lapses with the process still alive.  The authority would
    // now accept a write; the process still attempts none.
    tokio::time::sleep(Duration::from_millis(1_150)).await;
    assert_eq!(
        observer.observe_peer("relay-a").await,
        PeerBeaconObservation::Absent,
        "control: the marker lapsed"
    );
    assert!(!liveness.refresh_once().await);
    assert_eq!(
        catalog.stored("relay-a").await,
        None,
        "a departed process resurrected its beacon after its marker lapsed"
    );
    let after = liveness.diagnostics();
    assert_eq!(
        (after.beacon_writes, after.beacon_write_failures),
        (before.beacon_writes, before.beacon_write_failures)
    );
}

/// E1-33: a starting relay deletes its node's departure marker before it
/// binds anything, in bounded attempts, and refuses to start when the
/// authority never acknowledges the delete.
#[tokio::test]
async fn e1_33_a_starting_relay_clears_its_nodes_marker_or_does_not_start() {
    let catalog = SwitchableBeacons::new();
    let shared: SharedCatalog = Arc::clone(&catalog) as SharedCatalog;
    let observer = liveness_for(&catalog, "relay-a");
    catalog
        .depart("relay-b", "previous-boot", Duration::from_secs(60))
        .await;
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Departed
    );
    // A lost connection may heal: every attempt is made, with the doubling
    // wait between them, and the diagnostic keeps the failure's kind.
    catalog.set_writes(BeaconFault::Fail);
    let started = Instant::now();
    let refused = crate::relay_beacon::clear_departure_marker_before_start(
        &shared,
        TEST_INCARNATION,
        "relay-b",
    )
    .await
    .expect_err("a failing authority cleared the marker");
    let waited = started.elapsed();
    assert_eq!(
        refused,
        RelayBeaconError::DepartureMarkerNotCleared {
            cause: crate::relay_beacon::DepartureClearFailure::Database,
            attempts: crate::relay_beacon::DEPARTURE_CLEAR_ATTEMPTS,
        }
    );
    assert!(
        waited >= crate::relay_beacon::DEPARTURE_CLEAR_BACKOFF * 3
            && waited < crate::relay_beacon::DEPARTURE_CLEAR_BACKOFF * 3 + Duration::from_secs(2),
        "three attempts at a failing authority took {waited:?}, not the two backoffs"
    );
    assert_eq!(
        refused.to_string(),
        "relay departure marker could not be cleared before startup (cause=database, attempts=3)"
    );
    // A refusal is a definite answer: one attempt, no wait.
    catalog.set_writes(BeaconFault::Refuse);
    let started = Instant::now();
    let refused = crate::relay_beacon::clear_departure_marker_before_start(
        &shared,
        TEST_INCARNATION,
        "relay-b",
    )
    .await
    .expect_err("a refusing authority cleared the marker");
    assert_eq!(
        refused,
        RelayBeaconError::DepartureMarkerNotCleared {
            cause: crate::relay_beacon::DepartureClearFailure::Refused("unauthorized"),
            attempts: 1,
        }
    );
    assert!(
        started.elapsed() < crate::relay_beacon::DEPARTURE_CLEAR_BACKOFF,
        "a refused delete was retried or waited: {:?}",
        started.elapsed()
    );
    assert_eq!(
        refused.to_string(),
        "relay departure marker could not be cleared before startup (cause=unauthorized, attempts=1)"
    );
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Departed,
        "control: a failed delete left the marker"
    );
    catalog.set_writes(BeaconFault::None);
    assert_eq!(
        crate::relay_beacon::clear_departure_marker_before_start(
            &shared,
            TEST_INCARNATION,
            "relay-b"
        )
        .await,
        Ok(true)
    );
    // No beacon yet (the listener is not bound): plain absence, which needs
    // the confirmations, and nothing left for a one-pass excuse.
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Absent
    );
    assert_eq!(
        crate::relay_beacon::clear_departure_marker_before_start(
            &shared,
            TEST_INCARNATION,
            "relay-b"
        )
        .await,
        Ok(false)
    );
}
