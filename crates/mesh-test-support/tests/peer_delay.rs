use std::{
    net::UdpSocket,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

use mesh_test_support::{
    fault_schedule::{FaultSchedule, FaultStep},
    peer_delay::{Direction, PeerDelay, Profile},
};

const RECEIVE_BOUND: Duration = Duration::from_millis(100);
const PARTICIPANT_BOUND: Duration = Duration::from_secs(5);
const CONTROLLER_BOUND: Duration = Duration::from_secs(1);

fn endpoint() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").expect("bind isolated loopback endpoint")
}

fn receive(socket: &UdpSocket, bound: Duration) -> Option<Vec<u8>> {
    socket
        .set_read_timeout(Some(bound))
        .expect("set bounded loopback receive");
    let mut bytes = [0; 256];
    match socket.recv_from(&mut bytes) {
        Ok((length, _)) => Some(bytes[..length].to_vec()),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            None
        }
        Err(error) => panic!("loopback receive failed: {error}"),
    }
}

#[test]
fn directional_blocks_reverse_and_heal_without_a_full_outage() {
    let ingress = endpoint();
    let owner = endpoint();
    let link = PeerDelay::start_profile(
        ingress.local_addr().unwrap(),
        owner.local_addr().unwrap(),
        Profile::Delay(0),
    );

    link.set_blocked(Direction::IngressToOwner, true);
    ingress.send_to(b"a-to-b blocked", link.address).unwrap();
    assert_eq!(receive(&owner, RECEIVE_BOUND), None);

    owner.send_to(b"b-to-a still works", link.address).unwrap();
    assert_eq!(
        receive(&ingress, RECEIVE_BOUND).as_deref(),
        Some(&b"b-to-a still works"[..])
    );

    link.set_blocked(Direction::IngressToOwner, false);
    link.set_blocked(Direction::OwnerToIngress, true);
    ingress
        .send_to(b"a-to-b still works", link.address)
        .unwrap();
    assert_eq!(
        receive(&owner, RECEIVE_BOUND).as_deref(),
        Some(&b"a-to-b still works"[..])
    );
    owner.send_to(b"b-to-a blocked", link.address).unwrap();
    assert_eq!(receive(&ingress, RECEIVE_BOUND), None);

    link.set_blocked(Direction::OwnerToIngress, false);
    ingress.send_to(b"healed request", link.address).unwrap();
    assert_eq!(
        receive(&owner, RECEIVE_BOUND).as_deref(),
        Some(&b"healed request"[..])
    );
    owner.send_to(b"healed reply", link.address).unwrap();
    assert_eq!(
        receive(&ingress, RECEIVE_BOUND).as_deref(),
        Some(&b"healed reply"[..])
    );

    let stats = link.stop();
    assert!(stats.ingress_to_owner.dropped_packets > 0);
    assert!(stats.owner_to_ingress.dropped_packets > 0);
    assert!(stats.ingress_to_owner.forwarded_packets > 0);
    assert!(stats.owner_to_ingress.forwarded_packets > 0);
    assert_eq!(stats.buffered_packets_after_cleanup, 0);
    assert_eq!(stats.buffered_bytes_after_cleanup, 0);
    assert_eq!(stats.active_workers_after_cleanup, 0);
}

#[test]
fn replayable_fault_order_covers_pre_dispatch_and_lost_reply_after_mutation() {
    let ingress = endpoint();
    let owner = endpoint();
    let link = Arc::new(PeerDelay::start_profile(
        ingress.local_addr().unwrap(),
        owner.local_addr().unwrap(),
        Profile::Delay(0),
    ));

    let mut before = FaultSchedule::new(0x359_0347);
    before.note_real_time_dependency("socket-deadline").unwrap();
    for step in [
        FaultStep::new("fault", "block_request").unwrap(),
        FaultStep::new("fault", "request_blocked").unwrap(),
        FaultStep::new("caller", "dispatch").unwrap(),
        FaultStep::new("caller", "sent").unwrap(),
    ] {
        before.push_step(step.participant(), step.event()).unwrap();
    }
    let mut before_run = before.start();
    let fault = before_run.participant("fault", PARTICIPANT_BOUND).unwrap();
    let caller = before_run.participant("caller", PARTICIPANT_BOUND).unwrap();
    let fault_link = Arc::clone(&link);
    let fault_task = thread::spawn(move || {
        fault.step("block_request").unwrap();
        fault_link.set_blocked(Direction::IngressToOwner, true);
        fault.step("request_blocked").unwrap();
    });
    let caller_socket = ingress.try_clone().unwrap();
    let caller_address = link.address;
    let caller_task = thread::spawn(move || {
        caller.step("dispatch").unwrap();
        caller_socket
            .send_to(b"never dispatched", caller_address)
            .unwrap();
        caller.step("sent").unwrap();
    });
    for _ in 0..4 {
        before_run.release_next(CONTROLLER_BOUND).unwrap();
    }
    let before_trace = before_run.finish().unwrap();
    fault_task.join().unwrap();
    caller_task.join().unwrap();
    assert_eq!(receive(&owner, RECEIVE_BOUND), None);
    assert_eq!(
        before_trace.steps(),
        &[
            FaultStep::new("fault", "block_request").unwrap(),
            FaultStep::new("fault", "request_blocked").unwrap(),
            FaultStep::new("caller", "dispatch").unwrap(),
            FaultStep::new("caller", "sent").unwrap(),
        ]
    );
    link.set_blocked(Direction::IngressToOwner, false);

    let mutations = Arc::new(AtomicUsize::new(0));
    let mut after = FaultSchedule::new(0x359_0348);
    after.note_real_time_dependency("socket-deadline").unwrap();
    for step in [
        FaultStep::new("caller", "dispatch").unwrap(),
        FaultStep::new("caller", "sent").unwrap(),
        FaultStep::new("owner", "mutation_committed").unwrap(),
        FaultStep::new("caller", "await_reply").unwrap(),
        FaultStep::new("fault", "block_reply").unwrap(),
        FaultStep::new("fault", "reply_blocked").unwrap(),
        FaultStep::new("owner", "reply_send").unwrap(),
        FaultStep::new("owner", "reply_sent").unwrap(),
    ] {
        after.push_step(step.participant(), step.event()).unwrap();
    }
    let mut after_run = after.start();
    let caller = after_run.participant("caller", PARTICIPANT_BOUND).unwrap();
    let owner_participant = after_run.participant("owner", PARTICIPANT_BOUND).unwrap();
    let fault = after_run.participant("fault", PARTICIPANT_BOUND).unwrap();

    let caller_socket = ingress.try_clone().unwrap();
    let caller_address = link.address;
    let caller_task = thread::spawn(move || {
        caller.step("dispatch").unwrap();
        caller_socket
            .send_to(b"counted mutation", caller_address)
            .unwrap();
        caller.step("sent").unwrap();
        caller.step("await_reply").unwrap();
        // This is a real bounded socket deadline, kept separate from the
        // deterministic barrier order recorded above.
        receive(&caller_socket, RECEIVE_BOUND)
    });
    let owner_socket = owner.try_clone().unwrap();
    let owner_link_address = link.address;
    let owner_mutations = Arc::clone(&mutations);
    let owner_task = thread::spawn(move || {
        owner_socket.set_read_timeout(Some(RECEIVE_BOUND)).unwrap();
        let mut request = [0; 256];
        let (length, _) = owner_socket
            .recv_from(&mut request)
            .unwrap_or_else(|error| panic!("mutation request did not reach the owner: {error}"));
        assert_eq!(&request[..length], b"counted mutation");
        assert_eq!(length, b"counted mutation".len());
        owner_mutations.fetch_add(1, Ordering::SeqCst);
        owner_participant.step("mutation_committed").unwrap();
        owner_participant.step("reply_send").unwrap();
        owner_socket
            .send_to(b"reply lost", owner_link_address)
            .unwrap();
        owner_participant.step("reply_sent").unwrap();
    });
    let fault_link = Arc::clone(&link);
    let fault_task = thread::spawn(move || {
        fault.step("block_reply").unwrap();
        fault_link.set_blocked(Direction::OwnerToIngress, true);
        fault.step("reply_blocked").unwrap();
    });
    for _ in 0..8 {
        after_run.release_next(CONTROLLER_BOUND).unwrap();
    }
    let after_trace = after_run.finish().unwrap();
    fault_task.join().unwrap();
    owner_task.join().unwrap();
    assert_eq!(mutations.load(Ordering::SeqCst), 1);
    assert_eq!(
        caller_task.join().unwrap(),
        None,
        "dispatched reply is unknown"
    );
    assert_eq!(
        after_trace.steps(),
        &[
            FaultStep::new("caller", "dispatch").unwrap(),
            FaultStep::new("caller", "sent").unwrap(),
            FaultStep::new("owner", "mutation_committed").unwrap(),
            FaultStep::new("caller", "await_reply").unwrap(),
            FaultStep::new("fault", "block_reply").unwrap(),
            FaultStep::new("fault", "reply_blocked").unwrap(),
            FaultStep::new("owner", "reply_send").unwrap(),
            FaultStep::new("owner", "reply_sent").unwrap(),
        ]
    );

    link.set_blocked(Direction::OwnerToIngress, false);
    ingress.send_to(b"fresh mutation", link.address).unwrap();
    let mut request = [0; 256];
    let (length, _) = owner.recv_from(&mut request).unwrap();
    assert_eq!(&request[..length], b"fresh mutation");
    assert_eq!(length, b"fresh mutation".len());
    mutations.fetch_add(1, Ordering::SeqCst);
    owner.send_to(b"fresh reply", link.address).unwrap();
    assert_eq!(
        receive(&ingress, RECEIVE_BOUND).as_deref(),
        Some(&b"fresh reply"[..])
    );
    assert_eq!(mutations.load(Ordering::SeqCst), 2);

    let stats = Arc::try_unwrap(link).ok().unwrap().stop();
    assert!(stats.ingress_to_owner.dropped_packets > 0);
    assert!(stats.owner_to_ingress.dropped_packets > 0);
    assert!(stats.ingress_to_owner.forwarded_packets > 0);
    assert!(stats.owner_to_ingress.forwarded_packets > 0);
    assert_eq!(stats.buffered_packets_after_cleanup, 0);
    assert_eq!(stats.buffered_bytes_after_cleanup, 0);
    assert_eq!(stats.active_workers_after_cleanup, 0);
}
