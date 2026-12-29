#[path = "../../../crates/tunnel-mcp-fixture/src/detach_route.rs"]
mod detach_route;
#[path = "../../../crates/tunnel-mcp-fixture/src/receipt.rs"]
mod receipt;

use detach_route::DetachRoute;
use receipt::{SoakReceipt, parse_soak_receipt_marker, receipt_for};

#[kani::proof]
#[kani::unwind(8)]
fn detach_route_wire_spellings_round_trip_without_defaulting() {
    let tag: u8 = kani::any();
    let route = if tag & 1 == 0 {
        DetachRoute::Setsid
    } else {
        DetachRoute::Daemon
    };
    assert!(DetachRoute::parse(route.as_str()) == Some(route));
    assert!(DetachRoute::parse("") == None);
    assert!(DetachRoute::parse("SETsid") == None);
    assert!(DetachRoute::parse("daemon ") == None);

    kani::cover!(route == DetachRoute::Setsid);
    kani::cover!(route == DetachRoute::Daemon);
}

#[kani::proof]
#[kani::unwind(4)]
fn receipt_fields_enforce_worker_and_sequence_bounds() {
    let worker: u8 = kani::any();
    let sequence: u32 = kani::any();
    let expected = if worker <= 2 && sequence > 0 && sequence <= 1_000_000 {
        Some(SoakReceipt {
            worker_index: worker,
            sequence,
        })
    } else {
        None
    };
    assert!(receipt_for(worker, sequence) == expected);

    kani::cover!(worker == 0 && sequence == 1);
    kani::cover!(worker == 1 && sequence == 1);
    kani::cover!(worker == 2 && sequence == 1);
    kani::cover!(worker > 2);
    kani::cover!(sequence == 0);
    kani::cover!(sequence == 1);
    kani::cover!(sequence == 1_000_000);
    kani::cover!(sequence == 1_000_001);
    kani::cover!(sequence == u32::MAX);
}

#[kani::proof]
#[kani::unwind(24)]
fn receipt_parser_accepts_each_supported_worker_prefix() {
    let warm = parse_soak_receipt_marker("warm-a-mcp-1");
    let probe_zero = parse_soak_receipt_marker("probe-m0-42");
    let probe_one = parse_soak_receipt_marker("probe-m1-1000000");
    assert!(
        warm == Some(SoakReceipt {
            worker_index: 0,
            sequence: 1
        })
    );
    assert!(
        probe_zero
            == Some(SoakReceipt {
                worker_index: 1,
                sequence: 42
            })
    );
    assert!(
        probe_one
            == Some(SoakReceipt {
                worker_index: 2,
                sequence: 1_000_000
            })
    );

    kani::cover!(warm.is_some());
    kani::cover!(probe_zero.is_some());
    kani::cover!(probe_one.is_some());
}

#[kani::proof]
#[kani::unwind(24)]
fn receipt_parser_refuses_noncanonical_markers() {
    let empty = parse_soak_receipt_marker("");
    let zero = parse_soak_receipt_marker("warm-a-mcp-0");
    let leading_zero = parse_soak_receipt_marker("warm-a-mcp-01");
    let plus = parse_soak_receipt_marker("probe-m1-+1");
    let suffix = parse_soak_receipt_marker("probe-m1-1x");
    let unknown = parse_soak_receipt_marker("other-1");
    assert!(empty == None && zero == None && leading_zero == None);
    assert!(plus == None && suffix == None && unknown == None);

    kani::cover!(empty.is_none());
    kani::cover!(zero.is_none());
    kani::cover!(leading_zero.is_none());
    kani::cover!(plus.is_none());
    kani::cover!(suffix.is_none());
    kani::cover!(unknown.is_none());
}

#[kani::proof]
#[kani::unwind(24)]
fn receipt_parser_refuses_over_limit_and_overflow_values() {
    let over_limit = parse_soak_receipt_marker("probe-m0-1000001");
    let largest_u32 = parse_soak_receipt_marker("probe-m1-4294967295");
    let overflow = parse_soak_receipt_marker("probe-m1-4294967296");
    assert!(over_limit == None && largest_u32 == None && overflow == None);

    kani::cover!(over_limit.is_none());
    kani::cover!(largest_u32.is_none());
    kani::cover!(overflow.is_none());
}
