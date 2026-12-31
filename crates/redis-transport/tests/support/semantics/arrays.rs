//! RESP2 behavior for the Redis 8.8 array command family.
//!
//! The caller selects this probe from a fixed COMMAND INFO allowlist. All
//! keys and values below are synthetic and fixed; server replies never form a
//! later command or argument.

use redis_transport::Value;

use super::{Probe, array, bulk, expect::info_counters, integer, optional_bulks};

const CURSOR: &str = "array:cursor";
const SPARSE: &str = "array:sparse";
const AGGREGATE: &str = "array:aggregate";
const RING: &str = "array:ring";

// WITHVALUES and ARSCAN return an array of [index, value] arrays.
fn index_value_pairs(value: Value<'_>, command: &str, expected: &[(i64, &str)]) {
    let pairs = array(value, command);
    assert_eq!(pairs.len(), expected.len(), "{command} pair count");
    for (pair, &(index, expected_value)) in pairs.into_iter().zip(expected) {
        let pair = array(pair, command);
        assert_eq!(pair.len(), 2, "{command} pair arity");
        assert_eq!(integer(pair[0], command), index, "{command} index");
        assert_eq!(
            bulk(pair[1], command),
            expected_value.as_bytes(),
            "{command} value"
        );
    }
}

pub(super) async fn check(p: &mut Probe<'_>) {
    check_cursor_and_reads(p).await;
    check_sparse_and_updates(p).await;
    check_aggregate(p).await;
    check_ring(p).await;
}

async fn check_cursor_and_reads(p: &mut Probe<'_>) {
    p.integer(&["ARSEEK", CURSOR, "0"], 0).await;
    p.integer(&["ARNEXT", CURSOR], 0).await;

    p.integer(&["ARINSERT", CURSOR, "zero", "one", "two"], 2)
        .await;
    p.integer(&["ARNEXT", CURSOR], 3).await;
    p.integer(&["ARLEN", CURSOR], 3).await;
    p.integer(&["ARCOUNT", CURSOR], 3).await;
    p.bulk(&["ARGET", CURSOR, "1"], "one").await;
    p.null(&["ARGET", CURSOR, "8"]).await;

    let range = p.run(&["ARGETRANGE", CURSOR, "0", "2"]).await;
    optional_bulks(
        range.value(),
        "ARGETRANGE",
        &[Some("zero"), Some("one"), Some("two")],
    );

    let last = p.run(&["ARLASTITEMS", CURSOR, "2"]).await;
    optional_bulks(last.value(), "ARLASTITEMS", &[Some("one"), Some("two")]);
    let reversed = p.run(&["ARLASTITEMS", CURSOR, "2", "REV"]).await;
    optional_bulks(reversed.value(), "ARLASTITEMS", &[Some("two"), Some("one")]);
}

async fn check_sparse_and_updates(p: &mut Probe<'_>) {
    p.integer(&["ARMSET", SPARSE, "0", "zero", "2", "two", "5", "five"], 3)
        .await;
    p.integer(&["ARLEN", SPARSE], 6).await;
    p.integer(&["ARCOUNT", SPARSE], 3).await;

    let multiple = p
        .run(&["ARMGET", SPARSE, "0", "1", "2", "3", "4", "5"])
        .await;
    optional_bulks(
        multiple.value(),
        "ARMGET",
        &[Some("zero"), None, Some("two"), None, None, Some("five")],
    );
    let range = p.run(&["ARGETRANGE", SPARSE, "1", "5"]).await;
    optional_bulks(
        range.value(),
        "ARGETRANGE",
        &[None, Some("two"), None, None, Some("five")],
    );

    let scanned = p.run(&["ARSCAN", SPARSE, "0", "5"]).await;
    index_value_pairs(
        scanned.value(),
        "ARSCAN",
        &[(0, "zero"), (2, "two"), (5, "five")],
    );
    let matched = p
        .run(&["ARGREP", SPARSE, "0", "5", "EXACT", "two", "WITHVALUES"])
        .await;
    index_value_pairs(matched.value(), "ARGREP", &[(2, "two")]);

    for words in [&["ARINFO", SPARSE][..], &["ARINFO", SPARSE, "FULL"]] {
        let info = p.run(words).await;
        info_counters(
            info.value(),
            "ARINFO",
            &[("count", 3), ("len", 6), ("next-insert-index", 0)],
        );
    }
    p.integer(&["AROP", SPARSE, "0", "5", "USED"], 3).await;

    p.integer(&["ARSEEK", SPARSE, "3"], 1).await;
    p.integer(&["ARNEXT", SPARSE], 3).await;
    p.integer(&["ARINSERT", SPARSE, "three"], 3).await;
    p.integer(&["ARNEXT", SPARSE], 4).await;
    p.bulk(&["ARGET", SPARSE, "3"], "three").await;

    p.integer(&["ARSET", SPARSE, "6", "six", "seven"], 2).await;
    let extended = p.run(&["ARGETRANGE", SPARSE, "4", "7"]).await;
    optional_bulks(
        extended.value(),
        "ARGETRANGE",
        &[None, Some("five"), Some("six"), Some("seven")],
    );
    p.integer(&["ARMSET", SPARSE, "1", "one", "4", "four"], 2)
        .await;

    p.integer(&["ARDEL", SPARSE, "1", "5"], 2).await;
    p.integer(&["ARDELRANGE", SPARSE, "2", "3"], 2).await;
    p.integer(&["ARLEN", SPARSE], 8).await;
    p.integer(&["ARCOUNT", SPARSE], 4).await;
    let after_delete = p
        .run(&["ARMGET", SPARSE, "0", "1", "2", "3", "4", "5", "6", "7"])
        .await;
    optional_bulks(
        after_delete.value(),
        "ARMGET",
        &[
            Some("zero"),
            None,
            None,
            None,
            Some("four"),
            None,
            Some("six"),
            Some("seven"),
        ],
    );
}

async fn check_aggregate(p: &mut Probe<'_>) {
    p.integer(&["ARMSET", AGGREGATE, "0", "10", "2", "3", "3", "7"], 3)
        .await;
    p.bulk(&["AROP", AGGREGATE, "0", "3", "SUM"], "20").await;
    p.integer(&["AROP", AGGREGATE, "0", "3", "USED"], 3).await;
}

async fn check_ring(p: &mut Probe<'_>) {
    p.integer(
        &[
            "ARRING", RING, "3", "old-zero", "old-one", "old-two", "new-zero",
        ],
        0,
    )
    .await;
    p.integer(&["ARLEN", RING], 3).await;
    p.integer(&["ARCOUNT", RING], 3).await;
    p.integer(&["ARNEXT", RING], 1).await;
    let latest = p.run(&["ARLASTITEMS", RING, "3"]).await;
    optional_bulks(
        latest.value(),
        "ARLASTITEMS",
        &[Some("old-one"), Some("old-two"), Some("new-zero")],
    );
    let latest_reversed = p.run(&["ARLASTITEMS", RING, "3", "REV"]).await;
    optional_bulks(
        latest_reversed.value(),
        "ARLASTITEMS",
        &[Some("new-zero"), Some("old-two"), Some("old-one")],
    );
    let info = p.run(&["ARINFO", RING, "FULL"]).await;
    info_counters(
        info.value(),
        "ARINFO",
        &[("count", 3), ("len", 3), ("next-insert-index", 1)],
    );
}
