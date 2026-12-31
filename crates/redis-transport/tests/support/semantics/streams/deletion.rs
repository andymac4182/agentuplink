//! Multi-group stream deletion semantics added in Redis 8.2 and Valkey 9.2.
//!
//! Each policy uses its own fixed key on the disposable server. Capability
//! selection comes from the probe's version and COMMAND INFO allowlist; no
//! server-provided command name is ever sent back as a request.

use super::{Probe, array, bulk, entry, integer, pending_record, pending_summary};

use redis_transport::Value;

const GROUP_A: &str = "delete-a";
const GROUP_B: &str = "delete-b";
const CONSUMER_A: &str = "consumer-a";
const CONSUMER_B: &str = "consumer-b";

const ONE: &str = "1-0";
const TWO: &str = "2-0";
const THREE: &str = "3-0";
const MISSING: &str = "9-0";

type Event<'a> = (&'a str, Option<&'a str>);
const FIRST: Event<'static> = (ONE, Some("one"));
const SECOND: Event<'static> = (TWO, Some("two"));
const THIRD: Event<'static> = (THREE, Some("three"));

fn expect_entries(value: Value<'_>, expected: &[Event<'_>]) {
    let entries = array(value);
    assert_eq!(entries.len(), expected.len());
    for (actual, &(id, payload)) in entries.into_iter().zip(expected) {
        if let Some(payload) = payload {
            entry(actual, id, &["payload", payload]);
        } else {
            // Pending history keeps the ID, with a RESP2 null array in
            // place of the fields of a deleted stream entry.
            let parts = array(actual);
            assert_eq!(parts.len(), 2);
            assert_eq!(bulk(parts[0]), id.as_bytes());
            assert!(matches!(parts[1], Value::NullArray));
        }
    }
}

async fn expect_group_read(
    p: &mut Probe<'_>,
    key: &str,
    group: &str,
    consumer: &str,
    cursor: &str,
    expected: &[Event<'_>],
) {
    let count = expected.len().max(1).to_string();
    let reply = p
        .run(&[
            "XREADGROUP",
            "GROUP",
            group,
            consumer,
            "COUNT",
            &count,
            "STREAMS",
            key,
            cursor,
        ])
        .await;
    let streams = array(reply.value());
    assert_eq!(streams.len(), 1);
    let parts = array(streams[0]);
    assert_eq!(parts.len(), 2);
    assert_eq!(bulk(parts[0]), key.as_bytes());
    expect_entries(parts[1], expected);
}

async fn expect_statuses(p: &mut Probe<'_>, words: &[&str], expected: &[i64]) {
    let reply = p.run(words).await;
    let statuses = array(reply.value());
    assert_eq!(statuses.len(), expected.len(), "{} status count", words[0]);
    for (actual, expected) in statuses.into_iter().zip(expected) {
        assert_eq!(integer(actual), *expected, "{} status", words[0]);
    }
}

async fn expect_pending(p: &mut Probe<'_>, key: &str, group: &str, consumer: &str, ids: &[&str]) {
    let summary = p.run(&["XPENDING", key, group]).await;
    let count = i64::try_from(ids.len()).unwrap();
    let owner = [(consumer, count)];
    pending_summary(
        summary.value(),
        count,
        ids.first().copied(),
        ids.last().copied(),
        if ids.is_empty() { &[] } else { &owner },
    );
    let details = p.run(&["XPENDING", key, group, "-", "+", "10"]).await;
    let details = array(details.value());
    assert_eq!(details.len(), ids.len(), "XPENDING detail count");
    for (detail, id) in details.into_iter().zip(ids) {
        pending_record(detail, id, consumer);
    }
}

async fn expect_range(p: &mut Probe<'_>, key: &str, expected: &[Event<'_>]) {
    let reply = p.run(&["XRANGE", key, "-", "+"]).await;
    expect_entries(reply.value(), expected);
    p.integer(&["XLEN", key], i64::try_from(expected.len()).unwrap())
        .await;
    p.integer(&["EXISTS", key], 1).await;
}

async fn seed_three(p: &mut Probe<'_>, key: &str) {
    for (id, payload) in [(ONE, "one"), (TWO, "two"), (THREE, "three")] {
        p.bulk(&["XADD", key, id, "payload", payload], id).await;
    }
    p.status(&["XGROUP", "CREATE", key, GROUP_A, "0-0"], "OK")
        .await;
    p.status(&["XGROUP", "CREATE", key, GROUP_B, "0-0"], "OK")
        .await;
}

async fn read_all_in_both_groups(p: &mut Probe<'_>, key: &str) {
    let all = &[FIRST, SECOND, THIRD];
    expect_group_read(p, key, GROUP_A, CONSUMER_A, ">", all).await;
    expect_group_read(p, key, GROUP_B, CONSUMER_B, ">", all).await;
}

async fn expect_final_range(p: &mut Probe<'_>, key: &str, expected: &[Event<'_>]) {
    expect_range(p, key, expected).await;
    p.integer(&["DEL", key], 1).await;
    p.integer(&["EXISTS", key], 0).await;
}

pub(super) async fn check(p: &mut Probe<'_>) {
    if p.supports("XDELEX") {
        xdelex_keepref(p).await;
        xdelex_delref(p).await;
        xdelex_acked(p).await;
    }
    if p.supports("XACKDEL") {
        xackdel_keepref(p).await;
        xackdel_delref(p).await;
        xackdel_acked(p).await;
    }
}

async fn xdelex_keepref(p: &mut Probe<'_>) {
    const KEY: &str = "streams:xdelex:keepref";
    seed_three(p, KEY).await;
    read_all_in_both_groups(p, KEY).await;

    expect_statuses(
        p,
        &["XDELEX", KEY, "KEEPREF", "IDS", "2", ONE, MISSING],
        &[1, -1],
    )
    .await;
    let remaining = &[SECOND, THIRD];
    expect_range(p, KEY, remaining).await;

    // KEEPREF preserves the deleted entry's PEL reference in both groups.
    let all_ids = &[ONE, TWO, THREE];
    expect_pending(p, KEY, GROUP_A, CONSUMER_A, all_ids).await;
    expect_pending(p, KEY, GROUP_B, CONSUMER_B, all_ids).await;
    let history = &[(ONE, None), SECOND, THIRD];
    expect_group_read(p, KEY, GROUP_A, CONSUMER_A, "0-0", history).await;
    expect_group_read(p, KEY, GROUP_B, CONSUMER_B, "0-0", history).await;
    expect_pending(p, KEY, GROUP_A, CONSUMER_A, all_ids).await;
    expect_pending(p, KEY, GROUP_B, CONSUMER_B, all_ids).await;
    expect_final_range(p, KEY, remaining).await;
}

async fn xdelex_delref(p: &mut Probe<'_>) {
    const KEY: &str = "streams:xdelex:delref";
    seed_three(p, KEY).await;
    read_all_in_both_groups(p, KEY).await;

    // XDEL leaves a dangling reference in each group. DELREF must remove
    // those references even though the stream entry is already absent.
    p.integer(&["XDEL", KEY, ONE], 1).await;
    expect_statuses(
        p,
        &["XDELEX", KEY, "DELREF", "IDS", "3", ONE, TWO, MISSING],
        &[-1, 1, -1],
    )
    .await;
    let remaining = &[THIRD];
    expect_range(p, KEY, remaining).await;
    for (group, consumer) in [(GROUP_A, CONSUMER_A), (GROUP_B, CONSUMER_B)] {
        expect_pending(p, KEY, group, consumer, &[THREE]).await;
        expect_group_read(p, KEY, group, consumer, "0-0", remaining).await;
        expect_pending(p, KEY, group, consumer, &[THREE]).await;
    }
    expect_final_range(p, KEY, remaining).await;
}

async fn xdelex_acked(p: &mut Probe<'_>) {
    const KEY: &str = "streams:xdelex:acked";
    seed_three(p, KEY).await;
    // This ID is beyond both groups' delivery cursors. Redis checks
    // eligibility before existence. Valkey reports the missing ID first.
    let beyond_cursor = if p.capabilities.flavor == "Valkey" {
        -1
    } else {
        2
    };
    expect_group_read(p, KEY, GROUP_A, CONSUMER_A, ">", &[FIRST, SECOND]).await;
    expect_group_read(p, KEY, GROUP_B, CONSUMER_B, ">", &[FIRST]).await;

    // ID 1 is pending in both groups, ID 2 is pending in A and unread in B,
    // and ID 3 is unread in both groups. None may be deleted yet.
    expect_statuses(
        p,
        &["XDELEX", KEY, "ACKED", "IDS", "4", ONE, TWO, THREE, MISSING],
        &[2, 2, 2, beyond_cursor],
    )
    .await;
    let all = &[FIRST, SECOND, THIRD];
    expect_range(p, KEY, all).await;
    expect_pending(p, KEY, GROUP_A, CONSUMER_A, &[ONE, TWO]).await;
    expect_pending(p, KEY, GROUP_B, CONSUMER_B, &[ONE]).await;

    expect_group_read(p, KEY, GROUP_B, CONSUMER_B, ">", &[SECOND, THIRD]).await;
    expect_group_read(p, KEY, GROUP_A, CONSUMER_A, ">", &[THIRD]).await;
    for (group, consumer) in [(GROUP_A, CONSUMER_A), (GROUP_B, CONSUMER_B)] {
        expect_pending(p, KEY, group, consumer, &[ONE, TWO, THREE]).await;
    }
    p.integer(&["XACK", KEY, GROUP_A, ONE, TWO, THREE], 3).await;
    p.integer(&["XACK", KEY, GROUP_B, ONE, TWO, THREE], 3).await;

    expect_statuses(
        p,
        &["XDELEX", KEY, "ACKED", "IDS", "4", ONE, TWO, THREE, MISSING],
        &[1, 1, 1, beyond_cursor],
    )
    .await;
    for (group, consumer) in [(GROUP_A, CONSUMER_A), (GROUP_B, CONSUMER_B)] {
        expect_pending(p, KEY, group, consumer, &[]).await;
    }
    expect_final_range(p, KEY, &[]).await;
}

async fn xackdel_keepref(p: &mut Probe<'_>) {
    const KEY: &str = "streams:xackdel:keepref";
    seed_three(p, KEY).await;
    read_all_in_both_groups(p, KEY).await;

    expect_statuses(
        p,
        &[
            "XACKDEL", KEY, GROUP_A, "KEEPREF", "IDS", "3", ONE, TWO, MISSING,
        ],
        &[1, 1, -1],
    )
    .await;
    let remaining = &[THIRD];
    expect_range(p, KEY, remaining).await;
    expect_pending(p, KEY, GROUP_A, CONSUMER_A, &[THREE]).await;
    // XACKDEL acknowledges the selected group, while KEEPREF leaves the
    // other group's two references to the deleted entries intact.
    expect_pending(p, KEY, GROUP_B, CONSUMER_B, &[ONE, TWO, THREE]).await;
    expect_group_read(p, KEY, GROUP_A, CONSUMER_A, "0-0", remaining).await;
    expect_group_read(
        p,
        KEY,
        GROUP_B,
        CONSUMER_B,
        "0-0",
        &[(ONE, None), (TWO, None), THIRD],
    )
    .await;
    expect_pending(p, KEY, GROUP_A, CONSUMER_A, &[THREE]).await;
    expect_pending(p, KEY, GROUP_B, CONSUMER_B, &[ONE, TWO, THREE]).await;
    expect_final_range(p, KEY, remaining).await;
}

async fn xackdel_delref(p: &mut Probe<'_>) {
    const KEY: &str = "streams:xackdel:delref";
    seed_three(p, KEY).await;
    read_all_in_both_groups(p, KEY).await;

    // The missing stream entry still has references in both PELs. DELREF
    // clears those references along with the live entry selected below.
    p.integer(&["XDEL", KEY, ONE], 1).await;
    expect_statuses(
        p,
        &[
            "XACKDEL", KEY, GROUP_A, "DELREF", "IDS", "3", ONE, TWO, MISSING,
        ],
        &[1, 1, -1],
    )
    .await;
    let remaining = &[THIRD];
    expect_range(p, KEY, remaining).await;
    for (group, consumer) in [(GROUP_A, CONSUMER_A), (GROUP_B, CONSUMER_B)] {
        expect_pending(p, KEY, group, consumer, &[THREE]).await;
        expect_group_read(p, KEY, group, consumer, "0-0", remaining).await;
        expect_pending(p, KEY, group, consumer, &[THREE]).await;
    }
    expect_final_range(p, KEY, remaining).await;
}

async fn xackdel_acked(p: &mut Probe<'_>) {
    const KEY: &str = "streams:xackdel:acked";
    seed_three(p, KEY).await;
    expect_group_read(p, KEY, GROUP_A, CONSUMER_A, ">", &[FIRST, SECOND]).await;
    expect_group_read(p, KEY, GROUP_B, CONSUMER_B, ">", &[FIRST]).await;

    // The command acknowledges A's pending IDs, but B still has ID 1
    // pending and has not yet reached IDs 2 or 3.
    expect_statuses(
        p,
        &[
            "XACKDEL", KEY, GROUP_A, "ACKED", "IDS", "4", ONE, TWO, THREE, MISSING,
        ],
        &[2, 2, -1, -1],
    )
    .await;
    let all = &[FIRST, SECOND, THIRD];
    expect_range(p, KEY, all).await;
    expect_pending(p, KEY, GROUP_A, CONSUMER_A, &[]).await;
    expect_pending(p, KEY, GROUP_B, CONSUMER_B, &[ONE]).await;

    expect_group_read(p, KEY, GROUP_B, CONSUMER_B, ">", &[SECOND, THIRD]).await;
    expect_group_read(p, KEY, GROUP_A, CONSUMER_A, ">", &[THIRD]).await;
    expect_pending(p, KEY, GROUP_A, CONSUMER_A, &[THREE]).await;
    expect_pending(p, KEY, GROUP_B, CONSUMER_B, &[ONE, TWO, THREE]).await;

    // B can now delete IDs 1 and 2, but ID 3 remains pending in A.
    expect_statuses(
        p,
        &[
            "XACKDEL", KEY, GROUP_B, "ACKED", "IDS", "3", ONE, TWO, THREE,
        ],
        &[1, 1, 2],
    )
    .await;
    expect_range(p, KEY, &[THIRD]).await;
    expect_pending(p, KEY, GROUP_A, CONSUMER_A, &[THREE]).await;
    expect_pending(p, KEY, GROUP_B, CONSUMER_B, &[]).await;

    expect_statuses(
        p,
        &["XACKDEL", KEY, GROUP_A, "ACKED", "IDS", "1", THREE],
        &[1],
    )
    .await;
    expect_pending(p, KEY, GROUP_A, CONSUMER_A, &[]).await;
    expect_pending(p, KEY, GROUP_B, CONSUMER_B, &[]).await;
    expect_final_range(p, KEY, &[]).await;
}
