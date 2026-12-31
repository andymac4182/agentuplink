//! Check stream configuration, producer deduplication and pending ownership.

use super::{Probe, array, bulk, entries, field, integer, stream};

const KEY: &str = "streams:metadata";
const GROUP: &str = "workers";

pub(super) async fn check(p: &mut Probe<'_>) {
    p.bulk(&["XADD", KEY, "1-0", "kind", "original"], "1-0")
        .await;
    if p.supports("XCFGSET") {
        p.status(
            &["XCFGSET", KEY, "IDMP-DURATION", "60", "IDMP-MAXSIZE", "6"],
            "OK",
        )
        .await;
        let info = p.run(&["XINFO", "STREAM", KEY]).await;
        assert_eq!(integer(field(info.value(), "idmp-duration")), 60);
        assert_eq!(integer(field(info.value(), "idmp-maxsize")), 6);
    }
    if p.supports("XIDMPRECORD") {
        p.status(&["XIDMPRECORD", KEY, "producer", "first", "1-0"], "OK")
            .await;
        p.bulk(
            &[
                "XADD",
                KEY,
                "IDMP",
                "producer",
                "first",
                "*",
                "kind",
                "replacement",
            ],
            "1-0",
        )
        .await;
        p.integer(&["XLEN", KEY], 1).await;
        let info = p.run(&["XINFO", "STREAM", KEY]).await;
        assert_eq!(integer(field(info.value(), "iids-duplicates")), 1);
    }
    if p.supports("XNACK") {
        check_pending_release(p).await;
    }

    p.status(
        &[
            "XSETID",
            KEY,
            "10-0",
            "ENTRIESADDED",
            "9",
            "MAXDELETEDID",
            "2-0",
        ],
        "OK",
    )
    .await;
    let info = p.run(&["XINFO", "STREAM", KEY]).await;
    assert_eq!(bulk(field(info.value(), "last-generated-id")), b"10-0");
    assert_eq!(bulk(field(info.value(), "max-deleted-entry-id")), b"2-0");
    assert_eq!(integer(field(info.value(), "entries-added")), 9);
    p.server_error(&["XADD", KEY, "3-0", "kind", "too-old"], "ERR")
        .await;
    let reply = p.run(&["XRANGE", KEY, "-", "+"]).await;
    entries(reply.value(), &[("1-0", &["kind", "original"])]);
}

async fn check_pending_release(p: &mut Probe<'_>) {
    p.status(&["XGROUP", "CREATE", KEY, GROUP, "0"], "OK").await;
    let read = p
        .run(&["XREADGROUP", "GROUP", GROUP, "first", "STREAMS", KEY, ">"])
        .await;
    stream(read.value(), KEY, &[("1-0", &["kind", "original"])]);
    p.integer(
        &["XNACK", KEY, GROUP, "SILENT", "IDS", "2", "1-0", "3-0"],
        1,
    )
    .await;
    let reply = p.run(&["XPENDING", KEY, GROUP, "-", "+", "10"]).await;
    let rows = array(reply.value());
    let [row] = rows.as_slice() else {
        panic!("XNACK should keep one pending stream entry");
    };
    let fields = array(*row);
    assert_eq!(fields.len(), 4);
    assert_eq!(bulk(fields[0]), b"1-0");
    assert_eq!(bulk(fields[1]), b"");
    assert_eq!(integer(fields[2]), -1);
    assert_eq!(integer(fields[3]), 0);

    p.array(
        &["XCLAIM", KEY, GROUP, "second", "0", "1-0", "JUSTID"],
        &["1-0"],
    )
    .await;
    p.integer(&["XACK", KEY, GROUP, "1-0"], 1).await;
}
