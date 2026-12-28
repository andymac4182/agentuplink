//! Exercise the serialized arguments directly. Neither client takes a
//! serde::Serialize object or normalizes single results to Vec<Option<T>>.
use super::*;

const DOC: &str = r#"JSON.SET s $ {"v":[9,6,4,6],"z":{"v":"new"},"w":{"v":2}}"#;

fn partial(first: Value) -> Value {
    Array(vec![first, Bulk(None), Bulk(None)])
}

#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn arrays() {
    let server = Redis::modules(&["rejson"]).await;
    let l = server.lane().await;
    check(
        &l,
        &[
            (
                r#"JSON.SET s $ {"v":[9],"z":{"v":[8,7]},"w":{"v":2}}"#,
                ok(),
            ),
            ("JSON.ARRAPPEND s .v 5", Int(2)),
            (
                "JSON.ARRAPPEND s $..v 4",
                Array(vec![Int(3), Int(3), Bulk(None)]),
            ),
            ("JSON.GET s $..v", bulk("[[9,5,4],[8,7,4],2]")),
            (
                r#"JSON.SET s $ {"v":[9,6,4,6],"z":{"v":[1,2]},"w":{"v":2}}"#,
                ok(),
            ),
            ("JSON.ARRINDEX s .v 6", Int(1)),
            (
                "JSON.ARRINDEX s $..v 6",
                Array(vec![Int(1), Int(-1), Bulk(None)]),
            ),
            (DOC, ok()),
            ("JSON.ARRINDEX s .v 6 2 4", Int(3)),
            ("JSON.ARRINDEX s $..v 6 2 4", partial(Int(3))),
            ("JSON.ARRLEN s .v", Int(4)),
            ("JSON.ARRLEN s $..v", partial(Int(4))),
            ("JSON.ARRINSERT s .v 2 1", Int(5)),
            ("JSON.ARRINSERT s $..v 0 7", partial(Int(6))),
            ("JSON.GET s .v", bulk("[7,9,6,1,4,6]")),
            (DOC, ok()),
            ("JSON.ARRPOP s .v -1", bulk("6")),
            ("JSON.ARRPOP s $..v -1", partial(bulk("4"))),
            (DOC, ok()),
            ("JSON.ARRTRIM s .v 1 2", Int(2)),
            ("JSON.ARRTRIM s $..v 1 2", partial(Int(1))),
            ("JSON.GET s .v", bulk("[4]")),
        ],
    )
    .await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn paths() {
    let server = Redis::modules(&["rejson"]).await;
    let l = server.lane().await;
    check(
        &l,
        &[
            (DOC, ok()),
            ("JSON.GET s .v", bulk("[9,6,4,6]")),
            ("JSON.GET s $..v", bulk(r#"[[9,6,4,6],"new",2]"#)),
        ],
    )
    .await;
    // Object property order is immaterial. Require exactly these three
    // fields, preserving array order and the wrapper on mixed path styles.
    let got = run(&l, "JSON.GET s .z.v $..v .w").await;
    let fields = [
        r#"".z.v":["new"]"#,
        r#""$..v":[[9,6,4,6],"new",2]"#,
        r#"".w":[{"v":2}]"#,
    ];
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    assert!(
        orders
            .iter()
            .any(|order| got == bulk(format!("{{{}}}", order.map(|i| fields[i]).join(","))))
    );
    check(
        &l,
        &[
            ("JSON.CLEAR s .v", Int(1)),
            ("JSON.CLEAR s $..v", Int(1)),
            ("JSON.GET s $..v", bulk(r#"[[],"new",0]"#)),
            (DOC, ok()),
            ("JSON.DEL s .v", Int(1)),
            ("JSON.DEL s $..v", Int(2)),
            ("JSON.GET s $..v", bulk("[]")),
            (
                r#"JSON.MSET a $ {"v":5,"z":{"v":8,"w":null}} b $ {"v":9,"z":{"v":12,"w":null}}"#,
                ok(),
            ),
            (
                "JSON.MGET a b c .v",
                Array(vec![bulk("5"), bulk("9"), Bulk(None)]),
            ),
            (
                "JSON.MGET a b c $..v",
                Array(vec![bulk("[5,8]"), bulk("[9,12]"), Bulk(None)]),
            ),
        ],
    )
    .await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn mixed() {
    let server = Redis::modules(&["rejson"]).await;
    let l = server.lane().await;
    let string_result = |n| Array(vec![Bulk(None), Int(n), Bulk(None)]);
    check(
        &l,
        &[
            (r#"JSON.SET s $ {"v":10,"z":{"v":"abc"},"w":{"v":3}}"#, ok()),
            ("JSON.NUMINCRBY s .v 2", bulk("12")),
            ("JSON.NUMINCRBY s $..v 2", bulk("[14,null,5]")),
            ("JSON.STRLEN s .z.v", Int(3)),
            ("JSON.STRLEN s $..v", string_result(3)),
            (r#"JSON.STRAPPEND s .z.v "def""#, Int(6)),
            (r#"JSON.STRAPPEND s $..v "ghi""#, string_result(9)),
            (r#"JSON.SET s $ {"v":[9],"z":{"v":{"x":1,"y":2}}}"#, ok()),
            ("JSON.OBJKEYS s .z.v", list(&["x", "y"])),
            (
                "JSON.OBJKEYS s $..v",
                Array(vec![Bulk(None), list(&["x", "y"])]),
            ),
            (r#"JSON.SET s $ {"v":{"x":1,"y":2,"z":{"v":4}}}"#, ok()),
            ("JSON.OBJLEN s .v", Int(3)),
            ("JSON.OBJLEN s $..v", Array(vec![Int(3), Bulk(None)])),
            (
                r#"JSON.SET s $ {"v":true,"z":{"v":"new"},"w":{"v":true}}"#,
                ok(),
            ),
            ("JSON.TOGGLE s .v", bulk("false")),
            (
                "JSON.TOGGLE s $..v",
                Array(vec![Int(1), Bulk(None), Int(0)]),
            ),
            (
                r#"JSON.SET s $ {"v":true,"z":{"v":"text"},"w":{"v":17}}"#,
                ok(),
            ),
            ("JSON.TYPE s .v", bulk("boolean")),
            ("JSON.TYPE s $..v", list(&["boolean", "string", "integer"])),
            (r#"JSON.SET s $ [null,true,7,2.5,[],{},"text"]"#, ok()),
            (
                "JSON.TYPE s $[*]",
                list(&[
                    "null", "boolean", "integer", "number", "array", "object", "string",
                ]),
            ),
        ],
    )
    .await;
    for value in [bulk("invalid"), Simple(b"invalid".to_vec()), Bulk(None)] {
        types::compare(value).await;
    }
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn condition() {
    let server = Redis::modules(&["rejson"]).await;
    let l = server.lane().await;
    check(
        &l,
        &[
            (r#"JSON.SET base $ {"a":9,"b":[1,7]}"#, ok()),
            ("JSON.GET base $", bulk(r#"[{"a":9,"b":[1,7]}]"#)),
            (r#"JSON.SET s $ {"v":5} XX"#, Bulk(None)),
            ("EXISTS s", Int(0)),
            (r#"JSON.SET s $ {"v":5} NX"#, ok()),
            ("EXISTS s", Int(1)),
            (r#"JSON.SET s $ {"v":8} NX"#, Bulk(None)),
            ("JSON.GET s $.v", bulk("[5]")),
            (r#"JSON.SET s $ {"v":8} XX"#, ok()),
            ("JSON.GET s $.v", bulk("[8]")),
            ("JSON.SET arr $ [4.0,1.0] XX FPHA FP32", Bulk(None)),
            ("EXISTS arr", Int(0)),
            ("JSON.SET arr $ [4.0,1.0] NX FPHA FP32", ok()),
            ("JSON.GET arr $", bulk("[[4.0,1.0]]")),
        ],
    )
    .await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn precision() {
    let server = Redis::modules(&["rejson"]).await;
    let l = server.lane().await;
    for precision in ["FP16", "FP32", "FP64", "BF16"] {
        assert_eq!(
            run(
                &l,
                &format!("JSON.SET s $ [3.0,0.25,-4.5] FPHA {precision}")
            )
            .await,
            ok()
        );
        assert_eq!(run(&l, "JSON.GET s $").await, bulk("[[3.0,0.25,-4.5]]"));
    }
    for (format, input, want) in [
        ("FP32", "[]", "[[]]"),
        ("FP16", "[65504.0]", "[[65504.0]]"),
        ("FP32", "[3.4e38]", "[[3.4e38]]"),
        ("BF16", "[1048576.0]", "[[1048576.0]]"),
        ("FP32", "[1e-10,6.022e23]", "[[1e-10,6.022e23]]"),
        ("BF16", "[100.7,3.141592]", "[[100.5,3.14]]"),
        ("FP16", "[1.0009,3.141592]", "[[1.001,3.14]]"),
        (
            "BF16",
            "[[7.0,100.7],[3.141592,5.0]]",
            "[[[7.0,100.5],[3.14,5.0]]]",
        ),
        (
            "FP16",
            r#"{"bias":[0.25,0.5],"values":[4.0,3.0,5.0]}"#,
            r#"[{"bias":[0.25,0.5],"values":[4.0,3.0,5.0]}]"#,
        ),
        ("FP32", "2.25", "[2.25]"),
    ] {
        assert_eq!(
            run(&l, &format!("JSON.SET s $ {input} FPHA {format}")).await,
            ok()
        );
        assert_eq!(run(&l, "JSON.GET s $").await, bulk(want));
    }
    server.close().unwrap();
}

async fn refused(l: &Lane, line: &str, reason: &[u8]) {
    let Err(failure) = l.0.run(request(&[args(line)]), end()).await else {
        panic!("expected rejection")
    };
    assert_eq!(failure.sent(), transport::Sent::Answered);
    let detail = failure.server().unwrap();
    // Free-form module messages have no uppercase Redis code.
    assert_eq!(detail.code(), None);
    assert!(detail.line().text().starts_with(reason));
    assert_eq!(run(l, "EXISTS absent").await, Int(0));
}

#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn overflow() {
    let server = Redis::modules(&["rejson"]).await;
    let l = server.lane().await;
    refused(&l, "JSON.SET absent $ {null:3}", b"key must be a string").await;
    for input in [
        "[70000.0]",
        "[1.0,70000.0,5.0]",
        "[[1.0,3.0],[70000.0,2.0]]",
    ] {
        refused(
            &l,
            &format!("JSON.SET absent $ {input} FPHA FP16"),
            b"value out of range for F16",
        )
        .await;
    }
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn replies() {
    let plain = Redis::start().await;
    let p = plain.lane().await;
    assert_eq!(run(&p, "SET x 3").await, ok());
    assert_eq!(
        group(&p, &["PING", "SET x 9", "JSON.GET x .n", "GET x"]).await,
        [Simple(b"PONG".to_vec()), ok(), rejected("ERR"), bulk("9")]
    );

    let server = Redis::modules(&["rejson"]).await;
    let mut c = transaction::Exclusive::new(&server).await;
    c.expect("SET x 3", ok()).await;
    c.expect(r#"JSON.SET y $ {"n":"item"}"#, ok()).await;
    c.expect("MULTI", ok()).await;
    for line in [
        "PING",
        "SET x 9",
        "JSON.GET x .n",
        "JSON.GET x .n",
        "JSON.GET y .n",
        "JSON.GET y .missing",
        "GET x",
    ] {
        c.expect(line, Simple(b"QUEUED".to_vec())).await;
    }
    let reply = c
        .lease
        .run(transport::Request::new("EXEC"), end())
        .await
        .unwrap();
    let transport::Value::Array(values) = reply.value() else {
        panic!("expected EXEC array")
    };
    let rows: Vec<_> = values.collect();
    assert_eq!(rows.len(), 7);
    assert_eq!(adapter::owned(rows[0]), Simple(b"PONG".to_vec()));
    assert_eq!(adapter::owned(rows[1]), ok());
    for row in &rows[2..4] {
        let transport::Value::Error(message) = row else {
            panic!("expected wrong key type")
        };
        assert!(
            message
                .text()
                .starts_with(b"Existing key has wrong Redis type")
        );
        assert_eq!(message.code(), None);
    }
    assert_eq!(adapter::owned(rows[4]), bulk(r#""item""#));
    let transport::Value::Error(message) = rows[5] else {
        panic!("expected path error")
    };
    assert_eq!(message.code(), Some("ERR"));
    assert_eq!(adapter::owned(rows[6]), bulk("9"));
    c.expect("GET x", bulk("9")).await;
    server.close().unwrap();
    plain.close().unwrap();
}
