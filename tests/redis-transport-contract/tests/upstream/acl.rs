use super::*;

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn catalogue() {
    let redis = Redis::start().await;
    let lane = redis.lane().await;
    assert_eq!(run(&lane, "ACL WHOAMI").await, bulk("default"));
    assert!(!array(run(&lane, "ACL HELP").await).is_empty());
    for (line, expected) in [
        (
            "ACL CAT",
            "keyspace read write set sortedset list hash string bitmap hyperloglog geo stream pubsub admin fast slow blocking dangerous connection transaction scripting",
        ),
        ("ACL CAT hyperloglog", "pfmerge pfcount pfselftest pfadd"),
    ] {
        let values = array(run(&lane, line).await);
        for item in expected.split_whitespace() {
            assert!(values.contains(&bulk(item)), "{item}");
        }
    }
    for (line, len) in [("ACL GENPASS", 64), ("ACL GENPASS 1024", 256)] {
        // Inspect the shape only. No value is logged, stored or used.
        let generated = bytes(run(&lane, line).await);
        assert_eq!(generated.len(), len);
        assert!(generated.iter().all(u8::is_ascii_hexdigit));
    }
    redis.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn log() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    assert_eq!(run(&lane, "ACL LOG 1").await, Array(vec![]));
    for name in ["fixture-a", "fixture-b"] {
        setup::login_error(&server, name, &setup::synthetic(), 0, "WRONGPASS").await;
    }
    let entries = array(run(&lane, "ACL LOG 2").await);
    assert_eq!(entries.len(), 2);
    for (entry, user) in entries.iter().zip(["fixture-b", "fixture-a"]) {
        assert_eq!(field(entry, "reason"), &bulk("auth"));
        assert_eq!(field(entry, "username"), &bulk(user));
        assert_eq!(field(entry, "count"), &Int(1));
    }
    check(
        &lane,
        &[("ACL LOG RESET", ok()), ("ACL LOG 1", Array(vec![]))],
    )
    .await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn selector() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    check(
        &lane,
        &[
            ("ACL SETUSER writer on +set ~*", ok()),
            ("ACL DRYRUN writer SET a v", ok()),
            (
                "ACL DRYRUN writer GET a",
                bulk("User writer has no permissions to run the 'get' command"),
            ),
            ("EXISTS a", Int(0)),
        ],
    )
    .await;
    let invalid = transport::Request::new("ACL").args([
        "SETUSER",
        "invalid",
        "on",
        "nocommands",
        r#"(+get "~two words")"#,
    ]);
    let Err(e) = lane.0.run(invalid, end()).await else {
        panic!("bad selector accepted")
    };
    assert!(
        e.server().unwrap().line().text()
            == br#"ERR Error in ACL SETUSER modifier '(+get "~two words")': Syntax error"#
    );
    assert!(!array(run(&lane, "ACL USERS").await).contains(&bulk("invalid")));
    assert_eq!(
        raw(
            &lane,
            &[
                b"ACL",
                b"SETUSER",
                b"scoped",
                b"on",
                b"nocommands",
                "(+get ~café)".as_bytes()
            ]
        )
        .await,
        Ok(ok())
    );
    check(
        &lane,
        &[
            ("ACL DRYRUN scoped GET café", ok()),
            (
                "ACL DRYRUN scoped GET other",
                bulk("User scoped has no permissions to access the 'other' key"),
            ),
            (
                "ACL DRYRUN scoped SET x y",
                bulk("User scoped has no permissions to run the 'set' command"),
            ),
        ],
    )
    .await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn info() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    let pw = setup::synthetic();
    let pass = format!(">{pw}");
    let rules = [
        "SETUSER",
        "worker",
        "on",
        "resetchannels",
        "+@all",
        "-@dangerous",
        "+keys",
        "-info",
        "-select",
        &pass,
        "~queue:{public}:*",
        "~queue:{one}:*",
        "~workers:*",
        "&jobs",
    ];
    let update = transport::Request::new("ACL").args(rules);
    assert!(!format!("{update:?}").contains(&pw));
    assert!(matches!(
        lane.0.run(update, end()).await.unwrap().value(),
        transport::Value::Status(b"OK")
    ));
    let info = run(&lane, "ACL GETUSER worker").await;
    assert_eq!(field(&info, "flags"), &list(&["on", "sanitize-payload"]));
    let secrets = field(&info, "passwords");
    assert!(
        matches!(secrets,Array(items) if matches!(&items[..],[Bulk(Some(s))] if s.len()==64 && s.iter().all(u8::is_ascii_hexdigit)))
    );
    assert_eq!(
        field(&info, "commands"),
        &bulk("+@all -@dangerous +keys -info -select")
    );
    assert_eq!(
        field(&info, "keys"),
        &bulk("~queue:{public}:* ~queue:{one}:* ~workers:*")
    );
    assert_eq!(field(&info, "channels"), &bulk("&jobs"));
    assert_eq!(field(&info, "selectors"), &Array(vec![]));
    // Keep -info and -select intact. The default user on this fixture
    // proves the child on the socket before AUTH selects the worker.
    let factory = server.before_auth(transport::Login {
        user: Some("worker".into()),
        password: Some(pw.clone()),
        database: 0,
    });
    assert!(!format!("{factory:?}").contains(&pw));
    let verified = factory.connect(end()).await.unwrap();
    let worker = Lane::from(verified);
    expect_error(&worker, "INFO server", "NOPERM").await;
    check(
        &worker,
        &[
            ("SET queue:{one}:a v", ok()),
            ("GET queue:{one}:a", bulk("v")),
        ],
    )
    .await;
    expect_error(&worker, "GET elsewhere", "NOPERM").await;
    assert_eq!(
        raw(
            &lane,
            &[
                b"ACL",
                b"SETUSER",
                b"example",
                b"on",
                b"nopass",
                b"+get",
                b"~*",
                b"&*",
                b"(+set ~specific)"
            ]
        )
        .await,
        Ok(ok())
    );
    let info = run(&lane, "ACL GETUSER example").await;
    assert_eq!(
        field(&info, "flags"),
        &list(&["on", "nopass", "sanitize-payload"])
    );
    assert_eq!(field(&info, "passwords"), &Array(vec![]));
    assert_eq!(field(&info, "commands"), &bulk("-@all +get"));
    assert_eq!(field(&info, "keys"), &bulk("~*"));
    assert_eq!(field(&info, "channels"), &bulk("&*"));
    let Array(selectors) = field(&info, "selectors") else {
        panic!("missing selectors")
    };
    assert_eq!(selectors.len(), 1);
    assert_eq!(field(&selectors[0], "commands"), &bulk("-@all +set"));
    assert_eq!(field(&selectors[0], "keys"), &bulk("~specific"));
    assert_eq!(field(&selectors[0], "channels"), &bulk(""));
    check(
        &lane,
        &[
            ("ACL DELUSER worker example", Int(2)),
            ("ACL GETUSER worker", Bulk(None)),
        ],
    )
    .await;
    server.close().unwrap();
}
