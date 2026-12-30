use super::*;

// These are public cache identifiers returned by SCRIPT LOAD for these exact
// test programs. Neither client computes them. A changed source must be
// accompanied by a new identifier and pass the warm EVALSHA assertions.
#[derive(Clone, Copy)]
struct Program(&'static str, &'static str);

impl Program {
    async fn invoke(self, lane: &Lane, keys: &[&str], values: &[&str]) -> Result<Value, Error> {
        let Self(hash, source) = self;
        #[cfg(feature = "transport")]
        return lane
            .0
            .script(transport::Script { source, hash }, keys, values, end())
            .await
            .map(|r| adapter::owned(r.value()))
            .map_err(failure);
        #[cfg(not(feature = "transport"))]
        fixture::Script::new(hash.as_bytes(), source.as_bytes())
            .query_view_before(lane, keys, values, end())
            .await
            .map(|r| r.view().into_owned())
    }
}

const ADD: Program = Program(
    "59a0a3094bf43c2019bd70df175973a8d8e9fcd6",
    "local n=tonumber(ARGV[1]) return n + tonumber(ARGV[2])",
);
const WRITE: Program = Program(
    "6157930243a833c4b67b9623843a6f700e0339ac",
    "local k=KEYS[1] return redis.call('set',k,ARGV[1])",
);
const READ: Program = Program(
    "b1288a7f8c0e877cd047b44ac2b59515d6b45248",
    "local k=KEYS[1] return redis.call('get',k)",
);
const BOTH: Program = Program(
    "f14db5497e0c78b3b20f9fe3ade6cbc426235c8a",
    "local k=KEYS[1] redis.call('set',k,ARGV[1]) return redis.call('get',k)",
);
const KEYS: Program = Program("d3ed5fff0309732dcbcea78573fd99627f2feee9", "return KEYS");

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn write_and_read() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    for value in ["first", "a b\0c"] {
        assert_eq!(WRITE.invoke(&lane, &["k"], &[value]).await, Ok(ok()));
        assert_eq!(READ.invoke(&lane, &["k"], &[]).await, Ok(bulk(value)));
        assert_eq!(KEYS.invoke(&lane, &["k"], &[]).await, Ok(list(&["k"])));
        #[cfg(feature = "transport")]
        {
            let matching = Program(
                "e56b321bd0e6623503dea5d9f957fd0222a3733b",
                "local matches=redis.call('keys','k*') return matches",
            );
            assert_eq!(matching.invoke(&lane, &[], &[]).await, Ok(list(&["k"])));
        }
    }
    assert_eq!(
        BOTH.invoke(&lane, &["k"], &["shared"]).await,
        Ok(bulk("shared"))
    );
    assert_eq!(
        raw(&lane, &[b"EVAL", BOTH.1.as_bytes(), b"1", b"k", b"raw"]).await,
        Ok(bulk("raw"))
    );
    assert_eq!(
        raw(&lane, &[b"EVALSHA", BOTH.0.as_bytes(), b"1", b"k", b"warm"]).await,
        Ok(bulk("warm"))
    );
    let mixed = Program(
        "f49db6d0dd372e845221fe88b0d2cf3da60c5b3d",
        "local v=redis.call('get',KEYS[1]) return {v,ARGV[1]}",
    );
    assert_eq!(
        mixed.invoke(&lane, &["k"], &["42"]).await,
        Ok(list(&["warm", "42"]))
    );
    let nested = Program(
        "4f19238fc8d6b02a5a0dbb980dff5855478b219b",
        "return {12,ARGV[1],true,false,{KEYS[1]}}",
    );
    assert_eq!(
        nested.invoke(&lane, &["k"], &["text"]).await,
        Ok(Array(vec![
            Int(12),
            bulk("text"),
            Int(1),
            Bulk(None),
            list(&["k"])
        ]))
    );
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn cold_pipeline() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    let calls = [
        args(&format!("EVALSHA {} 0 1 2", ADD.0)),
        args(&format!("EVALSHA {} 0 2 3", ADD.0)),
    ];
    assert_eq!(
        command(&lane, &format!("EVALSHA {} 0 1 2", ADD.0)).await,
        Err(Error::Server("NOSCRIPT".into()))
    );
    assert_eq!(
        pipeline(&lane, &calls).await.unwrap(),
        [rejected("NOSCRIPT"), rejected("NOSCRIPT")]
    );
    #[cfg(feature = "transport")]
    {
        let load = vec![
            b"SCRIPT".to_vec(),
            b"LOAD".to_vec(),
            ADD.1.as_bytes().to_vec(),
        ];
        let with_load = [load.clone(), calls[0].clone(), calls[1].clone()];
        assert_eq!(
            pipeline(&lane, &with_load).await.unwrap(),
            [bulk(ADD.0), Int(3), Int(5)]
        );
        assert_eq!(lane.query_before(&load, end()).await, Ok(bulk(ADD.0)));
        check(
            &lane,
            &[
                (&format!("SCRIPT EXISTS {}", ADD.0), Array(vec![Int(1)])),
                ("SCRIPT FLUSH SYNC", ok()),
                (&format!("SCRIPT EXISTS {}", ADD.0), Array(vec![Int(0)])),
            ],
        )
        .await;
    }
    assert_eq!(ADD.invoke(&lane, &[], &["1", "2"]).await, Ok(Int(3)));
    assert_eq!(pipeline(&lane, &calls).await.unwrap(), [Int(3), Int(5)]);
    assert_eq!(ADD.invoke(&lane, &[], &["2", "3"]).await, Ok(Int(5)));
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn no_replay() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    let fails = Program(
        "ef5f733b5910851b047e5a7ecc32f34244193831",
        "redis.call('incr',KEYS[1]) return redis.error_reply('ERR stopped')",
    );
    for expected in ["1", "2"] {
        assert_eq!(
            fails.invoke(&lane, &["effect"], &[]).await,
            Err(Error::Server("ERR".into()))
        );
        assert_eq!(run(&lane, "GET effect").await, bulk(expected));
    }
    server.close().unwrap();
}

#[tokio::test(start_paused = true)]
async fn packed() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    let (io, mut peer) = duplex(1024);
    let lane = open(io);
    let (got, ()) = tokio::join!(KEYS.invoke(&lane, &["apple"], &[]), async {
        let wire=b"*4\r\n$7\r\nEVALSHA\r\n$40\r\nd3ed5fff0309732dcbcea78573fd99627f2feee9\r\n$1\r\n1\r\n$5\r\napple\r\n";
        let mut actual = vec![0; wire.len()];
        peer.read_exact(&mut actual).await.unwrap();
        assert_eq!(actual, wire);
        peer.write_all(b"*1\r\n$5\r\napple\r\n").await.unwrap();
    });
    assert_eq!(got, Ok(list(&["apple"])));
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn lua_debug_yes_sync_and_no_use_bounded_owned_sessions() {
    use transport::{Request, ScriptDebugConfig, ScriptDebugEvent, ScriptDebugMode, Value as Resp};

    let server = Redis::start().await;
    for (mode, command) in [
        (ScriptDebugMode::Yes, "EVAL"),
        (ScriptDebugMode::Sync, "EVAL"),
        (ScriptDebugMode::Sync, "EVAL_RO"),
    ] {
        let factory = server.factory(transport::Login::default());
        let mut connection = factory.connect_exclusive(end()).await.unwrap();
        connection.script_debug(mode, end()).await.unwrap();
        let mut session = connection
            .eval_debug(
                Request::new(command).arg("return 1 + 2").arg("0"),
                ScriptDebugConfig::default(),
                end(),
            )
            .await
            .unwrap();
        assert!(matches!(
            session.next(end()).await.unwrap(),
            ScriptDebugEvent::Logs(_)
        ));
        session
            .command(Request::new("continue"), end())
            .await
            .unwrap();
        let ScriptDebugEvent::Finished {
            mode: finished_mode,
            terminal,
            reply,
        } = session.next(end()).await.unwrap()
        else {
            panic!("Lua debugger did not return its final EVAL reply");
        };
        assert_eq!(finished_mode, mode);
        assert!(matches!(
            terminal.messages().last(),
            Some(Resp::Status(b"<endsession>"))
        ));
        assert!(matches!(reply.value(), Resp::Integer(3)));
        drop(session);
        assert_eq!(
            connection.script_debug_status(),
            transport::ScriptDebugStatus::Complete(mode)
        );
        assert_eq!(
            connection
                .script_debug(ScriptDebugMode::No, end())
                .await
                .unwrap_err()
                .sent(),
            transport::Sent::No
        );
    }
    let factory = server.factory(transport::Login::default());
    let mut connection = factory.connect_exclusive(end()).await.unwrap();
    let script = connection
        .run(
            Request::new("SCRIPT").arg("LOAD").arg("return 1 + 2"),
            end(),
        )
        .await
        .unwrap();
    let Resp::Bulk(digest) = script.value() else {
        panic!("SCRIPT LOAD did not return the script identifier");
    };
    for command in ["EVALSHA", "EVALSHA_RO"] {
        let mode = ScriptDebugMode::Yes;
        connection.script_debug(mode, end()).await.unwrap();
        let mut session = connection
            .eval_debug(
                Request::new(command).arg(digest).arg("0"),
                ScriptDebugConfig::default(),
                end(),
            )
            .await
            .unwrap();
        let ScriptDebugEvent::Rejected {
            mode: rejected_mode,
            reply,
        } = session.next(end()).await.unwrap()
        else {
            panic!("debugging a digest should return one Redis error");
        };
        assert_eq!(rejected_mode, mode);
        assert!(matches!(reply.value(), Resp::Error(_)));
        drop(session);
        connection
            .script_debug(ScriptDebugMode::No, end())
            .await
            .unwrap();
        assert!(matches!(
            connection
                .run(Request::new(command).arg(digest).arg("0"), end())
                .await
                .unwrap()
                .value(),
            Resp::Integer(3)
        ));
    }
    drop(connection);
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn two_keys() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    let script = Program(
        "6219efc49b1d086b74666ee427488da27d87c338",
        "for i=1,2 do redis.call('set',KEYS[i],ARGV[i]) end return redis.call('mget',unpack(KEYS))",
    );
    let keys = ["{pair}x", "{pair}y"];
    assert_eq!(
        script.invoke(&lane, &keys, &["left", "right"]).await,
        Ok(list(&["left", "right"]))
    );
    assert_eq!(
        raw(
            &lane,
            &[
                b"EVAL",
                script.1.as_bytes(),
                b"2",
                b"{pair}x",
                b"{pair}y",
                b"up",
                b"down"
            ]
        )
        .await,
        Ok(list(&["up", "down"]))
    );
    assert_eq!(
        run(&lane, "MGET {pair}y {pair}x").await,
        list(&["down", "up"])
    );
    server.close().unwrap();
}
