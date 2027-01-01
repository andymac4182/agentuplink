//! Script transaction replies on the peer of a real one-connection pool.

use super::*;
use crate::{Sent, Value};
use tokio::time::timeout_at;

async fn exchange(
    lease: &mut Leased<DuplexStream, ()>,
    peer: &mut DuplexStream,
    commands: &[&str],
    answers: &[u8],
) -> Result<Reply, Error> {
    let mut request: Option<Request> = None;
    let mut wire = String::new();
    for command in commands {
        let mut words = command.split(' ');
        let name = words.next().unwrap();
        let begun = match request {
            None => Request::new(name),
            Some(group) => group.and(name),
        };
        request = Some(begun.args(words));
        wire.push_str(&format!("*{}\r\n", command.split(' ').count()));
        for word in command.split(' ') {
            wire.push_str(&format!("${}\r\n{word}\r\n", word.len()));
        }
    }
    let deadline = Instant::now() + Duration::from_secs(1);
    let peer = async {
        let mut received = vec![0; wire.len()];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(received, wire.as_bytes());
        peer.write_all(answers).await.unwrap();
    };
    let command = lease.run(request.unwrap(), deadline);
    let (reply, ()) = timeout_at(deadline, async { tokio::join!(command, peer) })
        .await
        .unwrap();
    reply
}

#[tokio::test(start_paused = true)]
async fn failed_discard_and_queued_unwatch_require_a_new_connection() {
    let (leases, owner, mut peers) = pool(1, 1);
    let worker = tokio::spawn(owner.run());
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut lease = leases.lease(deadline).await.unwrap();
    let mut peer = peers.try_recv().unwrap();
    let reply = exchange(
        &mut lease,
        &mut peer,
        &["MULTI", "DISCARD extra", "UNWATCH"],
        b"+OK\r\n-ERR wrong arguments\r\n+QUEUED\r\n",
    )
    .await
    .unwrap();
    let mut values = reply.values();
    assert!(matches!(values.next(), Some(Value::Status(b"OK"))));
    assert!(matches!(values.next(), Some(Value::Error(line)) if line.code() == Some("ERR")));
    assert!(matches!(values.next(), Some(Value::Status(b"QUEUED"))));
    assert!(values.next().is_none());
    drop(lease);
    let next = leases.lease(deadline).await.unwrap();
    assert_eq!(next.connection.as_ref().unwrap().generation(), 2);
    expect_eof(&mut peer);
    drop((next, leases));
    worker.await.unwrap();
}

async fn check_reuse(steps: &[(&[&str], &[u8])], clean: bool) {
    let (leases, owner, mut peers) = pool(1, 1);
    let worker = tokio::spawn(owner.run());
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut lease = leases.lease(deadline).await.unwrap();
    let mut peer = peers.try_recv().unwrap();
    for &(commands, answers) in steps {
        let result = exchange(&mut lease, &mut peer, commands, answers).await;
        if commands.len() == 1 && answers.starts_with(b"-") {
            assert_eq!(result.unwrap_err().sent(), Sent::Answered);
        } else {
            assert_eq!(result.unwrap().values().count(), commands.len());
        }
    }
    drop(lease);
    let next = leases.lease(deadline).await.unwrap();
    assert_eq!(
        next.connection.as_ref().unwrap().generation(),
        if clean { 1 } else { 2 },
        "{steps:?}"
    );
    if !clean {
        expect_eof(&mut peer);
    }
    drop((next, leases));
    worker.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn terminal_replies_apply_only_to_their_own_command() {
    check_reuse(&[(&["MULTI"], b"+QUEUED\r\n")], false).await;
    check_reuse(&[(&["WATCH k"], b"-ERR unknown\r\n")], false).await;
    for (command, reply, clean) in [
        ("EXEC", "*0\r\n", true),
        ("exec", "*-1\r\n", true),
        ("EXEC", "*2\r\n-ERR command\r\n*1\r\n:3\r\n", true),
        ("EXEC", "-EXECABORT discarded\r\n", true),
        ("EXEC", "-EXECABORTED other\r\n", false),
        ("EXEC", "-ERR unknown\r\n", false),
        ("EXEC", "+QUEUED\r\n", false),
        ("EXEC", "+OK\r\n", false),
        ("EXEC", "$-1\r\n", false),
        ("DISCARD", "+OK\r\n", true),
        ("DISCARD", "-EXECABORT discarded\r\n", false),
        ("DISCARD", "+QUEUED\r\n", false),
        ("DISCARD", "*0\r\n", false),
        ("UNWATCH", "+OK\r\n", false),
        ("UNWATCH", "+QUEUED\r\n", false),
    ] {
        check_reuse(
            &[
                (&["WATCH k", "MULTI"], b"+OK\r\n+OK\r\n"),
                (&[command], reply.as_bytes()),
            ],
            clean,
        )
        .await;
    }
    for (reply, clean) in [
        ("+OK", true),
        ("+QUEUED", false),
        ("-ERR failed", false),
        ("-EXECABORT discarded", false),
    ] {
        check_reuse(
            &[(
                &["WATCH k", "UNWATCH"],
                format!("+OK\r\n{reply}\r\n").as_bytes(),
            )],
            clean,
        )
        .await;
    }
}

#[tokio::test(start_paused = true)]
async fn ordered_transaction_results_span_pipeline_and_request_boundaries() {
    check_reuse(
        &[
            (&["WATCH k"], b"+OK\r\n"),
            (&["GET k"], b"$-1\r\n"),
            (
                &["MULTI", "SET k v", "EXEC"],
                b"+OK\r\n+QUEUED\r\n*1\r\n+OK\r\n",
            ),
        ],
        true,
    )
    .await;
    check_reuse(
        &[
            (&["watch k"], b"+OK\r\n"),
            (&["multi"], b"+OK\r\n"),
            (&["exec"], b"*0\r\n"),
        ],
        true,
    )
    .await;
    check_reuse(
        &[(
            &["MULTI", "EXEC", "MULTI", "EXEC"],
            b"+OK\r\n*0\r\n+OK\r\n*0\r\n",
        )],
        true,
    )
    .await;
    check_reuse(
        &[(
            &["MULTI", "EXEC", "WATCH k"],
            b"+OK\r\n*1\r\n-ERR command\r\n+OK\r\n",
        )],
        false,
    )
    .await;
    check_reuse(
        &[
            (
                &["MULTI", "EXEC extra", "UNWATCH"],
                b"+OK\r\n-ERR arguments\r\n+QUEUED\r\n",
            ),
            (&["DISCARD"], b"+OK\r\n"),
        ],
        true,
    )
    .await;
    check_reuse(
        &[(
            &["MULTI", "DISCARD extra", "UNWATCH", "EXEC", "PING"],
            b"+OK\r\n-ERR arguments\r\n+QUEUED\r\n-EXECABORT discarded\r\n+PONG\r\n",
        )],
        true,
    )
    .await;
    check_reuse(
        &[(
            &["MULTI", "MULTI", "UNWATCH"],
            b"+OK\r\n-ERR nested\r\n+QUEUED\r\n",
        )],
        false,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn long_pipelines_keep_control_positions_after_nested_replies() {
    let mut commands = vec!["GET k"; 20];
    commands.extend(["MULTI", "DISCARD extra", "UNWATCH"]);
    let mut answers = "*2\r\n*1\r\n:1\r\n-ERR nested\r\n".repeat(20);
    answers.push_str("+OK\r\n-ERR arguments\r\n+QUEUED\r\n");
    check_reuse(&[(&commands, answers.as_bytes())], false).await;
    commands.push("EXEC");
    answers.push_str("*-1\r\n");
    check_reuse(&[(&commands, answers.as_bytes())], true).await;
}
