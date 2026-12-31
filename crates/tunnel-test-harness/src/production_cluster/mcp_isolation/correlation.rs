//! The same two principals deliberately reuse every request ID and progress
//! token. Only the route and the presence of protocol sessions vary.
use super::*;
use futures_util::future::join_all;

struct EchoBurst {
    answers: [usize; 2],
    exact: [bool; 2],
    misrouted: usize,
}

fn echo_matches(answer: &Answer, id: &str, arguments: &Value, token: Option<&str>) -> bool {
    let messages = answer.messages();
    let [message] = messages.as_slice() else {
        return false;
    };
    if answer.status != 200
        || message["jsonrpc"] != "2.0"
        || !id_matches(message, id)
        || message.get("method").is_some()
        || message.get("error").is_some()
        || message["result"]["isError"] == true
    {
        return false;
    }
    message["result"]["content"][0]["text"]
        .as_str()
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
        .is_some_and(|echoed| {
            echoed["arguments"] == *arguments
                && token.is_none_or(|expected| {
                    echoed["meta"]["progressToken"].as_str() == Some(expected)
                })
        })
}

/// The burst owns every request future. A failing or cancelled run cannot
/// detach a request and leave it racing the next case or fixture teardown.
async fn echo_burst(
    uri: &str,
    consumers: [&Consumer; 2],
    sessions: Option<[&str; 2]>,
) -> Result<EchoBurst> {
    let mut calls = Vec::with_capacity(CORRELATION_CALLS * 2);
    for id in COLLIDING_IDS {
        for (principal, consumer) in consumers.into_iter().enumerate() {
            calls.push(async move {
                let who = ["alice", "bob"][principal];
                let arguments = json!({"who": who, "id": id});
                let token = sessions.map(|_| format!("token-{id}"));
                let (headers, meta) = match sessions {
                    Some(sessions) => (
                        legacy_headers(Some(sessions[principal])),
                        json!({"progressToken": token}),
                    ),
                    None => (current_headers("echo"), current_meta()),
                };
                let body = call_body(id, "echo", &arguments, Some(meta));
                let answer = consumer
                    .send("POST", uri, &headers, body_stream(body))
                    .await;
                (
                    principal,
                    answer.map(|answer| echo_matches(&answer, id, &arguments, token.as_deref())),
                )
            });
        }
    }
    let mut burst = EchoBurst {
        answers: [0; 2],
        exact: [true; 2],
        misrouted: 0,
    };
    for (principal, result) in join_all(calls).await {
        burst.answers[principal] += 1;
        if !result? {
            burst.exact[principal] = false;
            burst.misrouted += 1;
        }
    }
    Ok(burst)
}

const PROGRESS_TOKEN: &str = "shared-progress-token";
const PROGRESS_ID: &str = "77";

async fn progress_pair(
    uri: &str,
    [alice, bob]: [&Consumer; 2],
    [alice_session, bob_session]: [&str; 2],
) -> Result<[bool; 2]> {
    async fn request(consumer: &Consumer, uri: &str, session: &str, steps: usize) -> Result<bool> {
        let body = call_body(
            PROGRESS_ID,
            "progress",
            &json!({"steps": steps}),
            Some(json!({"progressToken": PROGRESS_TOKEN})),
        );
        let answer = consumer
            .send(
                "POST",
                uri,
                &legacy_headers(Some(session)),
                body_stream(body),
            )
            .await?;
        Ok(progress_stream_matches(
            &answer,
            PROGRESS_ID,
            PROGRESS_TOKEN,
            steps,
        ))
    }
    // Crossed notifications are observable even though the IDs and tokens match.
    let (first, second) = tokio::join!(
        request(alice, uri, alice_session, 2),
        request(bob, uri, bob_session, 3),
    );
    Ok([first?, second?])
}

async fn end_session(consumer: &Consumer, uri: &str, session: &str) -> Result<bool> {
    let headers = [
        ("mcp-protocol-version", "2025-11-25"),
        (tunnel_mcp::headers::MCP_SESSION_ID, session),
    ];
    let deleted = consumer.send("DELETE", uri, &headers, empty()).await?;
    let after = consumer
        .send(
            "POST",
            uri,
            &legacy_headers(Some(session)),
            body_stream(call_body(
                "98",
                "echo",
                &json!({"phase": "after-delete"}),
                None,
            )),
        )
        .await?;
    Ok((200..300).contains(&deleted.status) && after.status == 404)
}

impl Gate<'_> {
    pub(super) async fn correlation(
        &mut self,
        alice: &Consumer,
        bob: &Consumer,
        alice_session: &str,
        bob_session: &str,
    ) -> Result<CorrelationEvidence> {
        let consumers = [alice, bob];
        let legacy_uri = self.uri(SERVICE_2025);
        let sessions = [alice_session, bob_session];
        let current = echo_burst(&self.uri(SERVICE_2026), consumers, None).await?;
        let legacy = echo_burst(&legacy_uri, consumers, Some(sessions)).await?;
        let progress = progress_pair(&legacy_uri, consumers, sessions).await?;

        // Unlike stdio, these two principal-bound sessions share one process.
        let http_uri = self.uri(SERVICE_HTTP_2025);
        let first = self.open_session(alice, &http_uri).await?;
        let second = self.open_session(bob, &http_uri).await?;
        let sessions = [first.as_str(), second.as_str()];
        let http = echo_burst(&http_uri, consumers, Some(sessions)).await?;
        let updates = progress_pair(&http_uri, consumers, sessions).await?;
        let mut ended = 0;
        for (consumer, session) in consumers.into_iter().zip(sessions) {
            ended += usize::from(end_session(consumer, &http_uri, session).await?);
        }

        let mut evidence = CorrelationEvidence {
            calls_per_principal: current
                .answers
                .into_iter()
                .chain(legacy.answers)
                .min()
                .unwrap_or_default(),
            sessionless_exact: current.exact == [true; 2],
            session_exact: legacy.exact == [true; 2],
            progress_exact: progress == [true; 2],
            answers: current.answers.into_iter().chain(legacy.answers).sum(),
            misrouted: current.misrouted + legacy.misrouted,
            streamable_http_sessions_distinct: first != second,
            streamable_http_calls_by_principal: http.answers,
            streamable_http_results_exact: http.exact,
            streamable_http_progress_exact: updates,
            streamable_http_answers: http.answers.iter().sum::<usize>() + updates.len(),
            streamable_http_misrouted: http.misrouted + updates.iter().filter(|ok| !**ok).count(),
            streamable_http_sessions_ended: ended,
            ..CorrelationEvidence::default()
        };
        // A genuine duplicate on one stdio session is refused while the first
        // is in flight: the same ID, and separately the same progress token.
        let held = call_body(
            "\"held\"",
            "gate",
            &json!({"label": "dup"}),
            Some(json!({"progressToken": "duplicate-token"})),
        );
        let uri = legacy_uri.clone();
        let session = alice_session.to_owned();
        let holder = {
            let consumer = alice.clone();
            tokio::spawn(async move {
                consumer
                    .send(
                        "POST",
                        &uri,
                        &legacy_headers(Some(&session)),
                        body_stream(held),
                    )
                    .await
            })
        };
        let mut holder = AbortOnDropHandle::new(holder);
        self.wait_hold_started("gatedup", "the duplicate-probe hold", &mut holder)
            .await?;
        let duplicate_id = alice
            .send(
                "POST",
                &legacy_uri,
                &legacy_headers(Some(alice_session)),
                body_stream(call_body(
                    "\"held\"",
                    "echo",
                    &json!({"duplicate": "id"}),
                    None,
                )),
            )
            .await?;
        evidence.duplicate_id_status = duplicate_id.status;
        let duplicate_token = alice
            .send(
                "POST",
                &legacy_uri,
                &legacy_headers(Some(alice_session)),
                body_stream(call_body(
                    "\"other\"",
                    "echo",
                    &json!({"duplicate": "token"}),
                    Some(json!({"progressToken": "duplicate-token"})),
                )),
            )
            .await?;
        evidence.duplicate_token_status = duplicate_token.status;
        std::fs::write(self.markers(SERVICE_2025).join("release-gatedup"), b"go")
            .map_err(HarnessError::Io)?;
        let released = timeout(WAIT, holder)
            .await
            .map_err(|_| HarnessError::Timeout("the duplicate-probe hold never released".into()))?
            .map_err(|error| HarnessError::Process(format!("hold join: {error}")))??;
        if released.status != 200 {
            return Err(HarnessError::Process(format!(
                "the duplicate-probe hold answered {}",
                released.status
            )));
        }
        Ok(evidence)
    }
}

/// Validate every progress update and the final response in one principal's
/// POST stream. The two principals intentionally share both
/// the JSON-RPC ID and token, while different step counts make crossed update
/// streams observable.
fn progress_stream_matches(answer: &Answer, id: &str, progress_token: &str, steps: usize) -> bool {
    if answer.status != 200 {
        return false;
    }
    let messages = answer.messages();
    if messages.len() != steps + 1 {
        return false;
    }
    let updates_match = messages
        .iter()
        .take(steps)
        .enumerate()
        .all(|(index, message)| {
            message["jsonrpc"] == "2.0"
                && message.get("id").is_none()
                && message["method"] == "notifications/progress"
                && message.get("result").is_none()
                && message.get("error").is_none()
                && message["params"]["progressToken"].as_str() == Some(progress_token)
                && message["params"]["progress"].as_f64() == Some((index + 1) as f64)
                && message["params"]["total"].as_f64() == Some(steps as f64)
        });
    let final_matches = messages.last().is_some_and(|message| {
        message["jsonrpc"] == "2.0"
            && message.get("method").is_none()
            && id_matches(message, id)
            && message.get("error").is_none()
            && message["result"]["content"][0]["text"] == "done"
    });
    updates_match && final_matches
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(messages: &[Value]) -> Answer {
        let body: String = messages
            .iter()
            .map(|message| format!("data: {message}\n\n"))
            .collect();
        Answer {
            status: 200,
            session: None,
            headers: Vec::new(),
            body: body.into_bytes(),
        }
    }

    #[test]
    fn colliding_id_does_not_hide_a_foreign_result_changed_token_or_duplicate() {
        let id = COLLIDING_IDS[0];
        // A client that rounded either ID through binary64 would conflate them.
        assert_ne!(id, COLLIDING_IDS[1]);
        assert_eq!(
            id.parse::<f64>().map(f64::to_bits),
            COLLIDING_IDS[1].parse::<f64>().map(f64::to_bits)
        );
        let own = json!({"who": "alice", "id": id});
        let text = json!({"arguments":own,"meta":{"progressToken":"token"}}).to_string();
        let message = json!({"jsonrpc":"2.0","id":9007199254740993_u64,"result":{"content":[{"type":"text","text":text}]}});
        let answer = response(std::slice::from_ref(&message));
        assert!(echo_matches(&answer, id, &own, Some("token")));
        assert!(!echo_matches(
            &answer,
            COLLIDING_IDS[1],
            &own,
            Some("token")
        ));
        assert!(!echo_matches(&answer, id, &own, Some("foreign")));
        assert!(!echo_matches(
            &answer,
            id,
            &json!({"who":"bob", "id": id}),
            Some("token")
        ));
        assert!(!echo_matches(
            &response(&[message.clone(), message]),
            id,
            &own,
            Some("token")
        ));
    }

    #[test]
    fn colliding_progress_needs_exact_token_order_totals_and_terminal_response() {
        let update = |step| {
            json!({"jsonrpc":"2.0","method":"notifications/progress",
            "params":{"progressToken": PROGRESS_TOKEN, "progress":step, "total":2}})
        };
        let done = json!({"jsonrpc":"2.0","id":77,"result":{"content":[{"text":"done"}]}});
        let expected = [update(1), update(2), done];
        let exact = |messages: &[Value]| {
            progress_stream_matches(&response(messages), PROGRESS_ID, PROGRESS_TOKEN, 2)
        };
        assert!(exact(&expected));
        assert!(!exact(&expected[..2]));
        let mut reordered = expected.clone();
        reordered.swap(0, 1);
        assert!(!exact(&reordered));
        for (key, value) in [
            ("progressToken", json!("foreign")),
            ("total", json!(3)),
            ("progress", json!(2)),
        ] {
            let mut changed = expected.clone();
            changed[0]["params"][key] = value;
            assert!(!exact(&changed));
        }
        let mut other = expected;
        other[2]["id"] = json!(78);
        assert!(!exact(&other));
    }
}
