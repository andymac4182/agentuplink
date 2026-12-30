//! The Lane B export, judged against the Lane A fixture's ledger.
//!
//! The supervised "backend" is `/bin/sh` publishing the address of an
//! in-process [`FixtureBackend`] and then holding its stdin open, so the
//! whole export path -- supervision, the read-only health probe, the
//! `/commands` and `version` readings, the negotiation, the per-principal
//! session, the lease and the capture carry-forward -- runs for real against a
//! backend that cannot touch a screen. Nothing here starts a real CUA server.

use std::path::{Path, PathBuf};

use bytes::Bytes;
use http::Request;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tunnel_cua_fixture::{FixtureBackend, SCREEN_HEIGHT, SCREEN_WIDTH};
use tunnel_http_bridge::ChannelBody;

use super::*;
use crate::config::{CuaBackendSettings, CuaExportSettings};

const ALL: [&str; 12] = [
    "describe",
    "capture",
    "screen_info",
    "cursor_position",
    "click",
    "double_click",
    "move",
    "drag",
    "scroll",
    "type_text",
    "press_key",
    "hotkey",
];

fn settings(
    workspace: &Path,
    backend: &FixtureBackend,
    point: Option<(u32, u32)>,
) -> CuaExportSettings {
    let address_file = workspace.join("backend.address");
    CuaExportSettings {
        profile: CUA_PROFILE_ID.to_owned(),
        target: None,
        point_width: point.map(|(width, _)| width),
        point_height: point.map(|(_, height)| height),
        operations: ALL.map(str::to_owned).to_vec(),
        backend: CuaBackendSettings {
            command: PathBuf::from("/bin/sh"),
            args: vec![
                "-c".to_owned(),
                "printf %s \"$0\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\" && exec cat >/dev/null"
                    .to_owned(),
                backend.address().to_string(),
                address_file.display().to_string(),
            ],
            workspace: workspace.to_path_buf(),
            address_file,
            inherit_env: Vec::new(),
            env: [("PATH".to_owned(), "/usr/bin:/bin".to_owned())].into(),
            startup_seconds: Some(10),
        },
    }
}

async fn call(export: &CuaExport, binding: &str, operation: &str, params: Value) -> Value {
    call_with(export, Some(binding), operation, params).await
}

async fn call_with(
    export: &CuaExport,
    binding: Option<&str>,
    operation: &str,
    params: Value,
) -> Value {
    let body = json!({"version": "computer.v1", "operation": operation, "params": params});
    let mut request = Request::post("/computer").header("content-type", "application/json");
    if let Some(binding) = binding {
        request = request.header(tunnel_cua::headers::TUNNEL_PRINCIPAL_BINDING, binding);
    }
    let request = request
        .body(ChannelBody::full(Bytes::from(body.to_string())))
        .expect("request");
    let response = export.handle(request).await;
    assert_eq!(response.status(), 200);
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("a computer.v1 JSON answer")
}

fn outcome(answer: &Value) -> &str {
    answer["outcome"].as_str().unwrap_or_default()
}

fn assert_prior_input_warning(answer: &Value) {
    assert_eq!(outcome(answer), "answered_locally", "{answer}");
    assert_eq!(
        answer["result"]["prior_input_residue"],
        json!({
            "pointer_button_may_be_down": true,
            "key_may_be_held": true,
            "effect_may_be_partial": true,
        }),
        "every lease grant warns that prior input may remain unresolved"
    );
}

/// **The demo path, against the ledger.** Capture, take the lease, click on
/// the capture through a 2x scale derived from the declared point space, and
/// type -- and the fixture records exactly one click, at the converted point,
/// and the typed character count. A second principal is refused the lease
/// while the first holds it, and nothing it sends reaches the backend.
#[tokio::test]
async fn a_consumer_captures_clicks_and_types_through_the_export() {
    let backend = FixtureBackend::start().await.expect("fixture");
    backend.capture_scale().set(200);
    let workspace = tempfile::tempdir().expect("workspace");
    let export = CuaExport::from_settings(&settings(
        workspace.path(),
        &backend,
        Some((u32::from(SCREEN_WIDTH), u32::from(SCREEN_HEIGHT))),
    ))
    .expect("export");

    let described = call(&export, "agent-a", "describe", json!({})).await;
    assert_eq!(outcome(&described), "answered_locally", "{described}");
    assert_eq!(export.diagnostics().backend_starts, 1);
    assert!(!export.diagnostics().point_space_refused);

    let capture = call(&export, "agent-a", "capture", json!({})).await;
    assert_eq!(outcome(&capture), "ok");
    let identity = capture["result"]["capture"].as_u64().expect("an identity");

    // An input operation never takes the lease as a side effect.
    let unleased = call(
        &export,
        "agent-a",
        "click",
        json!({"capture": identity, "x": 100, "y": 80}),
    )
    .await;
    assert_eq!(outcome(&unleased), "not_dispatched");
    assert_eq!(unleased["error"]["code"], "lease_not_held");
    assert_eq!(backend.ledger().pointer_clicks(), 0);

    let lease = call(&export, "agent-a", LEASE_ACQUIRE, json!({})).await;
    assert_prior_input_warning(&lease);
    assert_eq!(lease["result"]["held"], true);

    let clicked = call(
        &export,
        "agent-a",
        "click",
        json!({"capture": identity, "x": 100, "y": 80}),
    )
    .await;
    assert_eq!(outcome(&clicked), "ok", "{clicked}");
    let typed = call(
        &export,
        "agent-a",
        "type_text",
        json!({"text": "synthetic"}),
    )
    .await;
    assert_eq!(outcome(&typed), "ok");

    // The second principal: reads are shared, input is refused, and nothing
    // it sends reaches the backend.
    let other = call(&export, "agent-b", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&other), "not_dispatched");
    assert_eq!(other["error"]["code"], "lease_held_by_another_session");
    assert!(other.get("result").is_none());
    let refused = call(&export, "agent-b", "press_key", json!({"key": "a"})).await;
    assert_eq!(outcome(&refused), "not_dispatched");

    assert_eq!(backend.ledger().points(), vec![(50, 40)]);
    assert_eq!(backend.ledger().pointer_clicks(), 1);
    assert_eq!(backend.ledger().typed_characters(), "synthetic".len());
    assert_eq!(backend.ledger().count("press_key"), 0);

    // Released, the second principal may act.
    let released = call(&export, "agent-a", LEASE_RELEASE, json!({})).await;
    assert_eq!(outcome(&released), "answered_locally", "{released}");
    assert!(released["result"].get("prior_input_residue").is_none());
    let taken = call(&export, "agent-b", LEASE_ACQUIRE, json!({})).await;
    assert_prior_input_warning(&taken);
    assert_eq!(export.diagnostics().sessions, 2);
    export.shutdown().await;
    backend.stop();
}

/// The warning survives a backend/export replacement because it is returned
/// with each grant, rather than retained by one supervisor instance. This
/// synthetic backend never sends input to a desktop.
#[tokio::test]
async fn a_replacement_export_warns_on_the_later_lease_grant() {
    let backend = FixtureBackend::start().await.expect("fixture");
    let workspace = tempfile::tempdir().expect("workspace");
    let settings = settings(workspace.path(), &backend, None);
    let previous = CuaExport::from_settings(&settings).expect("previous export");

    let first = call(&previous, "agent-a", LEASE_ACQUIRE, json!({})).await;
    assert_prior_input_warning(&first);
    previous.shutdown().await;

    let replacement = CuaExport::from_settings(&settings).expect("replacement export");
    let later = call(&replacement, "agent-b", LEASE_ACQUIRE, json!({})).await;
    assert_prior_input_warning(&later);
    assert_eq!(backend.ledger().pointer_clicks(), 0);
    assert_eq!(backend.ledger().typed_characters(), 0);
    assert!(backend.ledger().points().is_empty());

    replacement.shutdown().await;
    backend.stop();
}

/// **M5-C19's guard at the export: a point space the backend contradicts is
/// not declared, and every coordinate is refused rather than placed.** The
/// fixture reports a 128x96 screen; declaring half of it would, if believed,
/// click at twice the intended position. On Linux the reading must equal the
/// declaration exactly; elsewhere a whole multiple is allowed, so the case
/// that is refused on every platform is a size the reading does not divide.
#[tokio::test]
async fn a_point_space_the_backend_contradicts_refuses_every_coordinate() {
    let backend = FixtureBackend::start().await.expect("fixture");
    let workspace = tempfile::tempdir().expect("workspace");
    let export = CuaExport::from_settings(&settings(
        workspace.path(),
        &backend,
        Some((u32::from(SCREEN_WIDTH) + 1, u32::from(SCREEN_HEIGHT))),
    ))
    .expect("export");
    call(&export, "agent-a", LEASE_ACQUIRE, json!({})).await;
    assert!(export.diagnostics().point_space_refused);
    let capture = call(&export, "agent-a", "capture", json!({})).await;
    let identity = capture["result"]["capture"].as_u64().expect("an identity");
    let clicked = call(
        &export,
        "agent-a",
        "click",
        json!({"capture": identity, "x": 10, "y": 10}),
    )
    .await;
    assert_eq!(outcome(&clicked), "not_dispatched");
    assert_eq!(clicked["error"]["code"], "capture_scale_undeclared");
    assert!(backend.ledger().points().is_empty());
    export.shutdown().await;
    backend.stop();
}

/// The control for the test above: the exact screen size is declared.
#[tokio::test]
async fn a_point_space_the_backend_confirms_is_declared() {
    let backend = FixtureBackend::start().await.expect("fixture");
    let workspace = tempfile::tempdir().expect("workspace");
    let export = CuaExport::from_settings(&settings(
        workspace.path(),
        &backend,
        Some((u32::from(SCREEN_WIDTH), u32::from(SCREEN_HEIGHT))),
    ))
    .expect("export");
    call(&export, "agent-a", LEASE_ACQUIRE, json!({})).await;
    assert!(!export.diagnostics().point_space_refused);
    let capture = call(&export, "agent-a", "capture", json!({})).await;
    let identity = capture["result"]["capture"].as_u64().expect("an identity");
    let clicked = call(
        &export,
        "agent-a",
        "click",
        json!({"capture": identity, "x": 10, "y": 10}),
    )
    .await;
    assert_eq!(outcome(&clicked), "ok", "{clicked}");
    assert_eq!(backend.ledger().points(), vec![(10, 10)]);
    export.shutdown().await;
    backend.stop();
}

/// The local configuration narrows: an operation the operator did not list
/// is refused before dispatch, however the backend and the grant read.
#[tokio::test]
async fn an_operation_the_operator_did_not_list_is_not_dispatched() {
    let backend = FixtureBackend::start().await.expect("fixture");
    let workspace = tempfile::tempdir().expect("workspace");
    let mut configured = settings(workspace.path(), &backend, None);
    configured.operations = vec!["describe".to_owned(), "capture".to_owned()];
    let export = CuaExport::from_settings(&configured).expect("export");
    call(&export, "agent-a", LEASE_ACQUIRE, json!({})).await;
    let typed = call(&export, "agent-a", "type_text", json!({"text": "x"})).await;
    assert_eq!(outcome(&typed), "not_dispatched");
    assert_eq!(typed["error"]["code"], "not_permitted");
    assert_eq!(backend.ledger().typed_characters(), 0);
    export.shutdown().await;
    backend.stop();
}

/// A backend that never publishes an address is reported as unavailable,
/// retryably, and nothing is dispatched.
#[tokio::test]
async fn a_backend_that_never_comes_up_is_unavailable_not_dispatched() {
    let backend = FixtureBackend::start().await.expect("fixture");
    let workspace = tempfile::tempdir().expect("workspace");
    let mut configured = settings(workspace.path(), &backend, None);
    configured.backend.args = vec!["-c".to_owned(), "exec cat >/dev/null".to_owned()];
    configured.backend.startup_seconds = Some(1);
    let export = CuaExport::from_settings(&configured).expect("export");
    let answer = call(&export, "agent-a", "screen_info", json!({})).await;
    assert_eq!(outcome(&answer), "not_dispatched");
    assert_eq!(answer["error"]["code"], "backend_unavailable");
    assert_eq!(answer["error"]["retryable"], true);
    assert_eq!(export.diagnostics().backend_start_failures, 1);
    assert!(backend.ledger().is_empty());
    backend.stop();
}

#[test]
fn a_lease_request_is_the_bare_envelope_and_nothing_else() {
    let ok = br#"{"version":"computer.v1","operation":"acquire_input_lease","params":{}}"#;
    assert!(is_lease_envelope(ok, LEASE_ACQUIRE));
    let no_params = br#"{"version":"computer.v1","operation":"acquire_input_lease"}"#;
    assert!(is_lease_envelope(no_params, LEASE_ACQUIRE));
    for refused in [
        &br#"{"version":"computer.v2","operation":"acquire_input_lease","params":{}}"#[..],
        br#"{"version":"computer.v1","operation":"acquire_input_lease","params":{"target":"x"}}"#,
        br#"{"version":"computer.v1","operation":"acquire_input_lease","params":{},"extra":1}"#,
        br#"{"version":"computer.v1","operation":"release_input_lease","params":{}}"#,
        b"not json",
    ] {
        assert!(!is_lease_envelope(refused, LEASE_ACQUIRE));
    }
}

#[test]
fn codes_are_identifiers_and_carry_no_payload() {
    assert_eq!(snake("ScaleUndeclared"), "scale_undeclared");
    assert_eq!(
        snake("UnexpectedStatus { status: 418 }"),
        "unexpected_status"
    );
    assert_eq!(snake("BackendRejected { status: 400 }"), "backend_rejected");
    let unknown = render(
        "click",
        Some(Operation::Click),
        &Dispatch::Dispatched(Completion::Unknown(
            tunnel_cua::outcome::UnknownReason::TransportLost,
        )),
    );
    let unknown = serde_json::to_value(unknown).unwrap();
    assert_eq!(unknown["outcome"], "unknown");
    assert_eq!(unknown["error"]["code"], "unknown_transport_lost");
    assert_eq!(unknown["error"]["retryable"], false);
    let failed = serde_json::to_value(render(
        "click",
        Some(Operation::Click),
        &Dispatch::Dispatched(Completion::Failed {
            code: FailureCode::PermissionDenied,
        }),
    ))
    .unwrap();
    assert_eq!(failed["error"]["code"], "permission_denied");
    assert_eq!(
        failed["error"]["retryable"], false,
        "a dispatched click is never retryable"
    );
    let typo = serde_json::to_value(render(
        "clik",
        None,
        &Dispatch::NotDispatched(NotDispatched::Operation(
            tunnel_cua::operation::Refusal::Unknown,
        )),
    ))
    .unwrap();
    assert_eq!(typo["outcome"], "not_dispatched");
    assert_eq!(typo["operation"], "clik");
}

/// **A request without a principal binding is refused, not given a shared
/// session.** Before the fix every such request fell into one `"none"`
/// session, so a second binding-less caller could use a lease the first had
/// taken. Nothing reaches the backend, and the backend is not even started.
#[tokio::test]
async fn a_request_without_a_principal_binding_is_refused() {
    let backend = FixtureBackend::start().await.expect("fixture");
    let workspace = tempfile::tempdir().expect("workspace");
    let export = CuaExport::from_settings(&settings(
        workspace.path(),
        &backend,
        Some((u32::from(SCREEN_WIDTH), u32::from(SCREEN_HEIGHT))),
    ))
    .expect("export");
    for (operation, params) in [
        (LEASE_ACQUIRE, json!({})),
        ("capture", json!({})),
        ("press_key", json!({"key": "a"})),
    ] {
        let answer = call_with(&export, None, operation, params.clone()).await;
        assert_eq!(outcome(&answer), "not_dispatched", "{answer}");
        assert_eq!(answer["error"]["code"], "principal_binding_missing");
        let empty = call_with(&export, Some(""), operation, params).await;
        assert_eq!(empty["error"]["code"], "principal_binding_missing");
    }
    assert_eq!(export.diagnostics().sessions, 0);
    assert_eq!(export.diagnostics().backend_starts, 0);
    assert!(backend.ledger().is_empty());
    backend.stop();
}

/// **A stale capture is refused at the export, as the demo relies on.** A
/// second capture supersedes the first, and a click on the first is
/// `capture_superseded`, not dispatched, with nothing on the ledger; the same
/// point on the fresh capture lands.
#[tokio::test]
async fn a_click_on_a_superseded_capture_is_refused_at_the_export() {
    let backend = FixtureBackend::start().await.expect("fixture");
    let workspace = tempfile::tempdir().expect("workspace");
    let export = CuaExport::from_settings(&settings(
        workspace.path(),
        &backend,
        Some((u32::from(SCREEN_WIDTH), u32::from(SCREEN_HEIGHT))),
    ))
    .expect("export");
    call(&export, "agent-a", LEASE_ACQUIRE, json!({})).await;
    let first = call(&export, "agent-a", "capture", json!({})).await["result"]["capture"]
        .as_u64()
        .expect("first identity");
    let second = call(&export, "agent-a", "capture", json!({})).await["result"]["capture"]
        .as_u64()
        .expect("second identity");
    let stale = call(
        &export,
        "agent-a",
        "click",
        json!({"capture": first, "x": 10, "y": 10}),
    )
    .await;
    assert_eq!(outcome(&stale), "not_dispatched", "{stale}");
    assert_eq!(stale["error"]["code"], "capture_superseded");
    assert_eq!(backend.ledger().pointer_clicks(), 0);
    let fresh = call(
        &export,
        "agent-a",
        "click",
        json!({"capture": second, "x": 10, "y": 10}),
    )
    .await;
    assert_eq!(outcome(&fresh), "ok", "{fresh}");
    assert_eq!(backend.ledger().points(), vec![(10, 10)]);
    export.shutdown().await;
    backend.stop();
}

/// A lease the device state holds is always one the owner records,
/// **wherever the exchange that asked for it is dropped**. An earlier
/// revision took the lease and recorded it in two awaits of the requesting
/// exchange; dropped between them, the lease stayed held with nothing
/// recorded, so its own principal's release answered `lease_not_held` and
/// every other principal was refused until it expired.
///
/// The acquire is dropped after each number of polls in turn (this runtime
/// has one thread, so a poll count names one suspension point). Whatever
/// happened, the principal's own release must then leave the target free.
#[tokio::test]
async fn a_dropped_acquire_never_strands_a_lease() {
    let backend = FixtureBackend::start().await.expect("fixture");
    let workspace = tempfile::tempdir().expect("workspace");
    let export =
        CuaExport::from_settings(&settings(workspace.path(), &backend, None)).expect("export");
    // Both sessions exist, so every drop below lands in the lease path.
    for binding in ["agent-a", "agent-b"] {
        let described = call(&export, binding, "describe", json!({})).await;
        assert_eq!(outcome(&described), "answered_locally", "{described}");
    }

    let mut completed = false;
    for polls in 0..64 {
        let mut acquire = Box::pin(call(&export, "agent-a", LEASE_ACQUIRE, json!({})));
        for _ in 0..polls {
            if std::future::poll_fn(|cx| std::task::Poll::Ready(acquire.as_mut().poll(cx)))
                .await
                .is_ready()
            {
                completed = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        drop(acquire);

        // Its own release either gives the lease back or finds none taken.
        let released = call(&export, "agent-a", LEASE_RELEASE, json!({})).await;
        if outcome(&released) != "answered_locally" {
            assert_eq!(released["error"]["code"], "lease_not_held", "{released}");
        }
        // Either way nothing is left held: the other principal gets it.
        let other = call(&export, "agent-b", LEASE_ACQUIRE, json!({})).await;
        assert_eq!(
            outcome(&other),
            "answered_locally",
            "after {polls} polls: {other}"
        );
        let other = call(&export, "agent-b", LEASE_RELEASE, json!({})).await;
        assert_eq!(outcome(&other), "answered_locally", "{other}");
        if completed {
            break;
        }
    }
    assert!(
        completed,
        "the acquire ran to completion within the poll budget"
    );
    export.shutdown().await;
    backend.stop();
}

/// A paused Tokio clock jumps to the next timer when the runtime is idle.
/// Keep it runnable during loopback health reads so that only explicit
/// advances count toward the lease deadline, down to the last nanosecond.
fn hold_clock() -> tokio::task::JoinHandle<()> {
    tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    })
}

async fn borrow_session(export: &CuaExport, binding: &str) -> SessionUse {
    let admission = export
        .inner
        .revocations
        .register(binding)
        .expect("registered binding");
    export
        .session(admission, "describe")
        .await
        .expect("admitted")
}

#[tokio::test]
async fn capacity_protects_active_and_leased_bindings_then_evicts_oldest_idle() {
    let backend = FixtureBackend::start().await.expect("fixture");
    let workspace = tempfile::tempdir().expect("workspace");
    let export = CuaExport::from_settings(&settings(workspace.path(), &backend, None)).unwrap();
    let held = call(&export, "holder", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&held), "answered_locally");
    let before = backend.ledger().len();
    tokio::time::pause();
    let mut loans = Vec::new();
    for index in 1..MAX_SESSIONS {
        loans.push(borrow_session(&export, &format!("active-{index}")).await);
    }
    let full = call(&export, "newcomer", "describe", json!({})).await;
    assert_eq!(full["operation"], "describe");
    assert_eq!(full["error"]["code"], "session_capacity");
    assert_eq!(export.diagnostics().session_evictions, 0);

    // Finish in the opposite order to admission. All older sessions are
    // still busy or leased. The first finished one must go first.
    let oldest = loans.remove(1);
    let old_id = oldest.id();
    drop(oldest);
    tokio::time::advance(Duration::from_secs(1)).await;
    let newer = loans.remove(0);
    let new_id = newer.id();
    drop(newer);
    let newcomer = borrow_session(&export, "newcomer").await;
    assert_eq!(export.diagnostics().session_evictions, 1);
    assert_eq!(borrow_session(&export, "active-1").await.id(), new_id);
    assert_eq!(export.diagnostics().session_evictions, 1);
    assert_ne!(borrow_session(&export, "active-2").await.id(), old_id);
    assert_eq!(export.diagnostics().session_evictions, 2);
    assert_eq!(export.diagnostics().sessions, MAX_SESSIONS as u64);
    let still_held = call(&export, "newcomer", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(still_held["error"]["code"], "lease_held_by_another_session");
    assert!(
        backend.ledger().entries()[before..]
            .iter()
            .all(|e| e.command == "get_screen_size")
    );
    drop((newcomer, loans));
    tokio::time::resume();
    export.shutdown().await;
    backend.stop();
}

#[tokio::test]
async fn idle_limit_starts_when_the_last_exchange_finishes() {
    let backend = FixtureBackend::start().await.expect("fixture");
    let workspace = tempfile::tempdir().expect("workspace");
    let export = CuaExport::from_settings(&settings(workspace.path(), &backend, None)).unwrap();
    let first = call(&export, "a", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&first), "answered_locally");
    let before = backend.ledger().len();
    tokio::time::pause();
    let clock = hold_clock();
    let earlier = borrow_session(&export, "a").await;
    let later = borrow_session(&export, "a").await;
    drop(later);
    tokio::time::advance(Duration::from_secs(600)).await;
    let blocked = call(&export, "b", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(blocked["error"]["code"], "lease_held_by_another_session");
    drop(earlier);
    tokio::time::advance(Duration::from_secs(300) - Duration::from_nanos(1)).await;
    let blocked = call(&export, "b", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(blocked["error"]["code"], "lease_held_by_another_session");
    assert_eq!(export.diagnostics().idle_lease_releases, 0);
    tokio::time::advance(Duration::from_nanos(1)).await;
    let second = call(&export, "b", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&second), "answered_locally");
    assert_ne!(first["result"]["lease"], second["result"]["lease"]);
    let stale = call(&export, "a", LEASE_RELEASE, json!({})).await;
    assert_eq!(stale["error"]["code"], "lease_not_held");
    let denied = call(&export, "a", "type_text", json!({"text":"x"})).await;
    assert_eq!(outcome(&denied), "not_dispatched");
    assert_eq!(export.diagnostics().idle_lease_releases, 1);
    assert!(
        backend.ledger().entries()[before..]
            .iter()
            .all(|e| e.command == "get_screen_size")
    );
    clock.abort();
    tokio::time::resume();
    let typed = call(&export, "b", "type_text", json!({"text":"y"})).await;
    assert_eq!(outcome(&typed), "ok", "{typed}");
    assert_eq!(backend.ledger().typed_characters(), 1);
    export.shutdown().await;
    backend.stop();
}

#[tokio::test]
async fn revoking_an_idle_lease_is_idempotent_and_allows_a_fresh_session() {
    let backend = FixtureBackend::start().await.expect("fixture");
    let workspace = tempfile::tempdir().expect("workspace");
    let export =
        CuaExport::from_settings(&settings(workspace.path(), &backend, None)).expect("export");

    assert_eq!(export.end_principal_sessions("absent-binding"), 0);
    assert_eq!(export.diagnostics().backend_starts, 0);

    let first = call(&export, "agent-a", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&first), "answered_locally", "{first}");
    let first_lease = first["result"]["lease"].clone();
    assert_eq!(export.end_principal_sessions("agent-a"), 1);
    assert_eq!(export.end_principal_sessions("agent-a"), 0);

    // The relay admits this binding again only after a new grant. Device-side
    // retirement gives that ordinary reacquisition a fresh session and lease.
    let second = call(&export, "agent-a", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&second), "answered_locally", "{second}");
    assert_ne!(first_lease, second["result"]["lease"]);
    assert_eq!(export.diagnostics().backend_starts, 1);

    export.shutdown().await;
    backend.stop();
}

#[tokio::test]
async fn a_first_request_is_revocable_while_its_body_is_still_arriving() {
    use std::future::Future;
    use std::task::Poll;

    let backend = FixtureBackend::start().await.expect("fixture");
    let workspace = tempfile::tempdir().expect("workspace");
    let export =
        CuaExport::from_settings(&settings(workspace.path(), &backend, None)).expect("export");
    let (sender, body) = ChannelBody::channel(1, None, None);
    let request = Request::post("/computer")
        .header("content-type", "application/json")
        .header(tunnel_cua::headers::TUNNEL_PRINCIPAL_BINDING, "agent-a")
        .body(body)
        .expect("request");
    let mut pending = Box::pin(export.handle(request));
    let polled = std::future::poll_fn(|context| Poll::Ready(pending.as_mut().poll(context))).await;
    assert!(matches!(polled, Poll::Pending), "the body is still open");
    assert_eq!(export.diagnostics().backend_starts, 0);

    assert_eq!(export.end_principal_sessions("agent-a"), 1);
    assert_eq!(export.end_principal_sessions("agent-a"), 0);
    sender
        .send(Bytes::from_static(
            br#"{"version":"computer.v1","operation":"acquire_input_lease","params":{}}"#,
        ))
        .await
        .expect("body receiver");
    sender.finish();

    let response = pending.await;
    let body = response
        .into_body()
        .collect()
        .await
        .expect("CUA response body")
        .to_bytes();
    let answer: Value = serde_json::from_slice(&body).expect("CUA response JSON");
    assert_eq!(answer["error"]["code"], "session_ended", "{answer}");
    assert_eq!(export.diagnostics().backend_starts, 0);
    assert_eq!(export.end_principal_sessions("agent-a"), 0);

    // The sibling binding remains usable, and a genuinely new relay request
    // for agent-a can establish a new session after the stale ingress drains.
    let sibling = call(&export, "agent-b", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&sibling), "answered_locally", "{sibling}");
    let released = call(&export, "agent-b", LEASE_RELEASE, json!({})).await;
    assert_eq!(outcome(&released), "answered_locally", "{released}");
    let reacquired = call(&export, "agent-a", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&reacquired), "answered_locally", "{reacquired}");

    export.shutdown().await;
    backend.stop();
}

#[tokio::test]
async fn revocation_matches_only_its_binding_and_export() {
    let backend = FixtureBackend::start().await.expect("fixture");
    let first_workspace = tempfile::tempdir().expect("first workspace");
    let second_workspace = tempfile::tempdir().expect("second workspace");
    let first = CuaExport::from_settings(&settings(first_workspace.path(), &backend, None))
        .expect("first export");
    let second = CuaExport::from_settings(&settings(second_workspace.path(), &backend, None))
        .expect("second export");

    for binding in ["agent-a", "agent-b"] {
        let answer = call(&first, binding, "describe", json!({})).await;
        assert_eq!(outcome(&answer), "answered_locally", "{answer}");
    }
    let answer = call(&second, "agent-a", "describe", json!({})).await;
    assert_eq!(outcome(&answer), "answered_locally", "{answer}");

    assert_eq!(first.end_principal_sessions("agent-a"), 1);
    assert_eq!(first.end_principal_sessions("agent-a"), 0);
    assert_eq!(first.end_principal_sessions("agent-b"), 1);
    assert_eq!(second.end_principal_sessions("agent-a"), 1);

    first.shutdown().await;
    second.shutdown().await;
    backend.stop();
}

#[test]
fn revocation_seals_overlapping_uses_and_waits_for_the_last_one() {
    let registry = RevocationRegistry::new();
    let revocation = registry.register("agent-a").expect("binding admission");
    let first = revocation.start().expect("first active use");
    let second = revocation.start().expect("overlapping active use");

    assert_eq!(registry.end("agent-a"), 1);
    assert_eq!(registry.end("agent-a"), 0);
    assert_eq!(revocation.in_flight(), 2);
    assert!(revocation.start().is_none(), "new uses are sealed");
    drop(first);
    assert_eq!(revocation.in_flight(), 1);
    drop(second);
    assert_eq!(revocation.in_flight(), 0);
}

#[tokio::test]
async fn revocation_keeps_exclusion_for_an_in_flight_ambiguous_input() {
    use tunnel_cua_fixture::Fault;

    let backend = FixtureBackend::start().await.expect("fixture");
    let workspace = tempfile::tempdir().expect("workspace");
    let export =
        CuaExport::from_settings(&settings(workspace.path(), &backend, None)).expect("export");
    let lease = call(&export, "agent-a", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&lease), "answered_locally", "{lease}");
    let before = backend.ledger().typed_characters();
    backend.faults().set("type_text", Fault::HangAfterLedger);

    let mut input = Box::pin(call(&export, "agent-a", "type_text", json!({"text": "x"})));
    let landed = async {
        while backend.ledger().typed_characters() == before {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    tokio::select! {
        result = &mut input => panic!("input unexpectedly finished: {result:?}"),
        result = tokio::time::timeout(Duration::from_secs(5), landed) => {
            result.expect("the fixture recorded the input before hanging");
        }
    }

    assert_eq!(export.end_principal_sessions("agent-a"), 1);
    let refused = call(&export, "agent-a", "type_text", json!({"text": "y"})).await;
    assert_eq!(refused["error"]["code"], "session_ended", "{refused}");
    let blocked = call(&export, "agent-b", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(blocked["error"]["code"], "lease_held_by_another_session");

    // Cancelling after the fixture recorded the effect leaves an ambiguous
    // outcome. The retired session keeps the lease as an exclusion barrier.
    drop(input);
    tokio::task::yield_now().await;
    let still_blocked = call(&export, "agent-b", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(
        still_blocked["error"]["code"],
        "lease_held_by_another_session"
    );
    assert_eq!(backend.ledger().typed_characters(), before + 1);

    export.shutdown().await;
    backend.stop();
}

#[tokio::test]
async fn first_ingress_revocation_survives_a_full_owner_queue() {
    let backend = FixtureBackend::start().await.expect("fixture");
    let workspace = tempfile::tempdir().expect("workspace");
    let export =
        CuaExport::from_settings(&settings(workspace.path(), &backend, None)).expect("export");

    let owner = export.owner();
    let (started, started_rx) = oneshot::channel();
    let (release, release_rx) = oneshot::channel();
    assert!(
        owner
            .send(Command::Pause {
                started,
                release: release_rx,
            })
            .await
            .is_ok()
    );
    started_rx.await.expect("the owner is paused");

    let queued = (0..OWNER_QUEUE)
        .map(|index| {
            let export = export.clone();
            tokio::spawn(async move {
                let binding = if index % 2 == 0 { "agent-a" } else { "agent-b" };
                let operation = if binding == "agent-a" {
                    LEASE_ACQUIRE
                } else {
                    "describe"
                };
                let answer = call(&export, binding, operation, json!({})).await;
                (binding, answer)
            })
        })
        .collect::<Vec<_>>();
    tokio::time::timeout(Duration::from_secs(5), async {
        while owner.capacity() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the bounded owner queue fills");
    assert_eq!(owner.capacity(), 0);
    assert_eq!(export.end_principal_sessions("agent-a"), 1);
    assert_eq!(export.end_principal_sessions("agent-a"), 0);

    assert!(release.send(()).is_ok());
    for answer in queued {
        let (binding, answer) = answer.await.expect("queued request task");
        if binding == "agent-a" {
            assert_eq!(answer["error"]["code"], "session_ended", "{answer}");
        } else {
            assert_eq!(outcome(&answer), "answered_locally", "{answer}");
        }
    }

    let sibling_lease = call(&export, "agent-b", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(
        outcome(&sibling_lease),
        "answered_locally",
        "{sibling_lease}"
    );
    assert_eq!(export.end_principal_sessions("agent-a"), 0);
    let sibling_release = call(&export, "agent-b", LEASE_RELEASE, json!({})).await;
    assert_eq!(
        outcome(&sibling_release),
        "answered_locally",
        "{sibling_release}"
    );
    let fresh_lease = call(&export, "agent-a", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&fresh_lease), "answered_locally", "{fresh_lease}");

    export.shutdown().await;
    backend.stop();
}

#[test]
fn overlapping_ingress_uses_one_generation_until_the_last_owner_drops() {
    let registry = RevocationRegistry::new();
    let ingress = registry.register("agent-a").unwrap();
    let sibling = registry.register("agent-a").unwrap();
    assert!(Arc::ptr_eq(&ingress, &sibling));

    // Release both ingress requests while an operation still owns the
    // generation. No owner is available to run a separate registry sweep.
    let activity = ingress.start().unwrap();
    drop((ingress, sibling));
    assert_eq!(registry.len(), 1);
    drop(activity);
    assert_eq!(registry.len(), 0);
    assert_eq!(registry.end("agent-a"), 0);
    let next = registry.register("agent-b").unwrap();
    assert_eq!(registry.len(), 1);
    assert!(!next.is_ended());
}

#[test]
fn concurrent_first_requests_share_one_seal_and_reacquisition_is_independent() {
    let registry = RevocationRegistry::new();
    let first = std::thread::scope(|scope| {
        let readers = (0..8)
            .map(|_| scope.spawn(|| registry.register("agent-a").unwrap()))
            .collect::<Vec<_>>();
        readers
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(registry.len(), 1);
    assert!(first.iter().all(|entry| Arc::ptr_eq(&first[0], entry)));
    assert_eq!(registry.end("agent-a"), 1);
    let replacement = registry.register("agent-a").unwrap();
    assert!(first.iter().all(|entry| entry.start().is_none()));
    drop(first);
    assert!(replacement.start().is_some());
    assert_eq!(registry.end("agent-a"), 1);
    assert!(replacement.start().is_none());
}

#[test]
fn ingress_revocation_registry_is_bounded_and_retires_unowned_entries() {
    let registry = RevocationRegistry::new();
    let mut admissions = Vec::new();
    for index in 0..=MAX_SESSIONS {
        let binding = format!("agent-{index}");
        admissions.push(registry.register(&binding).expect("bounded admission"));
    }
    assert_eq!(registry.len(), MAX_SESSIONS + 1);
    assert!(registry.register("overflow").is_err());

    drop(admissions.pop());
    assert_eq!(registry.len(), MAX_SESSIONS);
    let replacement = registry.register("replacement").expect("retired slot");
    assert_eq!(registry.len(), MAX_SESSIONS + 1);

    drop(admissions);
    drop(replacement);
    assert_eq!(registry.len(), 0);
}

#[tokio::test]
async fn cancelled_queued_ingress_does_not_leave_revocation_tombstones() {
    let backend = FixtureBackend::start().await.expect("fixture");
    let workspace = tempfile::tempdir().expect("workspace");
    let export =
        CuaExport::from_settings(&settings(workspace.path(), &backend, None)).expect("export");

    let owner = export.owner();
    let (started, started_rx) = oneshot::channel();
    let (release, release_rx) = oneshot::channel();
    assert!(
        owner
            .send(Command::Pause {
                started,
                release: release_rx,
            })
            .await
            .is_ok()
    );
    started_rx.await.expect("the owner is paused");

    let request_export = export.clone();
    let request =
        tokio::spawn(
            async move { call(&request_export, "agent-a", LEASE_ACQUIRE, json!({})).await },
        );
    tokio::time::timeout(Duration::from_secs(5), async {
        while owner.capacity() != OWNER_QUEUE - 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the initial request reached the owner queue");
    request.abort();
    let _ = request.await;

    assert_eq!(export.end_principal_sessions("agent-a"), 1);
    assert_eq!(export.inner.revocations.len(), 1);
    assert!(release.send(()).is_ok());

    let (barrier_started, barrier_rx) = oneshot::channel();
    let (barrier_release, barrier_release_rx) = oneshot::channel();
    assert!(
        owner
            .send(Command::Pause {
                started: barrier_started,
                release: barrier_release_rx,
            })
            .await
            .is_ok()
    );
    barrier_rx
        .await
        .expect("the owner passed the stale command");
    assert_eq!(export.inner.revocations.len(), 0);
    assert!(barrier_release.send(()).is_ok());

    export.shutdown().await;
    backend.stop();
}

#[tokio::test]
async fn ambiguous_or_cancelled_input_requires_explicit_release_without_replay() {
    use tunnel_cua_fixture::Fault;
    let backend = FixtureBackend::start().await.expect("fixture");
    let workspace = tempfile::tempdir().expect("workspace");
    let export = CuaExport::from_settings(&settings(workspace.path(), &backend, None)).unwrap();
    for fault in [Fault::DropAfterLedger, Fault::HangAfterLedger] {
        let first = call(&export, "a", LEASE_ACQUIRE, json!({})).await;
        assert_eq!(outcome(&first), "answered_locally");
        let before = backend.ledger().typed_characters();
        backend.faults().set("type_text", fault);
        let mut input = Box::pin(call(&export, "a", "type_text", json!({"text":"x"})));
        let clock = hold_clock();
        if matches!(fault, Fault::HangAfterLedger) {
            let landed = async {
                while backend.ledger().typed_characters() == before {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            };
            tokio::select! {
                result = &mut input => panic!("input unexpectedly finished: {result}"),
                result = tokio::time::timeout(Duration::from_secs(5), landed) => result.expect("ledger entry"),
            }
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(600)).await;
            let blocked = call(&export, "b", LEASE_ACQUIRE, json!({})).await;
            assert_eq!(blocked["error"]["code"], "lease_held_by_another_session");
            drop(input);
        } else {
            let lost = input.await;
            assert_eq!(outcome(&lost), "unknown", "{lost}");
            tokio::time::pause();
        }
        let renewed = call(&export, "a", LEASE_ACQUIRE, json!({})).await;
        assert_eq!(renewed["result"]["lease"], first["result"]["lease"]);
        tokio::time::advance(Duration::from_secs(600)).await;
        let blocked = call(&export, "b", LEASE_ACQUIRE, json!({})).await;
        assert_eq!(blocked["error"]["code"], "lease_held_by_another_session");
        let release = call(&export, "a", LEASE_RELEASE, json!({})).await;
        assert_eq!(outcome(&release), "answered_locally");
        let second = call(&export, "b", LEASE_ACQUIRE, json!({})).await;
        assert_eq!(outcome(&second), "answered_locally");
        assert_eq!(export.diagnostics().idle_lease_releases, 0);
        assert_eq!(backend.ledger().typed_characters(), before + 1);
        let released = call(&export, "b", LEASE_RELEASE, json!({})).await;
        assert_eq!(outcome(&released), "answered_locally");
        clock.abort();
        tokio::time::resume();
    }
    export.shutdown().await;
    backend.stop();
}

#[tokio::test]
async fn malformed_leases_do_not_consume_sessions_and_stop_discards_old_grants() {
    let backend = FixtureBackend::start().await.expect("fixture");
    let workspace = tempfile::tempdir().expect("workspace");
    let export = CuaExport::from_settings(&settings(workspace.path(), &backend, None)).unwrap();
    let refused = call(&export, "a", LEASE_ACQUIRE, json!({"unexpected": true})).await;
    assert_eq!(refused["error"]["code"], "schema");
    assert_eq!(export.diagnostics().sessions, 0);
    assert_eq!(export.diagnostics().backend_starts, 0);
    assert!(backend.ledger().is_empty());
    let acquired = call(&export, "a", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&acquired), "answered_locally");
    let old = borrow_session(&export, "a").await.id();
    export.shutdown().await;
    assert_eq!(export.diagnostics().sessions, 0);
    assert_ne!(old, borrow_session(&export, "a").await.id());
    let stale = call(&export, "a", LEASE_RELEASE, json!({})).await;
    assert_eq!(stale["error"]["code"], "lease_not_held");
    let acquired = call(&export, "b", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&acquired), "answered_locally");
    assert_eq!(export.diagnostics().backend_starts, 2);
    assert_eq!(backend.ledger().typed_characters(), 0);
    assert_eq!(backend.ledger().pointer_clicks(), 0);
    export.shutdown().await;
    backend.stop();
}

/// Advance the scheduled check, then let actual loopback and process I/O
/// run on the real clock. The owner prioritizes a due check over admission.
async fn advance_check(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
    tokio::task::yield_now().await;
}

#[tokio::test]
async fn one_failed_health_read_holds_admission_then_resumes_the_same_grant() {
    use tunnel_cua_fixture::Fault;
    let backend = FixtureBackend::start().await.unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let export = CuaExport::from_settings(&settings(workspace.path(), &backend, None)).unwrap();
    let lease = call(&export, "a", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&lease), "answered_locally");
    let before = backend.ledger().count("get_screen_size");
    backend.faults().set("get_screen_size", Fault::SuccessFalse);
    advance_check(31).await;
    let held = call(&export, "a", "type_text", json!({"text":"synthetic"})).await;
    assert_eq!(held["error"]["code"], "backend_unavailable", "{held}");
    assert_eq!(backend.ledger().typed_characters(), 0);
    backend.faults().set("get_screen_size", Fault::None);
    advance_check(1).await;
    let renewed = call(&export, "a", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(lease["result"]["lease"], renewed["result"]["lease"]);
    assert_eq!(backend.ledger().count("get_screen_size"), before + 2);
    assert_eq!(export.diagnostics().backend_restarts, 0);
    assert_eq!(export.diagnostics().health_probes, 2);
    assert_eq!(backend.ledger().typed_characters(), 0);
    export.shutdown().await;
    backend.stop();
}

/// The next wrapper start publishes a separately selected fixture endpoint.
/// This never invokes a desktop service or uses host input.
fn switchable_export(workspace: &Path, first: &FixtureBackend) -> (CuaExport, PathBuf) {
    let mut config = settings(
        workspace,
        first,
        Some((u32::from(SCREEN_WIDTH), u32::from(SCREEN_HEIGHT))),
    );
    let selection = workspace.join("next.address");
    std::fs::write(&selection, first.address().to_string()).unwrap();
    config.backend.args[1] =
        r#"cat "$2" > "$1.tmp" && mv "$1.tmp" "$1" && exec cat >/dev/null"#.to_owned();
    config.backend.args.push(selection.display().to_string());
    (CuaExport::from_settings(&config).unwrap(), selection)
}

#[tokio::test]
async fn confirmed_failure_drains_then_replaces_the_endpoint_and_invalidates_authority() {
    use tunnel_cua_fixture::Fault;
    let first = FixtureBackend::start().await.unwrap();
    let second = FixtureBackend::start().await.unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (export, selection) = switchable_export(workspace.path(), &first);
    let lease = call(&export, "a", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&lease), "answered_locally");
    let capture = call(&export, "a", "capture", json!({})).await;
    let old_capture = capture["result"]["capture"].as_u64().unwrap();
    let active = borrow_session(&export, "a").await;
    let old_session = active.id();
    std::fs::write(selection, second.address().to_string()).unwrap();
    first
        .faults()
        .set("get_screen_size", Fault::DropAfterLedger);
    advance_check(31).await;
    let confirming = call(&export, "a", "describe", json!({})).await;
    assert_eq!(confirming["error"]["code"], "backend_unavailable");
    advance_check(1).await;
    let draining = call(&export, "b", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(draining["error"]["code"], "backend_unavailable");
    assert_eq!(export.diagnostics().health_probes, 2);
    assert_eq!(export.diagnostics().backend_restarts, 0);
    assert!(second.ledger().is_empty());
    // An ingress can be registered before recovery and reach the owner
    // after it. Hold only its binding token, so the backend can drain.
    let pending = export.inner.revocations.register("a").unwrap();
    drop(active);
    advance_check(1).await;
    let Err(stale) = export.session(pending, "type_text").await else {
        panic!("a pre-restart ingress must not enter the replacement session");
    };
    let stale = serde_json::to_value(stale).unwrap();
    assert_eq!(outcome(&stale), "not_dispatched");
    assert_eq!(stale["error"]["code"], "session_ended");
    assert_eq!(export.diagnostics().sessions, 0);

    // A fresh ingress receives a new session but no inherited lease.
    let denied = call(&export, "a", "type_text", json!({"text":"synthetic"})).await;
    assert_eq!(outcome(&denied), "not_dispatched");
    assert_eq!(denied["error"]["code"], "lease_not_held", "{denied}");
    assert_eq!(export.diagnostics().backend_restarts, 1);
    assert_ne!(borrow_session(&export, "a").await.id(), old_session);
    assert_eq!(export.inner.shared.state.capture_count().await, 0);
    let lease = call(&export, "b", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&lease), "answered_locally");
    let stale = call(
        &export,
        "b",
        "click",
        json!({"x":1,"y":1,"capture":old_capture}),
    )
    .await;
    assert_eq!(outcome(&stale), "not_dispatched");
    assert_eq!(second.ledger().pointer_clicks(), 0);
    let fresh = call(&export, "b", "capture", json!({})).await;
    let fresh_id = fresh["result"]["capture"].as_u64().unwrap();
    let clicked = call(
        &export,
        "b",
        "click",
        json!({"x":2,"y":3,"capture":fresh_id}),
    )
    .await;
    assert_eq!(outcome(&clicked), "ok", "{clicked}");
    assert_eq!(second.ledger().pointer_clicks(), 1);
    assert_eq!(first.ledger().pointer_clicks(), 0);
    assert_eq!(
        first.ledger().typed_characters() + second.ledger().typed_characters(),
        0
    );
    export.shutdown().await;
    first.stop();
    second.stop();
}

#[tokio::test]
async fn failed_replacement_clears_authority_before_another_start() {
    use tunnel_cua_fixture::Fault;
    let backend = FixtureBackend::start().await.unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (export, selection) = switchable_export(workspace.path(), &backend);
    let lease = call(&export, "a", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&lease), "answered_locally");
    let capture = call(&export, "a", "capture", json!({})).await;
    assert_eq!(outcome(&capture), "ok");
    assert_eq!(export.inner.shared.state.capture_count().await, 1);

    // A malformed publication is rejected before any network connection.
    std::fs::write(&selection, "invalid-endpoint").unwrap();
    backend
        .faults()
        .set("get_screen_size", Fault::DropAfterLedger);
    advance_check(31).await;
    let waiting = call(&export, "a", "describe", json!({})).await;
    assert_eq!(waiting["error"]["code"], "backend_unavailable");
    advance_check(1).await;
    tokio::time::timeout(Duration::from_secs(15), async {
        while export.diagnostics().backend_restart_failures == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("replacement should fail");
    assert_eq!(export.diagnostics().sessions, 0);
    assert_eq!(export.diagnostics().backend_restarts, 0);
    assert_eq!(export.inner.shared.state.capture_count().await, 0);

    backend.faults().set("get_screen_size", Fault::None);
    std::fs::write(&selection, backend.address().to_string()).unwrap();
    let denied = call(&export, "a", "type_text", json!({"text":"synthetic"})).await;
    assert_eq!(denied["error"]["code"], "lease_not_held", "{denied}");
    let allowed = call(&export, "b", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&allowed), "answered_locally");
    assert_eq!(export.diagnostics().backend_starts, 2);
    assert_eq!(backend.ledger().typed_characters(), 0);
    export.shutdown().await;
    backend.stop();
}

#[tokio::test]
async fn child_exit_retires_the_generation_even_if_the_fixture_still_responds() {
    let backend = FixtureBackend::start().await.unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let mut config = settings(workspace.path(), &backend, None);
    let finish = workspace.path().join("finish-first-wrapper");
    // Only our synthetic wrapper exits. Its loopback fixture stays up, so
    // an implementation relying on a health response alone would pass it.
    config.backend.args[1] = r#"
        printf %s "$0" > "$1.tmp" && mv "$1.tmp" "$1" || exit 1
        if [ -e "$2" ]; then exec cat >/dev/null; fi
        while [ ! -e "$2" ]; do sleep 0.02; done
    "#
    .to_owned();
    config.backend.args.push(finish.display().to_string());
    let export = CuaExport::from_settings(&config).unwrap();
    let lease = call(&export, "a", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&lease), "answered_locally");
    let prior = borrow_session(&export, "a").await.id();
    std::fs::write(finish, b"").unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while export.diagnostics().backend_restarts == 0 {
            let result = call(&export, "a", "describe", json!({})).await;
            assert!(matches!(
                outcome(&result),
                "answered_locally" | "not_dispatched"
            ));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("wrapper exit must schedule recovery");
    assert_eq!(export.diagnostics().health_probes, 0);
    assert_eq!(export.diagnostics().backend_restarts, 1);
    assert_ne!(borrow_session(&export, "a").await.id(), prior);
    let freely_acquired = call(&export, "b", LEASE_ACQUIRE, json!({})).await;
    assert_eq!(outcome(&freely_acquired), "answered_locally");
    assert_eq!(backend.ledger().typed_characters(), 0);
    assert_eq!(backend.ledger().pointer_clicks(), 0);
    export.shutdown().await;
    backend.stop();
}
