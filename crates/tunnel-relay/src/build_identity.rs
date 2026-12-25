//! Which code this relay is: its version and the source commit it was built
//! from.
//!
//! One answer, reported four ways so a deployment can be checked from
//! wherever an operator stands: `tunnel-relay --version`, the first line
//! `serve` logs, `GET /version` on the consumer listener, and the
//! `tunnel_relay_build_info` metric.  `deploy/check-deployment.py` compares
//! that answer with `origin/main` (docs/deployment.md).
//!
//! `COMMIT` is one of three shapes, set by `build.rs`:
//!
//! - a full commit: the build was told its commit by a deploy script or the
//!   release workflow, which checked the tree first;
//! - `<commit>-local`: built from a checkout whose `HEAD` was that commit,
//!   with nothing checking that the files matched it;
//! - `unknown`: built outside a git checkout with no commit stated.

use axum::{Json, Router, routing::get};
use serde::Serialize;

/// The workspace version this relay was built at.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The source commit, in one of the three shapes the module describes.
pub const COMMIT: &str = env!("AGENTUPLINK_BUILD_COMMIT");

/// Whether `COMMIT` is a commit a build was told and checked, rather than a
/// guess from a local checkout or nothing at all.
#[must_use]
pub fn commit_is_stated() -> bool {
    commit_shape(COMMIT) == CommitShape::Stated
}

/// The shape of a reported commit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitShape {
    /// A full commit a deploy path stated.
    Stated,
    /// `<commit>-local`.
    Local,
    /// `unknown`, or anything else.
    Unknown,
}

/// Classify a reported commit.
#[must_use]
pub fn commit_shape(commit: &str) -> CommitShape {
    let full = |value: &str| {
        matches!(value.len(), 40 | 64)
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    if full(commit) {
        CommitShape::Stated
    } else if commit.strip_suffix("-local").is_some_and(full) {
        CommitShape::Local
    } else {
        CommitShape::Unknown
    }
}

/// The one line `--version` prints and `serve` logs first.
#[must_use]
pub fn line() -> String {
    format!("tunnel-relay {VERSION} commit={COMMIT}")
}

#[derive(Serialize)]
struct VersionBody {
    name: &'static str,
    version: &'static str,
    commit: &'static str,
}

/// `GET /version`: the version and commit, and nothing about the deployment.
/// It answers whether or not the relay is ready, and reads no state.
pub(crate) fn router<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::<S>::new().route(
        "/version",
        get(|| async {
            Json(VersionBody {
                name: "tunnel-relay",
                version: VERSION,
                commit: COMMIT,
            })
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_commit_is_stated_only_when_it_is_a_full_hash() {
        let sha1 = "55d586b2c0ffee0000000000000000000000beef";
        let sha256 = "a".repeat(64);
        for (commit, shape) in [
            (sha1, CommitShape::Stated),
            (sha256.as_str(), CommitShape::Stated),
            (
                "55d586b2c0ffee0000000000000000000000beef-local",
                CommitShape::Local,
            ),
            ("unknown", CommitShape::Unknown),
            ("", CommitShape::Unknown),
            ("55d586b2", CommitShape::Unknown),
            (
                "55D586B2C0FFEE0000000000000000000000BEEF",
                CommitShape::Unknown,
            ),
            (
                "55d586b2c0ffee0000000000000000000000beef-dirty",
                CommitShape::Unknown,
            ),
            ("-local", CommitShape::Unknown),
        ] {
            assert_eq!(commit_shape(commit), shape, "{commit:?}");
        }
    }

    #[test]
    fn this_build_reports_a_commit_in_a_known_shape() {
        // A build always says one of the three shapes; an empty or mangled
        // value would make a deployment check compare nothing.
        assert!(!COMMIT.is_empty());
        assert!(
            commit_shape(COMMIT) != CommitShape::Unknown || COMMIT == "unknown",
            "{COMMIT:?}"
        );
        assert_eq!(line(), format!("tunnel-relay {VERSION} commit={COMMIT}"));
    }

    #[tokio::test]
    async fn version_answers_the_build_and_nothing_else() {
        use axum::body::Body;
        use tower::ServiceExt as _;

        let app: Router = router();
        let response = app
            .oneshot(
                axum::http::Request::get("/version")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(
            body,
            serde_json::json!({
                "name": "tunnel-relay",
                "version": VERSION,
                "commit": COMMIT,
            })
        );
    }
}
