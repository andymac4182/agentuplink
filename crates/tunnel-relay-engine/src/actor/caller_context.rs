//! Request-scoped host authentication for the embedded HTTP listener.

use std::{future::Future, time::Duration};

use axum::{
    extract::Request,
    http::{HeaderValue, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::IntoResponse,
};
use tunnel_catalog::{RequestCredentials, VerifiedCaller};

use super::EmbeddedIngress;

impl EmbeddedIngress {
    /// Authenticate parsed request heads in a trusted host. The host must
    /// verify its upstream independently, consume all external credentials
    /// and reject ambiguous input. Return `Some` only for a verified caller.
    /// Return `None` for unrelated routes such as probes or device sockets.
    /// A refusal ends dispatch. No bearer provider is tried as a fallback.
    ///
    /// Install the matching [`RequestCredentials::new`] verifier on protected
    /// routes. Only a host-approved request can use it, even if someone sends
    /// a previously observed handle. The body is not read during verification.
    /// The callback is cancelled on disconnect or after five seconds.
    /// Use `serve_io` or `admit_request` to keep work under the connection cap.
    #[must_use]
    pub fn with_caller_context<F, Fut>(mut self, credentials: RequestCredentials, verify: F) -> Self
    where
        F: Fn(Parts) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Result<(Parts, Option<VerifiedCaller>), StatusCode>> + Send + 'static,
    {
        self.router =
            self.router
                .layer(middleware::from_fn(move |request: Request, next: Next| {
                    let credentials = credentials.clone();
                    let verify = verify.clone();
                    async move {
                        let (parts, body) = request.into_parts();
                        if parts
                            .headers
                            .get_all(header::AUTHORIZATION)
                            .iter()
                            .nth(1)
                            .is_some()
                        {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        let method = parts.method.clone();
                        let uri = parts.uri.clone();
                        let (mut parts, caller) =
                            match tokio::time::timeout(Duration::from_secs(5), verify(parts)).await
                            {
                                Ok(Ok(result)) => result,
                                Ok(Err(status))
                                    if status.is_client_error() || status.is_server_error() =>
                                {
                                    return status.into_response();
                                }
                                Ok(Err(_)) => return StatusCode::FORBIDDEN.into_response(),
                                Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
                            };
                        if parts.method != method || parts.uri != uri {
                            return StatusCode::BAD_REQUEST.into_response();
                        }
                        let Some(caller) = caller else {
                            return next.run(Request::from_parts(parts, body)).await;
                        };
                        // A second, unconsumed credential is never silently
                        // discarded or treated as a workload credential.
                        if [
                            header::AUTHORIZATION,
                            header::PROXY_AUTHORIZATION,
                            header::COOKIE,
                        ]
                        .iter()
                        .any(|name| parts.headers.contains_key(name))
                        {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        credentials
                            .dispatch(caller, |authorization| async move {
                                let Ok(mut value) = HeaderValue::from_str(&authorization) else {
                                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                                };
                                value.set_sensitive(true);
                                parts.headers.insert(header::AUTHORIZATION, value);
                                next.run(Request::from_parts(parts, body)).await
                            })
                            .await
                            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
                    }
                }));
        self
    }
}
