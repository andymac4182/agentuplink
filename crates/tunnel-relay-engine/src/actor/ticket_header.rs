//! Optional data-socket header for an embedded relay behind a gateway.

use axum::http::{StatusCode, header::AUTHORIZATION};

use super::EmbeddedIngress;

impl EmbeddedIngress {
    /// Require the data WebSocket's Bearer ticket in one dedicated custom
    /// header. Install the gateway authentication filter **after** this
    /// method so that it runs first and consumes any gateway credentials.
    /// Refuse ambiguous tickets, missing tickets and use on unrelated routes.
    /// The ordinary ticket check and per-socket device proof are unchanged.
    pub fn with_attachment_ticket_header(self, name: &str) -> Result<Self, &'static str> {
        if !tunnel_protocol::device_proof::valid_attachment_ticket_header(name) {
            return Err("expected a dedicated custom ticket header");
        }
        let name = axum::http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| "invalid header name")?;
        let data = format!("{}/v1/tunnel/data", self.path_prefix());
        Ok(self.with_request_filter(move |head| {
            if head.uri.path() != data {
                return if head.headers.contains_key(&name) {
                    Err(StatusCode::BAD_REQUEST)
                } else {
                    Ok(())
                };
            }
            if head.headers.contains_key(AUTHORIZATION)
                || head.headers.get_all(&name).iter().count() != 1
            {
                return Err(StatusCode::UNAUTHORIZED);
            }
            let mut value = head.headers.remove(&name).ok_or(StatusCode::UNAUTHORIZED)?;
            value.set_sensitive(true);
            head.headers.insert(AUTHORIZATION, value);
            Ok(())
        }))
    }
}
