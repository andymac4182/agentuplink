//! What the metrics listener reports and the stream handler dials.

use std::sync::Arc;

use t3_connect_tunnel::LoopbackOrigin;
use tokio::sync::watch;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Facts {
    connected: bool,
    hostname: Option<String>,
    origin: Option<LoopbackOrigin>,
    /// Counts configurations, as `cloudflared` numbers remote ones.
    version: i64,
}

/// One published snapshot, replaced whole.
#[derive(Clone, Debug)]
pub struct ConnectorState(Arc<watch::Sender<Facts>>);

impl Default for ConnectorState {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(Facts::default())))
    }
}

impl ConnectorState {
    pub(crate) fn set_connected(&self, connected: bool) {
        self.0.send_modify(|facts| facts.connected = connected);
    }

    pub(crate) fn configure(&self, hostname: &str, origin: LoopbackOrigin) {
        self.0.send_modify(|facts| {
            facts.hostname = Some(hostname.to_owned());
            facts.origin = Some(origin);
            facts.version += 1;
        });
    }

    pub(crate) fn set_origin(&self, origin: LoopbackOrigin) {
        self.0.send_if_modified(|facts| {
            let changed = facts.origin != Some(origin);
            if changed {
                facts.origin = Some(origin);
                facts.version += 1;
            }
            changed
        });
    }

    #[must_use]
    pub fn origin(&self) -> Option<LoopbackOrigin> {
        self.0.borrow().origin
    }

    #[must_use]
    pub fn connected(&self) -> bool {
        self.0.borrow().connected
    }

    /// The `/ready` status and body.
    pub(crate) fn ready(&self, connector_id: &str) -> (u16, serde_json::Value) {
        let connected = self.connected();
        let status = if connected { 200 } else { 503 };
        (
            status,
            serde_json::json!({
                "status": status,
                "readyConnections": u8::from(connected),
                "connectorId": connector_id,
            }),
        )
    }

    /// The `/config` body: the ingress rules T3 Code compares with its own
    /// listening address.
    pub(crate) fn config(&self) -> serde_json::Value {
        let facts = self.0.borrow().clone();
        let ingress = match (facts.hostname, facts.origin) {
            (Some(hostname), Some(origin)) => serde_json::json!([
                { "hostname": hostname, "service": origin.url() },
                { "service": "http_status:404" },
            ]),
            _ => serde_json::Value::Null,
        };
        serde_json::json!({ "version": facts.version, "config": { "ingress": ingress } })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_follow_the_session_and_the_configuration() {
        let state = ConnectorState::default();
        assert_eq!(state.ready("id").0, 503);
        assert!(state.config()["config"]["ingress"].is_null());

        let origin = LoopbackOrigin::new("127.0.0.1", 3773).expect("origin");
        state.configure("a.example.test", origin);
        state.set_connected(true);
        let (status, body) = state.ready("id");
        assert_eq!((status, &body["readyConnections"]), (200, &1.into()));
        let config = state.config();
        assert_eq!(config["version"], 1);
        assert_eq!(config["config"]["ingress"][0]["hostname"], "a.example.test");
        assert_eq!(
            config["config"]["ingress"][0]["service"],
            "http://127.0.0.1:3773"
        );

        state.set_origin(origin);
        assert_eq!(
            state.config()["version"],
            1,
            "an unchanged origin is no new version"
        );
        state.set_origin(LoopbackOrigin::new("127.0.0.1", 4000).expect("origin"));
        assert_eq!(state.config()["version"], 2);
    }
}
