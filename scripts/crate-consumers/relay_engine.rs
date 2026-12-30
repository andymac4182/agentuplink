use std::sync::Arc;

struct Host;

impl tunnel_relay_engine::RelayExtension for Host {
    fn is_shared_user(&self, _: &tunnel_catalog::AuthenticatedConsumer) -> bool {
        false
    }
    fn write_metrics(&self, _: &mut tunnel_relay_engine::MetricsText) {}
}

fn main() {
    // A program adds itself through the options, never through a dependency.
    let _: Arc<dyn tunnel_relay_engine::RelayExtension> = Arc::new(Host);
    let _: Arc<dyn tunnel_relay_engine::RelayExtension> =
        Arc::new(tunnel_relay_engine::NoExtension);
    let _: Option<tunnel_relay_engine::RelayOptions> = None;
    let _: Option<tunnel_relay_engine::RelayLimits> = None;
    let _: Option<tunnel_relay_engine::Relay> = None;
    let _: Option<tunnel_relay_engine::RunningRelay> = None;
    let _: Option<tunnel_relay_engine::RelayHandle> = None;
    let _: Option<tunnel_relay_engine::EmbeddedIngress> = None;
    let _: Option<tunnel_relay_engine::RelayReadiness> = None;
    let _: Option<tunnel_relay_engine::composition::PublicListeners> = None;
    let _: Option<tunnel_relay_engine::peer_runtime::PeerRuntime> =
        None::<tunnel_cluster_runtime::peer_runtime::PeerRuntime>;
    let _: Option<tunnel_transport::TlsIdentity> = None;
}
