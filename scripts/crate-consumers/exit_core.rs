fn main() {
    let _: Option<tunnel_exit_core::SessionConnectOptions> = None;
    let _: Option<tunnel_exit_core::SessionConfig> = None;
    let _: Option<tunnel_exit_core::ConnectionHandle> = None;
    let _: Option<tunnel_exit_core::ConnectionStatus> = None;
    let _: Option<tunnel_exit_core::ConnectCancellation> = None;
    let _: Option<tunnel_exit_core::DeviceTransport> = None;
    let _: Option<tunnel_exit_core::ServiceHandlers> = None;
    let _: Option<tunnel_exit_core::DefaultStatusProjection> = None;
    let _ = tunnel_exit_core::ConnectionTransport::WebSocket;
    let _ = tunnel_exit_core::Readiness::Connecting;
    let _ = tunnel_exit_core::connect_session;
    let _ = tunnel_exit_core::max_candidate_dials(std::time::Duration::from_secs(5));
    let _: Option<tunnel_protocol::Frame> = None;
    let _: Option<tunnel_identity::TlsIdentity> = None;
    let _: Option<tunnel_http_bridge::Profile> = None;
}
