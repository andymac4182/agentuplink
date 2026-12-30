fn profiles() -> (
    Result<tunnel_http_forward::Profile, tunnel_http_forward::PolicyError>,
    Result<tunnel_http_forward::Profile, tunnel_http_forward::PolicyError>,
    Result<tunnel_http_forward::Profile, tunnel_http_forward::PolicyError>,
) {
    (
        tunnel_mcp::McpProfile::V2026_07_28.policies(tunnel_mcp::McpLimits::default()),
        tunnel_acp::AcpProfile::HttpV1.policies(tunnel_acp::AcpLimits::default()),
        tunnel_cua::CuaProfile::ComputerV1.policies(tunnel_cua::CuaLimits::default()),
    )
}

fn main() {
    let _: Option<tunnel_http_forward::Profile> = None;
    let _ = profiles();
}
