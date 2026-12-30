fn main() {
    let _: Option<tunnel_caller::Caller> = None;
    let _: Option<tunnel_caller::CallerConfig> = None;
    let _: Option<tunnel_caller::Origin> = None;
    let _: Option<tunnel_caller::Trust> = None;
    let _: Option<tunnel_caller::Target> = None;
    let _: Option<tunnel_caller::ServiceRoute> = None;
    let _: Option<tunnel_caller::CallRequest> = None;
    let _: Option<tunnel_caller::CallResponse> = None;
    fn shared<T: Clone + Send + Sync>() {}
    shared::<tunnel_caller::Http2Caller>();
    let _ = tunnel_caller::Caller::connect_http2;
    let _ = tunnel_caller::Caller::connect_http2_pool;
    let _ = tunnel_caller::Http2Caller::call;
    let _ = tunnel_caller::Http2Caller::active_connections;
    let _ = tunnel_caller::Http2CallError::Busy;
    let _: usize = tunnel_caller::HTTP2_MAX_IN_FLIGHT;
    let _: Option<tunnel_http_forward::Profile> = None;
    let _ = tunnel_identity::process_provider_is_aws_lc_rs;
    let _ = tunnel_identity::require_ml_dsa_65_root_certificates;
}
