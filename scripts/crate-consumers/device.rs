fn main() {
    let _: Option<tunnel_exit_node::ConnectOptions> = None;
    let _: Option<tunnel_exit_node::ConnectCancellation> = None;
    let _: Option<tunnel_identity::TlsIdentity> = None;
    let _: Option<tunnel_device_key::HardwareKey> = None;
    let _ = tunnel_exit_node::DeviceKeyPolicy::RequireHardware;
    let _ = tunnel_exit_node::credentials::generate_device_csr_with_policy;
    let _ = tunnel_exit_node::credentials::PinnedCredentials::from_device_key;
    let _: Option<tunnel_identity::SpkiSha256> = None;
    let _: Option<tunnel_fs_core::VirtualPath> = None;
    let _: Option<tunnel_fs_ninep::record::Record> = None;
    let _: Option<tunnel_fs_ninep::record::RecordDecoder> = None;
    let _ = tunnel_identity::spki_sha256_from_der(&[]);
    let _ = tunnel_identity::load_direct_device_client_config_from_pem_with_alpn;
    let _ = tunnel_identity::load_direct_device_server_config_from_pem_with_alpn;
    let _ = tunnel_identity::KeyProofSigner::new_ml_dsa_65;
    let _ = tunnel_identity::KeyProofVerifier::from_ml_dsa_65_client_ca_pem;
    let _ = tunnel_identity::require_ml_dsa_65_root_certificates;
    let _ = tunnel_identity::verify_ml_dsa_65_device_certificate_chain_pem;
    let _ = tunnel_identity::process_provider_is_aws_lc_rs;
    let _: Option<tunnel_fs_provider::record::RecordDecoder> =
        None::<tunnel_fs_ninep::record::RecordDecoder>;
    let _ = tunnel_fs_core::default_limits();
    let _ = tunnel_fs_provider::default_limits();
}
