fn main() {
    let _: Option<tunnel_relay::RelayOptions> = None;
    let _: Option<tunnel_relay::EmbeddedIngress> = None;
    let _: Option<tunnel_relay::RelayReadiness> = None;
    // These must remain the same Rust types across the compatibility imports.
    let _: Option<tunnel_transport::TlsIdentity> = None::<tunnel_identity::TlsIdentity>;
    let _: Option<tunnel_transport::StagedPeerIdentity> =
        None::<tunnel_identity::peer::StagedPeerIdentity>;
    let _: Option<tunnel_catalog::OwnerToken> = None::<tunnel_authority_core::OwnerToken>;
    let _: Option<tunnel_catalog::ValidatedAccessToken> =
        None::<tunnel_authority_core::ValidatedAccessToken>;
    let _: Option<tunnel_catalog::SignedRecoveryApproval> =
        None::<tunnel_authority_core::recovery::SignedRecoveryApproval>;
    let _: Option<tunnel_http_bridge::Profile> = None::<tunnel_http_forward::Profile>;
    let _: Option<tunnel_fs_ninep::record::Record> = None;
}
