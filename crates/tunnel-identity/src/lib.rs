//! TLS identity, key proof and PEM handling shared by the device, relay and authority.
//! Certificate parsing returns metadata. Socket authentication and catalog admission
//! are separate decisions.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "peer-support")]
pub mod peer;
pub mod pem;
mod tls;
pub use tls::{
    CertificateRole, ClientTlsConfigError, KeyProofError, KeyProofSigner, KeyProofVerifier,
    MAX_KEY_PROOF_CHAIN, ProviderAlreadyInstalled, SanName, SpkiSha256, TlsConfigError,
    TlsIdentity, TlsIdentityError, install_process_crypto_provider, leaf_identity_from_der,
    load_client_config_from_pem, load_client_config_from_pem_with_alpn,
    load_client_config_from_signing_key_with_alpn, load_consumer_server_config_from_pem,
    load_server_auth_client_config_from_pem_with_alpn, load_server_config_from_pem,
    load_server_config_from_pem_with_alpn, parse_leaf_identity, process_provider_is_ring,
    require_client_ca, require_root_certificates, sign_key_proof, spki_sha256_from_der,
    verify_device_certificate_chain_pem,
};
