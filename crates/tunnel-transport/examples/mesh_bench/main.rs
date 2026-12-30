//! Compares HTTP/1.1, HTTP/2 and HTTP/3 for the traffic relays send each other.
//!
//! `scripts/mesh-bench.py` builds the network and runs this. See
//! `docs/relay-mesh-http.md` for what was measured and how.
//!
//! ```text
//! mesh_bench gen DIR NODES
//! mesh_bench server --mode h2 --listen 10.77.0.2:9443 --certs DIR --node 1
//! mesh_bench client --mode h2 --peer 10.77.0.2:9443 --certs DIR --node 0 \
//!     --phase "call,c=32,dur=5" --phase "bulk,dir=down,k=1,dur=5"
//! ```
//!
//! The opt-in `--peer-measure 1` path uses a single real
//! `PeerConnectionHandle` for paired unisolated and isolated measurements on
//! `--mode http2` or `--mode h3`. It requires explicit bounded limits and one
//! matched phase per process; see `peer_measure.rs` for the exact inputs.

mod carrier;
mod load;
mod peer_measure;

use std::{collections::HashMap, net::SocketAddr, path::Path};

pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// `key=value` options from the command line, `--key value`.
#[derive(Clone, Default)]
pub struct Options(HashMap<String, String>);

impl Options {
    pub fn text(&self, key: &str, default: &str) -> String {
        self.0
            .get(key)
            .cloned()
            .unwrap_or_else(|| default.to_owned())
    }

    pub fn number(&self, key: &str, default: u64) -> u64 {
        self.0.get(key).map_or(default, |value| {
            value
                .parse()
                .unwrap_or_else(|_| panic!("--{key} needs a number"))
        })
    }
}

fn write_certificates(directory: &Path, nodes: usize) -> Result<(), Error> {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose, SanType,
    };
    std::fs::create_dir_all(directory)?;
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "mesh bench CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = params.self_signed(&ca_key)?;
    std::fs::write(directory.join("ca.pem"), ca.pem())?;
    let issuer = rcgen::Issuer::from_ca_cert_der(ca.der(), &ca_key)?;
    for node in 0..nodes {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
        let mut params = CertificateParams::new(vec!["localhost".to_owned()])?;
        params
            .distinguished_name
            .push(DnType::CommonName, format!("peer/{node}"));
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:peer:relay-{node}").try_into()?,
        ));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let certificate = params.signed_by(&key, &issuer)?;
        std::fs::write(
            directory.join(format!("{node}.pem")),
            format!("{}{}", certificate.pem(), ca.pem()),
        )?;
        std::fs::write(directory.join(format!("{node}.key")), key.serialize_pem())?;
    }
    Ok(())
}

fn main() -> Result<(), Error> {
    let mut arguments = std::env::args().skip(1);
    let command = arguments.next().ok_or("gen, server or client")?;
    if command == "gen" {
        let directory = arguments.next().ok_or("directory")?;
        let nodes = arguments.next().ok_or("nodes")?.parse()?;
        return write_certificates(Path::new(&directory), nodes);
    }
    let mut options = Options::default();
    let mut phases = Vec::new();
    while let Some(key) = arguments.next() {
        let key = key.strip_prefix("--").ok_or("options start with --")?;
        let value = arguments.next().ok_or("option without a value")?;
        if key == "phase" {
            phases.push(value);
        } else if options.0.insert(key.to_owned(), value).is_some() {
            return Err(format!("duplicate --{key}").into());
        }
    }
    // Validate the workload first: even a rejected trial must not spawn
    // an unbounded number of worker threads or open a peer connection.
    let peer_measure = peer_measure::Settings::from_options(&options, &phases)?;
    if peer_measure.is_some() && command != "client" {
        return Err("--peer-measure is for the client only".into());
    }
    let _ = tunnel_transport::install_process_crypto_provider();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(options.number("workers", 2) as usize)
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        match command.as_str() {
            "server" => {
                let listen: SocketAddr = options.text("listen", "").parse()?;
                carrier::serve(&options, listen).await
            }
            "client" => load::run(&options, &phases, peer_measure).await,
            _ => Err("gen, server or client".into()),
        }
    })
}
