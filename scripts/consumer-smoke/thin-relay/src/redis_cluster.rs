use std::{error::Error, net::Ipv4Addr, process::Stdio};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use tempfile::TempDir;
use tokio::{net::TcpListener, process::Child, process::Command, time::sleep};
use tunnel_catalog::RedisTlsOptions;

pub struct RedisCluster {
    pub owner_url: String,
    pub tls: RedisTlsOptions,
    _directory: TempDir,
    children: Vec<Child>,
}

impl RedisCluster {
    pub async fn start(namespace: &str) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let directory = tempfile::tempdir()?;
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let mut ca_params = CertificateParams::default();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "consumer-smoke Redis CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = ca_params.self_signed(&ca_key)?;
        let ca_path = directory.path().join("redis-ca.pem");
        std::fs::write(&ca_path, ca.pem())?;

        let ports = free_cluster_ports().await?;
        let mut children = Vec::with_capacity(3);
        for (index, port) in ports.iter().enumerate() {
            let node_dir = directory.path().join(format!("node-{index}"));
            std::fs::create_dir_all(&node_dir)?;
            let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
            let mut params = CertificateParams::default();
            params.distinguished_name.push(
                DnType::CommonName,
                format!("consumer-smoke Redis primary {index}"),
            );
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ];
            params.subject_alt_names.push(SanType::DnsName(
                "localhost".try_into().expect("localhost is a valid SAN"),
            ));
            params
                .subject_alt_names
                .push(SanType::IpAddress(Ipv4Addr::LOCALHOST.into()));
            let issuer = Issuer::from_ca_cert_der(ca.der(), &ca_key)?;
            let certificate = params.signed_by(&key, &issuer)?;
            let cert_path = node_dir.join("redis.pem");
            let key_path = node_dir.join("redis.key");
            std::fs::write(&cert_path, certificate.pem())?;
            write_private(&key_path, key.serialize_pem().as_bytes())?;

            let config = format!(
                "port 0\n\
                 tls-port {port}\n\
                 bind 127.0.0.1\n\
                 dir {}\n\
                 tls-cert-file {}\n\
                 tls-key-file {}\n\
                 tls-ca-cert-file {}\n\
                 tls-auth-clients no\n\
                 tls-replication yes\n\
                 tls-cluster yes\n\
                 cluster-enabled yes\n\
                 cluster-config-file {}/nodes.conf\n\
                 cluster-node-timeout 5000\n\
                 cluster-announce-ip 127.0.0.1\n\
                 cluster-announce-tls-port {port}\n\
                 cluster-announce-bus-port {}\n\
                 appendonly no\n\
                 save \"\"\n",
                node_dir.display(),
                cert_path.display(),
                key_path.display(),
                ca_path.display(),
                node_dir.display(),
                u32::from(*port) + 10_000,
            );
            let config_path = node_dir.join("redis.conf");
            write_private(&config_path, config.as_bytes())?;
            let child = Command::new("redis-server")
                .arg(&config_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()?;
            children.push(child);
        }

        for port in &ports {
            wait_for_redis(&ca_path, *port).await?;
        }
        let mut create = Command::new("redis-cli");
        create
            .arg("--tls")
            .arg("--cacert")
            .arg(&ca_path)
            .arg("--cluster")
            .arg("create");
        for port in &ports {
            create.arg(format!("127.0.0.1:{port}"));
        }
        let create = create
            .arg("--cluster-replicas")
            .arg("0")
            .arg("--cluster-yes")
            .kill_on_drop(true)
            .output();
        let output = tokio::time::timeout(super::DEADLINE, create)
            .await
            .map_err(|_| "TLS Redis Cluster creation timed out")??;
        if !output.status.success() {
            return Err(format!(
                "redis-cli did not form the three-primary TLS cluster: {}",
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }

        for port in ports {
            tokio::time::timeout(super::DEADLINE, async {
                loop {
                    let info = redis_cli(&ca_path, port, &["CLUSTER", "INFO"]).await?;
                    if info.lines().any(|line| line == "cluster_state:ok") {
                        return Ok::<_, Box<dyn Error + Send + Sync>>(());
                    }
                    sleep(std::time::Duration::from_millis(50)).await;
                }
            })
            .await
            .map_err(|_| "Redis cluster unavailable")??;
        }
        let ca_pem = ca.pem();
        let tls = RedisTlsOptions::with_root_cert_pem(ca_pem.into_bytes());
        let seed = ports[0];
        let key = format!("tunnel-catalog:{{{namespace}}}:meta:active_incarnation");
        let slot = redis_cli(&ca_path, seed, &["CLUSTER", "KEYSLOT", &key])
            .await?
            .trim()
            .parse::<u16>()?;
        let nodes = redis_cli(&ca_path, seed, &["CLUSTER", "NODES"]).await?;
        let owner_port =
            owner_for_slot(&nodes, slot).ok_or("Redis did not assign the namespace slot")?;
        Ok(Self {
            owner_url: format!("rediss://127.0.0.1:{owner_port}/0"),
            tls,
            _directory: directory,
            children,
        })
    }

    pub fn primary_count(&self) -> usize {
        self.children.len()
    }
}

async fn free_cluster_ports() -> Result<[u16; 3], Box<dyn Error + Send + Sync>> {
    for base in 15_000_u16..=45_000 {
        let data = [base, base + 1, base + 2];
        let bus = [base + 10_000, base + 10_001, base + 10_002];
        let mut held = Vec::with_capacity(6);
        let mut available = true;
        for port in data.into_iter().chain(bus) {
            match TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
                Ok(listener) => held.push(listener),
                Err(_) => {
                    available = false;
                    break;
                }
            }
        }
        if available {
            drop(held);
            return Ok(data);
        }
    }
    Err("could not reserve ports for three local Redis primaries".into())
}

async fn wait_for_redis(
    ca_path: &std::path::Path,
    port: u16,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    for _ in 0..100 {
        let output = Command::new("redis-cli")
            .arg("--tls")
            .arg("--cacert")
            .arg(ca_path)
            .arg("-h")
            .arg("127.0.0.1")
            .arg("-p")
            .arg(port.to_string())
            .arg("PING")
            .output()
            .await?;
        if output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "PONG" {
            return Ok(());
        }
        sleep(std::time::Duration::from_millis(50)).await;
    }
    Err(format!("TLS Redis primary at 127.0.0.1:{port} did not become ready").into())
}

async fn redis_cli(
    ca_path: &std::path::Path,
    port: u16,
    command: &[&str],
) -> Result<String, Box<dyn Error + Send + Sync>> {
    let output = Command::new("redis-cli")
        .arg("--tls")
        .arg("--cacert")
        .arg(ca_path)
        .arg("-h")
        .arg("127.0.0.1")
        .arg("-p")
        .arg(port.to_string())
        .arg("--raw")
        .args(command)
        .output()
        .await?;
    if !output.status.success() {
        return Err(format!(
            "Redis cluster query failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

fn owner_for_slot(nodes: &str, wanted: u16) -> Option<u16> {
    for line in nodes.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 8 || !fields[2].split(',').any(|flag| flag == "master") {
            continue;
        }
        let owns_slot = fields[8..].iter().any(|field| {
            if let Some((first, last)) = field.split_once('-') {
                first
                    .parse::<u16>()
                    .ok()
                    .zip(last.parse::<u16>().ok())
                    .is_some_and(|(first, last)| (first..=last).contains(&wanted))
            } else {
                field.parse::<u16>().ok() == Some(wanted)
            }
        });
        if owns_slot {
            let endpoint = fields[1].split('@').next()?.split(',').next()?;
            return endpoint.rsplit_once(':')?.1.parse().ok();
        }
    }
    None
}

fn write_private(path: &std::path::Path, value: &[u8]) -> Result<(), Box<dyn Error + Send + Sync>> {
    std::fs::write(path, value)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
