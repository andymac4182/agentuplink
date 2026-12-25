//! `tunnel-relay check-credentials` loads the serving certificates as `serve`
//! does and names the one this version refuses.
//!
//! On 2026-12-26 a relay built from `main` was deployed over RSA certificates
//! that an older relay accepted. `check-serve-config` reads no credential, so
//! the first sign was a relay that exited on every start.
#![cfg(unix)]

use std::{fs, path::Path, process::Command};

/// A directory of this test's own under Cargo's test scratch space.
fn scratch(name: &str) -> std::path::PathBuf {
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("check-credentials-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).expect("create scratch directory");
    directory
}

fn write_classical_credentials(directory: &Path) {
    let rcgen::CertifiedKey {
        cert, signing_key, ..
    } = rcgen::generate_simple_self_signed(vec!["relay.example.test".to_owned()])
        .expect("generate a classical certificate");
    fs::write(directory.join("cert.pem"), cert.pem()).expect("write certificate");
    fs::write(directory.join("key.pem"), signing_key.serialize_pem()).expect("write key");
}

fn config(directory: &Path, device_ca: &str) -> std::path::PathBuf {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/m1-relay.toml");
    let cert = directory.join("cert.pem");
    let key = directory.join("key.pem");
    let text: String = fs::read_to_string(example)
        .expect("read the example")
        .lines()
        .map(|line| {
            let field = line.split(" = ").next().unwrap_or_default();
            match field {
                "consumer_tls_cert_chain" | "device_tls_cert_chain" => {
                    format!("{field} = \"{}\"\n", cert.display())
                }
                "consumer_tls_private_key" | "device_tls_private_key" => {
                    format!("{field} = \"{}\"\n", key.display())
                }
                "device_tls_client_ca" => {
                    format!("{field} = \"{}\"\n", directory.join(device_ca).display())
                }
                _ => format!("{line}\n"),
            }
        })
        .collect();
    let path = directory.join("relay.toml");
    fs::write(&path, text).expect("write the configuration");
    path
}

fn check(config: &Path) -> (Option<i32>, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_tunnel-relay"))
        .args(["check-credentials", "--config"])
        .arg(config)
        .output()
        .expect("run tunnel-relay");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn a_classical_device_certificate_is_refused_with_what_was_found_and_what_is_required() {
    let directory = scratch("classical");
    write_classical_credentials(&directory);
    let (status, stdout, stderr) = check(&config(&directory, "cert.pem"));
    assert_eq!(status, Some(1), "stdout: {stdout}\nstderr: {stderr}");
    let cert = directory.join("cert.pem");
    assert!(
        stderr.contains(&format!(
            "REFUSED device_tls_cert_chain={}: key ECDSA, signed with ecdsa-with-SHA",
            cert.display()
        )),
        "{stderr}"
    );
    assert!(
        stderr.contains("direct TLS credentials require ML-DSA-65"),
        "{stderr}"
    );
    assert!(
        stderr.contains("This listener requires ML-DSA-65"),
        "{stderr}"
    );
    assert!(
        stderr.contains("1 serving credential(s) refused"),
        "{stderr}"
    );
    // The consumer listener takes a classical certificate, and says so.
    assert!(
        stdout.contains(&format!(
            "ok consumer_tls_cert_chain={}: key ECDSA",
            cert.display()
        )),
        "{stdout}"
    );
    // The private key never appears.
    let key = fs::read_to_string(directory.join("key.pem")).expect("key");
    let secret_line = key.lines().nth(1).expect("key body");
    assert!(!stdout.contains(secret_line) && !stderr.contains(secret_line));
}

#[test]
fn a_file_that_cannot_be_read_is_named() {
    let directory = scratch("missing");
    write_classical_credentials(&directory);
    let (status, _, stderr) = check(&config(&directory, "no-such-ca.pem"));
    assert_eq!(status, Some(1), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "device_tls_client_ca={} cannot be read",
            directory.join("no-such-ca.pem").display()
        )),
        "{stderr}"
    );
}

#[test]
fn the_command_needs_its_configuration() {
    let (status, _, stderr) = check(Path::new("/nonexistent/relay.toml"));
    assert_eq!(status, Some(1), "{stderr}");
}
