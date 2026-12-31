//! Guided enrollment for the hosted HTTP demo. The shell installer only
//! verifies and launches this binary. All device secrets stay in the client.

mod api;
mod profile;
mod prompt;
mod roots;
mod status;

use super::{Cause, CliError, StopSignals, connect_profile};
use api::Api;
use status::Status;
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};
use tunnel_exit_node::{ConnectConfig, DeviceKeyPolicy, supervisor::StopSource};

#[derive(Debug)]
pub(super) enum Action {
    Enroll {
        server: String,
        output: PathBuf,
        policy: DeviceKeyPolicy,
        enroll_only: bool,
    },
    Resume(PathBuf),
}

pub(super) fn parse(args: &[OsString]) -> Result<Action, CliError> {
    let usage = || {
        CliError::usage(
            "Use demo enroll --server HTTPS_ORIGIN --out NEW_DIR or demo resume --profile DIR. Enter the invitation only at the prompt.",
        )
    };
    if let [cmd, flag, dir] = args
        && cmd == "resume"
        && flag == "--profile"
        && !dir.is_empty()
    {
        return Ok(Action::Resume(dir.into()));
    }
    let mut fields = args.iter();
    if fields.next().and_then(|s| s.to_str()) != Some("enroll") {
        return Err(usage());
    }
    let (mut server, mut output, mut policy, mut enroll_only) = (None, None, None, false);
    while let Some(flag) = fields.next() {
        if flag == "--enroll-only" && !enroll_only {
            enroll_only = true;
            continue;
        }
        let value = fields.next().filter(|v| !v.is_empty()).ok_or_else(usage)?;
        match flag.to_str() {
            Some("--server") if server.is_none() => {
                server = Some(value.to_str().ok_or_else(usage)?.to_owned());
            }
            Some("--out") if output.is_none() => output = Some(PathBuf::from(value)),
            Some("--key-policy") if policy.is_none() => {
                policy = Some(match value.to_str() {
                    Some("software") => DeviceKeyPolicy::Software,
                    Some("prefer-hardware") => DeviceKeyPolicy::PreferHardware,
                    Some("require-hardware") => DeviceKeyPolicy::RequireHardware,
                    _ => return Err(usage()),
                });
            }
            _ => return Err(usage()),
        }
    }
    Ok(Action::Enroll {
        server: server.ok_or_else(usage)?,
        output: output.ok_or_else(usage)?,
        policy: policy.unwrap_or(DeviceKeyPolicy::PreferHardware),
        enroll_only,
    })
}

fn failure(cause: Cause, message: &'static str) -> CliError {
    CliError {
        cause,
        message: message.to_owned(),
        retryable: false,
    }
}

fn invalid(message: &'static str) -> CliError {
    failure(Cause::InvalidConfig, message)
}
fn credential(message: &'static str) -> CliError {
    failure(Cause::CredentialError, message)
}

fn quote(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    if text.chars().any(char::is_control) {
        return None;
    }
    Some(format!("'{}'", text.replace('\'', "'\\''")))
}

fn instructions(dir: &Path) {
    println!("Approved. Your demo certificate lasts one hour.");
    if let Some(exe) = std::env::current_exe().ok().as_deref().and_then(quote)
        && let Some(path) = quote(dir)
    {
        println!("To restart before expiry, run\n{exe} demo resume --profile {path}");
    }
}

async fn enroll(
    server: &str,
    output: &Path,
    policy: DeviceKeyPolicy,
) -> Result<(ConnectConfig, Status), CliError> {
    // Finish local prerequisites before consuming this one-use invitation.
    let api = Api::new(server).map_err(CliError::usage)?;
    let trusted_roots = roots::viewer_roots().map_err(credential)?;
    let status = Status::bind(0).await.map_err(invalid)?;
    if output.as_os_str().is_empty() || output.symlink_metadata().is_ok() {
        return Err(invalid(
            "Choose a new profile directory. The invitation is still unused.",
        ));
    }
    println!("Enrolling with {server}. Get an invitation from the demo admin.");
    let invitation = prompt::invitation().await.map_err(credential)?;
    let root = profile::create_dir(output).map_err(invalid)?;
    let claim = api.claim(&invitation).await.map_err(credential)?;
    drop(invitation);
    let cfg =
        profile::create(&root, &claim, status.port(), policy, &trusted_roots).map_err(invalid)?;
    let (csr, hardware) = profile::create_request(&root, &cfg).map_err(credential)?;
    let fingerprint = roots::fingerprint(&csr).map_err(credential)?;
    let storage = if hardware { "hardware" } else { "software" };
    println!("Key storage: {storage} ({})", profile::policy_name(policy));
    println!("Device: {}", claim.device);
    println!("Service: {}", claim.service);
    println!("Group: {}", claim.group.as_deref().unwrap_or("none"));
    println!(
        "Enrollment code: {}-{}",
        &fingerprint[..4],
        &fingerprint[4..8]
    );
    println!("SPKI fingerprint: {fingerprint}");
    api.submit(&claim, &csr).await.map_err(credential)?;
    println!("Compare the device ID and fingerprint with the admin. Waiting for approval…");
    let certificate = api.collect(&claim).await.map_err(credential)?;
    profile::import(&root, &cfg, &certificate).map_err(credential)?;
    instructions(&root);
    Ok((cfg, status))
}

pub(super) async fn run(action: Action) -> Result<(), CliError> {
    let mut stop = StopSignals::install()?;
    let (config, status) = match action {
        Action::Enroll {
            server,
            output,
            policy,
            enroll_only,
        } => {
            let result = tokio::select! {
                biased;
                event = stop.recv() => {
                    event?;
                    return Err(failure(Cause::Cancelled, "Enrollment stopped."));
                }
                result = enroll(&server, &output, policy) => result?,
            };
            if enroll_only {
                return Ok(());
            }
            result
        }
        Action::Resume(path) => {
            let (config, port) = profile::resume(&path).map_err(invalid)?;
            (config, Status::bind(port).await.map_err(invalid)?)
        }
    };
    println!(
        "Starting the local status service and tunnel. Leave this window open. Press Ctrl-C to stop."
    );
    let device = config.device_id.clone();
    tokio::select! {
        result = status.serve(&device) => result.map_err(|s| failure(Cause::SupervisorFailed, s)),
        result = connect_profile(config, false, false, stop, None) => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn cmd(args: &str) -> Result<Action, CliError> {
        parse(
            &args
                .split_whitespace()
                .map(OsString::from)
                .collect::<Vec<_>>(),
        )
    }
    #[test]
    fn native_enrollment_asks_for_secrets_only_on_the_terminal() {
        let base = "enroll --out fresh --server https://demo.agentuplink.dev";
        assert!(matches!(
            cmd(base),
            Ok(Action::Enroll {
                policy: DeviceKeyPolicy::PreferHardware,
                enroll_only: false,
                ..
            })
        ));
        assert!(matches!(
            cmd(&format!(
                "{base} --key-policy require-hardware --enroll-only"
            )),
            Ok(Action::Enroll {
                policy: DeviceKeyPolicy::RequireHardware,
                enroll_only: true,
                ..
            })
        ));
        assert!(matches!(
            cmd("resume --profile saved"),
            Ok(Action::Resume(_))
        ));
        for extra in [
            "--invitation placeholder",
            "--server other",
            "--out taken",
            "--key-policy unknown",
            "--enroll-only --enroll-only",
            "--key-policy",
        ] {
            let err = cmd(&format!("{base} {extra}")).unwrap_err();
            assert!(!err.message.contains("placeholder"));
        }
        assert!(cmd("resume --profile saved --server example").is_err());
        assert!(cmd("enroll --server example").is_err());
    }

    #[test]
    fn reconnect_command_quotes_paths() {
        assert_eq!(quote(Path::new("a b'c")).unwrap(), "'a b'\\''c'");
        assert!(quote(Path::new("a\nb")).is_none());
    }
}
