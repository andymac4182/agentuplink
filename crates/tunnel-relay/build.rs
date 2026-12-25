//! Records which source commit this relay is built from
//! (`src/build_identity.rs`, docs/deployment.md "Which code is running").
//!
//! `AGENTUPLINK_BUILD_COMMIT` is the only way to a plain commit: the deploy
//! scripts and the release workflow set it after they have checked that the
//! tree is exactly that commit.  Without it this script reads the checkout's
//! `HEAD` and marks the result `-local`, because a build script cannot know
//! whether the files Cargo compiled still match that commit; a deployment
//! check refuses `-local` and `unknown`.

use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-env-changed=AGENTUPLINK_BUILD_COMMIT");
    let commit = match env::var("AGENTUPLINK_BUILD_COMMIT") {
        Ok(stated) if !stated.trim().is_empty() => {
            let stated = stated.trim().to_owned();
            assert!(
                is_full_commit(&stated),
                "AGENTUPLINK_BUILD_COMMIT must be a full lowercase hexadecimal git commit (40 or 64 characters), got {stated:?}; use `git rev-parse HEAD`"
            );
            stated
        }
        _ => local_commit().map_or_else(|| "unknown".to_owned(), |head| format!("{head}-local")),
    };
    println!("cargo:rustc-env=AGENTUPLINK_BUILD_COMMIT={commit}");
}

fn is_full_commit(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The checkout's `HEAD`, when the crate is built inside a git work tree.
/// The reflog changes on every commit, checkout, reset and rebase, so
/// watching it re-runs this script whenever `HEAD` moves.
fn local_commit() -> Option<String> {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR")?);
    let git = |arguments: &[&str]| {
        let output = Command::new("git")
            .arg("-C")
            .arg(&manifest)
            .args(arguments)
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8(output.stdout).ok()?;
        let text = text.trim();
        (!text.is_empty()).then(|| text.to_owned())
    };
    let head = git(&["rev-parse", "HEAD"]).filter(|head| is_full_commit(head))?;
    for watched in ["HEAD", "logs/HEAD"] {
        if let Some(path) = git(&["rev-parse", "--git-path", watched]) {
            let path = PathBuf::from(path);
            let path = if path.is_absolute() {
                path
            } else {
                manifest.join(path)
            };
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
    Some(head)
}
