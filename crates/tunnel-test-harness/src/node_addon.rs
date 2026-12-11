//! Laying out an addon's npm package for a test, the way an installed
//! application finds it.
//!
//! `@agentuplink/client-napi` and `@agentuplink/relay-napi` each load a
//! native library from inside their own package directory only: `<name>.node`
//! beside the package's `index.js` (a local build, which is what this lays
//! out), or else the prebuild a published package carries.  No environment
//! variable can name another (a packaged, signed application or a server
//! must not load whatever library its environment points at), so a test
//! cannot point a package at a build output either.  It assembles the
//! package instead.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

/// The package's name, as an application requires it.
pub const CLIENT_ADDON_PACKAGE: &str = "@agentuplink/client-napi";

/// The relay package's name, as a host application requires it.
pub const RELAY_ADDON_PACKAGE: &str = "@agentuplink/relay-napi";

/// A package's shipped files other than the native library.
const PACKAGE_FILES: [&str; 3] = ["index.js", "index.d.ts", "package.json"];

/// Assemble `@agentuplink/client-napi` under `root/node_modules` from the
/// crate's package files and `addon` (a `cargo build -p client-napi`
/// output), and return the package directory.  A script in `root`, or in a
/// directory below it, then loads the addon with
/// `require('@agentuplink/client-napi')`.
///
/// # Errors
///
/// Any file-system error creating or copying.
pub fn install_client_addon_package(root: &Path, addon: &Path) -> io::Result<PathBuf> {
    install_addon_package(root, "client-napi", addon)
}

/// Assemble `@agentuplink/relay-napi` under `root/node_modules` from the
/// crate's package files and `addon` (a `cargo build -p relay-napi` output),
/// and return the package directory.  A script in `root`, or in a directory
/// below it, then loads the addon with `require('@agentuplink/relay-napi')`.
///
/// # Errors
///
/// Any file-system error creating or copying.
pub fn install_relay_addon_package(root: &Path, addon: &Path) -> io::Result<PathBuf> {
    install_addon_package(root, "relay-napi", addon)
}

/// Assemble `@agentuplink/<name>` from `crates/<name>`'s package files, with
/// `addon` as the `<name>.node` its `index.js` loads.
fn install_addon_package(root: &Path, name: &str, addon: &Path) -> io::Result<PathBuf> {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(name);
    let package = root.join("node_modules").join("@agentuplink").join(name);
    fs::create_dir_all(&package)?;
    for file in PACKAGE_FILES {
        fs::copy(source.join(file), package.join(file))?;
    }
    // Node loads a native addon only from a `.node` file name.
    fs::copy(addon, package.join(format!("{name}.node")))?;
    Ok(package)
}
