//! Laying out the client addon's npm package for a test, the way an
//! installed application finds it.
//!
//! The published `@agentuplink/client-napi` loads exactly one native
//! library: `client-napi.node` beside its `index.js`.  No environment
//! variable can name another (a packaged, signed application must not load
//! whatever library its environment points at), so a test cannot point the
//! package at a build output either.  It assembles the package instead.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

/// The package's name, as an application requires it.
pub const CLIENT_ADDON_PACKAGE: &str = "@agentuplink/client-napi";

/// The package's shipped files other than the native library.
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
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../client-napi");
    let package = root.join("node_modules").join(CLIENT_ADDON_PACKAGE);
    fs::create_dir_all(&package)?;
    for name in PACKAGE_FILES {
        fs::copy(source.join(name), package.join(name))?;
    }
    // Node loads a native addon only from a `.node` file name.
    fs::copy(addon, package.join("client-napi.node"))?;
    Ok(package)
}
