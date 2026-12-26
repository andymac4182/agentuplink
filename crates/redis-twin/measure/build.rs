use std::{env, path::PathBuf, process::Command};

fn main() {
    // Optional companion manifest, generated only when a local comparison
    // crate is available. The default manifest is entirely independent.
    println!(
        "cargo:rustc-check-cfg=cfg(feature, values(\"competitor\", \"views\", \"transport-leases\"))"
    );
    let here = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let shim = if here.join("counts.c").is_file() {
        here.join("counts.c")
    } else {
        here.join("../counts.c")
    };
    println!("cargo:rerun-if-changed={}", shim.display());
    println!("cargo:rerun-if-env-changed=CC");
    println!("cargo:rerun-if-env-changed=BATCHER_SOURCE");
    if env::var_os("CARGO_FEATURE_UPLINK").is_some() {
        let source = PathBuf::from(
            env::var_os("BATCHER_SOURCE")
                .expect("Set BATCHER_SOURCE to the baseline Rust batcher module"),
        )
        .canonicalize()
        .expect("cannot locate baseline module");
        println!("cargo:rerun-if-changed={}", source.display());
        let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("comparison.rs");
        std::fs::write(
            output,
            format!("#[path = {source:?}]\n#[allow(dead_code)]\nmod batch;\n"),
        )
        .unwrap();
    }
    if env::var_os("CARGO_FEATURE_CPU").is_none() {
        return;
    }
    assert_eq!(
        env::var("CARGO_CFG_TARGET_OS").as_deref(),
        Ok("macos"),
        "CPU budgets require macOS process counters. Omit --features cpu for allocations."
    );
    let object = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("counts.o");
    let status = Command::new(env::var_os("CC").unwrap_or_else(|| "cc".into()))
        .args(["-O2", "-c"])
        .arg(shim)
        .arg("-o")
        .arg(&object)
        .status()
        .expect("compile macOS process counter shim");
    assert!(status.success(), "cc could not compile counts.c");
    println!(
        "cargo:rustc-link-arg-bin=redis-budgets={}",
        object.display()
    );
}
