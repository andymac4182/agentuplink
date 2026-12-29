use std::{env, path::PathBuf, process::Command};

fn main() {
    if env::var_os("CARGO_FEATURE_CPU").is_none() {
        return;
    }
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        println!(
            "cargo:warning=the shared CPU report will record the retired-instruction counter as unsupported on this target"
        );
        return;
    }
    let source = "../../redis-twin/measure/counts.c";
    println!("cargo:rerun-if-changed={source}");
    println!("cargo:rerun-if-env-changed=CC");
    let object = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("counts.o");
    let status = Command::new(env::var_os("CC").unwrap_or_else(|| "cc".into()))
        .args(["-O2", "-c", source, "-o"])
        .arg(&object)
        .status()
        .expect("failed to compile the process counter");
    assert!(status.success(), "could not compile counts.c");
    println!(
        "cargo:rustc-link-arg-bin=mesh-cache-budgets={}",
        object.display()
    );
    println!(
        "cargo:rustc-link-arg-bin=mesh-shared-budgets={}",
        object.display()
    );
}
