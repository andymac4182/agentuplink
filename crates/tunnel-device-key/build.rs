use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn main() {
    println!("cargo:rerun-if-changed=macos.swift");
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    println!("cargo:rerun-if-env-changed=XCRUN");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").expect("Cargo target architecture");
    let swift_arch = match target_arch.as_str() {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        other => panic!("Secure Enclave adapter does not support macOS architecture {other}"),
    };
    let deployment_target = env::var("MACOSX_DEPLOYMENT_TARGET").unwrap_or_else(|_| "10.15".into());
    let swift_target = format!("{swift_arch}-apple-macosx{deployment_target}");

    let xcrun = env::var_os("XCRUN").unwrap_or_else(|| "xcrun".into());
    let swiftc = xcrun_output(&xcrun, &["--sdk", "macosx", "--find", "swiftc"]);
    let sdk = xcrun_output(&xcrun, &["--sdk", "macosx", "--show-sdk-path"]);
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("Cargo package manifest directory"));
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo OUT_DIR"));
    let module_cache = out_dir.join("swift-module-cache");
    fs::create_dir_all(&module_cache).expect("create Swift module cache");
    let archive = out_dir.join("libtunnel_device_key_swift.a");

    let source = manifest_dir.join("macos.swift");
    let output = Command::new(&swiftc)
        .env("CLANG_MODULE_CACHE_PATH", &module_cache)
        .args([
            "-sdk",
            &sdk,
            "-target",
            &swift_target,
            "-parse-as-library",
            "-emit-library",
            "-static",
            "-o",
        ])
        .arg(&archive)
        .arg(source)
        .output()
        .unwrap_or_else(|error| panic!("invoke swiftc for Secure Enclave adapter: {error}"));
    if !output.status.success() {
        panic!(
            "swiftc failed for Secure Enclave adapter ({}):\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=tunnel_device_key_swift");
    for framework in ["CryptoKit", "Foundation", "Security"] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }

    let target_info = Command::new(&swiftc)
        .args(["-target", &swift_target, "-print-target-info"])
        .output()
        .unwrap_or_else(|error| panic!("query Swift runtime paths: {error}"));
    if !target_info.status.success() {
        panic!(
            "swiftc -print-target-info failed ({}):\n{}",
            target_info.status,
            String::from_utf8_lossy(&target_info.stderr)
        );
    }
    for path in json_string_array(
        &String::from_utf8_lossy(&target_info.stdout),
        "runtimeLibraryPaths",
    ) {
        println!("cargo:rustc-link-search=native={path}");
    }
    // Swift's autolink records select swiftCore and compatibility libraries;
    // this is the normal system runtime location for a macOS executable.
    println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/lib/swift");
}

fn xcrun_output(xcrun: &std::ffi::OsStr, arguments: &[&str]) -> String {
    let output = Command::new(xcrun)
        .args(arguments)
        .stderr(Stdio::piped())
        .output()
        .unwrap_or_else(|error| panic!("invoke xcrun {arguments:?}: {error}"));
    if !output.status.success() {
        panic!(
            "xcrun {arguments:?} failed ({}):\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let value = String::from_utf8(output.stdout)
        .unwrap_or_else(|error| panic!("xcrun output is not UTF-8: {error}"));
    let value = value.trim();
    if value.is_empty() {
        panic!("xcrun {arguments:?} returned an empty value");
    }
    value.to_owned()
}

fn json_string_array(document: &str, key: &str) -> Vec<String> {
    let marker = format!("\"{key}\"");
    let Some(key_start) = document.find(&marker) else {
        return Vec::new();
    };
    let Some(array_start) = document[key_start + marker.len()..].find('[') else {
        return Vec::new();
    };
    let array_start = key_start + marker.len() + array_start + 1;
    let Some(array_end) = document[array_start..].find(']') else {
        return Vec::new();
    };
    let array = &document[array_start..array_start + array_end];
    array
        .split('"')
        .enumerate()
        .filter_map(|(index, value)| (index % 2 == 1).then_some(value.to_owned()))
        .collect()
}
