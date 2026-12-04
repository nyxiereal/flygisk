use std::{env, fs, path::PathBuf, process::Command};
fn main() {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap())
        .join("../..")
        .canonicalize()
        .unwrap();
    for path in [
        "tools/native-vendor/build.py",
        "tools/native-vendor/lock.json",
    ] {
        println!("cargo:rerun-if-changed={}", root.join(path).display());
    }
    for name in [
        "ANDROID_NDK_HOME",
        "ANDROID_NDK_ROOT",
        "ANDROID_HOME",
        "ANDROID_SDK_ROOT",
    ] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    let target = env::var("TARGET").unwrap();
    if !target.contains("android") {
        return;
    }
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("vendor");
    let status = Command::new("python3")
        .arg(root.join("tools/native-vendor/build.py"))
        .arg(&target)
        .arg(&output)
        .status()
        .expect("run native vendor build");
    assert!(status.success(), "native vendor build failed");
    println!("cargo:rustc-link-search=native={}", output.display());
    println!("cargo:rustc-link-lib=dylib=shadowhook");
    println!("cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN");
    let profile = output
        .ancestors()
        .find(|path| path.file_name().is_some_and(|name| name == "build"))
        .and_then(|path| path.parent())
        .expect("Cargo profile directory above build");
    for file in ["libshadowhook.so", "libshadowhook_nothing.so"] {
        fs::copy(output.join(file), profile.join(file)).expect("copy native dependency payload");
    }
}
