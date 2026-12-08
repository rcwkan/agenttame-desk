//! ONNX Runtime's prebuilt macOS library (the prompt check) calls `__isPlatformVersionAtLeast` for its `@available`
//! checks. That lives in clang's runtime, which rustc does not link; std's weak copy is dropped by release LTO.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let Ok(out) = std::process::Command::new("clang").arg("--print-runtime-dir").output() else { return };
    println!("cargo:rustc-link-search=native={}", String::from_utf8_lossy(&out.stdout).trim());
    println!("cargo:rustc-link-lib=static=clang_rt.osx");
}
