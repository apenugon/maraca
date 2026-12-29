fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        // Match Linux/macOS's 8 MiB main-thread stack so large CLI dispatch frames
        // and debug builds never hit Windows's 1 MiB default stack limit.
        println!("cargo:rustc-link-arg=/STACK:8388608");
    }
}
