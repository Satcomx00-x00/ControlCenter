fn main() {
    // The update file for this binary is picked by target triple.
    println!(
        "cargo:rustc-env=CC_TARGET={}",
        std::env::var("TARGET").unwrap()
    );
    println!("cargo:rerun-if-env-changed=CC_AGENT_VERSION");
}
