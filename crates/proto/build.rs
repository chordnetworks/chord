//! Generates the control service's Rust types and tonic client and server
//! from `proto/chord/control/v1/control.proto`. Needs `protoc` on the build
//! machine, as `etcd-client` already does.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto");
    // No `connect` helpers: they would bring in tonic's own transport, which
    // uses rustls. Chord dials and serves the control service over BoringSSL
    // itself, so certificate handling exists once (`chord-identity`).
    tonic_prost_build::configure()
        .build_transport(false)
        .compile_protos(&["proto/chord/control/v1/control.proto"], &["proto"])?;
    Ok(())
}
