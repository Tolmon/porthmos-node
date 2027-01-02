#[test]
fn version_is_what_the_updater_expects() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_porthmos-node")).arg("--version").output().unwrap();

    assert!(out.status.success());
    assert_eq!(out.stdout, format!("porthmos-node {}\n", env!("CARGO_PKG_VERSION")).as_bytes());
}
