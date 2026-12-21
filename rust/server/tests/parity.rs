// Python is only used by the test driver, never linked or launched in production.
#[test]
fn wire_parity() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let py = std::env::var("PUSHGATE_TEST_PYTHON").unwrap_or_else(|_| "python3".into());
    let status = std::process::Command::new(py)
        .current_dir(root)
        .env_remove("PUSHGATE_TEST_POSTGRES_URL")
        .env_remove("PUSHGATE_TEST_REDIS_URL")
        .env("RUST_SERVER", env!("CARGO_BIN_EXE_pushgate-server"))
        .args([
            "-m",
            "pytest",
            "--tb=line",
            "-q",
            "rust/qa/test_wire.py",
            "sdk/test_pushgate_client_security.py",
        ])
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
#[ignore = "requires a local Docker daemon for the isolated Redis process"]
fn isolated_backends() {
    let py = std::env::var("PUSHGATE_TEST_PYTHON").unwrap_or_else(|_| "python3".into());
    let status = std::process::Command::new(py)
        .current_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
        .env("RUST_SERVER", env!("CARGO_BIN_EXE_pushgate-server"))
        .arg("rust/qa/backends.py")
        .status()
        .unwrap();
    assert!(status.success());
}
