// Python is only used by the test driver, never linked or launched in production.
#[test]
fn wire_parity() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let py = std::env::var("PUSHGATE_TEST_PYTHON").unwrap_or_else(|_| "python3".into());
    let status = std::process::Command::new(py)
        .current_dir(root)
        .env_remove("PUSHGATE_TEST_POSTGRES_URL")
        .env_remove("PUSHGATE_TEST_REDIS_URL")
        .env("RUST_PAM", env!("CARGO_BIN_EXE_pushgate-pam"))
        .args([
            "-m",
            "pytest",
            "--tb=line",
            "-q",
            "rust/qa/test_pam.py",
            "pam/test_pushgate_pam_security.py",
        ])
        .status()
        .unwrap();
    assert!(status.success());
}
