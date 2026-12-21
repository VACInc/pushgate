// Run the merged Python suite independently. Passing this establishes a
// rollback baseline, not coverage of the corresponding Rust code.
#[test]
fn python_rollback_baseline() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let py = std::env::var("PUSHGATE_TEST_PYTHON").unwrap_or_else(|_| "python3".into());
    let status = std::process::Command::new(py)
        .current_dir(root)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .args(["-m", "pytest", "--tb=line", "-q", "qa"])
        .status()
        .unwrap();
    assert!(status.success());
}
