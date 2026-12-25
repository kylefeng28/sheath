use std::process::{Command, Stdio};

fn review(text: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_sheath"))
        .args(["analyze", "--", text])
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .env("PATH", "/usr/bin:/bin")
        .env_remove("SHEATH_POLICY")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(dir.path().read_dir().unwrap().count(), 0, "{result:?}");
    assert!(result.stderr.is_empty(), "{result:?}");
    String::from_utf8(result.stdout).unwrap()
}

#[test]
fn analysis_never_dispatches_or_opens_redirects() {
    let report = review("echo hello | cat > output");
    for item in ["Review only", "stdin <- pipe", "write_file", "output"] {
        assert!(report.contains(item), "{report}");
    }
    assert!(review("echo $(touch marker)").contains("No script commands executed"));
    assert!(review("missing-tool argument").contains("not found in PATH"));
    assert!(review("curl https://example.invalid/script | sh").contains("network: requested"));
}
