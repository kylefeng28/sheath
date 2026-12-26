use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

fn run(home: &Path, args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_unpipe"))
        .args(args)
        .current_dir(home)
        .env("HOME", home)
        .env_remove("SHEATH_POLICY")
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn stdin_is_reviewed_as_data_without_startup_files_history_or_downloads() {
    let home = tempfile::tempdir().unwrap();
    fs::write(home.path().join(".bashrc"), "touch started").unwrap();
    for args in [&[][..], &["-"], &["--inventory", "-"]] {
        let result = run(home.path(), args, b"echo hello | sh\ntouch executed\n");
        assert!(result.status.success(), "{result:?}");
        let report = String::from_utf8(result.stdout).unwrap();
        assert!(
            report.contains("Source   stdin") && report.contains("Risk     CRITICAL"),
            "{report}"
        );
        assert!(report.contains("DANGER") && report.contains("No script commands executed."));
        assert!(result.stderr.is_empty());
    }
    let url = run(home.path(), &[], b"https://fixture.invalid/script");
    assert!(url.status.success(), "{url:?}");
    for name in [
        "started",
        "executed",
        ".sheath_history",
        ".cache/sheath/unpipe",
    ] {
        assert!(!home.path().join(name).exists(), "{name}");
    }
}

#[test]
fn file_review_shares_cache_without_consuming_piped_answers() {
    let home = tempfile::tempdir().unwrap();
    let file = home.path().join("script");
    fs::write(&file, "echo original").unwrap();
    let first = run(home.path(), &["script"], b"");
    assert!(first.status.success(), "{first:?}");
    assert!(String::from_utf8_lossy(&first.stderr).contains("First review"));
    fs::write(&file, "mkdir example").unwrap();
    let changed = run(home.path(), &["--inventory", "script"], b"y\n");
    assert!(changed.status.success(), "{changed:?}");
    let history = String::from_utf8_lossy(&changed.stderr);
    assert!(history.contains("Changed") && !history.contains("Show script diff"));
    assert!(String::from_utf8_lossy(&changed.stdout).contains("$PWD/example"));
}

#[test]
fn rejects_invalid_data_and_ambiguous_sources() {
    let home = tempfile::tempdir().unwrap();
    for (input, expected) in [
        (&b""[..], "empty stdin"),
        (b"a\0b", "NUL"),
        (&[0xff], "UTF-8"),
        (&vec![b'x'; 1024 * 1024 + 1], "size limit"),
    ] {
        let result = run(home.path(), &[], input);
        assert_eq!(result.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&result.stderr).contains(expected),
            "{result:?}"
        );
    }
    for args in [["--clipboard", "-"], ["-", "file"], ["--wrong", "file"]] {
        let result = run(home.path(), &args, b"");
        assert_eq!(result.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&result.stderr).contains("usage: unpipe"));
    }
}

#[test]
fn platform_overrides_drive_uname_in_text_and_json() {
    let home = tempfile::tempdir().unwrap();
    let source = br#"os=$(uname -s); arch=$(uname -m); mkdir "$os-$arch""#;
    for (os, arch, kernel) in [
        ("linux", "aarch64", "Linux"),
        ("darwin", "arm64", "Darwin"),
        ("linux", "x86_64", "Linux"),
    ] {
        let path = format!("$PWD/{kernel}-{arch}");
        let output = run(
            home.path(),
            &["--os", os, "--inventory", "--arch", arch, "-"],
            source,
        );
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains(&format!("Host     {os}/{arch}")), "{text}");
        assert!(text.contains(&path), "{text}");
        let output = run(
            home.path(),
            &["--json", "--arch", arch, "--os", os, "-"],
            source,
        );
        assert!(output.status.success(), "{output:?}");
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["inventory"]["dirs"], serde_json::json!([path]));
    }
}

#[test]
fn platform_options_are_independent_and_reject_malformed_values() {
    let home = tempfile::tempdir().unwrap();
    for (flag, value, probe, expected) in [
        ("--os", "linux", "uname", "Linux"),
        ("--arch", "riscv64", "uname -m", "riscv64"),
    ] {
        let output = run(
            home.path(),
            &[flag, value],
            format!("mkdir $({probe})").as_bytes(),
        );
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8(output.stdout)
                .unwrap()
                .contains(&format!("mkdir {expected}"))
        );
    }
    for args in [
        &["--os"][..],
        &["--os", "--json"],
        &["--arch", "../arm"],
        &["--os", "linux", "--os", "darwin"],
        &["--arch", "bad\narch"],
    ] {
        let output = run(home.path(), args, b"echo fixture");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty());
    }
}
