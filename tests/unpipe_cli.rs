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

#[test]
fn url_lookup_is_off_by_default_and_restricted_to_an_explicit_match() {
    let home = tempfile::tempdir().unwrap();
    let source =
        br#"v=$(curl https://example.invalid/latest); curl "https://example.invalid/$v/tool""#;
    let offline = run(home.path(), &["-"], source);
    assert!(offline.status.success() && offline.stderr.is_empty());
    assert!(String::from_utf8_lossy(&offline.stdout).contains("⟦v⟧/tool"));

    let mismatch = run(
        home.path(),
        &["--resolve-url", "https://example.invalid/other", "-"],
        source,
    );
    assert!(mismatch.status.success());
    assert_eq!(mismatch.stdout, offline.stdout);
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("unused URL approval"));

    for args in [
        &["--resolve-url"][..],
        &[
            "--resolve-url",
            "https://example.invalid/latest?id=123",
            "-",
        ],
    ] {
        let invalid = run(home.path(), args, source);
        assert_eq!(invalid.status.code(), Some(2));
        assert!(invalid.stdout.is_empty());
    }
}

#[test]
fn offline_values_and_hints_work_on_either_side_of_source() {
    let home = tempfile::tempdir().unwrap();
    let source = br#"version=$(curl -fsSL https://example.invalid/latest)
    arch=$(some-command)
    curl "https://example.invalid/$version/$arch/$channel/tool" -o demo
    sh -c "$version""#;
    let initial = run(home.path(), &["-"], source);
    let text = String::from_utf8(initial.stdout).unwrap();
    assert!(
        text.contains("--resolve-url 'https://example.invalid/latest'"),
        "{text}"
    );
    assert!(text.contains("--resolve-value 'version=<value>'"), "{text}");
    let output = run(
        home.path(),
        &[
            "--resolve-value",
            "channel=nightly",
            "-",
            "--resolve-value",
            "version=2.1.358",
            "--resolve-value",
            "arch=arm64",
            "--inventory",
        ],
        source,
    );
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("https://example.invalid/2.1.358/arm64/nightly/tool"),
        "{text}"
    );
    assert!(text.contains("execute runtime code"), "{text}");
    fs::write(home.path().join("fixture"), "mkdir \"$name\"").unwrap();
    let output = run(
        home.path(),
        &["fixture", "--json", "--resolve-value", "name=a=b"],
        b"",
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["inventory"]["dirs"], serde_json::json!(["$PWD/a=b"]));
}

#[test]
fn ambiguous_sources_and_invalid_overrides_fail_before_review() {
    let home = tempfile::tempdir().unwrap();
    for args in [
        &["file", "--inventory", "other"][..],
        &["-", "--resolve-value", "no_equals"],
        &["--resolve-value", "bad-name=x", "-"],
        &["--resolve-value", "name=\n", "-"],
        &[
            "--resolve-value",
            "name=x",
            "-",
            "--resolve-value",
            "name=y",
        ],
        &["-", "--resolve-url", "http://example.invalid/path"],
        &["-", "--resolve-url"],
        &["--", "-file", "--json"],
    ] {
        let output = run(home.path(), args, b"echo fixture");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn filtered_download_suggests_only_an_offline_override() {
    let home = tempfile::tempdir().unwrap();
    let source = b"tag=$(curl https://example.invalid/index | head -n 1); mkdir $tag";
    let output = run(home.path(), &["-"], source);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("--resolve-value 'tag=<value>'"), "{text}");
    assert!(!text.contains("--resolve-url"), "{text}");
}
