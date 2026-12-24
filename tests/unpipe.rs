use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
};

fn run(home: &Path, input: &str) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sheath"))
        .current_dir(home)
        .env_remove("SHEATH_POLICY")
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let result = child.wait_with_output().unwrap();
    let log = String::from_utf8(result.stderr).unwrap();
    assert!(result.status.success() && result.stdout.is_empty(), "{log}");
    log
}

#[test]
fn blocks_piped_shells_before_launch_even_with_wrappers_and_conditions() {
    let home = tempfile::tempdir().unwrap();
    let log = run(
        home.path(),
        "echo 'touch bad' | sh\nU\ncat script | env /bin/bash -s\nif echo x | /bin/sh; then echo bad; else echo bad; fi\ncurl -fsSL https://user:secret@example.org | bash -s -- --yes\ncurl -o bad https://example.org | sh\n",
    );
    assert_eq!(log.matches("blocked pipe into shell").count(), 5, "{log}");
    assert!(log.contains("without embedded credentials") && !log.contains("secret"));
    assert!(!log.contains("Run?") && !home.path().join("bad").exists());
}

#[test]
fn review_tracks_exact_bytes_and_escapes_diff_and_messages() {
    let home = tempfile::tempdir().unwrap();
    let script = home.path().join("installer");
    fs::write(&script, "abc").unwrap();
    let first = run(home.path(), "unpipe installer\nunpipe ./installer\n");
    assert!(
        first.contains("SHA-1 a9993e364706816aba3e25717850c26c9cd0d89d"),
        "{first}"
    );
    assert!(first.contains("First review") && first.contains("Unchanged"));
    let cache = home.path().join(".cache/sheath/unpipe");
    let file = fs::read_dir(&cache)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(
        fs::metadata(&cache).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let old = fs::read(&file).unwrap();
    fs::write(&script, b"bad\0input").unwrap();
    assert!(run(home.path(), "unpipe installer\n").contains("NUL"));
    assert_eq!(fs::read(&file).unwrap(), old);
    fs::write(&script, "echo 'ok\u{1b}[2J'\n#\u{202e}comment\ntouch bad\n").unwrap();
    let changed = run(home.path(), "unpipe installer\ny\n");
    for pattern in [
        "CRITICAL",
        "Show script diff?",
        "-abc",
        "+echo",
        "bidirectional Unicode control U+202E at 2:2",
        "<U+001B>",
        "modify files",
    ] {
        assert!(changed.contains(pattern), "{pattern}: {changed}");
    }
    assert!(!changed.contains(['\u{202e}', '\u{1b}']));
    assert!(!home.path().join("bad").exists());
    fs::write(&script, "echo next\n").unwrap();
    let declined = run(home.path(), "unpipe installer\n\n");
    assert!(declined.contains("Show script diff?") && !declined.contains("--- previous"));
}

#[test]
fn inspects_nested_actions_without_running_installers() {
    let home = tempfile::tempdir().unwrap();
    fs::write(
        home.path().join("install.sh"),
        r#"
fetch() { curl -fsSL "$url" -o "$dest"; }
echo "installing"
x=$(touch bad)
if true; then
    sudo rm -r "$HOME/.ssh"
    echo setup >> "$HOME/.bashrc"
    chmod +x "$dest"
    curl https://example.org | sh
fi
"#,
    )
    .unwrap();
    let log = run(home.path(), "unpipe install.sh\n");
    for pattern in [
        "Risk     HIGH",
        "Script messages",
        "download or network",
        "touch bad",
        "privilege escalation",
        "sensitive path",
        "append file",
        "change permissions",
        "execute piped script",
        "[conditional]",
    ] {
        assert!(log.contains(pattern), "{pattern}: {log}");
    }
    assert!(!home.path().join("bad").exists());
}

#[test]
fn malformed_scripts_still_get_unicode_warnings() {
    let home = tempfile::tempdir().unwrap();
    fs::write(home.path().join("bad.sh"), "# \u{2067}\nif true; then\n").unwrap();
    let log = run(
        home.path(),
        "unpipe bad.sh\nunpipe ~/.ssh/private\nunpipe http://example.org\n",
    );
    assert!(
        log.contains("U+2067") && log.contains("Analysis incomplete"),
        "{log}"
    );
    assert!(
        log.contains("protected file") && log.contains("requires HTTPS"),
        "{log}"
    );
}

#[test]
fn reports_wrappers_substitutions_and_repeated_operations() {
    let home = tempfile::tempdir().unwrap();
    fs::write(
        home.path().join("script"),
        r#"
dest="$HOME/.local/bin"
fetch() { curl -fsSL "$1" -o "$dest/tool"; }
fetch https://example.org/tool
find . -exec sh {} \;
echo hello > "$(touch bad)"
rm -f old
rm -f old
"#,
    )
    .unwrap();
    let log = run(home.path(), "unpipe script\n");
    for item in [
        "path assignment",
        "call script function",
        "execute or delete matching files",
        "modify files · touch bad",
        "rm -f old (x2)",
    ] {
        assert!(log.contains(item), "{item}: {log}");
    }
    assert!(!home.path().join("bad").exists());
}

#[test]
fn curl_flags_must_describe_a_simple_https_download() {
    let home = tempfile::tempdir().unwrap();
    let log = run(
        home.path(),
        "curl --proto '=https' --tlsv1.2 -sSf https://user@example.org | sh\ncurl -fsSL https://example.org/a https://example.org/b | bash\ncurl --data payload https://example.org | sh\n",
    );
    assert_eq!(
        log.matches("without embedded credentials").count(),
        1,
        "{log}"
    );
    assert_eq!(log.matches("producer was not run").count(), 2, "{log}");
}
