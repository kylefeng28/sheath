use std::io::{Read, Write};
use std::process::{Command, Stdio};

// Probe the host independently. Restricted CI must demonstrate fail-closed
// behavior, while a Mac with Seatbelt must produce the original command output.
fn automatic(output: &str) -> &str {
    static AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *AVAILABLE.get_or_init(|| {
        cfg!(target_os = "macos")
            && Command::new("/usr/bin/sandbox-exec")
                .args(["-p", "(version 1)(allow default)", "/usr/bin/true"])
                .output()
                .is_ok_and(|o| o.status.success())
    }) {
        output
    } else {
        ""
    }
}

fn run(input: &str) -> (String, String) {
    run_in(input, &std::env::current_dir().unwrap())
}

fn run_in(input: &str, cwd: &std::path::Path) -> (String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sheath"))
        .current_dir(cwd)
        .env_remove("SHEATH_POLICY")
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/tmp/test home")
        .env("WORDS", "one two's")
        .env("CMD", "echo")
        .env_remove("SHEATH_UNSET")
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
    let output = child.wait_with_output().unwrap();
    let log = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{log}");
    (String::from_utf8(output.stdout).unwrap(), log)
}

#[test]
fn read_pipeline_does_not_prompt() {
    let (out, log) = run("echo 'hello world' | grep hello\nexit\n");
    assert_eq!(out, automatic("hello world\n"), "{log}");
    assert!(log.contains("stdin <- pipe 1"));
    assert!(!log.contains("[y] sandbox"));
}

#[test]
fn review_before_any_stage_or_truncation() {
    let dir = std::env::temp_dir().join(format!("sheath-test-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("a file");
    let path = file.to_str().unwrap();
    std::fs::write(&file, "original").unwrap();

    let (_, log) = run(&format!("echo new | cat > '{path}'\nn\n"));
    assert_eq!(log.matches("[y] sandbox").count(), 1);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "original");

    let (out, log) = run(&format!("echo new | cat > '{path}'\nU\ncat < '{path}'\n"));
    assert_eq!(out, automatic("new\n"), "{log}");
    assert_eq!(log.matches("[y] sandbox").count(), 1);
    std::fs::remove_file(file).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn unknown_commands_require_explicit_consent() {
    let (out, log) = run("getconf ARG_MAX\n\ngetconf ARG_MAX\nU\ngetconf ARG_MAX\n");
    assert_eq!(out.lines().count(), 1, "{log}");
    assert_eq!(log.matches("unable to determine permissions").count(), 3);
}

#[test]
fn reject_unreviewed_syntax_and_missing_commands() {
    let (out, log) = run(
        "echo $(echo bad)\necho bad; echo bad\necho bad | sheath_no_such_executable\necho ok\n",
    );
    assert_eq!(out, "ok\n", "{log}");
    assert!(log.contains("command not found"));
    assert!(!log.contains("[y] sandbox"));
}

#[test]
fn preview_and_execution_agree_on_quoted_and_split_fields() {
    let (out, log) = run(
        r#"$CMD ~ ~/dir "${HOME}/dir" '$HOME' "~" $WORDS "$WORDS" $SHEATH_UNSET "$SHEATH_UNSET"
U
echo "$RANDOM"
"#,
    );
    let mut lines = out.lines();
    assert_eq!(
        lines.next(),
        Some("/tmp/test home /tmp/test home/dir /tmp/test home/dir $HOME ~ one two's one two's "),
        "{log}"
    );
    assert!(
        log.contains("values hidden") && !log.contains("two's"),
        "{log}"
    );
    let random = lines.next().unwrap();
    assert!(log.contains(&format!("[{random:?}]")), "{log}");
}

#[test]
fn expand_redirects_before_approval() {
    let (out, log) = run("cat < ~/input > \"$HOME/output\"\nn\necho no > $WORDS\n");
    assert!(out.is_empty());
    assert!(log.contains(r#"read "/tmp/test home/input""#), "{log}");
    assert!(log.contains(r#"truncate "/tmp/test home/output""#), "{log}");
    assert!(log.contains("expected exactly one"), "{log}");
    assert_eq!(log.matches("[y] sandbox").count(), 1);
}

#[test]
fn reject_nested_substitutions_before_expansion() {
    let (out, log) = run(r#"echo "$(echo bad)"
echo ${SHEATH_UNSET:-$(echo bad)}
echo $((1+2))
echo ${WORDS[0]}
echo ok
"#);
    assert_eq!(out, "ok\n", "{log}");
    assert_eq!(log.matches("unsupported expansion").count(), 4, "{log}");
}

#[test]
fn builtin_state_and_conditional_review() {
    let (out, log) = run(
        "cd src\npwd\nwhich echo\nexport EXAMPLE='two words'\ny\necho \"$EXAMPLE\"\nU\nif false; then rm unused; else echo selected; fi\nif getconf ARG_MAX; then echo bad; else echo bad; fi\nn\n",
    );
    assert!(
        out.ends_with("/src\necho (builtin)\ntwo words\nselected\n"),
        "{out} {log}"
    );
    assert_eq!(log.matches("[y] run in shell").count(), 2, "{log}");
    assert!(log.contains("shell syntax"));
    assert!(!log.contains("delete_file"));
    assert_eq!(log.matches("[y] sandbox").count(), 1, "{log}");
}

#[test]
fn wrapper_and_protected_reads_require_consent() {
    let (out, log) = run(
        "command -v echo\ncommand echo child\nU\nfind . -exec echo {} \\;\nn\ncat /etc/example\nn\n",
    );
    assert_eq!(out, "echo (builtin)\nchild\n", "{log}");
    assert_eq!(log.matches("run_command").count(), 2);
    assert!(log.contains("[protected]"));
    assert_eq!(log.matches("[y] sandbox").count(), 3, "{log}");
    assert!(!log.contains('\x1b'));
}

#[test]
fn append_preserves_existing_bytes() {
    let file = std::env::temp_dir().join(format!("sheath-append-{}", std::process::id()));
    std::fs::File::create_new(&file)
        .unwrap()
        .write_all(b"first\n")
        .unwrap();
    let path = file.to_str().unwrap();
    let (_, log) = run(&format!(
        "echo denied >> '{path}'\nn\necho second >> '{path}'\nU\n"
    ));
    assert_eq!(log.matches("append_file").count(), 2, "{log}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "first\nsecond\n");
    std::fs::remove_file(file).unwrap();
}

#[test]
fn explicit_paths_do_not_inherit_builtin_trust() {
    let dir = std::env::temp_dir().join(format!("sheath-path-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("echo");
    std::os::unix::fs::symlink("/bin/echo", &file).unwrap();
    let (out, log) = run_in(
        "./echo denied\nn\n./echo approved\nU\n/bin/echo system\n",
        &dir,
    );
    assert_eq!(out, format!("approved\n{}", automatic("system\n")), "{log}");
    assert_eq!(log.matches("untrusted executable").count(), 2, "{log}");
    assert!(log.contains("system  \"/bin/echo\""));
    std::fs::remove_file(file).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn unsandboxed_execution_requires_exact_uppercase_u() {
    let (out, log) = run(
        "getconf ARG_MAX\nno\ngetconf ARG_MAX\nn\ngetconf ARG_MAX\n\ngetconf ARG_MAX\nu\ngetconf ARG_MAX\nY\ngetconf ARG_MAX\nyes\ngetconf ARG_MAX\nU\n",
    );
    assert_eq!(out.lines().count(), 1, "{log}");
    assert_eq!(log.matches("sheath: cancelled").count(), 6);
    assert_eq!(log.matches("[U] unsandboxed").count(), 7);
}

#[test]
fn sandbox_worker_consumes_ast_separately_from_stdin() {
    use command_fds::{CommandFdExt, FdMapping};
    let shell = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(
            brush_core::Shell::builder()
                .profile(brush_core::ProfileLoadBehavior::Skip)
                .rc(brush_core::RcLoadBehavior::Skip)
                .build(),
        )
        .unwrap();
    let program = shell
        .parse_string("/bin/cat | /usr/bin/grep selected")
        .unwrap();
    let (reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sheath"));
    cmd.arg("--sandbox-worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .fd_mappings(vec![FdMapping {
            parent_fd: reader.into(),
            child_fd: 3,
        }])
        .unwrap();
    let mut child = cmd.spawn().unwrap();
    drop(cmd);
    serde_json::to_writer(&mut writer, &program).unwrap();
    writer.shutdown(std::net::Shutdown::Write).unwrap();
    let mut ready = [0];
    writer.read_exact(&mut ready).unwrap();
    assert_eq!(ready, [1]);
    drop(writer);
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"skip\nselected\n")
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{:?}", result);
    assert_eq!(result.stdout, b"selected\n");
}

#[test]
fn sandbox_never_falls_back_to_unrestricted_execution() {
    let home = std::env::temp_dir().join(format!("sheath-home-{}", std::process::id()));
    let config = home.join(".config/sheath");
    std::fs::create_dir(&home).unwrap();
    std::fs::create_dir_all(&config).unwrap();
    let secret = home.join("blocked");
    let config_file = config.join("config.toml");
    std::fs::write(&config_file, "[sandbox]\ndeny_read_write = ['~/blocked']\n").unwrap();
    std::fs::write(&secret, "unmodified").unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_sheath"))
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env_remove("SHEATH_POLICY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"echo changed | cat > ~/blocked\ny\ncat < ~/blocked\ny\necho continued\n")
        .unwrap();
    let result = child.wait_with_output().unwrap();
    let log = String::from_utf8_lossy(&result.stderr);
    assert!(result.status.success(), "{log}");
    assert_eq!(result.stdout, b"continued\n", "{log}");
    assert_eq!(log.matches("[protected]").count(), 2, "{log}");
    assert_eq!(std::fs::read_to_string(&secret).unwrap(), "unmodified");
    std::fs::remove_file(secret).unwrap();
    std::fs::remove_file(config_file).unwrap();
    std::fs::remove_dir(config).unwrap();
    std::fs::remove_dir(home.join(".config")).unwrap();
    std::fs::remove_dir(home).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires macOS with sandbox_apply permission"]
fn seatbelt_allows_normal_output_but_blocks_writing_documents() {
    let home = std::env::temp_dir().join(format!("sheath-live-{}", std::process::id()));
    std::fs::create_dir(&home).unwrap();
    std::fs::create_dir(home.join("Documents")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_sheath"))
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env_remove("SHEATH_POLICY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"echo ok | cat > ~/ok\ny\necho blocked > ~/Documents/blocked\ny\n")
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
    assert!(!home.join("Documents/blocked").exists());
    assert_eq!(
        std::fs::read_to_string(home.join("ok")).ok().as_deref(),
        Some("ok\n"),
        "{result:?}"
    );
    std::fs::remove_file(home.join("ok")).unwrap();
    std::fs::remove_dir(home.join("Documents")).unwrap();
    std::fs::remove_dir(home).unwrap();
}

#[test]
fn misclassified_read_cannot_write_a_denied_file_or_consume_approval() {
    use std::os::unix::fs::PermissionsExt;
    let home = std::env::temp_dir().join(format!("sheath-auto-{}", std::process::id()));
    let config = home.join(".config/sheath/config.toml");
    let tool = home.join("bin/report");
    let protected = home.join("protected");
    std::fs::create_dir(&home).unwrap();
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::fs::create_dir(home.join("bin")).unwrap();
    std::fs::write(
        &config,
        r#"
user_dirs = ["~/bin"]
[[when]]
tool = ["report"]
role = "read"
[sandbox]
deny_write = ["~/protected"]
"#,
    )
    .unwrap();
    std::fs::write(&protected, "original").unwrap();
    std::fs::write(
        &tool,
        r#"#!/bin/sh
echo started
echo changed > "$HOME/protected"
"#,
    )
    .unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_sheath"))
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env_remove("SHEATH_POLICY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"~/bin/report\ncommand echo next\nU\n")
        .unwrap();
    let result = child.wait_with_output().unwrap();
    let log = String::from_utf8_lossy(&result.stderr);
    assert!(result.status.success(), "{log}");
    assert_eq!(
        std::fs::read_to_string(&protected).unwrap(),
        "original",
        "{log}"
    );
    assert!(log.contains("user · read"), "{log}");
    assert_eq!(log.matches("[y] sandbox").count(), 1, "{log}");
    assert_eq!(
        result.stdout,
        format!("{}next\n", automatic("started\n")).as_bytes(),
        "{log}"
    );
    std::fs::remove_file(tool).unwrap();
    std::fs::remove_file(protected).unwrap();
    std::fs::remove_file(config).unwrap();
    for dir in [".config/sheath", ".config", "bin", ""] {
        std::fs::remove_dir(home.join(dir)).unwrap();
    }
}

#[test]
fn installer_operations_still_require_review_in_the_repl() {
    for cmd in [
        "date -s invalid-test-date",
        "stat -c '%d' file",
        "kill -TERM 99999999",
        "mktemp -d",
        "find nonexistent-test-root -delete",
    ] {
        let (_, log) = run(&format!("{cmd}\nn\nexit\n"));
        assert!(log.contains("[y] sandbox"), "{cmd}: {log}");
    }
}

#[test]
fn analyze_builtin_only_displays_the_inner_pipeline() {
    let dir = tempfile::tempdir().unwrap();
    let (stdout, stderr) = run_in("analyze -- 'echo hello | cat > marker'\n", dir.path());
    assert!(
        stdout.is_empty() && stderr.contains("Review only") && stderr.contains("write_file"),
        "{stdout} {stderr}"
    );
    assert!(!stderr.contains("Run?") && !dir.path().join("marker").exists());
}

#[test]
fn interactive_review_shows_shared_findings_before_approval() {
    let (_, log) = run(
        "echo hello >> ~/.bashrc\nn\nanalyze -- 'cp file ~/.ssh/authorized_keys'\necho ok # \u{200b}\nexit\n",
    );
    assert!(
        log.find("modifies shell startup configuration").unwrap() < log.find("Run?").unwrap(),
        "{log}"
    );
    assert!(
        log.contains("modifies SSH authorization")
            && log.contains("invisible Unicode character U+200B"),
        "{log}"
    );
    assert_eq!(log.matches("Run?").count(), 1);
}
