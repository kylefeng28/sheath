use std::io::Write;
use std::process::{Command, Stdio};

fn run(input: &str) -> (String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sheath"))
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
    let output = child.wait_with_output().unwrap();
    let log = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{log}");
    (String::from_utf8(output.stdout).unwrap(), log)
}

#[test]
fn read_pipeline_does_not_prompt() {
    let (out, log) = run("echo 'hello world' | grep hello\nexit\n");
    assert_eq!(out, "hello world\n", "{log}");
    assert!(log.contains("stdin <- pipe 1"));
    assert!(!log.contains("[y/N]"));
}

#[test]
fn review_before_any_stage_or_truncation() {
    let dir = std::env::temp_dir().join(format!("sheath-test-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("a file");
    let path = file.to_str().unwrap();
    std::fs::write(&file, "original").unwrap();

    let (_, log) = run(&format!("echo new | cat > '{path}'\nn\n"));
    assert_eq!(log.matches("[y/N]").count(), 1);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "original");

    let (out, log) = run(&format!("echo new | cat > '{path}'\ny\ncat < '{path}'\n"));
    assert_eq!(out, "new\n", "{log}");
    assert_eq!(log.matches("[y/N]").count(), 1);
    std::fs::remove_file(file).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn unknown_commands_require_explicit_consent() {
    let (out, log) = run("uname\n\nuname\ny\nuname\n");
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
    assert!(!log.contains("[y/N]"));
}
