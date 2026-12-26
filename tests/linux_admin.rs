//! Only the review binaries run. Every installer fragment is inert data.
use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn review(source: &str, json: bool) -> [String; 2] {
    let dir = tempfile::tempdir().unwrap();
    [env!("CARGO_BIN_EXE_unpipe"), env!("CARGO_BIN_EXE_sheath")].map(|bin| {
        let sheath = bin == env!("CARGO_BIN_EXE_sheath");
        let mut command = Command::new(bin);
        if sheath {
            command.arg("analyze");
        }
        if json {
            command.arg("--json");
        }
        if sheath {
            command.args(["--", source]);
        } else {
            command.arg("-");
        }
        let mut child = command
            .env_clear()
            .env("HOME", dir.path())
            .env("PATH", dir.path())
            .current_dir(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if !sheath {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(source.as_bytes())
                .unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(
            !text.contains("private-secret")
                && !String::from_utf8_lossy(&output.stderr).contains("private-secret"),
            "{bin}"
        );
        text
    })
}

#[test]
fn setpriv_keeps_child_effects_and_literal_forwarded_code() {
    let source = r#"
        as_user() { setpriv --reuid=demo --regid=demo --init-groups -- "$@"; }
        as_user mkdir -p /tmp/demo
        as_user cp from /tmp/demo/to
        as_user sh -c 'umask 022 && cat >"$1"' sh /etc/demo.log
        sh /tmp/demo/to
    "#;
    for text in review(source, true) {
        let data: Value = serde_json::from_str(&text).unwrap();
        let inventory = &data["inventory"];
        assert_eq!(inventory["dirs"], json!(["/tmp/demo"]));
        assert_eq!(
            inventory["writes"],
            json!(["/etc/demo.log", "/tmp/demo/to"])
        );
        assert_eq!(inventory["write_then_execute"], json!(["/tmp/demo/to"]));
        let shell = data["operations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|op| op["children"][0]["tool"] == "sh")
            .unwrap();
        assert_eq!(shell["effects"][0]["cap"], "change_identity");
        assert_eq!(shell["children"][0]["children"][1]["tool"], "cat");
        assert!(
            shell["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k == "sensitive_path")
        );
    }
}

#[test]
fn privilege_wrappers_preserve_critical_findings_without_parsing_generated_text() {
    for snippet in [
        "echo fixture | setpriv --reuid=demo -- sh",
        "setpriv --reuid=demo -- bash -c \"$runtime\"",
    ] {
        for text in review(snippet, true) {
            let report: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(report["severity"], "critical");
        }
    }
    for text in review(
        r#"v=$(echo 'echo >ignored'); setpriv --reuid=demo -- sh -c "$v""#,
        true,
    ) {
        let report: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(report["inventory"]["writes"], json!([]));
    }
}

#[test]
fn account_credentials_are_redacted_in_both_reviews() {
    for source in [
        "setpriv --reuid=demo -- usermod --password=private-secret user",
        "useradd -p private-secret demo",
        "groupadd -pprivate-secret demo",
    ] {
        for json in [true, false] {
            review(source, json);
        }
    }
}
