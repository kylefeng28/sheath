//! Review inert inputs via argv/stdin only. Never evaluate a fixture as shell source.
use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};

fn reviews(text: &str, json: bool) -> [String; 2] {
    let home = tempfile::tempdir().unwrap();
    [true, false].map(|concrete| {
        let mut cmd = if concrete {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_sheath"));
            cmd.arg("analyze");
            cmd
        } else {
            Command::new(env!("CARGO_BIN_EXE_unpipe"))
        };
        if json {
            cmd.arg("--json");
        }
        if concrete {
            cmd.args(["--", text]);
        } else {
            cmd.arg("-");
        }
        let mut child = cmd
            .env("HOME", home.path())
            .env("PATH", "/usr/bin:/bin")
            .env_remove("SHEATH_POLICY")
            .current_dir(home.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if !concrete {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(text.as_bytes())
                .unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        assert_eq!(
            home.path().read_dir().unwrap().count(),
            0,
            "fixture executed"
        );
        let out = String::from_utf8(output.stdout).unwrap();
        assert!(!out.contains(['\x1b', '\u{202e}']));
        out
    })
}

#[test]
fn request_options_hide_attached_and_separate_values() {
    for (tool, option) in [
        ("curl", "--data="),
        ("curl", "--data-raw "),
        ("curl", "--data-binary="),
        ("curl", "--form="),
        ("curl", "--header="),
        ("curl", "-H"),
        ("curl", "-F"),
        ("curl", "-d"),
        ("wget", "--post-data="),
        ("wget", "--body-data="),
    ] {
        let text = format!("{tool} {option}secret-fixture https://example.invalid");
        for json in [false, true] {
            for out in reviews(&text, json) {
                assert!(
                    !out.contains("secret-fixture"),
                    "{tool} {option} leaked data: {out}"
                );
            }
        }
    }
}

#[test]
fn numeric_reconstruction_and_redirect_risk_have_structured_reasons() {
    for (input, risk, kind, reason) in [
        (
            r"printf '\145\143\150\157 fixture'",
            "medium",
            "decoded_escapes",
            "Decoded numeric escapes",
        ),
        (
            "echo fixture > marker",
            "high",
            "action",
            "write or replace file",
        ),
    ] {
        for out in reviews(input, true) {
            let json: Value = serde_json::from_str(&out).unwrap();
            assert_eq!(json["severity"], risk);
            assert!(
                json["evidence"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|item| item["severity"] == risk
                        && item["kind"] == kind
                        && item["reason"] == reason),
                "{out}"
            );
            assert!(!out.contains("fixture"), "private text escaped into JSON");
        }
        for out in reviews(input, false) {
            assert!(
                out.contains(&format!("Risk     {}", risk.to_uppercase())),
                "{out}"
            );
            if kind == "decoded_escapes" {
                assert!(out.contains("deobfuscated: echo fixture"), "{out}");
            } else {
                assert!(
                    out.contains(reason) && out.contains("Inventory · files and network"),
                    "{out}"
                );
            }
        }
    }
}

#[test]
fn repeated_alerts_surround_payload_evidence() {
    let input = "printf 'hello' | sh # \u{202e}";
    for out in reviews(input, false) {
        let (head, tail) = out.split_once("Decoded payload (untrusted)").unwrap();
        assert!(tail.contains("│ hello"));
        for alert in [
            "DANGER · Text piped into a shell can execute arbitrary commands.",
            "WARNING · Hidden or control characters may disguise the script.",
        ] {
            assert_eq!(head.matches(alert).count(), 1, "{out}");
            assert_eq!(tail.matches(alert).count(), 1, "{out}");
        }
    }
    for out in reviews(input, true) {
        assert!(!out.contains("hello"));
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["severity"],
            "critical"
        );
    }
}

#[test]
fn argument_truncation_is_visible_and_machine_readable() {
    let command = format!("echo {}", "word ".repeat(300));
    for out in reviews(&command, false) {
        assert!(
            out.contains("Analysis incomplete") && out.contains("limit reached"),
            "{out}"
        );
    }
    for out in reviews(&command, true) {
        let json: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(json["incomplete"], true);
        assert!(
            json["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["kind"] == "incomplete"),
            "{out}"
        );
    }
}

#[test]
fn critical_execution_alerts_surround_the_action_list() {
    for (source, alert) in [
        (
            "echo hello > a; bash -c 'zsh a'",
            "DANGER · The script may execute content it wrote earlier.",
        ),
        (
            r#"bash -c "$(cat input)""#,
            "DANGER · Runtime input can determine which code runs.",
        ),
    ] {
        for text in reviews(source, false) {
            let (before, after) = text.split_once("Possible actions").unwrap();
            assert!(
                before.contains("CRITICAL") && before.contains(alert),
                "{text}"
            );
            assert!(
                after.contains(alert) && after.contains("Do not run this script"),
                "{text}"
            );
        }
    }
}
