//! Exercise each public JSON entry point without invoking reviewed commands.
use serde_json::Value;
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

const SHEATH: &str = env!("CARGO_BIN_EXE_sheath");
const UNPIPE: &str = env!("CARGO_BIN_EXE_unpipe");
const SECRET: &str = "private-test-value";

fn invoke(home: &Path, binary: &str, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(binary)
        .args(args)
        .current_dir(home)
        .env_remove("SHEATH_POLICY")
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .env("SECRET", SECRET)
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
    for bytes in [&result.stdout, &result.stderr] {
        assert!(!bytes.contains(&0x1b), "ANSI escape outside a terminal");
        assert!(
            !String::from_utf8_lossy(bytes).contains(SECRET),
            "secret disclosed"
        );
    }
    result
}

fn report(result: Output) -> Value {
    assert!(result.status.success(), "{result:?}");
    assert!(result.stderr.is_empty(), "{result:?}");
    let value: Value = serde_json::from_slice(&result.stdout).expect("exactly one JSON object");
    assert_eq!(value["schema_version"], 1);
    assert!(matches!(
        value["severity"].as_str(),
        Some("low" | "medium" | "high" | "critical")
    ));
    assert!(value["operations"].is_array());
    assert!(value["findings"].is_array());
    assert!(value["inventory"].is_object());
    assert!(value["incomplete"].is_boolean());
    value
}

#[test]
fn concrete_and_symbolic_review_share_the_report_envelope() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    for input in [
        "echo hello | sh",
        "echo $(touch marker) > out",
        "cat \"$SECRET\"",
        "echo \"$SECRET\" | sh",
        "curl -H 'Authorization: Bearer private-test-value' https://example.invalid/?key=private-test-value",
    ] {
        let command = report(invoke(
            home,
            SHEATH,
            &["analyze", "--json", "--", input],
            "",
        ));
        let script = report(invoke(home, UNPIPE, &["--json"], input));
        if input.contains("| sh") {
            for value in [command, script] {
                assert_eq!(value["severity"], "critical");
                assert!(!value["findings"].as_array().unwrap().is_empty());
            }
        }
    }
    assert_eq!(home.read_dir().unwrap().count(), 0);
}

#[test]
fn both_json_modes_report_redirect_effects_and_derive_the_same_inventory() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let text = "cat /tmp/source > /usr/bin/example";
    let concrete = report(invoke(home, SHEATH, &["analyze", "--json", "--", text], ""));
    let symbolic = report(invoke(home, UNPIPE, &["--json", "-"], text));
    for (mode, review) in [("concrete", concrete), ("symbolic", symbolic)] {
        assert_eq!(review["mode"], mode);
        assert_eq!(review["severity"], "high");
        assert_eq!(
            review["inventory"]["reads"],
            serde_json::json!(["/tmp/source"])
        );
        assert_eq!(
            review["inventory"]["writes"],
            serde_json::json!(["/usr/bin/example"])
        );
        let operation = &review["operations"][0];
        assert_eq!(operation["tool"], "cat");
        let effects = operation["effects"].as_array().unwrap();
        assert!(
            effects.iter().any(|e| {
                e["cap"] == "write_file"
                    && e["redirect"] == true
                    && e["target"] == "/usr/bin/example"
            }),
            "{review}"
        );
        assert!(
            effects.iter().any(|e| e["cap"] == "write_system_bin"),
            "{review}"
        );
        assert!(
            review["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["kind"] == "binary_change"),
            "{review}"
        );
    }
}

#[test]
fn json_file_review_updates_history_without_prompting_or_mixing_in_headers() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let file = home.join("fixture");
    fs::write(&file, "echo first").unwrap();
    report(invoke(
        home,
        UNPIPE,
        &["--json", "--inventory", "fixture"],
        "",
    ));
    fs::write(&file, "mkdir marker").unwrap();
    let updated = report(invoke(
        home,
        UNPIPE,
        &["--inventory", "--json", "fixture"],
        "y\n",
    ));
    let stdin = report(invoke(home, UNPIPE, &["--json", "-"], "mkdir marker"));
    assert_eq!(updated["inventory"], stdin["inventory"]);
    let ordinary = invoke(home, UNPIPE, &["fixture"], "");
    assert!(String::from_utf8_lossy(&ordinary.stderr).contains("Unchanged since last review"));
    assert!(!home.join("marker").exists());
}

#[test]
fn repl_json_reports_go_to_stdout_and_leave_the_next_command_intact() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    fs::write(home.join("fixture"), "echo hello | sh").unwrap();
    let result = invoke(
        home,
        SHEATH,
        &[],
        "analyze --json -- 'echo hello | sh'\nunpipe --json fixture\nexit\n",
    );
    assert!(result.status.success(), "{result:?}");
    let reports = serde_json::Deserializer::from_slice(&result.stdout)
        .into_iter::<Value>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(reports.len(), 2, "{result:?}");
    for value in reports {
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["severity"], "critical");
    }
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!stderr.contains("Show the script") && !stderr.contains("Run?"));
}

#[test]
fn json_usage_and_input_errors_do_not_echo_credentials_or_emit_partial_reports() {
    let dir = tempfile::tempdir().unwrap();
    let malformed = format!("echo '{SECRET}");
    let url = format!("https://user:{SECRET}@example.invalid/install.sh");
    for (binary, args, status) in [
        (SHEATH, &["analyze", "--json", "--", &malformed][..], 2),
        (SHEATH, &["analyze", "--json", SECRET], 2),
        (UNPIPE, &["--json", "--json", SECRET], 2),
        (UNPIPE, &["--json", "--clipboard", "-"], 2),
        (UNPIPE, &["--json", &url], 1),
    ] {
        let result = invoke(dir.path(), binary, args, "");
        assert_eq!(result.status.code(), Some(status), "{result:?}");
        assert!(result.stdout.is_empty() && !result.stderr.is_empty());
    }
}

#[test]
fn help_flags_describe_json_without_starting_a_shell() {
    let dir = tempfile::tempdir().unwrap();
    for (binary, args) in [(SHEATH, &["analyze", "--help"][..]), (UNPIPE, &["--help"])] {
        let result = invoke(dir.path(), binary, args, "");
        assert!(
            result.status.success() && result.stderr.is_empty(),
            "{result:?}"
        );
        assert!(String::from_utf8_lossy(&result.stdout).contains("--json"));
    }
}

#[test]
fn version_one_report_matches_the_same_golden_file_in_both_modes() {
    let dir = tempfile::tempdir().unwrap();
    let text = "cat /tmp/input >> /tmp/out";
    let mut expected: Value =
        serde_json::from_str(include_str!("fixtures/review-v1.json")).unwrap();
    let mut concrete = report(invoke(
        dir.path(),
        SHEATH,
        &["analyze", "--json", "--", text],
        "",
    ));
    let id = concrete["operations"][0]
        .as_object_mut()
        .unwrap()
        .remove("identity")
        .unwrap();
    assert_eq!(id["invoked"], "cat");
    assert_eq!(id["origin"], "system");
    assert_eq!(id["confidence"], "resolved");
    assert!(id["resolved"].as_str().unwrap().ends_with("/cat"));
    assert_eq!(concrete, expected);
    expected["mode"] = "symbolic".into();
    let symbolic = report(invoke(dir.path(), UNPIPE, &["--json", "-"], text));
    assert_eq!(symbolic, expected);
}

#[test]
fn nested_and_conditional_operations_keep_locations_and_severity() {
    let dir = tempfile::tempdir().unwrap();
    let text = "if test -n \"$mode\"; then\n  sudo apt install example\nfi";
    for review in [
        report(invoke(
            dir.path(),
            SHEATH,
            &["analyze", "--json", "--", text],
            "",
        )),
        report(invoke(dir.path(), UNPIPE, &["--json", "-"], text)),
    ] {
        let wrapper = &review["operations"][1];
        assert_eq!(wrapper["line"], 2);
        assert_eq!(wrapper["column"], 3);
        assert_eq!(wrapper["conditional"], true);
        let child = &wrapper["children"][0];
        assert_eq!(child["tool"], "apt");
        assert_eq!(child["severity"], "high");
        assert_eq!(child["conditional"], true);
        assert!(
            child["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k == "package_change")
        );
    }
}

#[test]
fn network_review_keeps_the_host_and_direction_without_credentials() {
    let dir = tempfile::tempdir().unwrap();
    for (options, label) in [
        ("-T fixture", "possible upload"),
        ("-o fixture", "download"),
    ] {
        let text =
            format!("curl {options} https://user:{SECRET}@example.invalid/path?token={SECRET}");
        for review in [
            report(invoke(
                dir.path(),
                SHEATH,
                &["analyze", "--json", "--", &text],
                "",
            )),
            report(invoke(dir.path(), UNPIPE, &["--json", "-"], &text)),
        ] {
            assert_eq!(review["operations"][0]["label"], label);
            assert_eq!(review["inventory"]["requests"]["example.invalid"], 1);
        }
        for (binary, args, input) in [
            (SHEATH, &["analyze", "--", &text][..], ""),
            (UNPIPE, &["-"][..], text.as_str()),
        ] {
            assert!(invoke(dir.path(), binary, args, input).status.success());
        }
    }
}
