//! Only the analyzer binaries run. Every fixture is inert data passed through
//! argv or stdin. Compressed examples are generated from harmless text here.
use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::{Compression, write::GzEncoder};
use serde_json::Value;
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn review(script: &str, concrete: bool, json: bool) -> String {
    let home = tempfile::tempdir().unwrap();
    let mut cmd = if concrete {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sheath"));
        command.arg("analyze");
        command
    } else {
        Command::new(env!("CARGO_BIN_EXE_unpipe"))
    };
    if json {
        cmd.arg("--json");
    }
    if concrete {
        cmd.args(["--", script]);
    } else {
        cmd.arg("-");
    }
    let mut child = cmd
        .env("HOME", home.path())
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
            .write_all(script.as_bytes())
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(home.path().read_dir().unwrap().next().is_none());
    String::from_utf8(out.stdout).unwrap()
}

fn gzip(input: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(input).unwrap();
    encoder.finish().unwrap()
}

fn layered(bytes: &[u8], command: &str) -> String {
    format!(
        "printf '%s' '{}' | base64 -d | xxd -r -p | {command} | sh",
        STANDARD.encode(hex::encode(bytes))
    )
}

#[test]
fn recovered_payload_is_bounded_escaped_and_kept_out_of_json() {
    let message = b"echo inert-fixture\x1b[31m";
    for script in [
        layered(&gzip(message), "gzip -dc"),
        layered(&zstd::bulk::compress(message, 1).unwrap(), "zstd -dc"),
    ] {
        for concrete in [true, false] {
            let text = review(&script, concrete, false);
            assert!(
                text.contains("CRITICAL")
                    && text.contains("Decoded payload")
                    && text.contains("echo inert-fixture<U+001B>"),
                "{text}"
            );
            assert!(!text.contains('\x1b'));
            let json = review(&script, concrete, true);
            assert!(!json.contains("inert-fixture"));
            let report: Value = serde_json::from_str(&json).unwrap();
            assert_eq!(report["severity"], "critical");
            assert_eq!(report["incomplete"], false, "{report}");
            let nodes = report["provenance"]["records"].as_array().unwrap();
            for op in [
                "base64_decode",
                "hex_decode",
                if script.contains("zstd") {
                    "zstd_decompress"
                } else {
                    "gzip_decompress"
                },
            ] {
                let node = nodes.iter().find(|v| v["operation"] == op).unwrap();
                assert_eq!(node["unresolved"], false);
            }
        }
    }
}

#[test]
fn command_name_recovery_preserves_execution_context() {
    for concrete in [false, true] {
        let text = review(
            "tool=$(printf ZWNobw== | base64 --decode); \"$tool\" hello",
            concrete,
            false,
        );
        assert!(
            text.contains("CRITICAL") && text.contains("deobfuscated: echo hello"),
            "{text}"
        );
        let text = review("printf 6563686f | xxd -rp", concrete, false);
        assert!(!text.contains("CRITICAL"), "{text}");
    }
}

#[test]
fn failed_layers_keep_the_downstream_warning_without_revealing_a_prefix() {
    let mut truncated = gzip(b"echo hidden-prefix");
    truncated.pop();
    let mut zstd = zstd::bulk::compress(b"echo hidden-prefix", 1).unwrap();
    zstd.pop();
    for script in [
        layered(&truncated, "gunzip -c"),
        layered(&zstd, "zstdcat"),
        layered(&gzip(&[b'A'; 3072]), "gzip -dc"),
        "printf 61 | xxd -r | sh".to_owned(),
        "printf xyz | xxd -p -r | sh".to_owned(),
        "printf bad! | base64 -d | sh".to_owned(),
    ] {
        for concrete in [false, true] {
            let json = review(&script, concrete, true);
            let report: Value = serde_json::from_str(&json).unwrap();
            assert_eq!(report["severity"], "critical");
            assert_eq!(report["incomplete"], true, "{report}");
            let text = review(&script, concrete, false);
            assert!(
                !text.contains("hidden-prefix") && !text.contains("Decoded payload"),
                "{text}"
            );
        }
    }
}

#[test]
fn escaped_binary_streams_reach_decoders_in_both_reviews() {
    let bytes = gzip(b"echo inert-sample");
    for escaped in [
        bytes
            .iter()
            .map(|b| format!(r"\x{b:02x}"))
            .collect::<String>(),
        bytes
            .iter()
            .map(|b| format!(r"\{b:03o}"))
            .collect::<String>(),
    ] {
        let script = format!("printf '{escaped}' | gzip -dc | sh");
        for concrete in [true, false] {
            let text = review(&script, concrete, false);
            assert!(
                text.contains("CRITICAL") && text.contains("echo inert-sample"),
                "{text}"
            );
            let json = review(&script, concrete, true);
            assert!(!json.contains("inert-sample"));
            let text = review(r"printf '\x00\377' | sh", concrete, false);
            assert!(text.contains("Binary payload · 2 bytes"), "{text}");
            assert!(!text.contains('\0'));
        }
    }
}
