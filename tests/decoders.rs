//! Compare typed effects in both review-only consumers. No reviewed command
//! reaches a command interpreter, even when its literal child is recognizable.
use serde_json::Value;
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn reports(text: &str) -> [Value; 2] {
    let home = tempfile::tempdir().unwrap();
    [true, false].map(|concrete| {
        let mut command = if concrete {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_sheath"));
            cmd.args(["analyze", "--json", "--", text]);
            cmd
        } else {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_unpipe"));
            cmd.args(["--json", "-"]);
            cmd
        };
        let mut process = command
            .current_dir(home.path())
            .env("HOME", home.path())
            .env("PATH", "/usr/bin:/bin")
            .env_remove("SHEATH_POLICY")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if !concrete {
            process
                .stdin
                .take()
                .unwrap()
                .write_all(text.as_bytes())
                .unwrap();
        }
        let out = process.wait_with_output().unwrap();
        assert!(out.status.success(), "{text} {out:?}");
        assert_eq!(home.path().read_dir().unwrap().count(), 0, "{text}");
        serde_json::from_slice(&out.stdout).unwrap()
    })
}

#[test]
fn both_consumers_keep_named_effects_and_destinations() {
    for (text, label, cap, file) in [
        (
            "tar -tf input.tar",
            "inspect archive",
            "read_file",
            "input.tar",
        ),
        (
            "tar -xzf demo.tar.gz -C ./out",
            "extract archive",
            "write_file",
            "out",
        ),
        ("xz -d data.xz", "decompress (xz)", "delete_file", "data.xz"),
        (
            "zstd -d -o out input.zst",
            "decompress (zstd)",
            "write_file",
            "out",
        ),
        (
            "openssl dgst -sha256 -verify pub -signature sig data",
            "attempt signature verification",
            "read_file",
            "sig",
        ),
        (
            "gpg --verify sig data",
            "attempt signature verification",
            "read_file",
            "data",
        ),
        (
            "gpg --decrypt -o out input",
            "decode or decrypt data",
            "write_file",
            "out",
        ),
        (
            "chmod +x ./demo",
            "change permissions (chmod +x)",
            "modify_meta",
            "demo",
        ),
        (
            "chgrp group file",
            "change ownership",
            "modify_meta",
            "file",
        ),
        (
            "chown owner file",
            "change ownership",
            "modify_meta",
            "file",
        ),
        ("ln -sf local current", "symlink", "write_file", "current"),
        (
            "install -m 755 src dest",
            "install executable",
            "write_file",
            "dest",
        ),
        (
            "xattr -p test file",
            "inspect extended attributes",
            "read_meta",
            "file",
        ),
        (
            "xattr -d com.apple.quarantine file",
            "remove quarantine attribute",
            "modify_meta",
            "file",
        ),
        (
            "source script",
            "source shell script",
            "read_file",
            "script",
        ),
        (
            "python3 script arg",
            "execute script file",
            "read_file",
            "script",
        ),
        (
            "launchctl bootstrap system job.plist",
            "changes launchd service registration",
            "read_file",
            "job.plist",
        ),
        (
            "crontab jobs",
            "changes scheduled cron jobs",
            "read_file",
            "jobs",
        ),
    ] {
        for report in reports(text) {
            let op = &report["operations"][0];
            assert_eq!(op["label"], label, "{text} {report}");
            assert!(
                op["effects"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|e| e["cap"] == cap
                        && e["target"].as_str().is_some_and(|p| p.ends_with(file))),
                "{text} {report}"
            );
        }
    }
}

#[test]
fn both_consumers_distinguish_persistence_from_queries() {
    for (text, change) in [
        ("systemctl --user status example", false),
        ("launchctl print system", false),
        ("crontab -l", false),
        ("systemctl --user enable example", true),
        ("launchctl load job.plist", true),
        ("crontab -r", true),
    ] {
        for report in reports(text) {
            assert_eq!(
                report["findings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|finding| finding["kind"] == "persistence"),
                change,
                "{text} {report}"
            );
            assert_eq!(
                report["operations"][0]["effects"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|effect| effect["cap"] == "configure_service"),
                change,
                "{text} {report}"
            );
        }
    }
}

#[test]
fn literal_children_are_classified_without_execution() {
    for text in [
        "exec touch marker",
        "sh -lc 'touch marker'",
        "eval 'touch marker'",
    ] {
        for report in reports(text) {
            let child = &report["operations"][0]["children"][0];
            assert_eq!(child["tool"], "touch", "{text} {report}");
            assert_eq!(child["effects"][0]["cap"], "write_file", "{text} {report}");
        }
    }
}

#[test]
fn unsupported_variants_remain_incomplete() {
    for text in [
        "tar -xf a --to-command=unknown",
        "xz --unknown file",
        "openssl unknown",
        "gpg --unknown",
        "chmod --unknown +x file",
        "xattr -Q file",
        "sh -c 'touch marker; echo ok'",
        "systemctl unknown job",
    ] {
        for report in reports(text) {
            assert_eq!(report["incomplete"], true, "{text} {report}");
            assert!(
                !report["operations"][0]["uncertainty"]
                    .as_array()
                    .unwrap()
                    .is_empty(),
                "{report}"
            );
        }
    }
}
