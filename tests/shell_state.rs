//! Installer fragments are inert analyzer input only.
use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn review(source: &str, args: &[&str]) -> String {
    let home = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_unpipe"));
    let mut child = cmd
        .args(args)
        .arg("-")
        .current_dir(home.path())
        .env("HOME", home.path())
        .env_remove("SHEATH_POLICY")
        .env("T4_PRIVATE", "must-not-leak")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(source.as_bytes())
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
    String::from_utf8(result.stdout).unwrap()
}

fn symbolic(source: &str) -> Value {
    serde_json::from_str(&review(source, &["--json"])).unwrap()
}

#[test]
fn directory_stack_follows_success_failure_and_uncertain_branches() {
    for (source, writes) in [
        (
            "pushd /tmp; echo x >a; popd; echo x >b",
            json!(["$PWD/b", "/tmp/a"]),
        ),
        ("pushd /tmp || echo x >failed", json!(["$PWD/failed"])),
        (
            "if pushd /tmp; then echo x >yes; else echo x >no; fi",
            json!(["$PWD/no", "/tmp/yes"]),
        ),
        (
            "if test \"$flag\" = yes; then pushd /tmp; fi; popd; echo x >after",
            json!(["⟦cwd⟧/after"]),
        ),
        ("popd || echo x >empty", json!(["$PWD/empty"])),
    ] {
        assert_eq!(symbolic(source)["inventory"]["writes"], writes, "{source}");
    }
}

#[test]
fn unset_clears_named_bindings_without_consulting_the_host() {
    let result = symbolic(
        "T4_PRIVATE=stale; unset -v T4_PRIVATE; echo x >\"$T4_PRIVATE\"; f(){ echo x >stale; }; unset -f f; f",
    );
    assert!(!result.to_string().contains("must-not-leak"));
    assert_eq!(result["inventory"]["writes"], json!(["⟦T4_PRIVATE⟧"]));
}

#[test]
fn array_descriptors_callbacks_and_interactive_prompts_remain_symbolic() {
    let text = review(
        "mapfile -t arr <input; readarray -u 4 other; dialog --output-fd 3 --passwordbox key 1 1 private-default",
        &["--inventory"],
    );
    for needle in [
        "array arr, input fd 0",
        "array other, input fd 4",
        "output fd 3",
        "$PWD/input",
    ] {
        assert!(text.contains(needle), "{text}");
    }
    assert!(!text.contains("private-default"));
    let json = symbolic(
        "dialog --passwordbox key 1 1 private-default; mapfile -C foo; compgen -F callback",
    );
    assert!(!json.to_string().contains("private-default"));
    for op in json["operations"].as_array().unwrap() {
        assert_eq!(op["severity"], "high", "{op}");
    }
}

#[test]
fn darwin_arch_does_not_imply_rosetta_or_libc() {
    let result: Value=serde_json::from_str(&review("r=$(sysctl -n sysctl.proc_translated); libc=$(getconf GNU_LIBC_VERSION); mkdir \"$r\" \"$libc\"",&["--json","--os","darwin","--arch","x86_64"])).unwrap();
    assert_eq!(result["inventory"]["dirs"], json!(["⟦libc⟧", "⟦r⟧"]));
}

#[test]
fn both_frontends_distinguish_kernel_mutations_from_probes() {
    let home = tempfile::tempdir().unwrap();
    for (source, label) in [
        (
            "sysctl -n hw.optional.arm64",
            "query kernel or hardware settings",
        ),
        ("sysctl -w test.key=1", "change kernel settings"),
        ("sysctl foo=1", "change kernel settings"),
        ("sysctl -p /tmp/settings", "change kernel settings"),
        ("getconf PATH_MAX /tmp", "query system configuration"),
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_sheath"))
            .args(["analyze", "--json", "--", source])
            .current_dir(home.path())
            .env("HOME", home.path())
            .env_remove("SHEATH_POLICY")
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        let concrete: Value = serde_json::from_slice(&result.stdout).unwrap();
        for report in [concrete, symbolic(source)] {
            let op = &report["operations"][0];
            assert_eq!(op["label"], label, "{report}");
            if label == "change kernel settings" {
                assert_eq!(op["severity"], "high");
            }
        }
    }
}

#[test]
fn digest_sources_and_comparisons_are_distinct() {
    let source = r#"actual=$(sha1sum artifact | cut -d ' ' -f 1); test "$actual" = "$expected"; sha512sum -b a b; b2sum -; sha256sum --check list; b2sum -a blake2s data"#;
    let result = symbolic(source);
    assert_eq!(
        result["inventory"]["reads"],
        json!([
            "$PWD/a",
            "$PWD/artifact",
            "$PWD/b",
            "$PWD/data",
            "$PWD/list"
        ])
    );
    let evidence = result["evidence"].to_string();
    for action in [
        "compute SHA-1 digest",
        "compare SHA-1",
        "compute SHA-512 digest",
        "compute BLAKE2b digest",
        "check listed digests",
        "digest algorithm requires review",
    ] {
        assert!(evidence.contains(action), "{action}: {evidence}");
    }
    let records = &result["provenance"]["records"];
    assert!(records.to_string().contains("compute_digest"));
    assert!(records.to_string().contains("check_digest_list"));
    let ops = result["operations"].as_array().unwrap();
    let stdin = ops.iter().find(|o| o["tool"] == "b2sum").unwrap();
    assert_eq!(stdin["effects"][0]["target_kind"], "stdin");
    assert!(
        !ops.last().unwrap()["uncertainty"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn uv_extracts_the_matching_digest_field() {
    for (algorithm, field, label) in [
        ("sha512sum -b", "$1", "compare SHA-512"),
        ("openssl dgst -sha3-256", "$NF", "compare SHA3-256"),
        ("openssl dgst -sha3-512", "$NF", "compare SHA3-512"),
    ] {
        let source =
            format!(r#"d=$({algorithm} file | awk '{{printf {field}}}'); test "$d" = "$expected""#);
        let report = symbolic(&source);
        assert!(report["evidence"].to_string().contains(label), "{report}");
    }
}

#[test]
fn remaining_installer_probes_bind_their_actual_operands() {
    let source = "compgen -G '/tmp/dir/*.sh'; hash -r; wait 12; tput cols; isainfo -n; getenforce; getent group pihole; readelf -A sample; umask 022; dialog --msgbox first 1 2 --and-widget --colors --defaultno --yesno next 1 2";
    let report = symbolic(source);
    let ops = report["operations"].as_array().unwrap();
    assert_eq!(ops.len(), 10);
    for op in ops {
        assert_eq!(op["uncertainty"], json!([]), "{op}");
        assert!(op["label"].is_string(), "{op}");
    }
    assert_eq!(ops[0]["effects"][0]["target"], "/tmp/dir");
    assert_eq!(ops[6]["effects"][0]["cap"], "network");
    assert_eq!(ops[6]["effects"][0]["certainty"], "possible");
    assert_eq!(ops[7]["effects"][0]["target"], "$PWD/sample");
}
