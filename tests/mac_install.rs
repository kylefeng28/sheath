//! Feed inert text to both review APIs. Never run an installer.
use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn pair(source: &str) -> [Value; 2] {
    let home = tempfile::tempdir().unwrap();
    [env!("CARGO_BIN_EXE_sheath"), env!("CARGO_BIN_EXE_unpipe")].map(|binary| {
        let mut cmd = Command::new(binary);
        let standalone = binary == env!("CARGO_BIN_EXE_unpipe");
        if standalone {
            cmd.args(["--json", "-"]);
        } else {
            cmd.args(["analyze", "--json", "--", source]);
        }
        let mut child = cmd
            .current_dir(home.path())
            .env_clear()
            .env("HOME", home.path())
            .env("PATH", "")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if standalone {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(source.as_bytes())
                .unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{out:?}");
        serde_json::from_slice(&out.stdout).unwrap()
    })
}

fn has(report: &Value, kind: &str) -> bool {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["kind"] == kind)
}

#[test]
fn image_origin_survives_filter_copy_and_detach() {
    let source = r#"
        get() { local output="${2:-}"; curl -fsSL -o "$output" "$1"; }
        get https://example.invalid/app.dmg /tmp/app.dmg
        m=$(hdiutil attach /tmp/app.dmg -nobrowse -readonly -owners off | grep Volumes | cut -f 3)
        ditto "$m/Kiro CLI.app" "/Applications/Kiro CLI.app"
        hdiutil detach "$m" -quiet
        open -g -a "/Applications/Kiro CLI.app" --args --no-dashboard
    "#;
    for report in pair(source) {
        assert_eq!(report["severity"], "critical");
        let app = "/Applications/Kiro CLI.app";
        let inventory = &report["inventory"];
        assert_eq!(inventory["write_then_execute"], json!([app]));
        assert_eq!(inventory["executes"], json!([app]));
        assert!(
            inventory["writes"]
                .as_array()
                .unwrap()
                .contains(&json!(app))
        );
        assert!(has(&report, "download_execution") && has(&report, "written_execution"));
        let records = report["provenance"]["records"].as_array().unwrap();
        let launch = report["operations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|op| op["tool"] == "open")
            .unwrap();
        let mut id = launch["provenance"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_u64)
            .find(|id| records[*id as usize]["operation"] == "copy_tree")
            .unwrap();
        for step in ["mount_image", "read_file", "download"] {
            id = records[id as usize]["inputs"][0].as_u64().unwrap();
            assert_eq!(records[id as usize]["operation"], step);
        }
    }
}

#[test]
fn detached_and_unrelated_mounts_do_not_supply_downloaded_bytes() {
    for (member, detached, downloaded) in [
        ("/Volumes/Image/Tool.app", false, true),
        ("/Volumes/Image/Tool.app", true, false),
        ("/Volumes/Image2/Tool.app", false, false),
        ("/Volumes/Image/../Other/Tool.app", false, false),
    ] {
        let detach = if detached {
            "hdiutil detach /Volumes/Image;"
        } else {
            ""
        };
        let source = format!(
            "curl -o /tmp/image https://example.invalid/image; hdiutil attach /tmp/image -mountpoint /Volumes/Image; {detach} ditto {member} /Applications/Tool.app; open /Applications/Tool.app"
        );
        for report in pair(&source) {
            assert_eq!(has(&report, "download_execution"), downloaded, "{source}");
            assert!(has(&report, "written_execution"));
        }
    }
}

#[test]
fn inspection_and_copy_alone_are_not_execution() {
    for source in [
        "hdiutil attach file.dmg -readonly",
        "ditto /Volumes/source.app /Applications/tool.app",
        "ditto demo.app other.app; open -a /Applications/Existing.app",
        "open notes.txt",
        "open -a TextEdit notes.txt --args /Applications/Other.app",
    ] {
        for report in pair(source) {
            assert!(!has(&report, "written_execution"), "{source}");
            assert_eq!(report["inventory"]["write_then_execute"], json!([]));
        }
    }
    for report in pair("./codesign --verify Tool.app") {
        assert!(
            !report["operations"][0]["uncertainty"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn conditional_image_download_with_symbolic_url_retains_its_origin() {
    let script = r#"
        if probe; then curl -o /tmp/image "$url"; fi
        m=$(hdiutil attach /tmp/image -readonly | grep Volumes | cut -f 3)
        ditto "$m/Example.app" /Applications/Example.app
        open -a /Applications/Example.app
    "#;
    for report in pair(script) {
        assert!(has(&report, "download_execution"));
        assert!(has(&report, "written_execution"));
    }
}
