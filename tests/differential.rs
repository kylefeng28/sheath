//! Phase 9. Feed identical inert source to the two review-only binaries.
//! PATH contains only our private fixtures, never a real command or launcher.
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const SHEATH: &str = env!("CARGO_BIN_EXE_sheath");
const UNPIPE: &str = env!("CARGO_BIN_EXE_unpipe");
const SECRET: &str = "private-test-value";

struct Fixture {
    _root: tempfile::TempDir,
    home: PathBuf,
    work: PathBuf,
    bin: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        let [home, work, bin] = ["home", "work", "bin"].map(|name| {
            let dir = base.join(name);
            fs::create_dir(&dir).unwrap();
            dir
        });
        Self {
            _root: root,
            home,
            work,
            bin,
        }
    }

    fn run(&self, binary: &str, source: &str, json: bool) -> Output {
        let mut command = Command::new(binary);
        if binary == SHEATH {
            command.arg("analyze");
        }
        if json {
            command.arg("--json");
        }
        if binary == SHEATH {
            command.args(["--", source]);
        } else {
            command.arg("-");
        }
        let mut child = command
            .current_dir(&self.work)
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", &self.bin)
            .env("SECRET", SECRET)
            .env("USER", "fixture-user")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if binary == UNPIPE {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(source.as_bytes())
                .unwrap();
        }
        let output = child.wait_with_output().unwrap();
        for bytes in [&output.stdout, &output.stderr] {
            assert!(!bytes.contains(&0x1b), "raw escape reviewing {source}");
            assert!(
                !String::from_utf8_lossy(bytes).contains(SECRET),
                "value leak reviewing {source}"
            );
        }
        output
    }

    fn pair(&self, source: &str) -> [Value; 2] {
        [SHEATH, UNPIPE].map(|bin| {
            let result = self.run(bin, source, true);
            assert!(result.status.success(), "{bin} {source}: {result:?}");
            serde_json::from_slice(&result.stdout).unwrap()
        })
    }

    fn overlay(&self, policy: &str) {
        let dir = self.home.join(".config/sheath");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("config.toml"), policy).unwrap();
    }

    fn canonical_path(&self, value: &mut Value) {
        let Some(s) = value.as_str() else { return };
        if let Ok(rest) = Path::new(s).strip_prefix(&self.home) {
            *value = json!(Path::new("$HOME").join(rest));
        } else if s == "." {
            *value = json!("$PWD");
        } else if !s.starts_with(['/', '$', '⟦', '~']) && s != "-" {
            *value = json!(format!("$PWD/{}", s.strip_prefix("./").unwrap_or(s)));
        }
    }

    fn normalize_operation(&self, op: &mut Value) {
        for effect in op["effects"].as_array_mut().unwrap() {
            if effect["target_kind"] == "path" {
                self.canonical_path(&mut effect["target"]);
            }
        }
        for child in op["children"].as_array_mut().unwrap() {
            self.normalize_operation(child);
        }
        // Facts on a single operation are multisets. A duplicated effect is
        // still an error. Preserve command order, children and all graph IDs.
        for key in ["findings", "effects"] {
            op[key]
                .as_array_mut()
                .unwrap()
                .sort_by_cached_key(Value::to_string);
        }
    }

    fn parity(&self, source: &str) -> Value {
        let [mut concrete, mut symbolic] = self.pair(source);
        assert_eq!(
            concrete["mode"], "concrete",
            "unexpected fallback for {source}"
        );
        assert_eq!(symbolic["mode"], "symbolic", "{source}");
        concrete.as_object_mut().unwrap().remove("mode");
        symbolic.as_object_mut().unwrap().remove("mode");
        // Lookup is deliberately limited to the concrete evaluator.
        for op in concrete["operations"].as_array_mut().unwrap() {
            let id = op
                .as_object_mut()
                .unwrap()
                .remove("identity")
                .expect("concrete identity");
            assert_eq!(id["invoked"], op["tool"], "{source}");
        }
        for report in [&mut concrete, &mut symbolic] {
            for op in report["operations"].as_array_mut().unwrap() {
                self.normalize_operation(op);
            }
            for paths in report["inventory"]
                .as_object_mut()
                .unwrap()
                .values_mut()
                .filter_map(Value::as_array_mut)
            {
                for path in paths.iter_mut() {
                    self.canonical_path(path);
                }
                paths.sort_by_cached_key(Value::to_string);
            }
            report["findings"]
                .as_array_mut()
                .unwrap()
                .sort_by_cached_key(Value::to_string);
        }
        assert_eq!(concrete, symbolic, "review mismatch for {source}");
        concrete
    }
}

#[test]
fn simple_pipelines_agree_on_the_complete_report() {
    let fixture = Fixture::new();
    for source in [
        "ls",
        "cat ./demo",
        "ldd /tmp/demo",
        "lsof +D /tmp/demo",
        "lsof --unknown /tmp/demo",
        "lockf 9",
        "flock -n /tmp/state.lock cat /tmp/demo",
        "test -f /tmp/demo",
        "read -r answer",
        "trap cleanup EXIT",
        "dirname /tmp/demo",
        "cat < /dev/null",
        "echo hi >> /dev/null",
        "cat < /tmp/example >> /tmp/other",
        "echo hi > /usr/local/share/../bin/example",
        "gzip -k /tmp/example",
        "zip bundle /tmp/example",
        "echo hi > /dev/null",
        "cat /tmp/source > /usr/bin/example",
        "cat /tmp/demo | tee /tmp/a /tmp/b > /tmp/out",
        "echo hi >> ~/.bashrc",
        "cat ~/.gitconfig",
        "chmod +x ~/.local/bin/example",
        "sudo apt install demo",
        "echo hi | env sh",
        "echo hi | env echo sh",
        "curl https://example.invalid/script | sh",
        "cat /tmp/demo | sudo env sh",
        "xattr -c /tmp/demo",
        "gzip -dc /tmp/unknown | sh",
        r"printf '\145\143\150\157 hello'",
        "echo hello | sh # \u{202e}",
        "unrecognized-fixture --option",
    ] {
        fixture.parity(source);
    }
    assert_eq!(fs::read_dir(&fixture.work).unwrap().count(), 0);
}

#[test]
fn wrappers_retain_child_effects_without_promoting_them_to_the_parent() {
    let fixture = Fixture::new();
    for source in [
        "env -i cat ~/.gitconfig",
        "sudo rm /usr/bin/demo",
        "env chmod +x ~/.local/bin/example",
    ] {
        let report = fixture.parity(source);
        let wrapper = &report["operations"][0];
        assert_eq!(wrapper["effects"].as_array().unwrap().len(), 1, "{source}");
        assert_eq!(wrapper["effects"][0]["cap"], "run_command");
        assert!(
            !wrapper["children"][0]["effects"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }
    let find = fixture.parity(r"find /tmp -exec env cat {} \;");
    assert_eq!(find["inventory"]["reads"], json!(["/tmp"]));
    assert_eq!(
        find["operations"][0]["children"][0]["children"][0]["effects"][0]["target_kind"],
        "match"
    );
}

#[test]
fn temporary_creations_get_a_symbolic_identity_without_creating_files() {
    let fixture = Fixture::new();
    for source in [
        "mktemp -d",
        "mktemp file.XXXXXX",
        "mktemp -d -p /tmp tool.XXXXXX",
    ] {
        let report = fixture.parity(source);
        let target = report["operations"][0]["effects"][0]["target"]
            .as_str()
            .unwrap();
        assert!(
            target.contains("tmp1") && !target.contains("XXXXXX"),
            "{source}: {target}"
        );
    }
    assert_eq!(fs::read_dir(&fixture.work).unwrap().count(), 0);
}

#[test]
fn compound_inputs_keep_the_entire_symbolic_report() {
    let fixture = Fixture::new();
    for source in [
        "echo first > marker > second",
        "echo stdout > marker 2> errors",
        "if test -f marker; then cat marker; else echo absent; fi",
        "echo $(touch marker)",
        "value=$(printf demo); echo \"$value\"",
    ] {
        let [command, script] = fixture.pair(source);
        assert_eq!(command["mode"], "symbolic", "{source}");
        assert_eq!(command, script, "{source}");
    }
    assert_eq!(fs::read_dir(&fixture.work).unwrap().count(), 0);
}

#[test]
fn glob_expansion_environment_and_policy_are_concrete_only() {
    let fixture = Fixture::new();
    fs::write(fixture.work.join("one.toml"), "").unwrap();
    let [command, script] = fixture.pair("cat *.toml");
    assert_eq!(command["inventory"]["reads"], json!(["one.toml"]));
    assert_eq!(script["inventory"]["reads"], json!(["$PWD/*.toml"]));
    let [command, script] = fixture.pair(r#"cat "$USER""#);
    assert_eq!(command["inventory"]["reads"], json!(["fixture-user"]));
    assert_eq!(script["inventory"]["reads"], json!(["⟦USER⟧"]));
    let [command, script] = fixture.pair(r#"cat "$SECRET""#);
    assert_eq!(command["operations"][0]["tool"], "[redacted]");
    assert_eq!(command["inventory"]["reads"], json!([]));
    assert_eq!(script["inventory"]["reads"], json!(["⟦SECRET⟧"]));

    fixture.overlay("[[when]]\ntool='cat'\ncaps=['write_file']\nflags=''\n");
    let [command, script] = fixture.pair("cat /tmp/demo");
    assert_eq!(command["inventory"]["writes"], json!(["/tmp/demo"]));
    assert_eq!(script["inventory"]["writes"], json!([]));
    assert_eq!(command["inventory"]["reads"], script["inventory"]["reads"]);
    assert_eq!(command["inventory"]["reads"], json!(["/tmp/demo"]));
}

#[test]
fn concrete_lookup_distinguishes_names_aliases_and_local_lookalikes() {
    let fixture = Fixture::new();
    fixture.overlay(&format!("user_dirs=[{}]", json!(fixture.bin)));
    let file = fixture.bin.join("probe");
    fs::write(&file, []).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&file, fixture.bin.join("cat")).unwrap();
    symlink(&file, fixture.work.join("cat")).unwrap();
    for (name, origin, confidence) in [
        ("missing-demo", "missing", "name_only"),
        ("probe", "user", "resolved"),
        ("cat", "user_alias", "untrusted"),
        ("./cat", "untrusted", "untrusted"),
    ] {
        let [command, script] = fixture.pair(&format!("{name} /tmp/demo"));
        let op = &command["operations"][0];
        let id = &op["identity"];
        assert_eq!(id["invoked"], name);
        assert_eq!(id["origin"], origin);
        assert_eq!(id["confidence"], confidence);
        assert_eq!(id["resolved"].is_null(), origin == "missing");
        assert!(script["operations"][0].get("identity").is_none());
        if confidence == "untrusted" {
            assert_eq!(command["incomplete"], true);
            assert!(
                op["effects"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|e| e["certainty"] == "possible")
            );
        }
    }
}

#[test]
fn syntax_errors_keep_distinct_command_and_script_contracts() {
    let fixture = Fixture::new();
    let command = fixture.run(SHEATH, "echo '", true);
    assert_eq!(command.status.code(), Some(2));
    assert!(command.stdout.is_empty());
    let script = fixture.run(UNPIPE, "echo '", true);
    assert!(script.status.success());
    let report: Value = serde_json::from_slice(&script.stdout).unwrap();
    assert_eq!(report["incomplete"], true);
}

#[test]
fn text_review_keeps_the_same_alerts_and_decoded_evidence() {
    let fixture = Fixture::new();
    for binary in [SHEATH, UNPIPE] {
        let result = fixture.run(binary, r"printf '\145\143\150\157 hello'", false);
        assert!(result.status.success());
        let text = String::from_utf8(result.stdout).unwrap();
        assert!(
            text.contains("MEDIUM") && text.contains("deobfuscated: echo hello"),
            "{text}"
        );

        let result = fixture.run(binary, "echo hello | sh # \u{202e}", false);
        assert!(result.status.success());
        let text = String::from_utf8(result.stdout).unwrap();
        assert!(!text.contains('\u{202e}'));
        assert!(text.contains("CRITICAL"), "{text}");
        let (before, after) = text.split_once("Decoded payload").unwrap();
        for line in [
            "DANGER · Text piped into a shell",
            "WARNING · Hidden or control characters",
        ] {
            assert!(before.contains(line) && after.contains(line), "{text}");
        }
    }
}

#[test]
fn action_descriptions_survive_concrete_review_and_wrappers() {
    let fixture = Fixture::new();
    for (source, label) in [
        ("mktemp -d", "create scratch directory"),
        ("mktemp", "create scratch file"),
        ("env gzip -dc", "decompress"),
        ("env base64 -d", "decode data"),
        (
            "env ldd demo",
            "inspect shared libraries (may execute target)",
        ),
        ("env lsof +D /tmp/demo", "inspect open files"),
        ("env lockf 9", "lock file descriptor"),
        ("env mktemp -d", "create scratch directory"),
        ("env kill -TERM 42", "send process signal"),
        ("env date -s tomorrow", "possible system clock change"),
        ("env curl https://example.invalid", "network request"),
        ("sed -i 's/foo/bar/' file", "edit in place"),
        ("env sed '1e' file", "sed program requires review"),
        (
            "awk '{system($1)}'",
            "awk program may execute commands or access files",
        ),
    ] {
        for binary in [SHEATH, UNPIPE] {
            let out = fixture.run(binary, source, false);
            let text = String::from_utf8(out.stdout).unwrap();
            assert!(
                out.status.success() && text.contains(label),
                "{source}: {text}"
            );
        }
    }
    let report = fixture.parity("mktemp -u");
    assert_eq!(report["operations"][0]["label"], "preview scratch name");
    assert_eq!(report["operations"][0]["effects"], json!([]));
}

#[test]
fn execution_inventory_distinguishes_prior_writes_from_permission_changes() {
    let fixture = Fixture::new();
    let source = "echo hello >/tmp/a; echo hello >/tmp/b; chmod +x /tmp/a /tmp/b; \
        /tmp/a; sh /tmp/a; bash -c 'zsh /tmp/b'; /usr/lib/some-existing-script.sh; rm /tmp/a /tmp/b";
    for report in fixture.pair(source) {
        let inv = &report["inventory"];
        assert_eq!(
            inv["executes"],
            json!(["/tmp/a", "/tmp/b", "/usr/lib/some-existing-script.sh"])
        );
        assert_eq!(inv["write_then_execute"], json!(["/tmp/a", "/tmp/b"]));
        assert_eq!(inv["executables"], json!(["/tmp/a", "/tmp/b"]));
    }
    for binary in [SHEATH, UNPIPE] {
        let output = fixture.run(binary, source, false);
        let text = String::from_utf8(output.stdout).unwrap();
        let (_, inventory) = text.split_once("Inventory · files and network").unwrap();
        assert!(
            inventory.contains("modifies 2 · executes 3 · removes 2"),
            "{inventory}"
        );
        assert_eq!(inventory.matches("execute*  ").count(), 2);
        assert!(inventory.contains("execute*  /tmp/a (write then execute)"));
        assert!(inventory.contains("execute*  /tmp/b (write then execute)"));
        assert!(inventory.contains("execute   /usr/lib/some-existing-script.sh"));
    }
    for report in fixture.pair("sh old; echo hello > old; chmod +x unused; echo /tmp/data; cat old")
    {
        let inv = &report["inventory"];
        assert_eq!(inv["executes"], json!(["$PWD/old"]));
        assert_eq!(inv["write_then_execute"], json!([]));
        assert_eq!(inv["executables"], json!(["$PWD/unused"]));
    }
}

#[test]
fn executed_paths_survive_wrappers_and_exact_file_streams() {
    let fixture = Fixture::new();
    for source in [
        "./demo",
        "exec ./demo",
        "source demo",
        "env sh demo",
        "sh <demo",
        "cat demo | sh",
        r#"sh -c "$(cat demo)""#,
        "$(cat demo)",
    ] {
        for report in fixture.pair(source) {
            assert_eq!(
                report["inventory"]["executes"],
                json!(["$PWD/demo"]),
                "{source}"
            );
            assert_eq!(
                report["inventory"]["write_then_execute"],
                json!([]),
                "{source}"
            );
        }
        for report in fixture.pair(&format!("echo hello >demo; {source}")) {
            assert_eq!(
                report["inventory"]["write_then_execute"],
                json!(["$PWD/demo"]),
                "{source}"
            );
        }
    }
    for source in [
        "sh -c 'echo /tmp/data'",
        "echo hello | sh",
        "cat demo | grep hello | sh",
        "sh </dev/null",
        r#"exec "$unknown_tool""#,
        r#"exec "$(cat ~/.ssh/id_ed25519_example)/tool""#,
    ] {
        for report in fixture.pair(source) {
            assert_eq!(report["inventory"]["executes"], json!([]), "{source}");
        }
    }
}

#[test]
fn execution_observations_keep_findings_and_inventory_in_sync() {
    let fixture = Fixture::new();
    for (source, expected, paths, starred) in [
        (
            r#"bash -c "$payload""#,
            Some("runtime_execution"),
            json!([]),
            json!([]),
        ),
        (
            r#"sh -c "$(cat demo)""#,
            Some("runtime_execution"),
            json!(["$PWD/demo"]),
            json!([]),
        ),
        (
            r#"echo hello >demo; sh -c "$(cat demo)""#,
            Some("written_execution"),
            json!(["$PWD/demo"]),
            json!(["$PWD/demo"]),
        ),
        (
            "sh demo; echo hello >demo",
            None,
            json!(["$PWD/demo"]),
            json!([]),
        ),
        ("chmod +x demo", None, json!([]), json!([])),
    ] {
        for report in fixture.pair(source) {
            let findings: Vec<_> = report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|f| f["kind"].as_str())
                .filter(|k| matches!(*k, "runtime_execution" | "written_execution"))
                .collect();
            assert_eq!(findings, expected.as_slice(), "{source}");
            assert_eq!(report["inventory"]["executes"], paths, "{source}");
            assert_eq!(
                report["inventory"]["write_then_execute"], starred,
                "{source}"
            );
            for op in report["operations"].as_array().unwrap() {
                assert!(op.get("executions").is_none(), "{source}");
            }
        }
    }
}

#[test]
fn exec_keeps_a_runtime_path_when_the_child_cannot_be_decoded() {
    let fixture = Fixture::new();
    let source = r#"
        version=$(cat version.txt)
        path="$HOME/.claude/downloads/claude-$version-darwin-arm64"
        if test "$install" = yes; then
            echo fixture > "$path"
            chmod +x "$path"
            exec "$path" install "$arg"
        fi
    "#;
    let path = "$HOME/.claude/downloads/claude-⟦version⟧-darwin-arm64";
    for report in fixture.pair(r#"version=$(cat version.txt); exec "./tool-$version""#) {
        let inv = &report["inventory"];
        assert_eq!(inv["executes"], json!(["$PWD/tool-⟦version⟧"]));
        assert_eq!(inv["write_then_execute"], json!([]));
    }
    for report in fixture.pair(source) {
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["kind"] == "written_execution" && f["severity"] == "critical")
        );
        let inv = &report["inventory"];
        assert_eq!(inv["executables"], json!([path]));
        assert_eq!(inv["executes"], json!([path]));
        assert_eq!(inv["write_then_execute"], json!([path]));
    }
    for binary in [SHEATH, UNPIPE] {
        let output = fixture.run(binary, source, false);
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("executes 1"), "{text}");
        assert!(
            text.contains(&format!("execute*  {path} (write then execute)")),
            "{text}"
        );
    }
}

#[test]
fn git_repository_scope_and_mutations_agree_across_reviews() {
    let fixture = Fixture::new();
    for (source, bucket, target) in [
        (
            "git -C /tmp -C project -C '' rev-parse HEAD",
            "reads",
            "/tmp/project",
        ),
        (
            "git -C /tmp -C project status --porcelain",
            "writes",
            "/tmp/project/.git/index",
        ),
        (
            "git -C /local config --get remote.origin.url",
            "reads",
            "/local/.git/config",
        ),
        (
            "git -C /local config --system --add safe.directory /local",
            "writes",
            "/etc/gitconfig",
        ),
        (
            "git -C /tmp clone -q --depth 20 https://example.invalid/a.git dest",
            "writes",
            "/tmp/dest",
        ),
        ("git -C /tmp clone ../src dest", "reads", "/tmp/../src"),
        (
            "git -C /tmp -c gc.auto=0 fetch origin",
            "writes",
            "/tmp/.git",
        ),
        ("git -C /tmp pull --no-rebase --quiet", "writes", "/tmp"),
        ("git -C /tmp clean --quiet --force -d", "removes", "/tmp"),
        ("git -C /tmp clean -n --no-dry-run -f", "removes", "/tmp"),
        ("git -C /tmp reset --hard HEAD", "removes", "/tmp"),
        ("git -C /tmp switch main", "writes", "/tmp"),
    ] {
        for report in fixture.pair(source) {
            assert!(
                report["inventory"][bucket]
                    .as_array()
                    .unwrap()
                    .contains(&json!(target)),
                "{source}: {report}"
            );
        }
    }
    for report in fixture.pair("git clean -ndfx") {
        assert_eq!(report["inventory"]["removes"], json!([]));
    }
}

#[test]
fn git_unknown_modes_remain_uncertain_and_secrets_are_not_rendered() {
    let fixture = Fixture::new();
    for source in [
        "git alias-not-modeled",
        "git -C",
        "git status --unknown",
        "git \"$subcommand\"",
    ] {
        for report in fixture.pair(source) {
            assert_eq!(report["incomplete"], true, "{source}: {report}");
        }
    }
    for source in [
        "git -c http.extraHeader=private-test-value fetch origin",
        "git config --global credential.helper private-test-value",
        "git clone https://u:private-test-value@example.invalid/project.git",
        "pihole setpassword private-test-value",
        "env pihole setpassword private-test-value",
    ] {
        for binary in [SHEATH, UNPIPE] {
            for json in [true, false] {
                assert!(fixture.run(binary, source, json).status.success());
            }
        }
    }
}

#[test]
fn installer_maintenance_distinguishes_caches_ipc_and_opaque_helpers() {
    let fixture = Fixture::new();
    for (source, expected) in [
        ("mandb -q", "/var/cache/man"),
        (
            "gtk-update-icon-cache -f -t /icons/hicolor",
            "/icons/hicolor/icon-theme.cache",
        ),
        ("update-desktop-database /apps", "/apps/mimeinfo.cache"),
    ] {
        for report in fixture.pair(source) {
            assert!(
                report["inventory"]["writes"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(expected)),
                "{report}"
            );
        }
    }
    for report in fixture.pair(
        "dbus-send --system --dest=org.example --type=method_call /example org.example.Refresh",
    ) {
        let op = &report["operations"][0];
        assert!(
            op["label"]
                .as_str()
                .unwrap()
                .contains("system D-Bus method")
        );
        assert_eq!(op["effects"][0]["target"], "org.example");
        assert_eq!(op["effects"][0]["cap"], "unknown");
        assert_eq!(report["inventory"]["reads"], json!([]));
    }
    for source in [
        "getFTLConfigValue web",
        "setFTLConfigValue web x",
        "pihole-FTL migrate v6",
        "opencode --version",
        "./git --version",
        "./pihole setpassword x",
    ] {
        for report in fixture.pair(source) {
            assert_eq!(report["incomplete"], true, "{source}: {report}");
        }
    }
}
