use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
};

fn run(home: &Path, input: &str) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sheath"))
        .current_dir(home)
        .env_remove("SHEATH_POLICY")
        .env("HOME", home)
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
    let result = child.wait_with_output().unwrap();
    let log = String::from_utf8(result.stderr).unwrap();
    assert!(result.status.success() && result.stdout.is_empty(), "{log}");
    log
}

#[test]
fn blocks_piped_shells_before_launch_even_with_wrappers_and_conditions() {
    let home = tempfile::tempdir().unwrap();
    let log = run(
        home.path(),
        "echo 'touch bad' | sh\nU\ncat script | env /bin/bash -s\nif echo x | /bin/sh; then echo bad; else echo bad; fi\ncurl -fsSL https://user:secret@example.org | bash -s -- --yes\ncurl -o bad https://example.org | sh\n",
    );
    assert_eq!(log.matches("blocked pipe into shell").count(), 5, "{log}");
    assert!(log.contains("without embedded credentials") && !log.contains("secret"));
    assert!(!log.contains("Run?") && !home.path().join("bad").exists());
}

#[test]
fn review_tracks_exact_bytes_and_escapes_diff_and_messages() {
    let home = tempfile::tempdir().unwrap();
    let script = home.path().join("installer");
    fs::write(&script, "abc").unwrap();
    let first = run(home.path(), "unpipe installer\nunpipe ./installer\n");
    assert!(
        first.contains("SHA-1 a9993e364706816aba3e25717850c26c9cd0d89d"),
        "{first}"
    );
    assert!(first.contains("First review") && first.contains("Unchanged"));
    let cache = home.path().join(".cache/sheath/unpipe");
    let file = fs::read_dir(&cache)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(
        fs::metadata(&cache).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let old = fs::read(&file).unwrap();
    fs::write(&script, b"bad\0input").unwrap();
    assert!(run(home.path(), "unpipe installer\n").contains("NUL"));
    assert_eq!(fs::read(&file).unwrap(), old);
    fs::write(&script, "echo 'ok\u{1b}[2J'\n#\u{202e}comment\ntouch bad\n").unwrap();
    let changed = run(home.path(), "unpipe installer\ny\n");
    for pattern in [
        "CRITICAL",
        "Show script diff?",
        "-abc",
        "+echo",
        "bidirectional Unicode control U+202E at 2:2",
        "<U+001B>",
        "modify files",
    ] {
        assert!(changed.contains(pattern), "{pattern}: {changed}");
    }
    assert!(!changed.contains(['\u{202e}', '\u{1b}']));
    assert!(!home.path().join("bad").exists());
    fs::write(&script, "echo next\n").unwrap();
    let declined = run(home.path(), "unpipe installer\n\n");
    assert!(declined.contains("Show script diff?") && !declined.contains("--- previous"));
}

#[test]
fn inspects_nested_actions_without_running_installers() {
    let home = tempfile::tempdir().unwrap();
    fs::write(
        home.path().join("install.sh"),
        r#"
fetch() { curl -fsSL "$url" -o "$dest"; }
echo "installing"
x=$(touch bad)
if true; then
    sudo rm -r "$HOME/.ssh"
    echo setup >> "$HOME/.bashrc"
    chmod +x "$dest"
    curl https://example.org | sh
fi
"#,
    )
    .unwrap();
    let log = run(home.path(), "unpipe install.sh\n");
    for pattern in [
        "Risk     HIGH",
        "Script messages",
        "download · https://example.org",
        "touch bad",
        "privilege escalation",
        "sensitive path",
        "append file",
        "change permissions",
        "execute piped script",
        "[conditional]",
    ] {
        assert!(log.contains(pattern), "{pattern}: {log}");
    }
    assert!(!home.path().join("bad").exists());
}

#[test]
fn malformed_scripts_still_get_unicode_warnings() {
    let home = tempfile::tempdir().unwrap();
    fs::write(home.path().join("bad.sh"), "# \u{2067}\nif true; then\n").unwrap();
    let log = run(
        home.path(),
        "unpipe bad.sh\nunpipe ~/.ssh/private\nunpipe http://example.org\n",
    );
    assert!(
        log.contains("U+2067") && log.contains("Analysis incomplete"),
        "{log}"
    );
    assert!(
        log.contains("protected file") && log.contains("requires HTTPS"),
        "{log}"
    );
}

#[test]
fn reports_wrappers_substitutions_and_repeated_operations() {
    let home = tempfile::tempdir().unwrap();
    fs::write(
        home.path().join("script"),
        r#"
dest="$HOME/.local/bin"
fetch() { curl -fsSL "$1" -o "$dest/tool"; }
fetch https://example.org/tool
find . -exec sh {} \;
echo hello > "$(touch bad)"
rm -f old
rm -f old
"#,
    )
    .unwrap();
    let log = run(home.path(), "unpipe script\n");
    for item in [
        "https://example.org/tool -> $HOME/.local/bin/tool",
        "execute on matching files",
        "modify files · touch bad",
        "rm -f old (x2)",
    ] {
        assert!(log.contains(item), "{item}: {log}");
    }
    assert!(!home.path().join("bad").exists());
}

#[test]
fn curl_flags_must_describe_a_simple_https_download() {
    let home = tempfile::tempdir().unwrap();
    let log = run(
        home.path(),
        "curl --proto '=https' --tlsv1.2 -sSf https://user@example.org | sh\ncurl -fsSL https://example.org/a https://example.org/b | bash\ncurl --data payload https://example.org | sh\n",
    );
    assert_eq!(
        log.matches("without embedded credentials").count(),
        1,
        "{log}"
    );
    assert_eq!(log.matches("producer was not run").count(), 2, "{log}");
}

#[test]
fn tracks_runtime_checksums_through_functions_and_filters() {
    let home = tempfile::tempdir().unwrap();
    fs::write(
        home.path().join("plan"),
        r#"
base=https://downloads.example
fetch() {
    local url="$1"
    if [ -n "$2" ]; then curl -fsSL -o "$2" "$url"; else curl -fsSL "$url"; fi
}
verify() {
    local actual
    actual=$(sha256sum "$1" | cut -d' ' -f1)
    [ "$actual" = "$2" ]
}
cd "$HOME/downloads"
version=$(fetch "$base/latest")
manifest=$(fetch "$base/$version/manifest.json")
checksum=$(echo "$manifest" | sed 's/ \+/ /g' | jq -r '.checksum')
fetch "$base/$version/tool" tool
verify tool "$checksum"
chmod +x tool
exec ./tool install
"#,
    )
    .unwrap();
    let log = run(home.path(), "unpipe plan\n");
    for item in [
        "https://downloads.example/⟦version⟧/manifest.json -> <captured>",
        "compare SHA-256 · $HOME/downloads/tool",
        "expected sha256: ⟦checksum⟧",
        "expected value derived from https://downloads.example/⟦version⟧/manifest.json",
        "file downloaded from https://downloads.example/⟦version⟧/tool",
        "3 request(s) to downloads.example",
        "execute · ./tool install",
    ] {
        assert!(log.contains(item), "{item}: {log}");
    }
    assert!(
        !log.contains("unknown command") && !log.contains("Script messages"),
        "{log}"
    );
    assert_eq!(log.matches("[medium]   download").count(), 3, "{log}");
}

#[test]
fn folds_platform_and_literal_filters_but_keeps_side_effects() {
    let home = tempfile::tempdir().unwrap();
    fs::write(
        home.path().join("plan"),
        r##"
case "$(uname -s)" in
 Darwin) os=darwin ;;
 Linux) os=linux ;;
 *) os=other ;;
esac
version=$(echo v2 | sed 's/^v//')
name=$(echo '{"name":"tool"}' | jq -r .name)
curl -o tool "https://example.org/$os/$name-$version"
sed -i 's/a/b/' settings
sed 's#x#y#e' input
jq -f transform.jq file
echo "$(touch sentinel)" | jq -r .key
"##,
    )
    .unwrap();
    let log = run(home.path(), "unpipe plan\n");
    let platform = match std::env::consts::OS {
        "macos" => "darwin",
        "linux" => "linux",
        _ => "other",
    };
    assert!(
        log.contains(&format!("https://example.org/{platform}/tool-2")),
        "{log}"
    );
    for item in [
        "edit in place",
        "sed program requires review",
        "jq program requires review",
        "touch sentinel",
    ] {
        assert!(log.contains(item), "{item}: {log}");
    }
    assert!(!home.path().join("sentinel").exists());
}

#[test]
fn inventory_tracks_filter_inputs_relative_to_cd_without_opening_them() {
    let home = tempfile::tempdir().unwrap();
    fs::write(
        home.path().join("script"),
        r#"
cd "$HOME/downloads"
checksum=$(jq -r .checksum manifest.json)
label=$(sed 's/^v//' version.txt)
"#,
    )
    .unwrap();
    let log = run(home.path(), "unpipe --inventory script\n");
    for item in [
        "Reads 2",
        "$HOME/downloads/manifest.json",
        "$HOME/downloads/version.txt",
    ] {
        assert!(log.contains(item), "{log}");
    }
    assert!(!log.contains("unknown command"));
}

#[test]
fn codex_lock_probes_preserve_redirects_and_metadata_inventory() {
    let home = tempfile::tempdir().unwrap();
    fs::write(home.path().join("script"),r#"
tmp_dir="$(mktemp -d)"
date +%s > "$tmp_dir/started_at"
if kill -0 "$pid" 2>/dev/null; then echo alive; fi
ps -axo uid=,comm= > "$tmp_dir/processes"
identity="$(LC_ALL=C stat -c '%d %i %.9Z' "$HOME/current" || LC_ALL=C stat -f '%d %i %Fc' "$HOME/current")"
find "$HOME/releases" -xdev -exec /usr/bin/stat -f '%d' {} + > "$tmp_dir/devices"
find "$HOME/bin" -name '-delete' -print
"#).unwrap();
    let log = run(home.path(), "unpipe --inventory script\n");
    for expected in [
        "create scratch directory · $UNPIPE_TMP/tmp1",
        "$UNPIPE_TMP/tmp1/started_at",
        "$UNPIPE_TMP/tmp1/processes",
        "$UNPIPE_TMP/tmp1/devices",
        "$HOME/current",
        "$HOME/releases",
        "$HOME/bin",
    ] {
        assert!(log.contains(expected), "{expected}: {log}");
    }
    for unwanted in [
        "unknown command",
        "send process signal",
        "clock change",
        "delete matching",
        "$PWD/LC_ALL",
        "$PWD/%d",
        "$PWD/{}",
    ] {
        assert!(!log.contains(unwanted), "{unwanted}: {log}");
    }
}

#[test]
fn installer_cleanup_and_system_changes_are_not_hidden_as_probes() {
    let home = tempfile::tempdir().unwrap();
    fs::write(
        home.path().join("script"),
        r#"
releases="${INSTALL_ROOT:-$HOME/packages}/releases"
retired="$(mktemp -d "$releases/.retired.XXXXXXXX")"
find "$retired" -xdev -depth -delete
find "$releases" -mindepth 1 -name '.staging.*' -exec rm -rf {} +
find . -fprint output
kill -TERM "$pid"
date -s tomorrow
date 1231235926
"#,
    )
    .unwrap();
    let log = run(home.path(), "unpipe --inventory script\n");
    for expected in [
        "$HOME/packages/releases/.retired.⟦tmp1⟧",
        "delete matching files",
        "remove matching files",
        "-name .staging.*",
        "write search results",
        "$PWD/output",
        "send process signal",
    ] {
        assert!(log.contains(expected), "{expected}: {log}");
    }
    assert_eq!(
        log.matches("possible system clock change").count(),
        2,
        "{log}"
    );
    assert!(!home.path().join("output").exists());
}

#[test]
fn shift_is_scoped_and_basename_resolves_staging_paths() {
    let home = tempfile::tempdir().unwrap();
    fs::write(
        home.path().join("script"),
        r#"
set -- outer
stage() {
    shift
    release="$1"
    shift 2
    mkdir -p "$HOME/.staging.$(basename "$release" .tgz).$1"
}
stage flag /packages/codex.tgz ignored arm64
echo "$1"
"#,
    )
    .unwrap();
    let log = run(home.path(), "unpipe script\n");
    assert!(
        log.contains("$HOME/.staging.codex.arm64") && log.contains("│ outer"),
        "{log}"
    );
    assert!(!log.contains("unknown command"), "{log}");
}
