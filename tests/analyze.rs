use std::process::{Command, Stdio};

fn review(text: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_sheath"))
        .args(["analyze", "--", text])
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .env("PATH", "/usr/bin:/bin")
        .env_remove("SHEATH_POLICY")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(dir.path().read_dir().unwrap().count(), 0, "{result:?}");
    assert!(result.stderr.is_empty(), "{result:?}");
    String::from_utf8(result.stdout).unwrap()
}

#[test]
fn analysis_never_dispatches_or_opens_redirects() {
    let report = review("echo hello | cat > output");
    for item in ["Review only", "stdin <- pipe", "write_file", "output"] {
        assert!(report.contains(item), "{report}");
    }
    assert!(review("echo $(touch marker)").contains("No script commands executed"));
    assert!(review("missing-tool argument").contains("not found in PATH"));
    let pipe = review("curl https://example.invalid/script | sh");
    assert!(
        pipe.contains("network: requested") && pipe.contains("DANGER"),
        "{pipe}"
    );
}

fn symbolic(text: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("script"), text).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_unpipe"))
        .args(["--inventory", "script"])
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .env_remove("SHEATH_POLICY")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    String::from_utf8(result.stdout).unwrap()
}

#[test]
fn binary_writes_cover_direct_commands_redirects_and_children() {
    for text in [
        "cp local /usr/bin/tool",
        "sudo install -m 755 local /usr/local/bin/tool",
        "echo hello >> /opt/homebrew/bin/tool",
        "mv file /sbin/tool",
        "touch /lib/module",
        "chmod +x /usr/lib/tool",
        "ln -s local /bin/tool",
    ] {
        for report in [review(text), symbolic(text)] {
            assert!(report.contains("write_system_bin"), "{text}: {report}");
        }
    }
    for text in [
        "echo hello > ~/.local/bin/tool",
        "cp local $HOME/.local/bin/tool",
    ] {
        for report in [review(text), symbolic(text)] {
            assert!(report.contains("write_user_bin"), "{text}: {report}");
        }
    }
    for text in [
        "cat /usr/bin/tool",
        "touch /usr/binary/file",
        "touch ~/.local/binary/file",
    ] {
        for report in [review(text), symbolic(text)] {
            assert!(
                !report.contains("write_system_bin") && !report.contains("write_user_bin"),
                "{text}: {report}"
            );
        }
    }
}

#[test]
fn package_scope_agrees_in_both_analyzers() {
    for (text, scope) in [
        ("sudo apt-get install example", "system"),
        ("pacman -S example", "system"),
        ("dpkg -i example.deb", "system"),
        ("zypper install example", "system"),
        ("brew install example", "system"),
        ("pkg install example", "system"),
        ("npm install -g example", "global"),
        ("pip install example", "global"),
        ("pip install --user example", "user"),
        ("uv tool install example", "user"),
        ("cargo install example", "user"),
        ("npm install example", "workspace"),
        ("uv pip install example", "workspace"),
        ("uv sync", "workspace"),
        ("cargo add example", "workspace"),
        ("cargo check", "workspace"),
        ("cargo run", "workspace"),
        ("cargo build", "workspace"),
        ("dpkg -s example", "query"),
        ("pacman -Qi example", "query"),
    ] {
        for report in [review(text), symbolic(text)] {
            assert!(
                report.contains(&format!("package manager · {scope}")),
                "{text}: {report}"
            );
            assert_eq!(
                report.contains("write_system_bin"),
                matches!(scope, "system" | "global"),
                "{text}: {report}"
            );
            assert_eq!(
                report.contains("write_user_bin"),
                matches!(scope, "user" | "global"),
                "{text}: {report}"
            );
        }
    }
}

#[test]
fn compression_tracks_destinations_and_input_removal() {
    for (text, action, output, remove) in [
        ("zip -r bundle.zip data", "compress", "bundle.zip", false),
        (
            "unzip bundle.zip -d /usr/local/bin",
            "extract archive",
            "write_system_bin",
            false,
        ),
        ("gzip data", "compress", "data.gz", true),
        ("gunzip data.gz", "decompress", "data", true),
        ("bzip2 -k data", "compress", "data.bz2", false),
        ("bunzip2 data.bz2", "decompress", "data", true),
    ] {
        for report in [review(text), symbolic(text)] {
            assert!(
                report.contains(action) && report.contains(output),
                "{text}: {report}"
            );
            assert_eq!(
                report.contains("delete_file") || report.contains("removes original"),
                remove,
                "{text}: {report}"
            );
        }
    }
    for text in [
        "gzip -dc data.gz",
        "zcat data.gz",
        "unzip -p data.zip",
        "bzip2 -c data",
    ] {
        let report = review(text);
        assert!(
            report.contains("read_file")
                && !report.contains("write_file")
                && !report.contains("delete_file"),
            "{text}: {report}"
        );
        assert!(symbolic(text).contains("writes 0"), "{text}");
    }
}
