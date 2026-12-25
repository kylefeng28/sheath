use super::*;
use crate::policy::Policy;
use Cap::*;
use Target::*;

fn analyze_words<'a>(tool: &'a str, args: &'a [&'a str]) -> Analysis<'a> {
    analyze(Policy::installer_rules(), Call::concrete(tool, args))
}

#[test]
fn concrete_and_literal_script_arguments_produce_identical_effects() {
    for (tool, args, expected) in [
        ("date", &["+%s"][..], vec![]),
        (
            "stat",
            &["-c", "%i", "file"],
            vec![Effect::new(ReadMeta, Path("file"))],
        ),
        (
            "stat",
            &["-f", "%d", "file"],
            vec![Effect::new(ReadMeta, Path("file"))],
        ),
        (
            "ps",
            &["-axo", "uid=,comm="],
            vec![Effect::new(ReadMeta, None)],
        ),
        ("kill", &["-0", "42"], vec![Effect::new(ReadMeta, None)]),
        (
            "kill",
            &["-TERM", "42"],
            vec![Effect::new(Signal, Process("42"))],
        ),
        ("shift", &["2"], vec![]),
        ("basename", &["/a/file.sh", ".sh"], vec![]),
        ("mktemp", &["-d"], vec![Effect::new(CreateDir, None)]),
        ("mktemp", &["-u", "-d"], vec![]),
        ("mktemp", &["-du"], vec![]),
        (
            "mktemp",
            &["-p", "here", "x.XXXX"],
            vec![Effect::new(WriteFile, Path("here"))],
        ),
        ("cat", &["-"], vec![Effect::new(ReadFile, Stdin)]),
        (
            "ls",
            &[],
            vec![
                Effect::new(ReadDir, Default(".")),
                Effect::new(ReadMeta, Default(".")),
            ],
        ),
        (
            "cp",
            &["in", "out"],
            vec![
                Effect::new(WriteFile, Path("out")),
                Effect::new(ReadFile, Path("in")),
            ],
        ),
    ] {
        let concrete = analyze_words(tool, args);
        assert_eq!(concrete.effects, expected, "{tool} {args:?}");
        let facts = vec![false; args.len()];
        let script = analyze(
            Policy::installer_rules(),
            Call {
                tool,
                args,
                symbolic: &facts,
            },
        );
        assert_eq!(concrete, script);
    }
}

#[test]
fn decoding_preserves_file_effects_and_distinguishes_encoding() {
    let result = analyze_words("xxd", &["-r", "-p", "input", "output"]);
    assert_eq!(result.op, Op::DecodeBytes);
    assert!(
        result
            .effects
            .contains(&Effect::new(ReadFile, Path("input")))
    );
    assert!(
        result
            .effects
            .contains(&Effect::new(WriteFile, Path("output")))
    );
    assert_eq!(analyze_words("base64", &["-d"]).op, Op::DecodeBytes);
    assert_ne!(analyze_words("base64", &["input"]).op, Op::DecodeBytes);
}

#[test]
fn find_effects_accumulate_and_preserve_unknown_children() {
    let result = analyze_words(
        "find",
        &[
            "src", "-name", "-exec", "-fprint", "out", "-delete", "-ok", "env", "mystery", "{}",
            ";",
        ],
    );
    assert_eq!(
        result.effects,
        [
            Effect::new(ReadDir, Path("src")),
            Effect::new(ReadMeta, Path("src")),
            Effect::new(WriteFile, Path("out")),
            Effect::new(DeleteFile, Path("src")),
            Effect::new(RunCommand, None)
        ]
    );
    assert_eq!(
        result.children[0].result.children[0].result.uncertainty,
        [Reason::UnknownTool]
    );
    assert!(
        analyze_words("find", &["-name", "-delete"])
            .effects
            .iter()
            .all(|effect| effect.cap.read_only())
    );
    assert!(
        !analyze_words("find", &["-exec", "cat"])
            .uncertainty
            .is_empty()
    );
}

#[test]
fn runtime_flags_are_not_safe_probes() {
    let result = analyze(
        Policy::installer_rules(),
        Call {
            tool: "kill",
            args: &["-0", "42"],
            symbolic: &[true, false],
        },
    );
    assert!(
        result
            .effects
            .contains(&Effect::possible(Signal, Process("42")))
    );
    assert!(result.uncertainty.contains(&Reason::Runtime));
    for (tool, arg) in [
        ("ps", "--unknown"),
        ("date", "-s"),
        ("stat", "-c"),
        ("mktemp", "--broken"),
        ("find", "-foo"),
        ("basename", "--invalid"),
    ] {
        assert!(
            !analyze_words(tool, &[arg]).uncertainty.is_empty(),
            "{tool}"
        );
    }
}

#[test]
fn filters_retain_both_edits_and_program_risk() {
    for (tool, args) in [
        ("sed", &["-i", "", "s#x#echo bad#e", "file"][..]),
        ("awk", &["-i", "inplace", "{system($1)}", "file"]),
    ] {
        assert_eq!(
            analyze_words(tool, args).effects,
            [
                Effect::new(ReadFile, Path("file")),
                Effect::new(WriteFile, Path("file")),
                Effect::new(RunScript, None)
            ]
        );
    }
    let rules = Policy::installer_rules();
    for (tool, expr) in [("sed", "s/x/y/"), ("awk", "{print $1}"), ("jq", ".key")] {
        let args = [expr, "file"];
        assert_eq!(
            analyze_words(tool, &args).effects,
            [Effect::new(ReadFile, Path("file"))]
        );
        let dynamic = analyze(
            rules,
            Call {
                tool,
                args: &args,
                symbolic: &[true, false],
            },
        );
        assert!(dynamic.effects.contains(&Effect::possible(RunScript, None)));
    }
    assert_eq!(
        analyze_words("shasum", &["-a", "256", "payload"]).op,
        Op::Digest("payload")
    );
    assert_eq!(
        analyze_words("grep", &["-f", "patterns", "file"]).effects,
        [
            Effect::new(ReadFile, Path("patterns")),
            Effect::new(ReadFile, Path("file"))
        ]
    );
}

#[test]
fn download_options_have_tool_specific_effects_even_with_unknown_flags() {
    let url = "https://example.org/tool";
    let wget = analyze_words(
        "wget",
        &["-T", "5", "-O", "tool", "https://example.org/tool"],
    );
    assert_eq!(
        wget.effects,
        [
            Effect::new(Network, None),
            Effect::new(WriteFile, Path("tool"))
        ]
    );
    assert_eq!(
        wget.op,
        Op::Download {
            url: Some(url),
            output: Some("tool"),
            upload: false
        }
    );
    let curl = analyze_words(
        "curl",
        &[
            "--unknown",
            "-T",
            "file",
            "-o",
            "response",
            "https://example.org/tool",
        ],
    );
    assert_eq!(
        curl.effects,
        [
            Effect::new(Network, None),
            Effect::new(ReadFile, Path("file")),
            Effect::new(WriteFile, Path("response"))
        ]
    );
    assert!(curl.uncertainty.contains(&Reason::Unsupported));
    assert!(matches!(curl.op, Op::Download { upload: true, .. }));
}

#[test]
fn nested_analysis_is_bounded_and_an_explicit_path_is_not_a_builtin() {
    let result = analyze_words("env", &["env"; 64]);
    let mut cursor = &result;
    let mut depth = 0;
    while let [child] = cursor.children.as_slice() {
        cursor = &child.result;
        depth += 1;
    }
    assert!(depth <= 7);
    assert_eq!(cursor.uncertainty, [Reason::Ambiguous]);
    let result = analyze_words("nice", &["-n", "3", "./stat", "file"]);
    assert_eq!(result.children[0].result.uncertainty, [Reason::UnknownTool]);
}

#[test]
fn configured_destinations_are_possible_independently_of_other_effects() {
    for (tool, args) in [
        ("npm", &["install", "-g", "tool"][..]),
        ("pip", &["install", "tool"]),
    ] {
        let result = analyze_words(tool, args);
        assert_eq!(
            result.effects,
            [
                Effect::new(Network, None),
                Effect::new(RunScript, None),
                Effect::possible(WriteSystemBin, None),
                Effect::possible(WriteUserBin, None),
            ]
        );
    }
    let user = analyze_words("pip", &["install", "--user", "tool"]);
    assert!(user.effects.contains(&Effect::new(WriteUserBin, None)));
    assert!(
        !user
            .effects
            .iter()
            .any(|effect| effect.cap == WriteSystemBin)
    );
}

#[test]
fn runtime_targets_retain_paths_and_do_not_erase_child_effects() {
    let result = analyze(
        Policy::installer_rules(),
        Call {
            tool: "sudo",
            args: &["cp", "input", "⟦destination⟧"],
            symbolic: &[false, false, true],
        },
    );
    assert_eq!(result.effects, [Effect::possible(RunCommand, None)]);
    let child = &result.children[0].result;
    assert_eq!(child.uncertainty, [Reason::Runtime]);
    assert!(
        child
            .effects
            .contains(&Effect::possible(WriteFile, Path("⟦destination⟧")))
    );
}

#[test]
fn findings_are_typed_bounded_and_independent_of_capabilities() {
    let result = analyze_words("sudo", &["cp", "source", "/etc/cron.d/task"]);
    assert!(result.findings.has(FindingKind::Persistence));
    assert_eq!(result.findings.highest(), Some(Severity::High));
    assert_eq!(result.children[0].result.findings, result.findings);
    assert!(
        result.children[0]
            .result
            .effects
            .contains(&Effect::new(WriteFile, Path("/etc/cron.d/task")))
    );

    let mut findings = result.findings;
    detectors::unicode::scan(&"\u{202e}".repeat(500), &mut findings);
    detectors::shell_pipe(&mut findings, true);
    detectors::shell_pipe(&mut findings, true);
    assert_eq!(findings.highest(), Some(Severity::Critical));
    for (kind, count) in [
        (FindingKind::HiddenCharacter, 30),
        (FindingKind::ShellPipe, 1),
        (FindingKind::DownloadExecution, 1),
        (FindingKind::Persistence, 1),
    ] {
        assert_eq!(findings.iter().filter(|f| f.kind == kind).count(), count);
    }
}

#[test]
fn typed_operation_decoders_keep_streams_and_destructive_changes_distinct() {
    for (tool, args, expected) in [
        (
            "tar",
            &["xzf", "input", "-C", "out"][..],
            vec![(ReadFile, Path("input")), (WriteFile, Path("out"))],
        ),
        ("tar", &["-xOf", "-"], vec![(ReadFile, Stdin)]),
        (
            "tar",
            &["-cf", "bundle.tar", "source"],
            vec![(WriteFile, Path("bundle.tar")), (ReadFile, Path("source"))],
        ),
        (
            "zstd",
            &["-d", "file.zst"],
            vec![(ReadFile, Path("file.zst")), (WriteFile, Path("file"))],
        ),
        (
            "zstd",
            &["-d", "-c", "input.zst"],
            vec![(ReadFile, Path("input.zst"))],
        ),
        (
            "xz",
            &["-d", "file.xz"],
            vec![
                (ReadFile, Path("file.xz")),
                (WriteFile, Path("file")),
                (DeleteFile, Path("file.xz")),
            ],
        ),
        (
            "openssl",
            &["dgst", "-sha256", "file"],
            vec![(ReadFile, Path("file"))],
        ),
        (
            "gpg",
            &["--verify", "sig", "data"],
            vec![(ReadFile, Path("sig")), (ReadFile, Path("data"))],
        ),
        (
            "gpg",
            &["--decrypt", "--output", "out", "input"],
            vec![(WriteFile, Path("out")), (ReadFile, Path("input"))],
        ),
        ("xattr", &["-cr", "dir"], vec![(ModifyMeta, Path("dir"))]),
        (
            "ln",
            &["-sf", "src", "dst"],
            vec![(DeleteFile, Path("dst")), (WriteFile, Path("dst"))],
        ),
        (
            "install",
            &["-d", "a", "b"],
            vec![(CreateDir, Path("a")), (CreateDir, Path("b"))],
        ),
        (
            "chmod",
            &["-R", "u+x", "folder"],
            vec![(ModifyMeta, Path("folder"))],
        ),
        (
            "source",
            &["script", "arg"],
            vec![(RunScript, Target::None), (ReadFile, Path("script"))],
        ),
        (
            "sh",
            &["-s", "args"],
            vec![(RunScript, Target::None), (ReadFile, Stdin)],
        ),
        (
            "systemctl",
            &["--user", "enable", "job"],
            vec![(ConfigureService, Target::Service("job"))],
        ),
        (
            "crontab",
            &["-u", "user", "-l"],
            vec![(ReadMeta, Target::Service("user"))],
        ),
    ] {
        let result = analyze_words(tool, args);
        assert!(result.uncertainty.is_empty(), "{tool} {args:?} {result:?}");
        assert_eq!(
            result.effects,
            expected
                .into_iter()
                .map(|(cap, target)| Effect::new(cap, target))
                .collect::<Vec<_>>(),
            "{tool} {args:?}"
        );
    }
}

#[test]
fn uncertain_decoding_never_becomes_a_safe_literal() {
    for (tool, args) in [
        ("tar", &["-xf", "file", "--to-command=sh"][..]),
        ("openssl", &["unsupported"]),
        ("install", &["-m", "?", "file", "dest"]),
        ("eval", &["echo a; echo b"]),
        ("launchctl", &["unknown"]),
    ] {
        assert!(!analyze_words(tool, args).uncertainty.is_empty(), "{tool}");
    }
    for (mode, adds_execute) in [
        ("0755", true),
        ("0644", false),
        ("u+x", true),
        ("-x", false),
    ] {
        assert_eq!(
            analyze_words("chmod", &[mode, "file"])
                .op
                .makes_executable(),
            adds_execute
        );
    }
    let symbolic = analyze(
        Policy::installer_rules(),
        Call {
            tool: "sh",
            args: &["-c", "touch marker"],
            symbolic: &[false, true],
        },
    );
    assert!(symbolic.children.is_empty() && symbolic.uncertainty.contains(&Reason::Runtime));
}
