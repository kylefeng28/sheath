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
    assert_eq!(result.op, Op::DecodeBytes(Decoder::Hex));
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
    assert_eq!(
        analyze_words("base64", &["-d"]).op,
        Op::DecodeBytes(Decoder::Base64)
    );
    assert_ne!(
        analyze_words("base64", &["input"]).op,
        Op::DecodeBytes(Decoder::Base64)
    );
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
        Op::Digest(Checksum {
            algorithm: Algorithm::Sha256,
            check: false
        })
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

#[test]
fn utility_operands_do_not_confuse_file_data_with_metadata_or_text() {
    for (tool, args, effects) in [
        (
            "lsof",
            &["+D", "tree"][..],
            vec![Effect::new(ReadDir, Path("tree"))],
        ),
        (
            "lsof",
            &["-nP", "-p", "42"],
            vec![Effect::new(ReadMeta, Process("42"))],
        ),
        (
            "ldd",
            &["-v", "demo"],
            vec![
                Effect::new(ReadFile, Path("demo")),
                Effect::possible(RunCommand, Path("demo")),
            ],
        ),
        (
            "test",
            &["-f", "demo"],
            vec![Effect::new(ReadMeta, Path("demo"))],
        ),
        (
            "[",
            &["!", "-d", "tree", "]"],
            vec![Effect::new(ReadMeta, Path("tree"))],
        ),
        ("test", &["-n", "demo"], vec![]),
        ("dirname", &["/tmp/demo"], vec![]),
        ("read", &["-r", "name"], vec![Effect::new(ReadFile, Stdin)]),
        (
            "trap",
            &["cleanup", "EXIT"],
            vec![Effect::new(RunScript, None)],
        ),
        ("trap", &["-", "EXIT"], vec![]),
    ] {
        let result = analyze_words(tool, args);
        assert_eq!(result.effects, effects, "{tool} {args:?}");
        assert!(result.uncertainty.is_empty());
    }
    for (tool, args) in [
        ("lsof", &["+D"][..]),
        ("ldd", &["--unknown"]),
        ("test", &["-invalid", "demo"]),
        ("read", &["-u", "3", "name"]),
    ] {
        assert!(!analyze_words(tool, args).uncertainty.is_empty());
    }
}

#[test]
fn lock_children_keep_their_own_effects_and_shell_pipe_detection() {
    let descriptor = analyze_words("flock", &["-n", "9"]);
    assert!(descriptor.effects.is_empty() && descriptor.children.is_empty());
    let lock = analyze_words("flock", &["-w", "5", "state.lock", "cat", "demo"]);
    assert!(
        lock.effects
            .contains(&Effect::possible(WriteFile, Path("state.lock")))
    );
    assert_eq!(
        lock.children[0].result.effects,
        [Effect::new(ReadFile, Path("demo"))]
    );
    let bsd = analyze_words("lockf", &["state.lock", "sh"]);
    assert!(bsd.pipe.shell);
    assert!(
        bsd.effects
            .contains(&Effect::possible(DeleteFile, Path("state.lock")))
    );
    let opaque = analyze_words("flock", &["state.lock", "-c", "echo text"]);
    assert!(opaque.effects.contains(&Effect::new(RunScript, None)));
    assert!(!opaque.uncertainty.is_empty() && opaque.children.is_empty());
}

#[test]
fn compression_aliases_choose_the_stream_without_using_display_text() {
    for (name, args, stream) in [
        ("gzip", &["-dc"][..], Stream::Decode(Decoder::Gzip)),
        ("gunzip", &[], Stream::Decode(Decoder::Gzip)),
        ("zcat", &[], Stream::Decode(Decoder::Gzip)),
        ("zstdcat", &[], Stream::Decode(Decoder::Zstd)),
        ("unzstd", &[], Stream::Decode(Decoder::Zstd)),
        ("xzcat", &[], Stream::Xz),
        ("bunzip2", &[], Stream::Bzip2),
        ("unzip", &["-p", "file.zip"], Stream::Zip),
        ("gzip", &["-c"], Stream::Compress),
    ] {
        assert_eq!(
            analyze_words(name, args).op,
            Op::Compression(Compression::Transform(stream)),
            "{name}"
        );
    }
}

#[test]
fn automatic_review_requires_a_single_literal_https_get() {
    let url = "https://example.invalid/script";
    for args in [
        &["--proto", "=https", "--tlsv1.2", "-fsSL", url][..],
        &[
            "--silent",
            "--show-error",
            "--location",
            "--fail",
            "--",
            url,
        ],
    ] {
        let result = analyze_words("curl", args);
        assert!(result.uncertainty.is_empty());
        assert_eq!(result.review_url, Some(args.len() - 1));
        assert!(result.pipe.download);
    }
    for (tool, args) in [
        ("curl", &["--data", "body", url][..]),
        ("curl", &["--proto", "=http", url]),
        ("curl", &["--", "-s", url]),
        ("curl", &["-o", "-", url]),
        ("curl", &["--max-time", "10", url]),
        ("curl", &["-q", url]),
        ("curl", &[url, url]),
        ("curl", &["http://example.invalid"]),
        ("wget", &[url]),
        ("env", &["curl", url]),
    ] {
        assert_eq!(
            analyze_words(tool, args).review_url,
            Option::None,
            "{tool} {args:?}"
        );
    }
}

#[test]
fn pinned_pilot_compares_syntax_without_importing_permissions() {
    let data: serde_json::Value =
        serde_json::from_str(include_str!("../../scripts/import-grammars/pilot.json")).unwrap();
    let rules = Policy::installer_rules();
    let grep = &data["common/grep"]["selected"];
    assert_eq!(grep["-f"]["pash"][1], "CONFIG_INPUT");
    for (flag, argument, pattern_file) in [
        ("-f", "patterns", true),
        ("--file", "patterns", true),
        ("-e", "pattern", false),
        ("--regexp", "pattern", false),
    ] {
        assert_eq!(grep[flag]["arity"], "required");
        let result = analyze(
            rules,
            Call::concrete("grep", &["-m1", flag, argument, "--", "-data"]),
        );
        assert!(result.uncertainty.is_empty());
        let paths: Vec<_> = result.effects.iter().map(|e| e.target).collect();
        assert_eq!(paths.contains(&Target::Path(argument)), pattern_file);
        assert_eq!(paths.last(), Some(&Target::Path("-data")));
    }
    for args in [
        &["--max-count=1", "-fpatterns", "--regexp=p", "file"][..],
        &["-m", "1", "--file=patterns", "-e", "p", "file"],
    ] {
        let r = analyze(rules, Call::concrete("grep", args));
        assert_eq!(
            r.effects.iter().map(|e| e.target).collect::<Vec<_>>(),
            [Target::Path("patterns"), Target::Path("file")]
        );
        assert!(r.uncertainty.is_empty());
    }
    assert!(
        analyze(rules, Call::concrete("grep", &["-f", "-"]))
            .effects
            .iter()
            .all(|e| e.target == Target::Stdin)
    );
    assert!(
        !analyze(rules, Call::concrete("grep", &["-m"]))
            .uncertainty
            .is_empty()
    );
    assert_eq!(data["common/git"]["selected"]["-C"]["hint"], "directories");
    let result = analyze(
        rules,
        Call::concrete("git", &["-C", "/tmp", "-C", "src", "status"]),
    );
    assert_eq!(
        result.op.effect_path(result.effects[0].target).as_deref(),
        Some("/tmp/src")
    );
    for dialect in ["unix/chmod", "darwin/chmod"] {
        assert_eq!(data[dialect]["selected"]["-R"]["arity"], "none");
    }
    let mode = analyze(rules, Call::concrete("chmod", &["-R", "+x", "dir"]));
    assert!(mode.op.makes_executable());
    assert_eq!(mode.effects[0].target, Target::Path("dir"));
    assert_eq!(data["common/rg"]["selected"]["--pre"]["arity"], "required");
    assert_eq!(data["unix/dd"]["multipart_callback"], true);
    for (tool, args) in [
        ("rg", &["--pre", "helper", "text"][..]),
        ("dd", &["if=a=b", "of=out"]),
    ] {
        assert!(
            !analyze(rules, Call::concrete(tool, args))
                .uncertainty
                .is_empty()
        );
    }
}
