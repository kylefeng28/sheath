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
            vec![(ReadMeta, Path("file"))],
        ),
        (
            "stat",
            &["-f", "%d", "file"],
            vec![(ReadMeta, Path("file"))],
        ),
        ("ps", &["-axo", "uid=,comm="], vec![(ReadMeta, None)]),
        ("kill", &["-0", "42"], vec![(ReadMeta, None)]),
        ("kill", &["-TERM", "42"], vec![(Signal, Process("42"))]),
        ("shift", &["2"], vec![]),
        ("basename", &["/a/file.sh", ".sh"], vec![]),
        ("mktemp", &["-d"], vec![(CreateDir, None)]),
        ("mktemp", &["-u", "-d"], vec![]),
        (
            "mktemp",
            &["-p", "here", "x.XXXX"],
            vec![(WriteFile, Path("here"))],
        ),
        ("cat", &["-"], vec![(ReadFile, Stdin)]),
        (
            "ls",
            &[],
            vec![(ReadDir, Default(".")), (ReadMeta, Default("."))],
        ),
        (
            "cp",
            &["in", "out"],
            vec![(WriteFile, Path("out")), (ReadFile, Path("in"))],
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
            (ReadDir, Path("src")),
            (ReadMeta, Path("src")),
            (WriteFile, Path("out")),
            (DeleteFile, Path("src")),
            (RunCommand, None)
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
            .all(|(cap, _)| cap.read_only())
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
    assert!(result.effects.contains(&(Signal, Process("42"))));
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
