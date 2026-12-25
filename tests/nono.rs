use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Stdio},
};

struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str, rules: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("sheath-nono-{}-{name}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        fs::create_dir_all(dir.join(".config/sheath")).unwrap();
        fs::write(
            dir.join(".config/sheath/config.toml"),
            format!("user_dirs = [\"~/bin\"]\n{rules}"),
        )
        .unwrap();
        fs::create_dir(dir.join("bin")).unwrap();
        let launcher = dir.join("bin/nono");
        // Record individual argv entries. Only run the known worker in this test fixture.
        fs::write(
            &launcher,
            r#"#!/bin/sh
printf '<%s>\n' "$@" >> "$HOME/log"
while test "$#" -gt 0 && test "$1" != --; do shift; done
shift
if test "$2" = --sandbox-worker; then exec "$@"; fi
exit 43
"#,
        )
        .unwrap();
        fs::set_permissions(launcher, fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir)
    }

    fn run(&self, input: &str) -> (String, String, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_sheath"))
            .env("HOME", &self.0)
            .env_remove("SHEATH_POLICY")
            .env("PATH", format!("{}/bin:/usr/bin:/bin", self.0.display()))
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
        assert!(result.status.success(), "{result:?}");
        (
            String::from_utf8(result.stdout).unwrap(),
            String::from_utf8(result.stderr).unwrap(),
            fs::read_to_string(self.0.join("log")).unwrap_or_default(),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for name in ["bin/nono", ".config/sheath/config.toml", "log", "output"] {
            let _ = fs::remove_file(self.0.join(name));
        }
        for name in ["bin", ".config/sheath", ".config", ""] {
            let _ = fs::remove_dir(self.0.join(name));
        }
    }
}

#[test]
fn direct_git_and_default_commands_use_nono_without_retry() {
    let f = Fixture::new("git", "");
    let (out, err, args) = f.run("git status\nls 'a b'\n");
    assert_eq!(
        args,
        "<run>\n<--silent>\n<-p>\n<git>\n<--allow-cwd>\n<-->\n<git>\n<status>\n<run>\n<--silent>\n<--allow-cwd>\n<-->\n<ls>\n<a b>\n",
        "{err}"
    );
    assert!(out.is_empty());
    assert!(!err.contains("[y] sandbox") && !err.contains("using Seatbelt"));
}

#[test]
fn user_override_covers_pipeline_and_redirect_inside_worker() {
    let f = Fixture::new(
        "worker",
        r#"
[[when]]
tool = "cat"
sandbox = { type = "nono", profile = "docs", args = ["--read", "/some path"] }
"#,
    );
    let (_, err, args) = f.run("echo 'one word' | cat > ~/output\n");
    assert!(!err.contains("[y] sandbox"));
    assert!(
        args.starts_with(
            "<run>\n<--silent>\n<-p>\n<docs>\n<--allow-cwd>\n<--read>\n</some path>\n<-->\n"
        ),
        "{err} {args}"
    );
    assert!(args.ends_with("<--sandbox-worker>\n"));
    assert_eq!(
        fs::read_to_string(f.0.join("output")).unwrap(),
        "one word\n"
    );
}

#[test]
fn conflicting_profiles_do_not_run() {
    let f = Fixture::new(
        "conflict",
        r#"
[[when]]
tool = ["cat"]
sandbox = { type = "nono", profile = "other" }
"#,
    );
    let (_, err, args) = f.run("git status | cat\n");
    assert!(err.contains("conflicting sandbox profiles"), "{err}");
    assert!(args.is_empty());
}

#[test]
fn named_profiles_never_downgrade_when_nono_is_missing() {
    let f = Fixture::new("missing", "");
    fs::remove_file(f.0.join("bin/nono")).unwrap();
    let (out, err, _) = f.run("git status\n");
    assert!(out.is_empty());
    assert!(err.contains("nono missing from PATH"), "{err}");
    assert!(!err.contains("using Seatbelt"));
}

#[test]
fn startup_failure_does_not_select_an_else_branch() {
    let f = Fixture::new("failed", "");
    fs::write(f.0.join("bin/nono"), "#!/bin/sh\nexit 43\n").unwrap();
    let (out, err, _) = f.run("if git status; then echo yes; else command echo wrong; fi\nU\n");
    assert!(out.is_empty());
    assert!(err.contains("worker failed to start"), "{err}");
    assert!(!err.contains("[U] unsandboxed"));
}

#[test]
fn default_route_and_specific_override_are_independent() {
    let f = Fixture::new(
        "default",
        r#"
default_sandbox = { type = "nono", profile = "restricted", args = ["--allow-cwd", "--block-net"] }
[[when]]
tool = "git"
sandbox = { type = "nono", profile = "my-git" }
"#,
    );
    let (_, err, args) = f.run("ls\ngit status\n");
    assert_eq!(
        args,
        "<run>\n<--silent>\n<-p>\n<restricted>\n<--allow-cwd>\n<--block-net>\n<-->\n<ls>\n<run>\n<--silent>\n<-p>\n<my-git>\n<--allow-cwd>\n<-->\n<git>\n<status>\n",
        "{err}"
    );
    assert!(!err.contains("[y] sandbox"));
}

#[test]
fn explicit_routes_skip_review_but_mandatory_rules_survive_overrides() {
    let f = Fixture::new(
        "review",
        r#"
[[when]]
tool = ["rm", "find", "xargs"]
sandbox = { type = "nono" }
[[when]]
tool = "git"
any_arg = ["clean"]
prompt = "always"
"#,
    );
    let (_, err, args) = f.run("git log\ngit clean\nn\nrm sample\nn\nfind . -exec echo {} '+'\nn\nxargs echo\nn\nfind . -name '*.rs'\n");
    assert_eq!(err.matches("[y] sandbox").count(), 4, "{err}");
    assert_eq!(args.matches("<run>").count(), 2, "{args}");
    assert!(
        args.contains("<git>\n<log>") && args.contains("<-name>"),
        "{args}"
    );
}

#[test]
fn default_sandbox_does_not_approve_other_pipeline_stages() {
    let f = Fixture::new("pipeline", r#"default_sandbox = { type = "nono" }"#);
    let (_, err, args) = f.run("git log | tee /tmp/example\nn\npwd | cat\n");
    assert_eq!(err.matches("[y] sandbox").count(), 1, "{err}");
    assert_eq!(args.matches("<run>").count(), 1, "{args}");
    assert!(args.starts_with("<run>\n<--silent>\n<--allow-cwd>\n<-->\n"));
    assert!(args.ends_with("<--sandbox-worker>\n"));
}

#[test]
fn builtins_need_no_launcher_and_keep_shell_state() {
    let f = Fixture::new("local", r#"default_sandbox = { type = "nono" }"#);
    fs::remove_file(f.0.join("bin/nono")).unwrap();
    let (out, err, args) =
        f.run("cd src\npwd\ncd -\nwhich pwd\ncommand -v cd\nif true; then echo ok; fi\n");
    let cwd = std::env::current_dir().unwrap();
    assert_eq!(
        out,
        format!(
            "{0}/src\n{0}\npwd (builtin)\ncd (builtin)\nok\n",
            cwd.display()
        ),
        "{err}"
    );
    assert!(args.is_empty() && !err.contains("nono missing"), "{err}");
}

#[test]
fn builtin_names_do_not_exempt_external_commands_or_redirects() {
    let f = Fixture::new("boundary", "");
    let (_, err, args) =
        f.run("/bin/echo external\ncommand echo wrapped\ny\necho redirected > ~/output\ny\n");
    assert_eq!(args.matches("<run>").count(), 3, "{err} {args}");
    assert_eq!(args.matches("<--sandbox-worker>").count(), 2);
    assert_eq!(
        fs::read_to_string(f.0.join("output")).unwrap(),
        "redirected\n"
    );
}

#[test]
fn builtin_route_does_not_preapprove_local_changes() {
    let f = Fixture::new(
        "local-review",
        r#"
[[when]]
tool = "export"
sandbox = { type = "nono" }
"#,
    );
    let (out, err, args) = f.run("export SHEATH_TEST_LOCAL=value\nn\necho done\n");
    assert_eq!(out, "done\n");
    assert!(
        err.contains("[y] run in shell") && err.contains("cancelled"),
        "{err}"
    );
    assert!(args.is_empty());
}

#[test]
fn manual_launcher_receives_only_the_supplied_arguments() {
    let f = Fixture::new("manual", "");
    let (_, err, args) = f.run("nono run -p myprofile -- echo 'two words'\n");
    assert_eq!(
        args, "<run>\n<-p>\n<myprofile>\n<-->\n<echo>\n<two words>\n",
        "{err}"
    );
    assert!(
        err.contains("direct (unsandboxed)") && !err.contains("Run?"),
        "{err}"
    );
}

#[test]
fn manual_launcher_does_not_exempt_pipelines_or_redirections() {
    let f = Fixture::new("standalone", "");
    let (_, err, args) = f.run("nono --help | cat\nnono --help > ~/output\n");
    assert_eq!(err.matches("run nono standalone").count(), 2);
    assert!(args.is_empty() && !f.0.join("output").exists());
}

#[test]
fn nono_127_is_reported_for_direct_worker_and_manual_runs() {
    let f = Fixture::new("status", "");
    fs::write(f.0.join("bin/nono"), "#!/bin/sh\nexit 127\n").unwrap();
    let (out, err, _) = f.run(
        "ls\nif git status; then echo wrong; else echo wrong; fi\nnono --help\necho continued\n",
    );
    assert_eq!(
        err.matches("nono sandbox failed (exit 127)").count(),
        3,
        "{err}"
    );
    assert_eq!(out, "continued\n");
}

#[test]
fn untrusted_copy_cannot_claim_the_manual_launcher_exemption() {
    let f = Fixture::new("untrusted", "");
    fs::copy(f.0.join("bin/nono"), f.0.join("nono")).unwrap();
    let (_, err, args) = f.run("~/nono --help\n");
    assert!(err.contains("untrusted nono launcher"), "{err}");
    assert!(args.is_empty());
    fs::remove_file(f.0.join("nono")).unwrap();
}

#[test]
fn star_matches_are_reviewed_and_passed_as_individual_arguments() {
    let f = Fixture::new("star", "");
    let dir = f.0.join("files");
    fs::create_dir(&dir).unwrap();
    let files = ["a b.txt", "c's.txt", "d*.txt", ".hidden.txt", "other"];
    for name in files {
        fs::write(dir.join(name), name).unwrap();
    }
    let (out, err, args) = f.run(
        r#"cd ~/files
echo *
echo '*' "*" \* missing*
echo .*.txt
cat *.txt
echo *.txt | cat
cat < c*.txt
echo wrong > *.txt
"#,
    );
    assert_eq!(
        out,
        "a b.txt c's.txt d*.txt other\n* * * missing*\n.hidden.txt\na b.txt c's.txt d*.txt\nc's.txt",
        "{err}"
    );
    assert!(
        args.contains("<cat>\n<a b.txt>\n<c's.txt>\n<d*.txt>\n"),
        "{args}"
    );
    for name in &files[..3] {
        assert!(err.contains(&format!("read_file {name:?}")), "{err}");
    }
    assert!(
        err.contains("expected exactly one command name or redirect path"),
        "{err}"
    );
    assert!(!err.contains("Run?"));
    assert_eq!(args.matches("<run>").count(), 3);
    for name in files {
        fs::remove_file(dir.join(name)).unwrap();
    }
    fs::remove_dir(dir).unwrap();
}

#[test]
fn wrapper_route_does_not_approve_mandatory_child_or_change_argv() {
    let f = Fixture::new(
        "wrapper-review",
        r#"
[[when]]
tool = "env"
sandbox = { type = "nono", profile = "wrapped" }
"#,
    );
    let (_, log, args) = f.run("env nice -n 1 rm 'two words'\nn\nenv cat 'two words'\n");
    assert_eq!(log.matches("[y] sandbox").count(), 1, "{log}");
    assert!(
        log.contains("delete_file") && log.contains("read_file"),
        "{log}"
    );
    assert_eq!(args.matches("<run>").count(), 1, "{args}");
    assert!(args.ends_with("<cat>\n<two words>\n"), "{args}");
}
