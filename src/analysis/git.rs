//! Git's global options precede the subcommand. Keep repository scope local
//! to this operation, including when another tool invokes Git as a child.
use super::{Analysis, Call, Cap::*, Effect, Op, Reason, Severity, Severity::*, Target};
use std::borrow::Cow;

#[derive(Debug, PartialEq, Eq)]
pub struct Git {
    pub label: &'static str,
    pub risk: Severity,
    pub host: Option<String>,
    cwd: String,
}

fn join(base: &str, path: &str) -> String {
    if path.is_empty() || path == "." {
        return base.to_owned();
    }
    if base == "." || path.starts_with(['/', '$', '~', '⟦']) {
        return path.to_owned();
    }
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        path.strip_prefix("./").unwrap_or(path)
    )
}

impl Op<'_> {
    pub(crate) fn effect_path<'a>(&self, target: Target<'a>) -> Option<Cow<'a, str>> {
        match (self, target) {
            (Self::Git(git), Target::Path(path)) => Some(join(&git.cwd, path).into()),
            _ => target.path(),
        }
    }
}

impl<'a> Analysis<'a> {
    pub(super) fn git(&mut self, call: Call<'a, '_>) {
        let mut git = Git {
            label: "unresolved Git command",
            risk: High,
            host: None,
            cwd: ".".into(),
        };
        if let Some((label, risk)) = self.git_args(call, &mut git) {
            git.label = label;
            git.risk = if self.effects.iter().any(|effect| effect.cap == RunCommand)
                && call
                    .args
                    .iter()
                    .any(|arg| *arg == "-c" || arg.starts_with("--config-env"))
            {
                High
            } else {
                risk
            };
        } else {
            self.unsure(Reason::Unsupported);
            self.effects
                .push(Effect::possible(RunCommand, Target::None));
        }
        self.op = Op::Git(git);
    }

    fn git_args(&mut self, call: Call<'a, '_>, git: &mut Git) -> Option<(&'static str, Severity)> {
        let mut i = 0;
        let mut no_locks = false;
        let command = loop {
            let &word = call.args.get(i)?;
            if !call.known(i) {
                return None;
            }
            i += 1;
            match word {
                "--version" | "-v" => {
                    if i != call.args.len() {
                        return None;
                    }
                    return Some(("query Git version", Low));
                }
                "-C" => {
                    git.cwd = join(&git.cwd, call.args.get(i)?);
                    i += 1;
                }
                "-c" | "--config-env" => {
                    call.args.get(i)?;
                    i += 1;
                    self.effects
                        .push(Effect::possible(RunCommand, Target::None));
                }
                opt if opt.starts_with("--config-env=") => self
                    .effects
                    .push(Effect::possible(RunCommand, Target::None)),
                "--no-optional-locks" => no_locks = true,
                "--no-pager" | "-P" | "--no-replace-objects" => {}
                _ if word.starts_with('-') => return None,
                _ => break word,
            }
        };
        let args = &call.args[i..];
        let repo = Target::Path(".");
        if command != "clone" {
            self.effect(ReadDir, repo);
        }
        if command == "config" {
            return self.git_config(args, call, i);
        }
        if command == "remote" {
            if !call.known(i) {
                return None;
            }
            return Some(match args {
                ["get-url", _] => ("query Git remote URL", Low),
                ["set-url" | "set-branches", _, _, ..] => {
                    self.effect(WriteFile, Target::Path(".git/config"));
                    ("change Git remote configuration", High)
                }
                _ => return None,
            });
        }
        // A symbolic argument cannot establish dry-run mode or consume
        // another argument as a flag value.
        let mut operands = Vec::new();
        let mut hard = false;
        let mut preview = false;
        let mut flags = true;
        let mut words = args.iter().copied().enumerate();
        while let Some((n, word)) = words.next() {
            if !flags || !call.known(i + n) || !word.starts_with('-') || word == "-" {
                operands.push(word);
                continue;
            }
            match (command, word) {
                (_, "--") => flags = false,
                ("status", "--porcelain" | "--short" | "-s")
                | ("merge-base", "--is-ancestor")
                | ("ls-files", "--unmerged")
                | ("ls-tree", "-r")
                | ("rev-list", "--count")
                | ("rev-parse", "--show-toplevel" | "--verify" | "--abbrev-ref" | "--short")
                | ("show-ref", "--verify")
                | ("describe", "--tags" | "--abbrev=0")
                | ("ls-remote", "--tags" | "--refs")
                | ("stash", "--all" | "--include-untracked")
                | ("checkout" | "switch", "--detach" | "-f" | "--force")
                | ("clean", "--force" | "-f" | "-d" | "-x" | "-X")
                | ("reset", "--mixed" | "--soft")
                | ("fetch", "--no-tags" | "--refetch" | "--tags" | "--prune")
                | ("pull", "--no-rebase" | "--ff-only")
                | ("clone", "--single-branch" | "--no-checkout" | "--no-tags" | "--bare")
                | ("fetch" | "clone" | "checkout", "--progress")
                | (_, "-q" | "--quiet") => {}
                ("rev-parse", s) if s.starts_with("--short=") => {}
                ("reset", "--hard") => hard = true,
                ("merge", "--ff-only") => {}
                ("clean", "-n" | "--dry-run") => preview = true,
                ("clean", s) if s.len() > 1 && s[1..].chars().all(|c| "dfnqxX".contains(c)) => {
                    preview |= s.contains('n')
                }
                ("clone" | "fetch", "--depth" | "--filter")
                | ("clone", "-b" | "--branch" | "--origin")
                | ("checkout", "-b" | "-B")
                | ("switch", "-c" | "-C")
                | ("stash", "-m") => {
                    words.next()?;
                }
                ("clone" | "fetch", s)
                    if ["--depth=", "--filter=", "--branch="]
                        .iter()
                        .any(|prefix| s.starts_with(prefix)) => {}
                _ => self.unsure(Reason::Unsupported),
            }
        }
        let helper = Effect::possible(RunCommand, Target::None);
        let action = match command {
            "rev-parse" | "merge-base" | "ls-files" | "show-ref" | "rev-list" | "ls-tree"
            | "describe" => ("query Git repository", Low),
            "status" => {
                if !no_locks {
                    self.effects
                        .push(Effect::possible(WriteFile, Target::Path(".git/index")));
                }
                self.effects.push(helper);
                ("inspect Git worktree (possible index refresh)", Medium)
            }
            "clone" | "pull" | "fetch" | "ls-remote" => {
                let src = operands.first().copied();
                if command == "clone" && src.is_none() {
                    return None;
                }
                if command == "clone" && operands.len() > 2 {
                    self.unsure(Reason::Ambiguous);
                }
                if let Some(source) = src.filter(|s| {
                    s.starts_with(['/', '~', '$'])
                        || s.starts_with("./")
                        || s.starts_with("../")
                        || (command == "clone" && !s.contains([':', '⟦', '@']))
                }) {
                    self.effect(ReadDir, Target::Path(source));
                } else if let Some(file) = src
                    .and_then(|s| s.strip_prefix("file://"))
                    .filter(|p| p.starts_with('/'))
                {
                    self.effect(ReadDir, Target::Path(file));
                } else {
                    if src.is_none_or(|s| !s.contains(':')) {
                        self.effects.push(Effect::possible(Network, Target::None));
                    } else {
                        self.effect(Network, Target::None);
                    }
                    git.host = src
                        .and_then(|s| reqwest::Url::parse(s).ok())
                        .and_then(|u| u.host_str().map(str::to_owned));
                }
                self.effects.push(helper);
                match command {
                    "clone" => {
                        let dest = operands.get(1).copied().or_else(|| {
                            let source = src?;
                            if source.contains(['?', '#', '@']) && !source.contains('/') {
                                return None;
                            }
                            let last = source.trim_end_matches('/').rsplit(['/', ':']).next()?;
                            let name = last.strip_suffix(".git").unwrap_or(last);
                            (!name.is_empty() && !name.contains(['?', '#', '@'])).then_some(name)
                        });
                        let path = dest.map_or(Target::None, Target::Path);
                        self.effect(CreateDir, path);
                        self.effect(WriteFile, path);
                        ("clone Git repository", High)
                    }
                    "fetch" => {
                        self.effect(WriteFile, Target::Path(".git"));
                        ("fetch Git objects and refs", High)
                    }
                    "pull" => {
                        self.effect(WriteFile, repo);
                        ("pull Git changes into worktree", High)
                    }
                    _ => ("query remote Git refs", High),
                }
            }
            "clean" if preview && self.uncertainty.is_empty() => ("preview Git cleanup", Low),
            "clean" => {
                self.effects.push(Effect::possible(DeleteFile, repo));
                ("remove untracked Git files", High)
            }
            "reset" if !hard => {
                self.effect(WriteFile, Target::Path(".git"));
                ("reset Git index or refs", High)
            }
            "update-ref" => {
                self.effect(WriteFile, Target::Path(".git/refs"));
                ("update Git reference", High)
            }
            "stash" if operands.first().is_some_and(|s| *s != "push") => return None,
            "checkout" | "switch" | "reset" | "stash" | "merge" => {
                self.effect(WriteFile, repo);
                self.effects.push(helper);
                self.effects.push(Effect::possible(DeleteFile, repo));
                match command {
                    "reset" => ("hard reset Git worktree (destructive)", High),
                    "stash" => ("stash and remove Git worktree changes", High),
                    "merge" => ("merge Git worktree changes", High),
                    _ => ("switch or replace Git worktree files", High),
                }
            }
            _ => return None,
        };
        Some(action)
    }

    fn git_config(
        &mut self,
        args: &[&'a str],
        call: Call<'a, '_>,
        start: usize,
    ) -> Option<(&'static str, Severity)> {
        let mut scope = None;
        let mut mode = None;
        let mut count = 0;
        for (i, &arg) in args.iter().enumerate() {
            if !call.known(start + i) {
                self.unsure(Reason::Runtime);
                count += 1;
                continue;
            }
            match arg {
                "--global" | "--local" | "--system" if scope.is_none() => scope = Some(arg),
                "--get" | "--get-all" | "--add" | "--replace-all" | "--unset" | "--unset-all"
                    if mode.is_none() =>
                {
                    mode = Some(arg)
                }
                "--show-origin" | "--bool" => {}
                arg if arg.starts_with('-') => return None,
                _ => count += 1,
            }
        }
        let write = match (mode, count) {
            (Some("--get" | "--get-all") | None, 1) => false,
            (Some("--unset" | "--unset-all"), 1) | (Some("--add" | "--replace-all") | None, 2) => {
                true
            }
            _ => return None,
        };
        let (path, label) = match scope {
            Some("--global") => (
                Target::Default("~/.gitconfig"),
                "change global Git configuration",
            ),
            Some("--system") => (
                Target::Path("/etc/gitconfig"),
                "change system Git configuration",
            ),
            _ => (
                Target::Path(".git/config"),
                "change local Git configuration",
            ),
        };
        if !write && scope.is_none() {
            self.effect(ReadFile, Target::Default("~/.gitconfig"));
            self.effect(ReadFile, Target::Path("/etc/gitconfig"));
        }
        self.effect(if write { WriteFile } else { ReadFile }, path);
        Some(if write {
            (label, High)
        } else {
            ("read Git configuration", Low)
        })
    }
}
