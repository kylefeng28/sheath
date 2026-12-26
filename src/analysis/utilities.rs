//! Shared permission semantics for system probes and shell utilities.
//! The script walker still evaluates conditions, variables and exit handlers.
use super::{Analysis, Call, Cap, Effect, Op, Reason, Rules, Target};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Utility<'a> {
    Libraries,
    OpenFiles,
    LockDescriptor,
    ReadInput,
    Trap(Option<&'a str>),
    Dirname(&'a str),
    Test { start: usize, end: usize },
}

impl Utility<'_> {
    pub fn label(self) -> Option<&'static str> {
        Some(match self {
            Self::Libraries => "inspect shared libraries (may execute target)",
            Self::OpenFiles => "inspect open files",
            Self::LockDescriptor => "lock file descriptor",
            Self::ReadInput => "read shell input",
            Self::Trap(Some(_)) => "register shell handler",
            _ => return None,
        })
    }
}

impl<'a> Analysis<'a> {
    pub(super) fn utility(&mut self, rules: Rules<'a>, call: Call<'a, '_>, depth: usize) {
        match call.tool {
            "ldd" => {
                self.op = Op::Utility(Utility::Libraries);
                let mut options = true;
                for (i, &arg) in call.args.iter().enumerate() {
                    if options && call.known(i) && arg.starts_with('-') {
                        match arg {
                            "--" => options = false,
                            "-v" | "-u" | "-d" | "-r" | "--verbose" | "--unused"
                            | "--data-relocs" | "--function-relocs" => {}
                            "--help" | "--version" if call.args.len() == 1 => return,
                            _ => self.unsure(Reason::Unsupported),
                        }
                    } else {
                        self.effect(Cap::ReadFile, Target::Path(arg));
                        self.effects
                            .push(Effect::possible(Cap::RunCommand, Target::Path(arg)));
                    }
                }
                if self.effects.is_empty() {
                    self.unsure(Reason::Ambiguous);
                }
            }
            "lsof" => self.open_files(call),
            "flock" | "lockf" => self.lock(rules, call, depth),
            "test" | "[" => self.test_operands(call),
            "read" => {
                self.op = Op::Utility(Utility::ReadInput);
                if call.args.iter().any(|s| s.starts_with("-u")) {
                    // A specific file descriptor is outside our stdin model.
                    self.effect(Cap::ReadFile, Target::None);
                    self.unsure(Reason::Unsupported);
                } else {
                    self.effect(Cap::ReadFile, Target::Stdin);
                }
            }
            "trap" => match call.args {
                [] => self.op = Op::Utility(Utility::Trap(None)),
                ["-p" | "-l" | "-" | "", ..] if call.known(0) => {
                    self.op = Op::Utility(Utility::Trap(None));
                }
                [handler, ..] => {
                    self.op = Op::Utility(Utility::Trap(Some(handler)));
                    self.effect(Cap::RunScript, Target::None);
                }
            },
            "dirname" => {
                // A pure string operation, even if the input resembles a sensitive path.
                let paths = call.args.strip_prefix(&["--"]).unwrap_or(call.args);
                if paths.is_empty() || paths.len() == call.args.len() && paths[0].starts_with('-') {
                    self.unsure(Reason::Unsupported);
                } else if let [path] = paths {
                    self.op = Op::Utility(Utility::Dirname(path));
                } else {
                    self.op = Op::Runtime;
                }
            }
            _ => self.unsure(Reason::UnknownTool),
        }
    }

    fn open_files(&mut self, call: Call<'a, '_>) {
        self.op = Op::Utility(Utility::OpenFiles);
        let mut words = call.args.iter().enumerate().peekable();
        let mut options = true;
        while let Some((i, &word)) = words.next() {
            if options && call.known(i) {
                match word {
                    "--" => {
                        options = false;
                        continue;
                    }
                    // -F has an optional selector. Never consume a following
                    // directory flag or arbitrary pathname as a field list.
                    "-F" => {
                        if words
                            .next_if(|(index, selector)| call.known(*index) && **selector == "n")
                            .is_none()
                        {
                            self.unsure(Reason::Unsupported);
                        }
                        continue;
                    }
                    "-Fn" => continue,
                    "+D" | "+d" | "-p" | "-u" | "-c" => {
                        let Some((_, &arg)) = words.next() else {
                            self.unsure(Reason::Ambiguous);
                            break;
                        };
                        match word {
                            "+D" | "+d" => self.effect(Cap::ReadDir, Target::Path(arg)),
                            "-p" => self.effect(Cap::ReadMeta, Target::Process(arg)),
                            _ => {}
                        }
                        continue;
                    }
                    flag if flag.starts_with('-')
                        && flag[1..].chars().all(|c| "anPltw".contains(c)) =>
                    {
                        continue;
                    }
                    flag if flag.starts_with(['-', '+']) => {
                        self.unsure(Reason::Unsupported);
                        continue;
                    }
                    _ => {}
                }
            }
            self.effect(Cap::ReadMeta, Target::Path(word));
        }
        if self.effects.is_empty() {
            self.effect(Cap::ReadMeta, Target::None);
        }
    }

    fn lock(&mut self, rules: Rules<'a>, call: Call<'a, '_>, depth: usize) {
        let mut i = 0;
        while let Some(&flag) = call.args.get(i) {
            if !call.known(i) {
                break;
            }
            match (call.tool, flag) {
                (_, "--") => {
                    i += 1;
                    break;
                }
                (
                    "flock",
                    "-s" | "-x" | "-u" | "-n" | "-o" | "-F" | "--shared" | "--exclusive"
                    | "--nonblock" | "--unlock" | "--close" | "--no-fork",
                )
                | ("lockf", "-k" | "-n" | "-s" | "-w") => i += 1,
                ("flock", "-w" | "--timeout" | "-E" | "--conflict-exit-code") | ("lockf", "-t") => {
                    i += 2
                }
                (_, option) if option.starts_with('-') => {
                    self.unsure(Reason::Unsupported);
                    self.effect(Cap::RunCommand, Target::None);
                    return;
                }
                _ => break,
            }
        }
        let Some(&file) = call.args.get(i) else {
            self.unsure(Reason::Ambiguous);
            return;
        };
        if call.known(i)
            && !file.is_empty()
            && file.bytes().all(|b| b.is_ascii_digit())
            && i + 1 == call.args.len()
        {
            self.op = Op::Utility(Utility::LockDescriptor);
            return;
        }

        // The lock file can be created. BSD lockf also removes it by default.
        self.effects
            .push(Effect::possible(Cap::WriteFile, Target::Path(file)));
        if call.tool == "lockf" && !call.args[..i].contains(&"-k") {
            self.effects
                .push(Effect::possible(Cap::DeleteFile, Target::Path(file)));
        }
        i += 1;
        self.op = Op::Wrapper(super::Wrapper::Lock);
        if call.tool == "flock" && matches!(call.args.get(i), Some(&("-c" | "--command"))) {
            self.effect(Cap::RunScript, Target::None);
            self.unsure(Reason::Ambiguous);
        } else {
            self.child(rules, call, i, call.args.len(), depth);
        }
    }

    fn test_operands(&mut self, call: Call<'a, '_>) {
        let mut words = call.args;
        if call.tool == "[" {
            let Some(inner) = words.strip_suffix(&["]"]) else {
                self.unsure(Reason::Ambiguous);
                return;
            };
            words = inner;
        }
        let start = usize::from(words.len() > 1 && words[0] == "!");
        self.op = Op::Utility(Utility::Test {
            start,
            end: words.len(),
        });
        let words = &words[start..];
        match words {
            [] | [_] | ["-n" | "-z" | "-t" | "-v" | "-o", _] => {}
            [
                "-a" | "-b" | "-c" | "-d" | "-e" | "-f" | "-g" | "-h" | "-k" | "-L" | "-N" | "-O"
                | "-G" | "-p" | "-r" | "-s" | "-S" | "-u" | "-w" | "-x",
                path,
            ] => self.effect(Cap::ReadMeta, Target::Path(path)),
            [left, "-nt" | "-ot" | "-ef", right] => {
                self.effect(Cap::ReadMeta, Target::Path(left));
                self.effect(Cap::ReadMeta, Target::Path(right));
            }
            [
                _,
                "=" | "==" | "!=" | "<" | ">" | "-eq" | "-ne" | "-gt" | "-lt" | "-ge" | "-le",
                _,
            ] => {}
            _ => self.unsure(Reason::Unsupported),
        }
    }
}

#[test]
fn lsof_name_field_is_not_a_path() {
    use crate::{analysis::analyze, policy::Policy};
    let decode = |args| analyze(Policy::installer_rules(), Call::concrete("lsof", args));
    for args in [
        &["-nP", "-F", "n", "+D", "tree"][..],
        &["-Fn", "+D", "tree"],
    ] {
        let result = decode(args);
        assert!(result.uncertainty.is_empty());
        assert_eq!(
            result.effects,
            [Effect::new(Cap::ReadDir, Target::Path("tree"))]
        );
    }
    let incomplete = decode(&["-F", "+D", "tree"]);
    assert!(incomplete.has(Cap::ReadDir) && !incomplete.uncertainty.is_empty());
}
