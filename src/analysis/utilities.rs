//! Shared permission semantics for system probes and shell utilities.
//! The script walker still evaluates conditions, variables and exit handlers.
use super::{Analysis, Call, Cap, Effect, Op, Reason, Rules, Target};

impl<'a> Analysis<'a> {
    pub(super) fn utility(&mut self, rules: Rules<'a>, call: Call<'a, '_>, depth: usize) {
        match call.tool {
            "ldd" => {
                self.role = Some("inspect shared libraries (may execute target)");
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
                self.role = Some("read shell input");
                if call.args.iter().any(|s| s.starts_with("-u")) {
                    // A specific file descriptor is outside our stdin model.
                    self.effect(Cap::ReadFile, Target::None);
                    self.unsure(Reason::Unsupported);
                } else {
                    self.effect(Cap::ReadFile, Target::Stdin);
                }
            }
            "trap" => match call.args {
                [] => {}
                ["-p" | "-l" | "-" | "", ..] if call.known(0) => {}
                _ => {
                    self.role = Some("register shell handler");
                    self.effect(Cap::RunScript, Target::None);
                }
            },
            "dirname" => {
                // A pure string operation, even if the input resembles a sensitive path.
                let paths = call.args.strip_prefix(&["--"]).unwrap_or(call.args);
                if paths.is_empty() || paths.len() == call.args.len() && paths[0].starts_with('-') {
                    self.unsure(Reason::Unsupported);
                }
            }
            _ => self.unsure(Reason::UnknownTool),
        }
    }

    fn open_files(&mut self, call: Call<'a, '_>) {
        self.role = Some("inspect open files");
        let mut words = call.args.iter().enumerate();
        let mut options = true;
        while let Some((i, &word)) = words.next() {
            if options && call.known(i) {
                match word {
                    "--" => {
                        options = false;
                        continue;
                    }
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
            self.role = Some("lock file descriptor");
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
        self.role = Some("lock and run command");
        self.op = Op::Wrapper { elevated: false };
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
        let words = words.strip_prefix(&["!"]).unwrap_or(words);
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
