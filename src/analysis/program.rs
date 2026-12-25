//! Identify code-bearing positions once for provenance and command analysis.
use super::{Analysis, Call, Cap, Op, Reason, Rules, Target, detectors::is_shell};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Script {
    Inline,
    Eval,
    Source,
    File,
    Stdin,
    Module,
    Unknown,
}

impl Script {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Inline => "execute inline code",
            Self::Eval => "evaluate shell code",
            Self::Source => "source shell script",
            Self::File => "execute script file",
            Self::Stdin => "execute script from stdin",
            Self::Module => "execute module",
            Self::Unknown => "execute code",
        }
    }
}

pub(super) fn input(name: &str, args: &[impl AsRef<str>]) -> (Script, Option<usize>) {
    use Script::*;
    let mut i = usize::from(args.first().is_some_and(|a| a.as_ref() == "--"));
    match name {
        "eval" | "trap" => return (Eval, Some(i)),
        "source" | "." => return (Source, Some(i)),
        "exec" => {
            i = 0;
            while let Some(arg) = args.get(i) {
                match arg.as_ref() {
                    "--" => {
                        i += 1;
                        break;
                    }
                    "-a" => i += 2,
                    "-c" | "-l" | "-cl" | "-lc" => i += 1,
                    _ => break,
                }
            }
            return (File, Some(i));
        }
        _ if !is_shell(name)
            && !matches!(
                name,
                "python" | "python3" | "ruby" | "perl" | "node" | "osascript"
            ) =>
        {
            return (Unknown, None);
        }
        _ => {}
    }
    i = 0;
    while let Some(arg) = args.get(i) {
        let flag = arg.as_ref();
        if flag == "--" {
            i += 1;
            break;
        }
        if flag == "-" {
            return (Stdin, None);
        }
        if !flag.starts_with('-') {
            break;
        }
        i += 1;
        if is_shell(name) {
            if flag.starts_with("--") {
                if !matches!(flag, "--noprofile" | "--norc" | "--posix") {
                    return (Unknown, None);
                }
            } else if matches!(flag, "-o" | "-O") {
                if i == args.len() {
                    return (Unknown, None);
                }
                i += 1;
            } else if !flag[1..].chars().all(|ch| "aeufilxvncs".contains(ch)) {
                return (Unknown, None);
            } else if flag.contains('c') {
                return (Inline, Some(i));
            } else if flag.contains('s') {
                return (Stdin, None);
            }
        } else {
            match flag {
                "-c" if matches!(name, "python" | "python3") => return (Inline, Some(i)),
                "-m" if matches!(name, "python" | "python3") => return (Module, Some(i)),
                "-e" | "--eval" | "-p" if !matches!(name, "python" | "python3") => {
                    return (Inline, Some(i));
                }
                "-u" | "-I" | "-E" | "-s" | "-S" | "-B" if matches!(name, "python" | "python3") => {
                }
                _ => return (Unknown, None),
            }
        }
    }
    if i < args.len() {
        (File, Some(i))
    } else {
        (Stdin, None)
    }
}

impl<'a> Analysis<'a> {
    pub(super) fn script(&mut self, rules: Rules<'a>, call: Call<'a, '_>, depth: usize) {
        let (kind, index) = input(call.tool, call.args);
        if call.tool == "exec" {
            if call.args.is_empty() {
                return;
            }
            self.op = Op::Execute;
            let i = index.unwrap_or(0);
            if !(0..i).all(|n| call.known(n)) {
                self.unsure(Reason::Ambiguous);
                self.effect(Cap::RunCommand, Target::None);
                return;
            }
            if call.args.get(i).is_some_and(|word| word.starts_with('-')) {
                self.unsure(Reason::Unsupported);
            }
            self.child(rules, call, i, call.args.len(), depth);
            return;
        }
        self.op = Op::Script(kind);
        self.effect(Cap::RunScript, Target::None);
        let Some(i) = index else {
            if kind == Script::Unknown {
                self.unsure(Reason::Unsupported);
            } else {
                self.effect(Cap::ReadFile, Target::Stdin);
            }
            return;
        };
        let Some(&word) = call.args.get(i) else {
            self.unsure(Reason::Ambiguous);
            return;
        };
        match kind {
            Script::Source | Script::File => self.effect(Cap::ReadFile, Target::Path(word)),
            Script::Eval | Script::Inline if call.tool == "eval" || is_shell(call.tool) => {
                // Only split literal shell words. In particular do not interpret
                // expansions, redirects, globbing, quotes, or control operators.
                let end = if kind == Script::Eval {
                    call.args.len()
                } else {
                    i + 1
                };
                let code = &call.args[i..end];
                if !(0..end).all(|n| call.known(n))
                    || code.iter().any(|part| {
                        !part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b" \t_-+./:@%,".contains(&b))
                    })
                {
                    self.unsure(Reason::Ambiguous);
                    return;
                }
                let words: Vec<_> = code
                    .iter()
                    .flat_map(|s| s.split_ascii_whitespace())
                    .collect();
                self.child(
                    rules,
                    Call::concrete(call.tool, &words),
                    0,
                    words.len(),
                    depth,
                );
            }
            _ => {}
        }
    }
}
