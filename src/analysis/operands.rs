//! Argument layouts that need more than short-option and operand matching.
use super::{Analysis, Call, Cap, Reason, Target};
use serde::Deserialize;

#[derive(Deserialize, Copy, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Syntax {
    Find,
    Cd,
    Ps,
    Kill,
    Shift,
    Mktemp,
    Wrapper,
    Date,
    Stat,
    Basename,
    Sed,
    Awk,
}

impl Syntax {
    pub fn parse<'a>(self, args: &'a [&'a str]) -> Result<(&'a [&'a str], Option<Cap>), ()> {
        let awk = self == Self::Awk;
        let mut remaining = args;
        let mut inplace = false;
        let mut program = false;
        let mut script = false;
        while let [arg, rest @ ..] = remaining {
            if *arg == "--" {
                remaining = rest;
                break;
            }
            if !arg.starts_with('-') || *arg == "-" {
                break;
            }
            remaining = rest;
            if !awk && (*arg == "--in-place" || arg.starts_with("--in-place=")) {
                inplace = true;
                continue;
            }
            if awk && *arg == "--include=inplace" {
                inplace = true;
                continue;
            }
            let mut flags = arg[1..].chars();
            while let Some(flag) = flags.next() {
                match (awk, flag) {
                    (false, 'n' | 'E' | 'r' | 's' | 'u' | 'z') => continue,
                    (false, 'i' | 'I') => {
                        inplace = true;
                        // BSD sed -i '' and GNU sed -i or -i.bak.
                        if flags.as_str().is_empty()
                            && remaining
                                .first()
                                .is_some_and(|s| s.is_empty() || s.starts_with('.'))
                        {
                            remaining = &remaining[1..];
                        }
                        break;
                    }
                    (true, 'F' | 'v' | 'i') | (_, 'f' | 'e') => {
                        let value = if flags.as_str().is_empty() {
                            let (value, rest) = remaining.split_first().ok_or(())?;
                            remaining = rest;
                            *value
                        } else {
                            flags.as_str()
                        };
                        match flag {
                            'i' if value == "inplace" => inplace = true,
                            'i' => script = true,
                            'f' => {
                                program = true;
                                script = true;
                            }
                            'e' => {
                                program = true;
                                script |= self.side_effects(value);
                            }
                            _ => {}
                        }
                        break;
                    }
                    _ => return Err(()),
                }
            }
        }
        if !program {
            let (expr, rest) = remaining.split_first().ok_or(())?;
            script |= self.side_effects(expr);
            remaining = rest;
        }
        if remaining.iter().any(|s| s.starts_with('-') && *s != "-") {
            return Err(());
        }
        let extra = if inplace {
            Some(Cap::WriteFile)
        } else if script {
            Some(Cap::RunScript)
        } else {
            None
        };
        Ok((remaining, extra))
    }

    // Flag obvious subprocess and file operations. This is a preview heuristic;
    // the sandbox still applies to every automatic invocation.
    fn side_effects(self, expr: &str) -> bool {
        if self == Self::Awk {
            expr.contains("system")
                || expr.contains("getline")
                || expr.contains('|')
                || expr.contains("@include")
                || expr.contains("@load")
                || (expr.contains("print")
                    && expr.contains('>')
                    && expr.find("print") < expr.rfind('>'))
        } else {
            expr.split([';', '\n']).any(|cmd| {
                let cmd = cmd.trim_start_matches(|c: char| c.is_ascii_digit() || c.is_whitespace());
                cmd.starts_with(['e', 'w', 'W', 'r', 'R'])
                    || cmd.ends_with("/e")
                    || cmd.contains("/w ")
            })
        }
    }
}

impl<'a> Analysis<'a> {
    pub(super) fn date(&mut self, call: Call<'a>) {
        let mut words = call.args.iter().copied().enumerate();
        while let Some((i, arg)) = words.next() {
            if !call.known(i) {
                self.unsure(Reason::Ambiguous);
                continue;
            }
            match arg {
                "-u" | "-R" | "-j" | "--utc" | "--universal" | "--iso-8601" => {}
                s if s.starts_with('+') || s.starts_with("--date=") => {}
                "-d" | "--date" => {
                    if words.next().is_none() {
                        self.unsure(Reason::Ambiguous);
                    }
                }
                "-r" | "--reference" | "--file" | "-f" => {
                    if let Some((_, path)) = words.next() {
                        self.effects.push((
                            if matches!(arg, "--file" | "-f") {
                                Cap::ReadFile
                            } else {
                                Cap::ReadMeta
                            },
                            Target::Path(path),
                        ));
                    } else {
                        self.unsure(Reason::Ambiguous);
                    }
                }
                _ => self.unsure(Reason::Unsupported),
            }
        }
    }

    pub(super) fn stat(&mut self, call: Call<'a>) {
        let mut flags = true;
        let mut words = call.args.iter().copied().enumerate().peekable();
        while let Some((i, arg)) = words.next() {
            if flags && call.known(i) {
                match arg {
                    "--" => {
                        flags = false;
                        continue;
                    }
                    "-c" | "--format" | "--printf" => {
                        if words.next().is_none() {
                            self.unsure(Reason::Ambiguous);
                        }
                        continue;
                    }
                    "-f" => {
                        // BSD consumes a format. GNU uses -f for filesystem status.
                        self.unsure(Reason::Platform);
                        if words.peek().is_some_and(|(_, s)| s.contains('%')) && words.len() > 1 {
                            words.next();
                        }
                        continue;
                    }
                    "-L" | "-l" | "-n" | "-r" | "-s" | "-x" | "-t" => continue,
                    s if s.starts_with("--format=") || s.starts_with("--printf=") => continue,
                    s if s.starts_with('-') => {
                        self.unsure(Reason::Unsupported);
                        continue;
                    }
                    _ => {}
                }
            }
            self.effects.push((Cap::ReadMeta, Target::Path(arg)));
        }
        if self.effects.is_empty() {
            self.effects.push((Cap::ReadMeta, Target::None));
        }
    }
}
