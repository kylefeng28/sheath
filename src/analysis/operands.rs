//! Argument layouts that need more than short-option and operand matching.
use super::{Analysis, Call, Cap, Reason, Target};
use serde::Deserialize;

#[derive(Deserialize, Copy, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Syntax {
    Git,
    Integration,
    MacInstall,
    Find,
    Cd,
    Ps,
    Kill,
    Shift,
    Mktemp,
    Wrapper,
    Lookup,
    Date,
    Stat,
    Basename,
    Sed,
    Awk,
    Jq,
    Download,
    Digest,
    Codec,
    Compression,
    Metadata,
    Archive,
    Verification,
    Script,
    Service,
    LinuxAdmin,
    Package,
    Uname,
    ShellState,
    Inspection,
    Grep,
    Utility,
}

impl<'a> Analysis<'a> {
    pub(super) fn date(&mut self, call: Call<'a, '_>) {
        let mut words = call.args.iter().copied().enumerate();
        while let Some((i, arg)) = words.next() {
            if !call.known(i) {
                self.unsure(Reason::Ambiguous);
                continue;
            }
            match arg {
                "-u" | "-R" | "-j" | "--utc" | "--universal" | "--iso-8601" => {}
                s if s.starts_with('+') || s.starts_with("--date=") => {}
                "-s" | "--set" => {
                    self.effect(Cap::SetClock, Target::None);
                    if words.next().is_none() {
                        self.unsure(Reason::Ambiguous);
                    }
                }
                s if s.starts_with("--set=")
                    || s.as_bytes().first().is_some_and(u8::is_ascii_digit) =>
                {
                    self.effect(Cap::SetClock, Target::None);
                }
                "-d" | "--date" => {
                    if words.next().is_none() {
                        self.unsure(Reason::Ambiguous);
                    }
                }
                "-r" | "--reference" | "--file" | "-f" => {
                    if let Some((_, path)) = words.next() {
                        self.effect(
                            if matches!(arg, "--file" | "-f") {
                                Cap::ReadFile
                            } else {
                                Cap::ReadMeta
                            },
                            Target::Path(path),
                        );
                    } else {
                        self.unsure(Reason::Ambiguous);
                    }
                }
                _ => self.unsure(Reason::Unsupported),
            }
        }
    }

    pub(super) fn stat(&mut self, call: Call<'a, '_>) {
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
            self.effect(Cap::ReadMeta, Target::Path(arg));
        }
        if self.effects.is_empty() {
            self.effect(Cap::ReadMeta, Target::None);
        }
    }
}
