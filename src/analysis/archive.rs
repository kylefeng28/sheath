//! Archive paths are operands. Member names in a list/extract operation are
//! selectors, never files to open in the reviewer's working directory.
use super::{Analysis, Call, Cap, Op, Reason, Target};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Archive<'a> {
    Extract { file: &'a str, dir: &'a str },
    Stream,
    Create,
    Inspect,
    Unknown,
}

impl Archive<'_> {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Extract { .. } => "extract archive",
            Self::Stream => "extract archive to stdout",
            Self::Create => "create archive",
            Self::Inspect => "inspect archive",
            Self::Unknown => "archive operation",
        }
    }
}

impl<'a> Analysis<'a> {
    pub(super) fn archive(&mut self, call: Call<'a, '_>) {
        let mut file = None;
        let mut directory = None;
        let mut operation = None;
        let mut stdout = false;
        let mut operands = Vec::new();
        let mut args = call.args.iter().copied().enumerate();
        while let Some((i, word)) = args.next() {
            if word == "--" {
                operands.extend(args.map(|(_, arg)| arg));
                break;
            }
            let mut flags = match word {
                "--extract" | "--get" => "x",
                "--create" => "c",
                "--list" => "t",
                "--to-stdout" => "O",
                "--file" => "f",
                "--directory" => "C",
                "--gzip" | "--xz" | "--zstd" | "--bzip2" | "--verbose" => continue,
                "--strip-components" => {
                    if args.next().is_none() {
                        self.unsure(Reason::Ambiguous);
                    }
                    continue;
                }
                s if s.starts_with("--strip-components=") => continue,
                s if s.starts_with("--file=") => {
                    file = Some(&s[7..]);
                    continue;
                }
                s if s.starts_with("--directory=") => {
                    directory = Some(&s[12..]);
                    continue;
                }
                s if s.starts_with("--") => {
                    if s.starts_with("--to-command")
                        || s.starts_with("--checkpoint-action")
                        || s.starts_with("--use-compress-program")
                    {
                        self.effect(Cap::RunCommand, Target::None);
                    }
                    self.unsure(Reason::Unsupported);
                    continue;
                }
                s if s == "-" || (i != 0 && !s.starts_with('-')) => {
                    operands.push(s);
                    continue;
                }
                s => s.strip_prefix('-').unwrap_or(s),
            }
            .chars();
            while let Some(flag) = flags.next() {
                match flag {
                    'x' | 'c' | 't' => {
                        if operation.replace(flag).is_some() {
                            self.unsure(Reason::Ambiguous);
                        }
                    }
                    'O' => stdout = true,
                    'f' | 'C' => {
                        let attached = word.starts_with('-') && !flags.as_str().is_empty();
                        let value = if attached {
                            Some(flags.as_str())
                        } else {
                            args.next().map(|(_, v)| v)
                        };
                        let dest = if flag == 'f' {
                            &mut file
                        } else {
                            &mut directory
                        };
                        if dest.is_some() || value.is_none() {
                            self.unsure(Reason::Ambiguous);
                        }
                        *dest = value;
                        if attached {
                            break;
                        }
                    }
                    'v' | 'z' | 'J' | 'j' | 'p' | 'k' | 'm' | 'a' | 'h' => {}
                    'I' => {
                        self.effect(Cap::RunCommand, Target::None);
                        self.unsure(Reason::Unsupported);
                    }
                    _ => self.unsure(Reason::Unsupported),
                }
            }
        }
        let file = file.unwrap_or("-");
        let dir = directory.unwrap_or(".");
        let op = match operation {
            Some('c') => {
                if file != "-" {
                    self.effect(Cap::WriteFile, Target::Path(file));
                }
                if directory.is_some() {
                    self.effect(Cap::ReadDir, Target::Path(dir));
                }
                for path in operands {
                    self.effect(Cap::ReadFile, Target::Path(path));
                }
                Archive::Create
            }
            Some('x' | 't') => {
                self.effect(
                    Cap::ReadFile,
                    if file == "-" {
                        Target::Stdin
                    } else {
                        Target::Path(file)
                    },
                );
                if operation == Some('t') {
                    Archive::Inspect
                } else if stdout {
                    Archive::Stream
                } else {
                    self.effect(Cap::WriteFile, Target::Path(dir));
                    Archive::Extract { file, dir }
                }
            }
            _ => {
                self.unsure(Reason::Unsupported);
                Archive::Unknown
            }
        };
        self.op = Op::Archive(op);
    }
}
