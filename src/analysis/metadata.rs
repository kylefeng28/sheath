//! File metadata, links and installation. Never stat a target to guess whether
//! it is a directory. A directory destination denotes the affected subtree.
use super::{Analysis, Call, Cap, Op, Reason, Target};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Metadata<'a> {
    Permissions {
        executable: bool,
        conditional: bool,
        recursive: bool,
    },
    Ownership,
    Inspect,
    Clear,
    Set(&'a str),
    Delete(&'a str),
}

impl Metadata<'_> {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Permissions {
                executable: true,
                recursive: true,
                ..
            } => "change permissions recursively (chmod +x)",
            Self::Permissions {
                executable: true, ..
            } => "change permissions (chmod +x)",
            Self::Permissions {
                conditional: true,
                recursive: true,
                ..
            } => "change permissions recursively (conditional execute)",
            Self::Permissions {
                conditional: true, ..
            } => "change permissions (conditional execute)",
            Self::Permissions {
                recursive: true, ..
            } => "change permissions recursively",
            Self::Permissions { .. } => "change permissions",
            Self::Ownership => "change ownership",
            Self::Inspect => "inspect extended attributes",
            Self::Clear => "clear extended attributes (including quarantine)",
            Self::Set(_) => "set extended attribute",
            Self::Delete("com.apple.quarantine") => "remove quarantine attribute",
            Self::Delete("com.apple.metadata:kMDItemWhereFroms") => {
                "remove download origin attribute"
            }
            Self::Delete(_) => "remove extended attribute",
        }
    }
}

fn executable(mode: &str) -> Option<bool> {
    if let Ok(bits) = u32::from_str_radix(mode, 8) {
        return (bits <= 0o7777).then_some(bits & 0o111 != 0);
    }
    let mut enabled = false;
    for part in mode.split(',') {
        let i = part.find(['-', '+', '='])?;
        if !part[..i].chars().all(|c| "ugoa".contains(c))
            || !part[i + 1..].chars().all(|c| "rwxXst".contains(c))
        {
            return None;
        }
        enabled |= !part[i..].starts_with('-') && part[i..].contains('x');
    }
    Some(enabled)
}

impl<'a> Analysis<'a> {
    pub(super) fn metadata(&mut self, call: Call<'a, '_>) {
        let tool = call.tool;
        let mut args = call.args.iter().copied().peekable();
        let mut directory = false;
        let mut recursive = false;
        let mut symbolic = false;
        let mut force = false;
        let mut mode = "755";
        let mut target = None;
        let mut attribute = None;
        let mut end_of_options = false;
        while let Some(&arg) = args.peek() {
            if !arg.starts_with('-') || arg == "-" || (tool == "chmod" && executable(arg).is_some())
            {
                break;
            }
            args.next();
            if arg == "--" {
                end_of_options = true;
                break;
            }
            match (tool, arg) {
                ("ln", "--symbolic") => symbolic = true,
                ("ln", "--force") => force = true,
                ("install", "--directory") => directory = true,
                ("install", s) if s.starts_with("--mode=") => mode = &s[7..],
                ("ln" | "install", s) if s.starts_with("--target-directory=") => {
                    target = Some(&s[19..])
                }
                ("ln" | "install", "--target-directory") => target = args.next(),
                ("install", "--mode") => mode = args.next().unwrap_or(""),
                (_, "--recursive") if matches!(tool, "chown" | "chmod" | "chgrp") => {
                    recursive = true
                }
                (_, s) if s.starts_with("--") => self.unsure(Reason::Unsupported),
                _ => {
                    let mut flags = arg[1..].chars();
                    while let Some(flag) = flags.next() {
                        match (tool, flag) {
                            ("ln", 's') => symbolic = true,
                            ("ln", 'f') => force = true,
                            ("ln", 'n' | 'h' | 'v' | 'T' | 'L' | 'P' | 'i') => {}
                            ("install", 'd') => directory = true,
                            ("install", 'v' | 'D' | 'p' | 'c' | 'T') => {}
                            ("install", 's') => self.effect(Cap::RunCommand, Target::None),
                            ("install", 'm' | 'o' | 'g' | 't') | ("ln", 't') => {
                                let value = if flags.as_str().is_empty() {
                                    args.next()
                                } else {
                                    Some(flags.as_str())
                                };
                                match (flag, value) {
                                    (_, None) => self.unsure(Reason::Ambiguous),
                                    ('t', _) => target = value,
                                    ('m', Some(v)) => mode = v,
                                    _ => {}
                                }
                                break;
                            }
                            ("xattr", 'c' | 'w' | 'd' | 'p') => {
                                if attribute.replace(flag).is_some() {
                                    self.unsure(Reason::Ambiguous);
                                }
                            }
                            ("xattr", 'r' | 'l' | 's' | 'v' | 'x') => {}
                            ("chown" | "chmod" | "chgrp", 'R') => recursive = true,
                            (
                                "chown" | "chmod" | "chgrp",
                                'H' | 'P' | 'L' | 'v' | 'f' | 'h' | 'c',
                            ) => {}
                            _ => self.unsure(Reason::Unsupported),
                        }
                    }
                }
            }
        }
        let mut operands: Vec<_> = args.collect();
        // GNU variants can permute trailing options. Preserve possible paths
        // without treating a misplaced option as an ordinary safe operand.
        let start = usize::from(tool == "chmod");
        if !end_of_options
            && operands
                .iter()
                .skip(start)
                .any(|s| s.starts_with('-') && *s != "-")
        {
            self.unsure(Reason::Unsupported);
        }
        if matches!(tool, "install" | "ln") {
            let exec = executable(mode);
            if exec.is_none() || mode.contains('X') {
                self.unsure(Reason::Unsupported);
            }
            if directory {
                self.op = Op::Install { executable: false };
                if operands.is_empty() || target.is_some() {
                    self.unsure(Reason::Ambiguous);
                }
                for path in operands {
                    self.effect(Cap::CreateDir, Target::Path(path));
                }
                return;
            }
            let Some(to) = target.or_else(|| operands.pop()) else {
                self.unsure(Reason::Ambiguous);
                return;
            };
            if operands.is_empty() {
                self.unsure(Reason::Ambiguous);
            }
            for &from in &operands {
                if !symbolic {
                    self.effect(
                        if tool == "ln" {
                            Cap::ReadMeta
                        } else {
                            Cap::ReadFile
                        },
                        Target::Path(from),
                    );
                }
            }
            if force {
                self.effect(Cap::DeleteFile, Target::Path(to));
            }
            self.effect(Cap::WriteFile, Target::Path(to));
            self.op = if tool == "install" {
                Op::Install {
                    executable: exec == Some(true),
                }
            } else if let [from] = operands.as_slice() {
                Op::Link { from, to, symbolic }
            } else {
                self.unsure(Reason::Ambiguous);
                Op::Plain
            };
            return;
        }
        let mut words = operands.into_iter();
        let action = match tool {
            "xattr" => match attribute {
                Some('c') => Some(Metadata::Clear),
                Some('w') => words
                    .next()
                    .zip(words.next())
                    .map(|(key, _)| Metadata::Set(key)),
                Some('d') => words.next().map(Metadata::Delete),
                Some('p') => words.next().map(|_| Metadata::Inspect),
                _ => Some(Metadata::Inspect),
            },
            "chmod" => words.next().map(|mode| {
                let exec = executable(mode);
                if exec.is_none() {
                    self.unsure(Reason::Unsupported);
                }
                Metadata::Permissions {
                    executable: exec == Some(true),
                    conditional: exec.is_some() && mode.contains('X'),
                    recursive,
                }
            }),
            _ => words.next().map(|_| Metadata::Ownership),
        };
        let Some(action) = action else {
            self.unsure(Reason::Ambiguous);
            return;
        };
        self.op = Op::Metadata(action);
        let cap = if action == Metadata::Inspect {
            Cap::ReadMeta
        } else {
            Cap::ModifyMeta
        };
        if words.len() == 0 {
            self.unsure(Reason::Ambiguous);
        }
        for file in words {
            self.effect(cap, Target::Path(file));
        }
    }
}

#[test]
fn recursive_conditional_execute_is_not_unconditional_chmod_plus_x() {
    use crate::{analysis::analyze, policy::Policy};
    let decode = |args| analyze(Policy::installer_rules(), Call::concrete("chmod", args));
    let result = decode(&["-R", "a+rX", "tree"]);
    assert!(result.has(Cap::ModifyMeta) && result.uncertainty.is_empty());
    assert_eq!(
        result.label(),
        Some("change permissions recursively (conditional execute)")
    );
    assert!(!result.op.makes_executable());
    assert!(decode(&["-R", "a+rx", "tree"]).op.makes_executable());
    assert!(!decode(&["a+rY", "tree"]).uncertainty.is_empty());
}
