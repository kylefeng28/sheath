use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq)]
pub enum Access {
    Read(String),
    Write(String),
    Network(String),
    Unknown,
}

#[derive(Debug)]
pub struct Stage {
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub access: Vec<Access>,
    pub input: Option<String>,
    pub output: Option<String>,
}

impl Stage {
    pub fn needs_confirmation(&self) -> bool {
        self.output.is_some() || self.access.iter().any(|a| !matches!(a, Access::Read(_)))
    }
}

pub fn classify(executable: &Path, args: &[String]) -> Vec<Access> {
    use Access::*;

    // A user-provided executable named "ls" should still require approval.
    match executable.parent().and_then(Path::to_str) {
        Some(
            "/bin" | "/usr/bin" | "/sbin" | "/usr/sbin" | "/opt/homebrew/opt/grep/libexec/gnubin",
        ) => {}
        _ => return vec![Unknown],
    }

    let name = executable
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let flags = match name {
        "echo" | "true" | "false" => return vec![],
        "pwd" => "LP",
        "ls" => "laAFhRtrSd1",
        "cat" => "benstuv",
        "wc" => "clmwL",
        "grep" => "EFGivnHhclLqrswxoR",
        "head" | "tail" => "",
        "touch" => "acm",
        "mkdir" | "rmdir" => "pv",
        "rm" => "firRv",
        "tee" => "ai",
        "cp" | "mv" => "firRpv",
        "ping" => return vec![Network(args.last().cloned().unwrap_or_default())],
        _ => return vec![Unknown],
    };

    let mut operands = args;
    while let [arg, rest @ ..] = operands {
        if arg == "--" {
            operands = rest;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if !arg[1..].chars().all(|c| flags.contains(c)) {
            return vec![Unknown];
        }
        operands = rest;
    }

    // Some utilities accept options even after their first operand.
    if operands.iter().any(|s| s.starts_with('-') && s != "-") {
        return vec![Unknown];
    }
    match name {
        "touch" | "mkdir" | "rm" | "rmdir" | "tee" => {
            return operands.iter().cloned().map(Write).collect();
        }
        "cp" | "mv" => {
            let Some((dest, sources)) = operands.split_last() else {
                return vec![Unknown];
            };
            let mut access: Vec<_> = sources.iter().cloned().map(Read).collect();
            if name == "mv" {
                access.extend(sources.iter().cloned().map(Write));
            }
            access.push(Write(dest.clone()));
            return access;
        }
        _ => {}
    }
    if name == "grep" && !operands.is_empty() {
        operands = &operands[1..]; // pattern
    }
    if name == "ls" && operands.is_empty() {
        return vec![Read(".".into())];
    }
    operands
        .iter()
        .filter(|s| name == "ls" || *s != "-")
        .cloned()
        .map(Read)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use Access::*;

    fn permissions(name: &str, args: &[&str]) -> Vec<Access> {
        classify(
            &Path::new("/bin").join(name),
            &args.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        )
    }

    #[test]
    fn distinguish_literals_and_paths() {
        assert_eq!(permissions("ls", &["-la"]), [Read(".".into())]);
        assert_eq!(
            permissions("grep", &["-i", "term", "a b"]),
            [Read("a b".into())]
        );
        assert!(permissions("grep", &["term"]).is_empty());
        assert!(permissions("echo", &["/tmp/path"]).is_empty());
    }

    #[test]
    fn classify_mutations_and_network() {
        assert_eq!(permissions("mkdir", &["-p", "dir"]), [Write("dir".into())]);
        assert_eq!(
            permissions("cp", &["a", "b"]),
            [Read("a".into()), Write("b".into())]
        );
        assert_eq!(
            permissions("ping", &["-c", "1", "8.8.8.8"]),
            [Network("8.8.8.8".into())]
        );
    }

    #[test]
    fn unknown_options_and_shadowed_commands_need_review() {
        assert_eq!(permissions("grep", &["-f", "patterns"]), [Unknown]);
        assert_eq!(permissions("sh", &[]), [Unknown]);
        assert_eq!(permissions("/tmp/ls", &[]), [Unknown]);
    }

    #[test]
    fn redirect_escalates_read_only_stage() {
        let mut stage = Stage {
            executable: "/bin/cat".into(),
            args: vec![],
            access: vec![],
            input: Some("in".into()),
            output: None,
        };
        assert!(!stage.needs_confirmation());
        stage.output = Some("out".into());
        assert!(stage.needs_confirmation());
        stage.output = None;
        for access in [Network("host".into()), Unknown, Write("path".into())] {
            stage.access = vec![access];
            assert!(stage.needs_confirmation());
        }
    }
}
