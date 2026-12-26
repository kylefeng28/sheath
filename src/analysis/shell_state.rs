//! Shell-local state and host probes. These decoders only bind arguments.
//! Never consult the analyst's filesystem, environment or host configuration.
use super::{Analysis, Call, Cap, Op, Reason, Target};

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum ShellState<'a> {
    Push(&'a str),
    Pop,
    Unset {
        functions: bool,
        fallback: bool,
        names: Vec<&'a str>,
    },
    Mapfile {
        name: &'a str,
        fd: u32,
        callback: bool,
    },
    Dialog {
        widget: &'a str,
        fd: u32,
        password: bool,
    },
    Probe(&'static str),
    KernelChange,
    NativeArch,
    Unsupported,
}

impl ShellState<'_> {
    pub(super) fn label(&self) -> &'static str {
        match self {
            Self::Push(_) => "push directory and change working directory",
            Self::Pop => "restore working directory",
            Self::Unset {
                functions: true, ..
            } => "unset shell functions",
            Self::Unset { .. } => "unset shell variables",
            Self::Mapfile { callback: true, .. } => "read array and run callback",
            Self::Mapfile { .. } => "read array",
            Self::Dialog { password: true, .. } => "prompt for password",
            Self::Dialog { .. } => "interactive dialog",
            Self::Probe(label) => label,
            Self::NativeArch => "query native architecture",
            Self::KernelChange => "change kernel settings",
            Self::Unsupported => "options require review",
        }
    }
}

fn variable(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl<'a> Analysis<'a> {
    pub(super) fn shell_state(&mut self, call: Call<'a, '_>) {
        use ShellState::*;
        let args = call.args;
        let state = match (call.tool, args) {
            ("pushd", [dir]) if !dir.is_empty() && !dir.starts_with(['+', '-']) => {
                self.effect(Cap::ReadDir, Target::Path(dir));
                Push(dir)
            }
            ("popd", []) => Pop,
            ("unset", _) => {
                self.effect(Cap::SetEnv, Target::None);
                let (functions, names) = match args {
                    ["-f", tail @ ..] => (true, tail),
                    ["-v", tail @ ..] => (false, tail),
                    _ => (false, args),
                };
                let names = names.strip_prefix(&["--"]).unwrap_or(names);
                if names.is_empty()
                    || names.iter().any(|n| !variable(n))
                    || call.symbolic.contains(&true)
                {
                    self.unsure(Reason::Ambiguous);
                    Unsupported
                } else {
                    Unset {
                        functions,
                        fallback: !matches!(args.first(), Some(&"-v")),
                        names: names.to_vec(),
                    }
                }
            }
            ("mapfile" | "readarray", _) => self.mapfile(call),
            ("dialog", _) => self.dialog(call),
            ("compgen", ["-G", pattern]) if call.known(0) => {
                let base = pattern.split(['*', '?', '[']).next().unwrap_or_default();
                let dir = match base.rsplit_once('/') {
                    Some(("", _)) => "/",
                    Some((parent, _)) => parent,
                    _ => ".",
                };
                self.effect(Cap::ReadDir, Target::Path(dir));
                Probe("discover matching paths")
            }
            ("compgen", _) if args.iter().any(|s| matches!(*s, "-C" | "-F")) => {
                self.effect(Cap::RunCommand, Target::None);
                self.unsure(Reason::Unsupported);
                Probe("completion may execute a callback")
            }
            ("umask", [] | ["-S"] | ["-p"]) => Probe("query file creation mask"),
            ("umask", [mode])
                if call.known(0)
                    && mode.len() <= 4
                    && !mode.is_empty()
                    && mode.bytes().all(|b| matches!(b, b'0'..=b'7')) =>
            {
                self.effect(Cap::SetEnv, Target::None);
                Probe("change file creation mask")
            }
            ("hash", ["-r"]) => {
                self.effect(Cap::SetEnv, Target::None);
                Probe("reset command cache")
            }
            ("hash", ["-p", path, name]) if !name.starts_with('-') => {
                self.effect(Cap::SetEnv, Target::None);
                self.effect(Cap::ReadMeta, Target::Path(path));
                self.unsure(Reason::Unsupported);
                Probe("override cached executable path")
            }
            ("hash", ["-t", _, ..] | ["-l"]) => Probe("query command cache"),
            ("hash", _) if args.iter().all(|s| !s.starts_with('-')) => {
                Probe("look up cached commands")
            }
            ("wait", _)
                if args
                    .iter()
                    .all(|s| !s.starts_with('-') || matches!(*s, "-n" | "-f" | "--")) =>
            {
                Probe("wait for jobs")
            }
            ("tput", ["cols" | "lines" | "colors" | "pairs"]) => Probe("query terminal capability"),
            ("tput", ["sgr0"] | ["setaf" | "setab", _]) => Probe("emit terminal formatting"),
            ("getconf", [key] | [key, _]) if !key.starts_with('-') => {
                if let Some(path) = args.get(1) {
                    self.effect(Cap::ReadMeta, Target::Path(path));
                }
                Probe("query system configuration")
            }
            ("sysctl", _) => self.sysctl(call),
            ("isainfo", ["-n"]) => NativeArch,
            ("getenforce", []) => Probe("query SELinux enforcement"),
            ("getent", [database, ..]) if !database.starts_with('-') => {
                self.effects
                    .push(super::Effect::possible(Cap::Network, Target::None));
                Probe("query name service database (may contact external backend)")
            }
            ("readelf", ["-A" | "--arch-specific", files @ ..]) if !files.is_empty() => {
                for file in files {
                    if file.starts_with('-') {
                        self.unsure(Reason::Unsupported);
                    } else {
                        self.effect(Cap::ReadFile, Target::Path(file));
                    }
                }
                Probe("inspect ELF architecture attributes")
            }
            _ => {
                self.unsure(Reason::Unsupported);
                Unsupported
            }
        };
        self.op = Op::ShellState(state);
    }

    fn sysctl(&mut self, call: Call<'a, '_>) -> ShellState<'a> {
        let mut change = false;
        let mut keys = 0;
        let mut args = call.args.iter().copied().enumerate();
        while let Some((i, word)) = args.next() {
            if !call.known(i) {
                self.unsure(Reason::Ambiguous);
            }
            match word {
                "-w" | "--write" => change = true,
                "-p" | "--load" | "-f" => {
                    change = true;
                    let path = args.next().map(|(_, s)| s).unwrap_or("/etc/sysctl.conf");
                    self.effect(
                        Cap::ReadFile,
                        if path == "-" {
                            Target::Stdin
                        } else {
                            Target::Path(path)
                        },
                    );
                }
                "--system" => {
                    change = true;
                    self.effect(Cap::ReadDir, Target::Path("/etc/sysctl.d"));
                }
                "-n" | "-q" | "-e" | "--values" => (),
                "-a" | "--all" => keys += 1,
                s if s.starts_with("--load=") => {
                    change = true;
                    self.effect(Cap::ReadFile, Target::Path(&s[7..]));
                }
                s if s.starts_with('-') => self.unsure(Reason::Unsupported),
                s => {
                    keys += 1;
                    change |= s.contains('=');
                }
            }
        }
        if change {
            self.effect(Cap::WriteFile, Target::None);
            ShellState::KernelChange
        } else {
            if keys == 0 {
                self.unsure(Reason::Ambiguous);
            }
            self.effect(Cap::ReadMeta, Target::None);
            ShellState::Probe("query kernel or hardware settings")
        }
    }

    fn mapfile(&mut self, call: Call<'a, '_>) -> ShellState<'a> {
        let mut args = call.args.iter().copied();
        let mut fd = 0;
        let mut callback = false;
        let mut name = "MAPFILE";
        while let Some(item) = args.next() {
            match item {
                "-t" => (),
                "-u" => match args.next().and_then(|x| x.parse().ok()) {
                    Some(n) => fd = n,
                    None => self.unsure(Reason::Ambiguous),
                },
                "-C" => {
                    callback = true;
                    self.effect(Cap::RunScript, Target::None);
                    args.next();
                    self.unsure(Reason::Unsupported);
                }
                s if variable(s) && args.len() == 0 => name = s,
                _ => self.unsure(Reason::Unsupported),
            }
        }
        self.effect(
            Cap::ReadFile,
            if fd == 0 { Target::Stdin } else { Target::None },
        );
        self.effect(Cap::SetEnv, Target::None);
        ShellState::Mapfile { name, fd, callback }
    }

    fn dialog(&mut self, call: Call<'a, '_>) -> ShellState<'a> {
        let mut args = call.args.iter().copied();
        let mut fd = 2;
        let mut widget = None;
        let password = call
            .args
            .iter()
            .any(|s| matches!(*s, "--passwordbox" | "--passwordform"));
        while let Some(item) = args.next() {
            match item {
                "--no-shadow" | "--clear" | "--keep-tite" | "--no-collapse" | "--colors"
                | "--defaultno" => (),
                "--stdout" => fd = 1,
                "--stderr" => fd = 2,
                "--output-fd" => match args.next().and_then(|x| x.parse().ok()) {
                    Some(n) => fd = n,
                    None => self.unsure(Reason::Ambiguous),
                },
                "--title" | "--backtitle" | "--ok-label" | "--cancel-label" | "--no-button"
                | "--yes-button" => {
                    if args.next().is_none() {
                        self.unsure(Reason::Ambiguous);
                    }
                }
                "--msgbox" | "--yesno" | "--passwordbox" | "--inputbox" | "--menu"
                | "--radiolist" => {
                    widget = Some(item);
                    let required = if matches!(item, "--menu" | "--radiolist") {
                        5
                    } else {
                        3
                    };
                    let mut count = 0;
                    for arg in args.by_ref() {
                        if arg == "--and-widget" {
                            widget = None;
                            break;
                        }
                        if arg.starts_with("--") {
                            self.unsure(Reason::Unsupported);
                        }
                        count += 1;
                    }
                    if count < required {
                        self.unsure(Reason::Ambiguous);
                    }
                }
                _ => self.unsure(Reason::Unsupported),
            }
        }
        if widget.is_none() {
            self.unsure(Reason::Ambiguous);
        }
        self.effect(Cap::ReadFile, Target::Stdin);
        ShellState::Dialog {
            widget: widget.unwrap_or("unknown"),
            fd,
            password,
        }
    }
}
