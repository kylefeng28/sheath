use super::{
    Analysis, Call, Cap, Child, Op, Reason, Rule, Rules, Syntax, Target, TempParent, decode,
};

impl<'a> Analysis<'a> {
    pub(super) fn posix(&mut self, syntax: Syntax, call: Call<'a, '_>) {
        let args = call.args;
        match syntax {
            Syntax::Ps => {
                self.op = Op::Ps;
                self.effect(Cap::ReadMeta, Target::None);
                let mut words = args.iter().copied();
                while let Some(arg) = words.next() {
                    match arg {
                        "-p" | "-o" | "-O" | "-U" | "-u" | "-t" | "-G" | "-g" | "--pid"
                        | "--format" => {
                            if words.next().is_none() {
                                self.unsure(Reason::Ambiguous);
                            }
                        }
                        s if s.starts_with('-')
                            && s[1..].chars().all(|c| "aAceEfHjlmrSTuvwx".contains(c)) => {}
                        s if s.starts_with('-')
                            && s.ends_with('o')
                            && s[1..s.len() - 1].chars().all(|c| "ax".contains(c)) =>
                        {
                            if words.next().is_none() {
                                self.unsure(Reason::Ambiguous);
                            }
                        }
                        s if s.chars().all(|c| c.is_ascii_digit() || "aux,".contains(c)) => {}
                        _ => self.unsure(Reason::Unsupported),
                    }
                }
            }
            Syntax::Kill => {
                self.op = Op::Kill;
                let probe = call.known(0)
                    && (matches!(args, ["-0" | "-l" | "-L", ..])
                        || (call.known(1) && matches!(args, ["-s" | "-n", "0", ..])));
                if probe {
                    self.effect(Cap::ReadMeta, Target::None);
                } else {
                    let targets = match args {
                        ["-s" | "-n", _, rest @ ..] => rest,
                        [flag, rest @ ..] if flag.starts_with('-') => rest,
                        _ => args,
                    };
                    if targets.iter().all(|s| *s == "--") {
                        self.unsure(Reason::Ambiguous);
                        self.effect(Cap::Signal, Target::None);
                    }
                    for pid in targets.iter().filter(|s| **s != "--") {
                        self.effect(Cap::Signal, Target::Process(pid));
                    }
                }
            }
            Syntax::Shift => {
                self.op = Op::Shift(match args {
                    [] => Some(1),
                    [n] if call.known(0) => n.parse().ok(),
                    _ => None,
                });
                if self.op == Op::Shift(None) {
                    self.unsure(Reason::Ambiguous);
                }
            }
            Syntax::Mktemp => {
                let (mut directory, mut dry_run, mut flags) = (false, false, true);
                let (mut parent, mut template) = (TempParent::Implicit, None);
                let mut words = args.iter().copied().enumerate();
                while let Some((i, arg)) = words.next() {
                    if flags && call.known(i) && arg.starts_with('-') {
                        match arg {
                            "--" => flags = false,
                            "--directory" => directory = true,
                            "--dry-run" => dry_run = true,
                            "--quiet" => {}
                            flags
                                if flags.len() > 1
                                    && flags[1..].chars().all(|c| "duq".contains(c)) =>
                            {
                                directory |= flags.contains('d');
                                dry_run |= flags.contains('u');
                            }
                            "-p" => {
                                if let Some((_, path)) = words.next() {
                                    parent = TempParent::Path(path);
                                } else {
                                    self.unsure(Reason::Ambiguous);
                                }
                            }
                            "-t" | "--tmpdir" => parent = TempParent::System,
                            s if s.starts_with("--tmpdir=") => {
                                parent = TempParent::Path(&s["--tmpdir=".len()..])
                            }
                            _ => self.unsure(Reason::Unsupported),
                        }
                    } else if template.replace(arg).is_some() {
                        self.unsure(Reason::Ambiguous);
                    }
                }
                self.op = Op::Temp(Temporary {
                    directory,
                    dry_run,
                    parent,
                    template,
                });
                if !dry_run {
                    self.effect(
                        if directory {
                            Cap::CreateDir
                        } else {
                            Cap::WriteFile
                        },
                        match parent {
                            TempParent::Path(path) => Target::Path(path),
                            TempParent::System => Target::None,
                            TempParent::Implicit => template.map_or(Target::None, Target::Path),
                        },
                    );
                }
            }
            _ => unreachable!(),
        }
    }

    pub(super) fn child(
        &mut self,
        rules: Rules<'a>,
        call: Call<'a, '_>,
        start: usize,
        end: usize,
        depth: usize,
    ) {
        self.effect(Cap::RunCommand, Target::None);
        if start >= end || !call.known(start) {
            self.unsure(Reason::Ambiguous);
            return;
        }
        let tool = call.args[start];
        let name = rules.tool_name(tool).unwrap_or(tool);
        let args = &call.args[start + 1..end];
        let result = decode(
            rules,
            Call {
                tool: name,
                args,
                symbolic: call.symbolic.get(start + 1..end).unwrap_or_default(),
            },
            depth + 1,
        );
        self.children.push(Child {
            args_start: start + 1,
            tool,
            args: args.to_vec(),
            result,
        });
    }

    pub(super) fn wrapper(&mut self, rules: Rules<'a>, call: Call<'a, '_>, depth: usize) {
        if call.tool == "setpriv" {
            self.op = Op::Wrapper(super::Wrapper::Identity);
            if let Some(start) = self.setpriv(call) {
                self.child(rules, call, start, call.args.len(), depth);
            } else {
                self.effect(Cap::RunCommand, Target::None);
                self.unsure(Reason::Ambiguous);
            }
            return;
        }
        self.op = Op::Wrapper(if call.tool == "sudo" {
            super::Wrapper::Elevated
        } else {
            super::Wrapper::Command
        });
        let mut i = 0;
        while let Some(&arg) = call.args.get(i) {
            if !call.known(i) {
                break;
            }
            match (call.tool, arg) {
                (_, "--") => {
                    i += 1;
                    break;
                }
                ("env", "-i" | "--ignore-environment")
                | ("command", "-p")
                | ("sudo", "-n" | "-E") => i += 1,
                ("env", "-u")
                | ("sudo", "-u" | "-g")
                | ("nice" | "xargs", "-n")
                | ("xargs", "-I" | "-P") => i += 2,
                ("env", s) if !s.starts_with('-') && s.contains('=') => i += 1,
                ("xargs", "-0" | "-r") => i += 1,
                (_, s) if s.starts_with('-') || call.tool == "nono" => {
                    self.unsure(Reason::Unsupported);
                    self.effect(Cap::RunCommand, Target::None);
                    return;
                }
                _ => break,
            }
        }
        self.child(rules, call, i, call.args.len(), depth);
    }

    // Stop at the first unbound option. A guessed operand must never become
    // a trusted executable, even when some identity options were recognized.
    fn setpriv(&mut self, call: Call<'a, '_>) -> Option<usize> {
        let mut args = call.args.iter().copied().enumerate();
        let (mut uid, mut gid, mut groups) = (None, None, None);
        let mut start = None;
        while let Some((i, word)) = args.next() {
            if !call.known(i) {
                return None;
            }
            if word == "--" || !word.starts_with('-') {
                start = Some(i + usize::from(word == "--"));
                break;
            }
            let (flag, attached) = word
                .split_once('=')
                .map_or((word, None), |(k, v)| (k, Some(v)));
            let mut value = || {
                attached
                    .or_else(|| {
                        let (i, value) = args.next()?;
                        (call.known(i) && !value.starts_with('-')).then_some(value)
                    })
                    .filter(|v| !v.is_empty() && !v.starts_with('-'))
            };
            match flag {
                "--reuid" | "--ruid" | "--euid" if uid.is_none() => uid = Some(value()?),
                "--regid" | "--rgid" | "--egid" if gid.is_none() => gid = Some(value()?),
                "--groups" if groups.is_none() => groups = Some(value()?),
                "--clear-groups" | "--init-groups" | "--keep-groups"
                    if groups.is_none() && attached.is_none() =>
                {
                    groups = Some(flag)
                }
                "--no-new-privs" if attached.is_none() => {}
                _ => {
                    self.unsure(Reason::Unsupported);
                    return None;
                }
            }
        }
        if gid.is_some() && groups.is_none() {
            return None;
        }
        for (kind, value) in [("uid", uid), ("gid", gid), ("groups", groups)] {
            if let Some(value) = value {
                self.effect(Cap::ChangeIdentity, Target::Account(kind, value));
            }
        }
        start
    }

    pub(super) fn find(
        &mut self,
        rules: Rules<'a>,
        rule: &'a Rule,
        caps: &[Cap],
        call: Call<'a, '_>,
        depth: usize,
    ) {
        self.op = Op::Find;
        let args = call.args;
        let mut i = 0;
        while matches!(
            args.get(i),
            Some(&("-H" | "-L" | "-P" | "-E" | "-X" | "-d" | "-s" | "-x" | "--"))
        ) {
            i += 1;
        }
        let start = i;
        while i < args.len() && !args[i].starts_with('-') && !matches!(args[i], "!" | "(") {
            i += 1;
        }
        let roots = &args[start..i];
        for &cap in caps {
            self.paths(cap, roots, rule);
        }
        let mut deleting = false;
        while i < args.len() {
            let arg = args[i];
            i += 1;
            match arg {
                "-name" | "-iname" | "-path" | "-ipath" | "-regex" | "-iregex" | "-printf"
                | "-type" | "-xtype" | "-mindepth" | "-maxdepth" | "-mtime" | "-atime"
                | "-ctime" | "-size" | "-group" | "-user" | "-uid" | "-gid" | "-perm"
                | "-links" | "-lname" | "-ilname" => i += 1,
                "-newer" | "-samefile" | "-fprint" | "-fprint0" | "-fls" | "-fprintf" => {
                    let cap = if matches!(arg, "-newer" | "-samefile") {
                        Cap::ReadMeta
                    } else {
                        Cap::WriteFile
                    };
                    self.effect(cap, args.get(i).map_or(Target::None, |p| Target::Path(p)));
                    i += if arg == "-fprintf" { 2 } else { 1 };
                }
                "-delete" => {
                    if !deleting {
                        self.paths(Cap::DeleteFile, roots, rule);
                        deleting = true;
                    }
                }
                "-exec" | "-execdir" | "-ok" | "-okdir" => {
                    let start = i;
                    while i < args.len()
                        && !(call.known(i)
                            && (args[i] == ";"
                                || (args[i] == "+" && i > start && args[i - 1] == "{}")))
                    {
                        i += 1;
                    }
                    self.child(rules, call, start, i, depth);
                    i += 1;
                }
                "!" | "(" | ")" | "-a" | "-o" | "-and" | "-or" | "-not" | "-xdev" | "-mount"
                | "-depth" | "-prune" | "-quit" | "-empty" | "-print" | "-print0" | "-ls"
                | "-true" | "-false" | "-readable" | "-writable" | "-executable" | "-nouser"
                | "-nogroup" => {}
                _ => self.unsure(Reason::Unsupported),
            }
            if i > args.len() {
                self.unsure(Reason::Ambiguous);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Temporary<'a> {
    directory: bool,
    pub dry_run: bool,
    parent: TempParent<'a>,
    template: Option<&'a str>,
}

impl Temporary<'_> {
    pub fn label(self) -> &'static str {
        match (self.dry_run, self.directory) {
            (true, _) => "preview scratch name",
            (false, true) => "create scratch directory",
            (false, false) => "create scratch file",
        }
    }
    pub fn symbolic_path(self, sequence: usize, resolve: impl Fn(&str) -> String) -> String {
        let parent = match self.parent {
            TempParent::Implicit => None,
            TempParent::System => Some("$UNPIPE_TMP".to_string()),
            TempParent::Path(dir) => Some(resolve(dir)),
        };
        let parent = parent.as_deref();
        let id = format!("tmp{}", sequence);
        match self.template {
            None => format!("{}/{id}", parent.unwrap_or("$UNPIPE_TMP")),
            Some(template) => {
                let mut path =
                    parent.map_or_else(|| resolve(template), |dir| format!("{dir}/{template}"));
                if let Some(start) = path.rfind("XXX") {
                    let end = start + 3;
                    let begin = path[..end].trim_end_matches('X').len();
                    path.replace_range(begin..end, &format!("⟦{id}⟧"));
                } else {
                    path.push_str(&format!(".⟦{id}⟧"));
                }
                path
            }
        }
    }
}
