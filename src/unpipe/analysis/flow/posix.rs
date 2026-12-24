//! Model common installer utilities without probing processes or opening files.
use super::super::Risk::*;
use super::{Context, Output, Value, Walker};
use crate::operands::Syntax;

fn runtime() -> Output {
    Output::data(Value::unknown("runtime"))
}

pub(super) fn basename(args: &[&str]) -> Output {
    let args = args.strip_prefix(&["--"]).unwrap_or(args);
    let (path, suffix) = match args {
        [path] => (*path, ""),
        [path, suffix] => (*path, *suffix),
        ["-s", suffix, path] => (*path, *suffix),
        _ => return runtime(),
    };
    let base = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    let base = if base.is_empty() && path.starts_with('/') {
        "/"
    } else {
        base
    };
    let base = if suffix == base {
        base
    } else {
        base.strip_suffix(suffix).unwrap_or(base)
    };
    Output::data(Value::literal(base))
}

impl Walker<'_> {
    pub(super) fn shift(&mut self, args: &[&str]) -> Output {
        let count = match args {
            [] => 1,
            [n] if n.contains('⟦') => {
                for value in &mut self.scope.args {
                    *value = Value::unknown("argument");
                }
                return Output::default();
            }
            [n] if let Ok(n) = n.parse::<usize>() => n,
            _ => return Output::test(false),
        };
        if count > self.scope.args.len() {
            return Output::test(false);
        }
        self.scope.args.drain(..count);
        Output::test(true)
    }

    pub(super) fn date(&mut self, args: &[&str], ctx: Context) -> Output {
        let mut rest = args.iter().copied();
        while let Some(arg) = rest.next() {
            match arg {
                "-u" | "-R" | "-j" | "--utc" | "--universal" | "--iso-8601" => {}
                s if s.starts_with('+') || s.starts_with("--date=") => {}
                "-d" | "--date" => {
                    rest.next();
                }
                "-r" | "--reference" | "--file" => {
                    if let Some(file) = rest.next()
                        && !file.bytes().all(|b| b.is_ascii_digit())
                    {
                        self.plan.reads.insert(self.scope.path(file));
                    }
                }
                _ => {
                    self.plan.action(
                        High,
                        "possible system clock change",
                        &format!("date {}", args.join(" ")),
                        ctx.conditional,
                    );
                    break;
                }
            }
        }
        runtime()
    }

    pub(super) fn stat(&mut self, args: &[&str]) -> Output {
        let mut flags = true;
        let mut rest = args.iter().copied();
        while let Some(arg) = rest.next() {
            match arg {
                "--" if flags => flags = false,
                "-c" | "--format" | "--printf" if flags => {
                    rest.next();
                }
                "-f" if flags && rest.clone().next().is_some_and(|s| s.contains('%')) => {
                    rest.next();
                }
                s if flags && s.starts_with('-') => {}
                file => {
                    self.plan.reads.insert(self.scope.path(file));
                }
            }
        }
        runtime()
    }

    pub(super) fn mktemp(&mut self, args: &[&str], ctx: Context) -> Output {
        let mut directory = false;
        let mut parent = None;
        let mut template = None;
        let mut dry_run = false;
        let mut rest = args.iter().copied();
        while let Some(arg) = rest.next() {
            match arg {
                "-d" | "--directory" => directory = true,
                "-u" | "--dry-run" => dry_run = true,
                "-p" => parent = rest.next(),
                "--tmpdir" | "-t" => parent = Some("$UNPIPE_TMP"),
                "-q" | "--quiet" | "--" => {}
                s if s.starts_with("--tmpdir=") => parent = s.strip_prefix("--tmpdir="),
                s if s.starts_with('-') => {
                    self.plan.action(
                        High,
                        "mktemp options require review",
                        &args.join(" "),
                        ctx.conditional,
                    );
                    return runtime();
                }
                s => template = Some(s),
            }
        }
        self.scratch += 1;
        let id = format!("tmp{}", self.scratch);
        let path = match template {
            None => format!("{}/{id}", parent.unwrap_or("$UNPIPE_TMP")),
            Some(template) => {
                let mut path = parent.map_or_else(
                    || self.scope.path(template),
                    |dir| format!("{dir}/{template}"),
                );
                if let Some(start) = path.rfind("XXX") {
                    let end = start + 3;
                    let begin = path[..end].trim_end_matches('X').len();
                    path.replace_range(begin..end, &format!("⟦{id}⟧"));
                } else {
                    path.push_str(&format!(".⟦{id}⟧"));
                }
                path
            }
        };
        if !dry_run {
            let label = if directory {
                self.plan.dirs.insert(path.clone());
                "create scratch directory"
            } else {
                self.plan.writes.insert(path.clone());
                "create scratch file"
            };
            self.plan.action(Low, label, &path, ctx.conditional);
        }
        Output::data(Value::literal(path))
    }

    pub(super) fn find(&mut self, args: &[String], ctx: Context) -> Output {
        let (roots, _) = Syntax::Find
            .parse(args)
            .expect("find accepts arbitrary expressions");
        if roots.is_empty() {
            self.plan.reads.insert(self.scope.cwd.clone());
        } else {
            self.plan
                .reads
                .extend(roots.iter().map(|root| self.scope.path(root)));
        }
        let text = format!("find {}", args.join(" "));
        let mut rest = args.iter().map(String::as_str);
        while let Some(arg) = rest.next() {
            match arg {
                "-name" | "-iname" | "-path" | "-ipath" | "-regex" | "-iregex" | "-printf" => {
                    rest.next();
                }
                "-fprint" | "-fprint0" | "-fls" | "-fprintf" => {
                    if let Some(path) = rest.next() {
                        self.plan.writes.insert(self.scope.path(path));
                    }
                    self.plan
                        .action(High, "write search results", &text, ctx.conditional);
                }
                "-delete" => {
                    self.plan
                        .action(High, "delete matching files", &text, ctx.conditional)
                }
                "-exec" | "-execdir" | "-ok" | "-okdir" => {
                    let cmd: Vec<_> = rest
                        .by_ref()
                        .take_while(|s| !matches!(*s, ";" | "+"))
                        .collect();
                    match cmd.first().copied() {
                        Some("stat" | "/usr/bin/stat") => {
                            // The roots already cover find's matched paths.
                            let operands: Vec<_> = cmd[1..]
                                .iter()
                                .copied()
                                .filter(|arg| !arg.contains("{}"))
                                .collect();
                            self.stat(&operands);
                        }
                        Some("rm" | "/bin/rm" | "unlink" | "/usr/bin/unlink") => {
                            self.plan
                                .action(High, "remove matching files", &text, ctx.conditional)
                        }
                        _ => self.plan.action(
                            High,
                            "execute on matching files",
                            &text,
                            ctx.conditional,
                        ),
                    }
                }
                _ => {}
            }
        }
        runtime()
    }
}
