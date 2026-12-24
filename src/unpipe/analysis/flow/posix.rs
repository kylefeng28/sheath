//! Apply shared effects to symbolic paths. No filesystem or process probes.
use super::super::Risk::*;
use super::{Context, Output, Value, Walker};
use crate::analysis::{Analysis, Cap, Op, Reason, Target};

fn runtime() -> Output {
    Output::data(Value::unknown("runtime"))
}

fn basename(path: &str, suffix: &str) -> Output {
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
    fn scratch(
        &mut self,
        directory: bool,
        dry_run: bool,
        parent: Option<&str>,
        template: Option<&str>,
        ctx: Context,
    ) -> Output {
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
        Output::data(Value {
            symbolic: true,
            ..Value::literal(path)
        })
    }

    fn inventory(&mut self, result: &Analysis<'_>, matched: bool) {
        for &(cap, target) in &result.effects {
            let path = match target {
                Target::Path(path) | Target::Default(path) => path,
                _ => continue,
            };
            if matched && path.contains("{}") {
                continue;
            }
            let path = self.scope.path(path);
            match cap {
                Cap::ReadFile | Cap::ReadDir | Cap::ReadMeta => {
                    self.plan.reads.insert(path);
                }
                Cap::WriteFile | Cap::AppendFile => {
                    self.plan.writes.insert(path);
                }
                Cap::CreateDir => {
                    self.plan.dirs.insert(path);
                }
                Cap::DeleteFile | Cap::DeleteDir if result.op != Op::Find => {
                    self.plan.removes.insert(path);
                }
                _ => {}
            }
        }
    }

    pub(super) fn apply(
        &mut self,
        result: &Analysis<'_>,
        text: &str,
        ctx: Context,
    ) -> Option<Output> {
        let uncertain = result.uncertainty.iter().any(|r| *r != Reason::Runtime);
        let has = |cap| result.effects.iter().any(|(c, _)| *c == cap);
        let mut warn = |label| self.plan.action(High, label, text, ctx.conditional);
        match result.op {
            Op::Plain => return None,
            Op::Basename(path, suffix) => {
                return Some(if result.uncertainty.is_empty() {
                    basename(path, suffix)
                } else {
                    runtime()
                });
            }
            Op::Shift(count) => {
                let Some(count) = count else {
                    if result.uncertainty.contains(&Reason::Runtime) {
                        for value in &mut self.scope.args {
                            *value = Value::unknown("argument");
                        }
                        return Some(Output::default());
                    }
                    return Some(Output::test(false));
                };
                if count > self.scope.args.len() {
                    return Some(Output::test(false));
                }
                self.scope.args.drain(..count);
                return Some(Output::test(true));
            }
            Op::Temp {
                directory,
                dry_run,
                parent,
                template,
            } => {
                if uncertain {
                    warn("mktemp options require review");
                }
                return Some(self.scratch(directory, dry_run, parent, template, ctx));
            }
            Op::Date if uncertain => warn("possible system clock change"),
            Op::Stat
                if result
                    .uncertainty
                    .iter()
                    .any(|r| matches!(r, Reason::Unsupported | Reason::Ambiguous)) =>
            {
                warn("stat options require review")
            }
            Op::Ps if uncertain => warn("ps options require review"),
            Op::Kill if has(Cap::Signal) => warn("send process signal"),
            Op::Cd => {
                if uncertain || result.effects.len() != 1 {
                    warn("directory change requires review");
                    self.scope.cwd = "⟦cwd⟧".into();
                } else {
                    self.scope.cwd = match result.effects[0].1 {
                        Target::Default("~") => "$HOME".into(),
                        Target::Path(path) if path != "-" => self.scope.path(path),
                        _ => "⟦cwd⟧".into(),
                    };
                }
                return Some(Output::default());
            }
            Op::Find => {
                if has(Cap::WriteFile) {
                    warn("write search results");
                }
                if has(Cap::DeleteFile) {
                    warn("delete matching files");
                }
                if uncertain {
                    warn("find expression requires review");
                }
                for child in &result.children {
                    let nested = &child.result;
                    if nested
                        .effects
                        .iter()
                        .any(|(cap, _)| *cap == Cap::DeleteFile)
                    {
                        warn("remove matching files");
                    } else if nested.op != Op::Stat
                        || nested.uncertainty.contains(&Reason::UnknownTool)
                    {
                        warn("execute on matching files");
                    }
                }
            }
            Op::Wrapper => {
                warn(if text.starts_with("sudo ") {
                    "privilege escalation"
                } else {
                    "launch another command"
                });
            }
            _ => {}
        }
        self.inventory(result, false);
        for child in &result.children {
            self.nested(child, result.op == Op::Find, ctx.branch());
        }
        Some(runtime())
    }

    fn nested(&mut self, child: &crate::analysis::Child<'_>, matched: bool, ctx: Context) {
        self.inventory(&child.result, matched);
        let text = format!("{} {}", child.tool, child.args.join(" "));
        if child
            .result
            .uncertainty
            .iter()
            .any(|r| !matches!(r, Reason::Runtime | Reason::Platform))
        {
            self.plan.action(
                High,
                "child command requires review",
                &text,
                ctx.conditional,
            );
        }
        for &(cap, _) in &child.result.effects {
            let label = match cap {
                Cap::DeleteFile | Cap::DeleteDir if !matched => "remove files",
                Cap::WriteFile | Cap::AppendFile | Cap::CreateDir => "modify files",
                Cap::Signal => "send process signal",
                Cap::Network => "network request",
                Cap::RunScript => "execute code",
                _ => continue,
            };
            self.plan.action(High, label, &text, ctx.conditional);
        }
        for nested in &child.result.children {
            self.nested(nested, matched, ctx);
        }
    }
}
