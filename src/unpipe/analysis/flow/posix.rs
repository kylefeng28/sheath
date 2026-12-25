//! Apply shared effects to symbolic paths. No filesystem or process probes.
use super::super::Risk::*;
use super::{Context, Output, Value, Walker, arch, os};
use crate::analysis::{Analysis, Cap, Certainty, Effect, Op, Reason, Target, TempParent};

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
        parent: TempParent<'_>,
        template: Option<&str>,
        ctx: Context,
    ) -> Output {
        let parent = match parent {
            TempParent::Implicit => None,
            TempParent::System => Some("$UNPIPE_TMP".to_string()),
            TempParent::Path(dir) => Some(self.scope.path(dir)),
        };
        let parent = parent.as_deref();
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

    pub(super) fn inventory(&mut self, result: &Analysis<'_>, matched: bool) {
        for &Effect { cap, target, .. } in &result.effects {
            let generated;
            let path = match target {
                Target::Suffixed(path, suffix) => {
                    generated = format!("{path}{suffix}");
                    generated.as_str()
                }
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
                    self.downloads.remove(&path);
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
        input: &Value,
        text: &str,
        ctx: Context,
    ) -> Option<Output> {
        let uncertain = result.uncertainty.iter().any(|r| *r != Reason::Runtime);
        let has = |cap| result.effects.iter().any(|effect| effect.cap == cap);
        let mut warn = |label| self.plan.action(High, label, text, ctx.conditional);
        match result.op {
            Op::Plain => return None,
            Op::Compression(label) => {
                if uncertain {
                    warn("archive options require review");
                }
                self.inventory(result, false);
                let destructive = has(Cap::DeleteFile);
                let mut details = Vec::new();
                if destructive {
                    details.push("removes original input files".into());
                }
                self.plan.detailed(
                    if destructive { High } else { Medium },
                    label,
                    text,
                    ctx.conditional,
                    details,
                );
                return Some(Output::data(Value {
                    trace: input.trace,
                    source: input.source.clone(),
                    ..Value::unknown("runtime")
                }));
            }
            Op::Package(scope) => {
                self.package(result, scope, text, ctx);
                return Some(runtime());
            }
            Op::Transfer { from, to, moving } => {
                self.inventory(result, false);
                let source = self.scope.path(from);
                let dest = self.scope.path(to);
                self.plan.action(
                    Medium,
                    if moving { "move" } else { "copy" },
                    &format!("{source} -> {dest}"),
                    ctx.conditional,
                );
                return Some(Output::default());
            }
            Op::HostOs => return Some(Output::data(Value::literal(os()))),
            Op::HostArch => return Some(Output::data(Value::literal(arch()))),
            Op::Runtime if uncertain => warn("options require review"),
            Op::Filter { .. } => return Some(self.filter(result, text, input, ctx)),
            Op::DecodeBytes => {
                if uncertain {
                    warn("decoder options require review");
                }
                if has(Cap::WriteFile) {
                    warn("write decoded output");
                } else {
                    self.plan
                        .action(Medium, "decode data", text, ctx.conditional);
                }
                self.inventory(result, false);
                let mut value = Value::unknown("runtime");
                value.trace = input.trace;
                value.trace.decoded = true;
                value.source = input.source.clone();
                return Some(Output::data(value));
            }
            Op::Digest(file) => {
                self.inventory(result, false);
                return Some(Output::data(Value {
                    digest: Some(self.scope.path(file)),
                    ..Value::unknown("runtime")
                }));
            }
            Op::Download {
                url,
                output,
                upload,
            } => {
                if upload {
                    warn("possible upload");
                }
                if uncertain {
                    // Long headers can otherwise push the destination beyond the action excerpt.
                    let details = url
                        .into_iter()
                        .map(|url| format!("Endpoint · {}", super::excerpt(url)))
                        .collect();
                    self.plan.detailed(
                        High,
                        "network options require review",
                        text,
                        ctx.conditional,
                        details,
                    );
                }
                self.inventory(result, false);
                if let Some(url) = url
                    && !upload
                    && !uncertain
                {
                    return Some(self.download(
                        url,
                        output,
                        if result.uncertainty.is_empty() {
                            ctx
                        } else {
                            ctx.branch()
                        },
                    ));
                }
                return Some(runtime());
            }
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
            Op::Date if uncertain || has(Cap::SetClock) => warn("possible system clock change"),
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
                    self.scope.cwd = match result.effects[0].target {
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
                        .any(|effect| effect.cap == Cap::DeleteFile)
                    {
                        warn("remove matching files");
                    } else if nested.op != Op::Stat
                        || nested.uncertainty.contains(&Reason::UnknownTool)
                    {
                        warn("execute on matching files");
                    }
                }
            }
            Op::Lookup(tool) => {
                return Some(
                    if !tool.contains('/') && crate::plan::lookup(self.shell, tool).is_some() {
                        Output::test(true)
                    } else {
                        Output::default()
                    },
                );
            }
            Op::Wrapper { elevated } => {
                if uncertain {
                    warn("child command requires review");
                }
                warn(if elevated {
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

    fn package(
        &mut self,
        result: &Analysis<'_>,
        scope: crate::analysis::PackageScope,
        text: &str,
        ctx: Context,
    ) {
        self.inventory(result, false);
        let mut details = Vec::new();
        for effect in &result.effects {
            if let Some(label) = effect.cap.binary_label() {
                let qualifier = if effect.certainty == Certainty::Possible {
                    "possible "
                } else {
                    ""
                };
                details.push(format!("{qualifier}{label}"));
            }
        }
        let risk = if scope == crate::analysis::PackageScope::Query {
            Low
        } else {
            High
        };
        self.plan
            .detailed(risk, scope.label(), text, ctx.conditional, details);
    }

    fn nested(&mut self, child: &crate::analysis::Child<'_>, matched: bool, ctx: Context) {
        let text = format!("{} {}", child.tool, child.args.join(" "));
        if let Op::Package(scope) = child.result.op {
            self.package(&child.result, scope, &text, ctx);
            return;
        }
        self.inventory(&child.result, matched);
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
        for effect in &child.result.effects {
            let label = match effect.cap {
                Cap::DeleteFile | Cap::DeleteDir if !matched => "remove files",
                Cap::WriteFile | Cap::AppendFile | Cap::CreateDir => "modify files",
                Cap::SetClock => "possible system clock change",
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
