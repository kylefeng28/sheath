//! Apply shared effects to symbolic paths. No filesystem or process probes.
use super::super::Risk::*;
use super::{Context, Output, Value, Walker};
use crate::analysis::{Analysis, Archive, Cap, Certainty, Effect, Op, Reason, Stream, Target};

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
    fn transfer_source(&mut self, path: &str) -> Option<Value> {
        if crate::analysis::detectors::transfer::sensitive(path) {
            Some(self.read_file(path))
        } else {
            self.files.get(path).cloned()
        }
    }

    fn scratch(&mut self, spec: crate::analysis::Temporary<'_>, ctx: Context) -> Output {
        self.scratch += 1;
        let path = spec.symbolic_path(self.scratch, |p| self.scope.path(p));
        if !spec.dry_run {
            if let Some(op) = self.plan.operations.last_mut()
                && let Some(effect) = op
                    .effects
                    .iter_mut()
                    .find(|e| !e.redirect && matches!(e.cap, Cap::CreateDir | Cap::WriteFile))
            {
                op.scratch_target = true;
                effect.target_kind = "path";
                effect.target = Some(path.clone());
            }
            self.plan.action(Low, spec.label(), &path, ctx.conditional);
        }
        Output::data(Value {
            symbolic: true,
            ..Value::literal(path)
        })
    }

    pub(super) fn invalidate_files(&mut self, result: &Analysis<'_>, matched: bool) {
        for &Effect { cap, target, .. } in &result.effects {
            if matches!(result.op, Op::Git(_)) {
                // Git effects describe repository scopes, not exact replaced files.
                continue;
            }
            let Some(path) = target.path() else { continue };
            if matched && path.contains("{}") {
                continue;
            }
            let path = self.scope.path(&path);
            if cap == Cap::WriteFile
                || matches!(cap, Cap::DeleteFile | Cap::DeleteDir) && result.op != Op::Find
            {
                self.files.remove(&path);
            }
        }
    }

    // Recover only exact streams already present in the review. Real files,
    // subprocesses and archive members are never opened here.
    fn transform_bytes(
        &mut self,
        result: &Analysis<'_>,
        input: &Value,
        operation: Stream,
        ctx: Context,
    ) -> Output {
        let mut origins = Vec::new();
        let mut value = Value::unknown("runtime");
        let mut files = Vec::new();
        let mut stdin = false;
        for effect in &result.effects {
            if effect.cap != Cap::ReadFile {
                continue;
            }
            match effect.target {
                Target::Path(path) => {
                    let file = self.read_file(&self.scope.path(path));
                    value.inherit(&file);
                    origins.extend(file.origin);
                    files.push(file);
                }
                Target::Stdin => stdin = true,
                _ => {}
            }
        }
        if files.is_empty() || stdin {
            value.inherit(input);
            origins.extend(input.origin);
        }
        let source = match files.as_slice() {
            [] => Some(input),
            [file] if !stdin => Some(file),
            _ => None,
        };
        if let Stream::Decode(decoder) = operation {
            if let Some(source) = source
                && result.uncertainty.is_empty()
            {
                match self.plan.provenance.recover(decoder, source) {
                    Ok(mut recovered) => {
                        recovered.inherit(source);
                        value = recovered;
                    }
                    Err(reason) => self.plan.warn(reason),
                }
            } else {
                self.plan
                    .warn("Analysis incomplete: ambiguous decoder input or options");
            }
        }
        value.possible |= ctx.conditional || origins.len() > 1;
        value.trace.decoded |= !matches!(operation, Stream::Compress | Stream::Tar);
        self.plan
            .provenance
            .transform(&mut value, operation.provenance(), origins);
        self.plan.link_values(value.origin.as_slice());
        self.invalidate_files(result, false);
        let mut redirected = false;
        for effect in &result.effects {
            if effect.cap != Cap::WriteFile {
                continue;
            }
            let Some(path) = effect.target.path() else {
                continue;
            };
            let dest = self.scope.path(&path);
            self.files.restore(&dest, Some(value.clone()));
            redirected = true;
        }
        if redirected {
            Output::default()
        } else {
            Output::data(value)
        }
    }

    // Use the same rendering for direct and wrapped invocations. All option
    // parsing has already happened in the shared command decoders.
    pub(super) fn describe(&mut self, result: &Analysis<'_>, text: &str, ctx: Context) -> bool {
        for label in result.op.filter_actions() {
            self.plan.action(High, label, text, ctx.conditional);
        }
        let Some((risk, label)) = result.action() else {
            return false;
        };
        let detail = match result.op {
            Op::Archive(Archive::Extract { file, dir }) => {
                format!("{} into {}", self.scope.path(file), self.scope.path(dir))
            }
            Op::Link { from, to, symbolic } => {
                let source = if symbolic {
                    from.to_owned()
                } else {
                    self.scope.path(from)
                };
                format!("{source} -> {}", self.scope.path(to))
            }
            Op::Execute => text.strip_prefix("exec ").unwrap_or(text).to_owned(),
            _ => text.to_owned(),
        };
        if result
            .uncertainty
            .iter()
            .any(|reason| *reason != Reason::Runtime)
        {
            let warning = match result.op {
                Op::Archive(_) | Op::Compression(_) => "archive options require review",
                Op::DecodeBytes(_) => "decoder options require review",
                Op::Wrapper(_) => "child command requires review",
                _ => "options require review",
            };
            self.plan.action(High, warning, text, ctx.conditional);
        }
        let details = if matches!(result.op, Op::Compression(_)) && result.has(Cap::DeleteFile) {
            vec!["removes original input files".into()]
        } else {
            Vec::new()
        };
        self.plan
            .detailed(risk, label, &detail, ctx.conditional, details);
        true
    }

    pub(super) fn apply(
        &mut self,
        result: &Analysis<'_>,
        input: &Value,
        text: &str,
        ctx: Context,
        execution_reported: bool,
    ) -> Option<Output> {
        let uncertain = result.uncertainty.iter().any(|r| *r != Reason::Runtime);
        if (execution_reported && matches!(result.op, Op::Script(_) | Op::Execute))
            || self.describe(result, text, ctx)
        {
            if let Some(stream) = result.stream() {
                return Some(self.transform_bytes(result, input, stream, ctx));
            }
            let transfer = match result.op {
                Op::Link {
                    from,
                    to,
                    symbolic: false,
                } => Some((from, to)),
                Op::Install { .. } => {
                    let mut sources = result.effects.iter().filter_map(|effect| {
                        match (effect.cap, effect.target) {
                            (Cap::ReadFile, Target::Path(source)) => Some(source),
                            _ => None,
                        }
                    });
                    let dest = result.effects.iter().find_map(|effect| {
                        match (effect.cap, effect.target) {
                            (Cap::WriteFile, Target::Path(dest)) => Some(dest),
                            _ => None,
                        }
                    });
                    sources
                        .next()
                        .zip(dest)
                        .filter(|_| sources.next().is_none())
                }
                _ => None,
            }
            .map(|(from, to)| {
                (
                    self.transfer_source(&self.scope.path(from)),
                    self.scope.path(to),
                )
            });
            self.invalidate_files(result, false);
            if let Some((mut original, dest)) = transfer {
                if let Some(value) = &mut original {
                    value.possible |= ctx.conditional;
                    self.plan.provenance.step(
                        value,
                        if matches!(result.op, Op::Install { .. }) {
                            "install"
                        } else {
                            "link"
                        },
                    );
                    self.plan.link_values(value.origin.as_slice());
                }
                self.files.restore(&dest, original);
            }
            for child in &result.children {
                self.nested(child, false, ctx.branch());
            }
            return Some(runtime());
        }
        let mut warn = |label| self.plan.action(High, label, text, ctx.conditional);
        match result.op {
            Op::Plain | Op::Utility(_) => return None,
            Op::Package(scope) => {
                self.package(result, scope, text, ctx);
                return Some(runtime());
            }
            Op::Tee => {
                for effect in &result.effects {
                    if let Target::Path(file) = effect.target
                        && matches!(effect.cap, Cap::WriteFile | Cap::AppendFile)
                    {
                        let path = self.scope.path(file);
                        let (risk, label) = effect.cap.action().unwrap();
                        self.plan.action(risk, label, &path, ctx.conditional);
                        self.emit(
                            Output::data(input.clone()),
                            Some(path),
                            effect.cap == Cap::AppendFile,
                        );
                    }
                }
                return Some(Output::data(input.clone()));
            }
            Op::Transfer { from, to, moving } => {
                let source = self.scope.path(from);
                let dest = self.scope.path(to);
                let mut original = self.read_file(&source);
                self.invalidate_files(result, false);
                original.possible |= ctx.conditional;
                self.plan
                    .provenance
                    .step(&mut original, if moving { "move" } else { "copy" });
                self.plan.link_values(original.origin.as_slice());
                self.files.restore(&dest, Some(original));
                self.plan.action(
                    Medium,
                    if moving { "move" } else { "copy" },
                    &format!("{source} -> {dest}"),
                    ctx.conditional,
                );
                return Some(Output::default());
            }
            Op::HostOs => return Some(Output::data(Value::literal(&self.plan.platform.os))),
            Op::HostArch => return Some(Output::data(Value::literal(&self.plan.platform.arch))),
            Op::Runtime if uncertain => warn("options require review"),
            Op::Filter { .. } => return Some(self.filter(result, input)),
            Op::Download {
                url,
                output,
                upload,
            } => {
                if upload {
                    warn(result.op.label().unwrap());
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
                self.invalidate_files(result, false);
                if let Some(url) = url
                    && !upload
                    && !uncertain
                {
                    if let Some(path) = result.response_headers {
                        self.plan
                            .action(Medium, "write response headers", path, ctx.conditional);
                        if !matches!(path, "-" | "/dev/stdout" | "/dev/stderr") {
                            let mut headers = Value {
                                source: Some(url.to_owned()),
                                possible: ctx.conditional,
                                ..Value::unknown("response headers")
                            };
                            let inputs = self
                                .plan
                                .operations
                                .last()
                                .into_iter()
                                .flat_map(|op| op.provenance.iter().copied());
                            self.plan.provenance.transform(
                                &mut headers,
                                "response headers",
                                inputs,
                            );
                            self.plan.link_values(headers.origin.as_slice());
                            self.files.restore(&self.scope.path(path), Some(headers));
                        }
                    }
                    let body = self.download(
                        url,
                        output,
                        if result.uncertainty.is_empty() {
                            ctx
                        } else {
                            ctx.branch()
                        },
                    );
                    if result.write_status {
                        self.plan
                            .action(Low, "report HTTP status", url, ctx.conditional);
                        if output.is_some() {
                            return Some(runtime());
                        }
                    }
                    return Some(body);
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
            Op::Temp(spec) => {
                if uncertain {
                    warn("mktemp options require review");
                }
                return Some(self.scratch(spec, ctx));
            }
            Op::Date if uncertain || result.has(Cap::SetClock) => {
                warn(Cap::SetClock.action().unwrap().1)
            }
            Op::Stat
                if result
                    .uncertainty
                    .iter()
                    .any(|r| matches!(r, Reason::Unsupported | Reason::Ambiguous)) =>
            {
                warn("stat options require review")
            }
            Op::Ps if uncertain => warn("ps options require review"),
            Op::Kill if result.has(Cap::Signal) => warn(Cap::Signal.action().unwrap().1),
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
                if result.has(Cap::WriteFile) {
                    warn("write search results");
                }
                if result.has(Cap::DeleteFile) {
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
            _ => {}
        }
        self.invalidate_files(result, false);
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
        self.invalidate_files(result, false);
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
        if !matched && matches!(child.result.op, Op::Transfer { .. }) {
            self.apply(&child.result, &Value::default(), &text, ctx, false);
            return;
        }
        self.invalidate_files(&child.result, matched);
        if self.describe(&child.result, &text, ctx) {
            for nested in &child.result.children {
                self.nested(nested, matched, ctx);
            }
            return;
        }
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
        if let Op::Temp(spec) = child.result.op {
            if !spec.dry_run {
                self.plan.action(Low, spec.label(), &text, ctx.conditional);
            }
            return;
        }
        if child.result.op.filter_actions().next().is_some() {
            return;
        }
        for effect in &child.result.effects {
            if matched && matches!(effect.cap, Cap::DeleteFile | Cap::DeleteDir) {
                continue;
            }
            if let Some((risk, label)) = effect.cap.action() {
                self.plan.action(risk, label, &text, ctx.conditional);
            }
        }
        for nested in &child.result.children {
            self.nested(nested, matched, ctx);
        }
    }
}
