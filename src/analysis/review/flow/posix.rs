//! Apply shared effects to symbolic paths. No filesystem or process probes.
use super::super::Risk::*;
use super::{Context, Output, Value, Walker, arch, os};
use crate::analysis::{
    Analysis, Archive, Cap, Certainty, Effect, Metadata, Op, Reason, Service, Target, TempParent,
    Verification,
};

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
            self.downloads.get(path).cloned()
        }
    }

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
            if let Some(op) = self.plan.operations.last_mut()
                && let Some(effect) = op
                    .effects
                    .iter_mut()
                    .find(|e| !e.redirect && matches!(e.cap, Cap::CreateDir | Cap::WriteFile))
            {
                effect.target_kind = "path";
                effect.target = Some(path.clone());
            }
            let label = if directory {
                "create scratch directory"
            } else {
                "create scratch file"
            };
            self.plan.action(Low, label, &path, ctx.conditional);
        }
        Output::data(Value {
            symbolic: true,
            ..Value::literal(path)
        })
    }

    pub(super) fn invalidate_files(&mut self, result: &Analysis<'_>, matched: bool) {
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
            if cap == Cap::WriteFile
                || matches!(cap, Cap::DeleteFile | Cap::DeleteDir) && result.op != Op::Find
            {
                self.downloads.remove(&path);
            }
        }
    }

    // Recover only exact streams already present in the review. Real files,
    // subprocesses and archive members are never opened here.
    fn transform_bytes(
        &mut self,
        result: &Analysis<'_>,
        input: &Value,
        operation: &'static str,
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
        if matches!(
            operation,
            "base64_decode" | "hex_decode" | "gzip_decompress" | "zstd_decompress"
        ) {
            if let Some(source) = source
                && result.uncertainty.is_empty()
            {
                match self.plan.provenance.recover(operation, source) {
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
        value.trace.decoded |= matches!(
            result.op,
            Op::DecodeBytes | Op::Verification(Verification::Decode)
        ) || matches!(result.op,Op::Compression(label) if label.starts_with("decompress"));
        self.plan
            .provenance
            .transform(&mut value, operation, origins);
        self.plan.link_values(value.origin.as_slice());
        self.invalidate_files(result, false);
        let mut redirected = false;
        for effect in &result.effects {
            if effect.cap != Cap::WriteFile {
                continue;
            }
            let dest = match effect.target {
                Target::Path(path) => self.scope.path(path),
                Target::Suffixed(path, suffix) => self.scope.path(&format!("{path}{suffix}")),
                _ => continue,
            };
            self.downloads.restore(&dest, Some(value.clone()));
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
    fn describe(&mut self, result: &Analysis<'_>, text: &str, ctx: Context) -> bool {
        let mut detail = String::new();
        let risk = match result.op {
            Op::Archive(Archive::Extract { file, dir }) => {
                detail = format!("{} into {}", self.scope.path(file), self.scope.path(dir));
                Medium
            }
            Op::Archive(Archive::Inspect)
            | Op::Service(Service::Query)
            | Op::Metadata(Metadata::Inspect) => Low,
            Op::Link { from, to, symbolic } => {
                let source = if symbolic {
                    from.to_owned()
                } else {
                    self.scope.path(from)
                };
                detail = format!("{source} -> {}", self.scope.path(to));
                Medium
            }
            Op::Execute => {
                detail = text.strip_prefix("exec ").unwrap_or(text).to_owned();
                High
            }
            Op::Service(_)
            | Op::Script(_)
            | Op::Metadata(Metadata::Clear | Metadata::Delete(_) | Metadata::Set(_)) => High,
            Op::Archive(_) | Op::Metadata(_) | Op::Install { .. } | Op::Verification(_) => Medium,
            _ => return false,
        };
        if result
            .uncertainty
            .iter()
            .any(|reason| *reason != Reason::Runtime)
        {
            let warning = if matches!(result.op, Op::Archive(_)) {
                "archive options require review"
            } else {
                "options require review"
            };
            self.plan.action(High, warning, text, ctx.conditional);
        }
        self.plan.action(
            risk,
            result.op.label().unwrap(),
            if detail.is_empty() { text } else { &detail },
            ctx.conditional,
        );
        true
    }

    pub(super) fn apply(
        &mut self,
        result: &Analysis<'_>,
        input: &Value,
        text: &str,
        name: &str,
        ctx: Context,
    ) -> Option<Output> {
        let uncertain = result.uncertainty.iter().any(|r| *r != Reason::Runtime);
        let has = |cap| result.effects.iter().any(|effect| effect.cap == cap);
        if self.describe(result, text, ctx) {
            if matches!(result.op, Op::Verification(Verification::Decode)) {
                return Some(self.transform_bytes(result, input, "openssl_decode", ctx));
            }
            if matches!(result.op, Op::Archive(Archive::Stream)) {
                return Some(self.transform_bytes(result, input, "tar_extract", ctx));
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
                self.downloads.restore(&dest, original);
            }
            for child in &result.children {
                self.nested(child, false, ctx.branch());
            }
            return Some(runtime());
        }
        let mut warn = |label| self.plan.action(High, label, text, ctx.conditional);
        match result.op {
            Op::Plain => return None,
            Op::Compression(label) => {
                if uncertain {
                    warn("archive options require review");
                }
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
                let operation = match label {
                    "inspect archive" | "extract archive" => {
                        self.invalidate_files(result, false);
                        return Some(runtime());
                    }
                    label if label.starts_with("decompress") => match name {
                        "gzip" | "gunzip" | "zcat" => "gzip_decompress",
                        "zstd" | "unzstd" | "zstdcat" => "zstd_decompress",
                        "xz" | "unxz" | "xzcat" => "xz_decompress",
                        "bzip2" | "bunzip2" | "bzcat" => "bzip2_decompress",
                        _ => "decompress",
                    },
                    _ => "compress",
                };
                return Some(self.transform_bytes(result, input, operation, ctx));
            }
            Op::Package(scope) => {
                self.package(result, scope, text, ctx);
                return Some(runtime());
            }
            Op::Transfer { from, to, moving } => {
                let source = self.scope.path(from);
                let dest = self.scope.path(to);
                let mut original = self.transfer_source(&source);
                self.invalidate_files(result, false);
                if let Some(value) = &mut original {
                    value.possible |= ctx.conditional;
                    self.plan
                        .provenance
                        .step(value, if moving { "move" } else { "copy" });
                    self.plan.link_values(value.origin.as_slice());
                }
                self.downloads.restore(&dest, original);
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
                let operation = match name {
                    "base64" | "base64decode" => "base64_decode",
                    "xxd" => "hex_decode",
                    _ => "decode",
                };
                return Some(self.transform_bytes(result, input, operation, ctx));
            }
            Op::Digest(file) => {
                self.invalidate_files(result, false);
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
                self.invalidate_files(result, false);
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
                warn(if matches!(name, "flock" | "lockf") {
                    "lock and run command"
                } else if elevated {
                    "privilege escalation"
                } else {
                    "launch another command"
                });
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
