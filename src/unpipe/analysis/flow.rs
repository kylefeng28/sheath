//! Bounded symbolic execution. Values are data, never source for another shell.
use super::{PipelineFindings, Plan, Risk::*, excerpt};
use crate::{
    analysis::{self, Call, Cap, Reason},
    policy::Policy,
};
use brush_core::Shell;
use brush_parser::{
    ast::{
        Command, CommandPrefixOrSuffixItem as Item, CompoundCommand as Block, CompoundList,
        IoFileRedirectKind as Kind, IoFileRedirectTarget as Target, IoRedirect, PipelineOperator,
        SimpleCommand,
    },
    word::{
        self, Parameter, ParameterExpr, ParameterTestType, SpecialParameter, WordPiece,
        WordPieceWithSource,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

mod filters;
mod posix;
mod printf;
mod utilities;

pub(super) fn os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "Darwin",
        "linux" => "Linux",
        other => other,
    }
}

pub(super) fn arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" if cfg!(target_os = "macos") => "arm64",
        other => other,
    }
}

use crate::analysis::{
    detectors,
    value::{Files, Provenance, Value},
};

#[derive(Clone, Default)]
struct Scope {
    vars: BTreeMap<String, Value>,
    args: Vec<Value>,
    locals: BTreeSet<String>,
    cwd: String,
}

impl Scope {
    fn path(&self, s: &str) -> String {
        if s == "." {
            return self.cwd.clone();
        }
        if s.starts_with(['/', '$', '~', '⟦']) || s == "-" {
            return s.to_owned();
        }
        format!(
            "{}/{}",
            self.cwd.trim_end_matches('/'),
            s.strip_prefix("./").unwrap_or(s)
        )
    }

    fn join(&mut self, other: &Self, graph: &mut Provenance) {
        self.locals.extend(other.locals.iter().cloned());
        for i in 0..self.args.len().max(other.args.len()) {
            if let Some(current) = self.args.get_mut(i) {
                current.join(other.args.get(i), "argument", graph);
            } else {
                let mut merged = Value::unknown("argument");
                merged.join(other.args.get(i), "argument", graph);
                self.args.push(merged);
            }
        }
        if self.cwd != other.cwd {
            self.cwd = "⟦cwd⟧".into();
        }
        for (key, v) in self.vars.iter_mut() {
            v.join(other.vars.get(key), key, graph);
        }
        for (key, v) in &other.vars {
            self.vars.entry(key.clone()).or_insert_with(|| {
                let mut merged = Value::unknown(key);
                merged.join(Some(v), key, graph);
                merged
            });
        }
    }
}

#[derive(Default)]
struct Output {
    printed: bool,
    returned: bool,
    value: Value,
    success: Option<bool>,
}

impl Output {
    fn data(value: Value) -> Self {
        Self {
            value,
            ..Self::default()
        }
    }
    fn test(success: bool) -> Self {
        Self {
            success: Some(success),
            ..Self::default()
        }
    }
}

#[derive(Default, Clone, Copy)]
struct Context {
    conditional: bool,
    capture: bool,
    depth: usize,
}

impl Context {
    fn branch(self) -> Self {
        Self {
            conditional: true,
            ..self
        }
    }
}

struct Walker<'a> {
    shell: &'a Shell,
    plan: &'a mut Plan,
    // Preserve the outer assignment for stages nested in $(...).
    assignment: Option<String>,
    scope: Scope,
    functions: BTreeMap<String, Rc<Block>>,
    downloads: Files,
    group_input: Option<(Value, String)>,
    remaining: usize,
    scratch: usize,
    exit_handlers: BTreeSet<String>,
}

pub(super) fn analyze(shell: &Shell, text: &str, plan: &mut Plan) {
    let mut walker = Walker {
        shell,
        plan,
        assignment: None,
        scope: Scope {
            cwd: "$PWD".into(),
            ..Scope::default()
        },
        functions: BTreeMap::new(),
        downloads: Files::default(),
        group_input: None,
        remaining: 10000,
        scratch: 0,
        exit_handlers: BTreeSet::new(),
    };
    walker.parse(text, Context::default());
    for name in std::mem::take(&mut walker.exit_handlers) {
        if let Some(body) = walker.functions.get(&name).cloned() {
            walker.block(&body, Context::default().branch());
        }
    }
    if walker.plan.provenance.incomplete {
        walker
            .plan
            .warn("Analysis incomplete: value or provenance limit reached");
    }
}

impl Walker<'_> {
    fn parse(&mut self, text: &str, ctx: Context) -> Output {
        if ctx.depth > 12 {
            self.plan.provenance.incomplete = true;
            self.plan
                .warn("Nested substitutions exceed the analysis limit");
            return Output::default();
        }
        let Ok(program) = self.shell.parse_string(text) else {
            self.plan
                .warn("Could not parse shell syntax. Analysis incomplete");
            return Output::default();
        };
        let mut result = Output::default();
        for list in &program.complete_commands {
            result = self.list(list, ctx);
        }
        result
    }

    fn list(&mut self, list: &CompoundList, ctx: Context) -> Output {
        let mut result = Output::default();
        for item in &list.0 {
            for (index, (op, pipeline)) in item.0.iter().enumerate() {
                if index > 0
                    && matches!(
                        (&op, result.success),
                        (PipelineOperator::And, Some(false)) | (PipelineOperator::Or, Some(true))
                    )
                {
                    continue;
                }
                let uncertain = index > 0 && result.success.is_none();
                let skipped = uncertain.then(|| (self.scope.clone(), self.downloads.clone()));
                let ctx = if uncertain { ctx.branch() } else { ctx };
                let mut input = Value::default();
                let previous = std::mem::take(&mut result);
                // Keep nested substitutions and separate pipelines independent,
                // even when their enclosing assignment has identical text.
                let mut group = PipelineFindings::default();
                let mut interrupted = false;
                for (stage, cmd) in pipeline.seq.iter().enumerate() {
                    if self.remaining == 0 || ctx.depth > 12 {
                        self.plan.provenance.incomplete = true;
                        self.plan
                            .warn("Analysis limit reached. Review remaining commands manually");
                        interrupted = true;
                        break;
                    }
                    self.remaining -= 1;
                    if stage > 0 {
                        self.plan.provenance.step(&mut input, "pipe");
                    }
                    let stage_ctx = Context {
                        capture: ctx.capture || stage + 1 < pipeline.seq.len(),
                        ..ctx
                    };
                    let before_pipeline = (pipeline.seq.len() > 1).then(|| self.scope.clone());
                    let next = match cmd {
                        Command::Simple(s) => self.simple(
                            s,
                            stage_ctx,
                            input,
                            stage.checked_sub(1).map(|idx| &pipeline.seq[idx]),
                            &mut group,
                        ),
                        Command::Function(f) => {
                            self.functions
                                .insert(f.fname.value.clone(), Rc::new(f.body.0.clone()));
                            if f.body.1.is_some() {
                                self.plan.warn("Function redirection requires review");
                            }
                            Output::default()
                        }
                        Command::Compound(b, r) => {
                            let mut output_path = None;
                            let mut append = false;
                            if let Some(r) = r {
                                let mut group = analysis::report::Operation {
                                    tool: "group".into(),
                                    conditional: ctx.conditional,
                                    ..Default::default()
                                };
                                for redirect in &r.0 {
                                    let path = self.redirect(redirect, ctx, false, &mut group);
                                    if matches!(
                                        redirect,
                                        IoRedirect::File(
                                            None | Some(1),
                                            Kind::Write | Kind::Clobber | Kind::Append,
                                            _
                                        ) | IoRedirect::OutputAndError(..)
                                    ) {
                                        output_path = path;
                                        append = matches!(
                                            redirect,
                                            IoRedirect::File(_, Kind::Append, _)
                                                | IoRedirect::OutputAndError(_, true)
                                        );
                                    }
                                }
                                self.plan.operations.push(group);
                            }
                            let mut prior = None;
                            if stage > 0 {
                                prior = self
                                    .group_input
                                    .replace((input, pipeline.seq[stage - 1].to_string()));
                            }
                            let output = self.block(
                                b,
                                Context {
                                    capture: stage_ctx.capture || output_path.is_some(),
                                    ..stage_ctx
                                },
                            );
                            if stage > 0 {
                                self.group_input = prior;
                            }
                            self.emit(output, output_path, append)
                        }
                    };
                    if let Some(scope) = before_pipeline {
                        self.scope = scope;
                    }
                    input = next.value.clone();
                    result = next;
                }
                if let Some((scope, files)) = skipped {
                    self.scope.join(&scope, &mut self.plan.provenance);
                    self.downloads.join(&files, &mut self.plan.provenance);
                }
                if !group.stages.is_empty() {
                    let source;
                    let original = if let Some(raw) = &self.assignment {
                        raw
                    } else {
                        source = pipeline
                            .seq
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(" | ");
                        &source
                    };
                    self.plan.finish_pipeline(group, original);
                }
                if interrupted {
                    return Output::default();
                }
                if ctx.capture && !previous.value.text.is_empty() {
                    if result.value.text.is_empty() {
                        result.value = previous.value;
                        result.printed = previous.printed;
                    } else if previous.printed && result.printed {
                        let mut joined = previous.value;
                        joined.append(result.value, &mut self.plan.provenance);
                        result.value = joined;
                    }
                }
                if result.returned {
                    if !uncertain && pipeline.seq.len() == 1 {
                        return result;
                    }
                    result.returned = false;
                    result.success = None;
                }
                if pipeline.bang {
                    result.success = result.success.map(|ok| !ok);
                }
                if uncertain
                    && matches!(
                        (&op, result.success),
                        (PipelineOperator::And, Some(true)) | (PipelineOperator::Or, Some(false))
                    )
                {
                    result.success = None;
                }
            }
        }
        result
    }

    fn optional_list(&mut self, list: &CompoundList, ctx: Context) {
        let before = self.scope.clone();
        let before_files = self.downloads.clone();
        self.list(list, ctx.branch());
        self.scope.join(&before, &mut self.plan.provenance);
        self.downloads
            .join(&before_files, &mut self.plan.provenance);
    }

    fn block(&mut self, block: &Block, ctx: Context) -> Output {
        let ctx = Context {
            depth: ctx.depth + 1,
            ..ctx
        };
        match block {
            Block::IfClause(b) => {
                let mut merged: Option<(Scope, Files)> = None;
                let mut result = Output::default();
                let mut fallthrough = true;
                for (condition, body) in std::iter::once((Some(&b.condition), &b.then)).chain(
                    b.elses
                        .iter()
                        .flatten()
                        .map(|c| (c.condition.as_ref(), &c.body)),
                ) {
                    let known = condition.map_or(Some(true), |c| self.list(c, ctx).success);
                    if known == Some(false) {
                        continue;
                    }
                    let before = self.scope.clone();
                    let before_files = self.downloads.clone();
                    let branch = if known.is_none() || merged.is_some() {
                        ctx.branch()
                    } else {
                        ctx
                    };
                    let next = self.list(body, branch);
                    if known == Some(true) && merged.is_none() {
                        return next;
                    }
                    // Fold each elif arm into one snapshot to bound memory.
                    let scope = std::mem::replace(&mut self.scope, before);
                    let files = std::mem::replace(&mut self.downloads, before_files);
                    if let Some((prior, prior_files)) = &mut merged {
                        result
                            .value
                            .join(Some(&next.value), "runtime", &mut self.plan.provenance);
                        prior.join(&scope, &mut self.plan.provenance);
                        prior_files.join(&files, &mut self.plan.provenance);
                    } else {
                        merged = Some((scope, files));
                        result.value = next.value;
                    }
                    if known == Some(true) {
                        fallthrough = false;
                        break;
                    }
                }
                if let Some((scope, files)) = merged {
                    if fallthrough {
                        if !result.value.text.is_empty() {
                            result
                                .value
                                .join(None, "runtime", &mut self.plan.provenance);
                        }
                        self.scope.join(&scope, &mut self.plan.provenance);
                        self.downloads.join(&files, &mut self.plan.provenance);
                    } else {
                        self.scope = scope;
                        self.downloads = files;
                    }
                }
                return result;
            }
            Block::CaseClause(b) => {
                let value = self.word(&b.value.value, ctx);
                let mut exact = value.known();
                for case in &b.cases {
                    let mut matched = false;
                    for pat in &case.patterns {
                        let expanded = self.word(&pat.value, ctx);
                        let p = expanded.text.as_str();
                        if !expanded.known() {
                            exact = false;
                        }
                        if p == "*" || p == value.text {
                            matched = true;
                        } else if let Some(prefix) = p.strip_suffix('*') {
                            matched |= value.text.starts_with(prefix);
                        } else if p.contains(['*', '?', '[', '$']) {
                            exact = false;
                        }
                    }
                    if exact && !matched {
                        continue;
                    }
                    if let Some(body) = &case.cmd {
                        if exact {
                            return self.list(body, ctx);
                        }
                        self.optional_list(body, ctx);
                    }
                }
            }
            Block::ForClause(b) => {
                for v in b.values.iter().flatten() {
                    self.word(&v.value, ctx);
                }
                self.optional_list(&b.body.list, ctx);
            }
            Block::WhileClause(b) | Block::UntilClause(b) => {
                let condition = self.list(&b.0, ctx);
                if condition.success != Some(matches!(block, Block::UntilClause(_))) {
                    self.optional_list(&b.1.list, ctx);
                }
            }
            Block::BraceGroup(b) => return self.list(&b.list, ctx),
            Block::Subshell(b) => {
                let saved = self.scope.clone();
                let result = self.list(&b.list, ctx);
                self.scope = saved;
                return result;
            }
            Block::ArithmeticForClause(b) => {
                self.plan.warn("Arithmetic loop not evaluated");
                self.optional_list(&b.body.list, ctx);
            }
            Block::ExtendedTest(b) => {
                use brush_parser::ast::ExtendedTestExpr;
                match &b.expr {
                    ExtendedTestExpr::UnaryTest(op, w) => {
                        let arg = self.word(&w.value, ctx);
                        return self.test(&[Value::literal(op.to_string()), arg], ctx);
                    }
                    ExtendedTestExpr::BinaryTest(op, l, r)
                        if matches!(op.to_string().as_str(), "=" | "==" | "!=") =>
                    {
                        let a = self.word(&l.value, ctx);
                        let b = self.word(&r.value, ctx);
                        if !b.text.contains(['*', '?', '[']) {
                            return self.test(&[a, Value::literal(op.to_string()), b], ctx);
                        }
                    }
                    _ => {}
                }
                let expression = block.to_string();
                if expression.contains("$(") || expression.contains('`') {
                    self.plan.action(
                        High,
                        "unresolved substitution in test",
                        &expression,
                        ctx.conditional,
                    );
                }
            }
            _ => self.plan.action(
                High,
                "unresolved shell expression",
                &block.to_string(),
                ctx.conditional,
            ),
        }
        Output::default()
    }

    fn word(&mut self, raw: &str, ctx: Context) -> Value {
        match word::parse(raw, &self.shell.parser_options()) {
            Ok(parts) => self.parts(&parts, ctx),
            Err(_) => {
                self.plan.warn("Could not parse an expansion");
                Value::unknown("word")
            }
        }
    }

    fn parts(&mut self, parts: &[WordPieceWithSource], ctx: Context) -> Value {
        let mut result = Value::default();
        for part in parts {
            let value = match &part.piece {
                WordPiece::AnsiCQuotedText(t) => printf::ansi(t),
                WordPiece::Text(t) | WordPiece::SingleQuotedText(t) => Value::literal(t),
                // Brush keeps the escape prefix in the AST. The shared decoder
                // expects argv, e.g. a literal semicolon terminating find -exec.
                WordPiece::EscapeSequence(t) => Value::literal(t.strip_prefix('\\').unwrap_or(t)),
                WordPiece::DoubleQuotedSequence(v) | WordPiece::GettextDoubleQuotedSequence(v) => {
                    self.parts(v, ctx)
                }
                WordPiece::ParameterExpansion(ParameterExpr::Parameter {
                    parameter,
                    indirect: false,
                }) => match parameter {
                    Parameter::Named(n) => {
                        self.scope
                            .vars
                            .get(n)
                            .cloned()
                            .unwrap_or_else(|| match n.as_str() {
                                "HOME" => Value::literal("$HOME"),
                                "PWD" => Value::literal(&self.scope.cwd),
                                _ => Value::reference(n),
                            })
                    }
                    Parameter::Special(SpecialParameter::PositionalParameterCount) => {
                        Value::literal(self.scope.args.len().to_string())
                    }
                    Parameter::Special(SpecialParameter::ProcessId) => Value::unknown("pid"),
                    Parameter::Positional(n) => self
                        .scope
                        .args
                        .get((*n as usize).wrapping_sub(1))
                        .cloned()
                        .unwrap_or_default(),
                    _ => Value::unknown("runtime"),
                },
                WordPiece::ParameterExpansion(ParameterExpr::UseDefaultValues {
                    parameter: Parameter::Named(n),
                    default_value,
                    test_type,
                    indirect: false,
                }) => {
                    // Never copy an inherited environment value into the report.
                    match self.scope.vars.get(n) {
                        Some(v)
                            if !v.text.is_empty()
                                || matches!(test_type, ParameterTestType::Unset) =>
                        {
                            v.clone()
                        }
                        None if n == "HOME" => Value::literal("$HOME"),
                        None if self.shell.env().get_str(n, self.shell).is_some() => {
                            Value::reference(n)
                        }
                        _ if ctx.depth < 12 => self.word(
                            default_value.as_deref().unwrap_or_default(),
                            Context {
                                depth: ctx.depth + 1,
                                ..ctx
                            },
                        ),
                        _ => Value::reference(n),
                    }
                }
                WordPiece::CommandSubstitution(body)
                | WordPiece::BackquotedCommandSubstitution(body) => {
                    let saved = self.scope.clone();
                    let mut output = self.parse(
                        body,
                        Context {
                            capture: true,
                            depth: ctx.depth + 1,
                            ..ctx
                        },
                    );
                    self.scope = saved;
                    output
                        .value
                        .text
                        .truncate(output.value.text.trim_end_matches('\n').len());
                    if output.value.text.is_empty() {
                        output.value = Value::unknown("runtime");
                    }
                    self.plan.provenance.step(&mut output.value, "substitution");
                    output.value
                }
                WordPiece::TildeExpansion(_) => Value::literal("$HOME"),
                _ => Value::unknown("runtime"),
            };
            result.append(value, &mut self.plan.provenance);
        }
        result
    }

    fn assign(&mut self, raw: &str, ctx: Context) {
        let Some((name, rhs)) = raw.split_once('=') else {
            return;
        };
        let outer = self.assignment.replace(raw.to_owned());
        let mut value = self.word(rhs, ctx);
        self.assignment = outer;
        if value.trace.numeric && rhs.contains("$'") {
            self.plan.decoded(raw, &value.text, ctx.conditional);
        }
        let name = if let Some(key) = name.strip_suffix('+') {
            let mut prefix = self
                .scope
                .vars
                .get(key)
                .cloned()
                .unwrap_or_else(|| Value::unknown(key));
            prefix.append(value, &mut self.plan.provenance);
            value = prefix;
            key
        } else {
            name
        };
        if value.symbolic && value.text == "⟦runtime⟧" {
            value.text = format!("⟦{name}⟧");
        }
        value.trace.assigned();
        self.plan.provenance.step(&mut value, "assignment");
        self.scope.vars.insert(name.into(), value);
    }

    fn redirect(
        &mut self,
        r: &IoRedirect,
        ctx: Context,
        filtered: bool,
        op: &mut analysis::report::Operation,
    ) -> Option<String> {
        let target = match r {
            IoRedirect::File(_, _, Target::Filename(w) | Target::Duplicate(w))
            | IoRedirect::OutputAndError(w, _)
            | IoRedirect::HereString(_, w) => {
                let v = self.word(&w.value, ctx);
                if v.text == "/dev/null" {
                    let mut device = |cap| {
                        op.effects
                            .push(analysis::report::Effect::redirect(cap, v.text.clone()))
                    };
                    match r {
                        IoRedirect::File(_, Kind::Read, _) => device(Cap::ReadFile),
                        IoRedirect::File(_, Kind::ReadAndWrite, _) => {
                            device(Cap::ReadFile);
                            device(Cap::WriteFile);
                        }
                        IoRedirect::File(_, Kind::Append, _)
                        | IoRedirect::OutputAndError(_, true) => device(Cap::AppendFile),
                        IoRedirect::File(_, Kind::Write | Kind::Clobber, _)
                        | IoRedirect::OutputAndError(_, false) => device(Cap::WriteFile),
                        _ => {}
                    }
                    return matches!(r, IoRedirect::File(None | Some(0), Kind::Read, _))
                        .then_some(v.text);
                }
                self.scope.path(&v.text)
            }
            IoRedirect::File(_, _, Target::ProcessSubstitution(_, sub)) => {
                self.list(&sub.list, ctx.branch());
                "process substitution".into()
            }
            _ => r.to_string(),
        };
        let mut effect = |cap| {
            op.effects
                .push(analysis::report::Effect::redirect(cap, target.clone()))
        };
        let (risk, label) = match r {
            IoRedirect::File(_, Kind::DuplicateOutput | Kind::DuplicateInput, _) => {
                return None;
            }
            IoRedirect::File(_, Kind::Read, _) => {
                effect(Cap::ReadFile);
                (Low, "read file")
            }
            IoRedirect::File(_, Kind::ReadAndWrite, _) => {
                effect(Cap::ReadFile);
                effect(Cap::WriteFile);
                (Medium, "open for reading and writing")
            }
            IoRedirect::File(_, Kind::Append, _) | IoRedirect::OutputAndError(_, true) => {
                effect(Cap::AppendFile);
                (Medium, "append file")
            }
            IoRedirect::HereDocument(..) | IoRedirect::HereString(..) => {
                op.uncertainty.push(Reason::Runtime);
                (High, "embedded input not evaluated")
            }
            _ => {
                effect(Cap::WriteFile);
                self.downloads.remove(&target);
                if filtered {
                    return Some(target);
                }
                (High, "write or replace file")
            }
        };

        self.plan.action(risk, label, &target, ctx.conditional);
        Some(target)
    }

    fn piped_shell(&mut self, text: &str, producer: &str, input: &Value, ctx: Context) {
        if let Some(op) = self.plan.operations.last_mut() {
            op.findings.push(analysis::FindingKind::ShellPipe);
            if input.remote()
                && !op
                    .findings
                    .contains(&analysis::FindingKind::DownloadExecution)
            {
                op.findings.push(analysis::FindingKind::DownloadExecution);
            }
            if !op.has_cap(Cap::RunScript) {
                op.effects.push(analysis::report::Effect {
                    cap: Cap::RunScript,
                    target_kind: "stdin",
                    target: None,
                    certainty: analysis::Certainty::Inferred,
                    redirect: false,
                });
            }
        }
        detectors::shell_pipe(&mut self.plan.findings, input.remote());
        let mut details = vec![];
        if input.symbolic || input.text.is_empty() {
            details.push(format!("Producer · {}", excerpt(producer)));
            if let Some(source) = &input.source {
                details.push(format!("Source · {}", excerpt(source)));
            }
        }
        if input.text.is_empty() || (input.symbolic && input.text == "⟦runtime⟧") {
            details.push("Payload unknown · bytes only available at runtime".into());
        } else {
            details.push(
                if input.symbolic {
                    "Partial payload (untrusted)"
                } else {
                    "Decoded payload (untrusted)"
                }
                .into(),
            );
            // Escape before presentation. Even reconstructed text is never parsed or executed.
            let payload = crate::preview::redact_request(&input.text);
            let mut chars = payload.chars().take(4096).peekable();
            while chars.peek().is_some() {
                let line = chars.by_ref().take(160).collect::<String>();
                details.push(format!("│ {}", excerpt(&line)));
            }
            if payload.chars().nth(4096).is_some() {
                details.push("… payload truncated".into());
            }
        }
        self.plan.detailed(
            Critical,
            "execute piped script",
            text,
            ctx.conditional,
            details,
        );
    }

    fn emit(&mut self, mut output: Output, path: Option<String>, append: bool) -> Output {
        let Some(path) = path else { return output };
        if append && let Some(mut prior) = self.downloads.get(&path).cloned() {
            prior.append(output.value, &mut self.plan.provenance);
            output.value = prior;
        }
        self.plan.provenance.step(
            &mut output.value,
            if append { "append_file" } else { "write_file" },
        );
        self.plan.link_values(output.value.origin.as_slice());
        self.downloads.restore(&path, Some(output.value));
        Output::default()
    }

    fn read_file(&mut self, path: &str) -> Value {
        let mut value = self.downloads.get(path).cloned().unwrap_or_else(|| Value {
            source: Some(path.into()),
            ..Value::unknown("file")
        });
        value.sensitive |= detectors::transfer::sensitive(path);
        self.plan.provenance.step(&mut value, "read_file");
        value
    }

    fn simple(
        &mut self,
        cmd: &SimpleCommand,
        ctx: Context,
        input: Value,
        producer: Option<&Command>,
        group: &mut PipelineFindings,
    ) -> Output {
        let direct = producer.map(ToString::to_string);
        let inherited = if direct.is_none() {
            self.group_input.clone()
        } else {
            None
        };
        let (input, producer) = match &inherited {
            Some((source, producer)) => (source.clone(), Some(producer.as_str())),
            None => (input, direct.as_deref()),
        };
        let piped = producer.is_some();
        let tool = cmd
            .word_or_name
            .as_ref()
            .map(|w| self.word(&w.value, ctx))
            .unwrap_or_default();
        let command = tool.text;
        let name = command.rsplit('/').next().unwrap_or_default();
        let declaration = matches!(name, "local" | "declare" | "typeset");
        let assigns = declaration || matches!(name, "export" | "readonly");
        // Repeated "$@" in a recursive function can multiply argv at each call.
        const ARG_LIMIT: usize = 256;
        let mut values = vec![];
        let mut argv_truncated = false;
        let mut operation = analysis::report::Operation {
            tool: if tool.sensitive
                || (tool.trace.decoded
                    && command.contains(|c: char| {
                        c.is_whitespace() || c.is_control() || c == '@' || c == '?'
                    }))
            {
                "[redacted]".into()
            } else if command.is_empty() {
                "assignment".into()
            } else {
                command.clone()
            },
            conditional: ctx.conditional,
            ..Default::default()
        };
        operation.locate(cmd.word_or_name.as_ref());
        let mut filtered_outputs = vec![];
        let mut stdin_path = None;
        let mut stdout_path = None;
        let mut append = false;
        let mut redirected = false;
        let mut has_input = false;
        let prefix_len = cmd.prefix.as_ref().map_or(0, |p| p.0.len());
        for (index, part) in cmd
            .prefix
            .iter()
            .flat_map(|p| &p.0)
            .chain(cmd.suffix.iter().flat_map(|s| &s.0))
            .enumerate()
        {
            match part {
                Item::Word(w) | Item::AssignmentWord(_, w) => {
                    if declaration && !w.value.starts_with('-') {
                        self.scope
                            .locals
                            .insert(w.value.split('=').next().unwrap().into());
                    }
                    if index < prefix_len
                        && !command.is_empty()
                        && matches!(part, Item::AssignmentWord(..))
                        && !assigns
                    {
                        // Prefix assignments can contain substitutions but are not argv.
                        self.word(&w.value, ctx);
                    } else if w.value == "\"$@\"" || w.value == "$@" {
                        let available = ARG_LIMIT - values.len();
                        argv_truncated |= self.scope.args.len() > available;
                        values.extend(self.scope.args.iter().take(available).cloned());
                    } else if command.is_empty() || assigns && w.value.contains('=') {
                        if operation.line.is_none() {
                            operation.locate(Some(w));
                        }
                        self.assign(&w.value, ctx);
                        if let Some((key, _)) = w.value.split_once('=')
                            && let Some(id) = self
                                .scope
                                .vars
                                .get(key.trim_end_matches('+'))
                                .and_then(|v| v.origin)
                            && operation.provenance.len() < 32
                        {
                            operation.provenance.push(id);
                        }
                    } else {
                        // Inspect any nested substitutions even beyond the argv limit.
                        let value = self.word(&w.value, ctx);
                        if values.len() < ARG_LIMIT {
                            values.push(value);
                        } else {
                            argv_truncated = true;
                        }
                    }
                }
                Item::ProcessSubstitution(_, sub) => {
                    self.plan
                        .warn("Process substitution launches another command");
                    self.list(&sub.list, ctx.branch());
                }
                Item::IoRedirect(r) => {
                    has_input |= matches!(
                        r,
                        IoRedirect::File(_, Kind::Read | Kind::ReadAndWrite, _)
                            | IoRedirect::HereString(..)
                            | IoRedirect::HereDocument(..)
                    );
                    if matches!(
                        r,
                        IoRedirect::File(_, Kind::Write | Kind::Clobber | Kind::Append, _)
                            | IoRedirect::OutputAndError(..)
                    ) {
                        redirected = true;
                    }
                    let filtered = name == "head"
                        && matches!(
                            r,
                            IoRedirect::File(_, Kind::Write | Kind::Clobber, _)
                                | IoRedirect::OutputAndError(..)
                        );
                    let path = self.redirect(r, ctx, filtered, &mut operation);
                    match r {
                        _ if filtered => filtered_outputs.extend(path),
                        IoRedirect::File(None | Some(0), Kind::Read, _) => stdin_path = path,
                        IoRedirect::File(None | Some(1), Kind::Write | Kind::Clobber, _)
                        | IoRedirect::OutputAndError(_, false) => {
                            stdout_path = path;
                            append = false;
                        }
                        IoRedirect::File(None | Some(1), Kind::Append, _)
                        | IoRedirect::OutputAndError(_, true) => {
                            stdout_path = path;
                            append = true;
                        }
                        _ => {}
                    }
                }
            }
        }
        if argv_truncated {
            self.plan.provenance.incomplete = true;
            values.push(Value::unknown("truncated"));
        }
        let args: Vec<_> = values.iter().map(|v| v.text.clone()).collect();
        let text = std::iter::once(command.as_str())
            .chain(args.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ");
        // Redirections take effect even for function calls, unsupported commands
        // and earlier outputs superseded by a later redirect.
        for path in &filtered_outputs {
            self.plan.action(
                Medium,
                "write filtered output",
                &format!("{text} -> {path}"),
                ctx.conditional,
            );
        }
        let index = self.plan.operations.len();
        self.plan.operations.push(operation);
        let raw = cmd.to_string();
        let code_arg = detectors::code_index(name, &args).and_then(|i| values.get(i));
        let input = match &stdin_path {
            Some(path) => self.read_file(path),
            None => input,
        };
        let file_origin = |word: &str| {
            self.downloads
                .get(&self.scope.path(word))
                .and_then(|v| v.origin)
        };
        let ids: Vec<_> = tool
            .origin
            .into_iter()
            .chain(input.origin)
            .chain(file_origin(&command))
            .chain(code_arg.and_then(|v| file_origin(&v.text)))
            .chain(values.iter().filter_map(|v| v.origin))
            .collect();
        self.plan.link_values(&ids);
        if let Some(finding) = detectors::execution(
            (&command, tool.trace),
            code_arg.map(|v| (v.text.as_str(), v.trace)),
        ) {
            self.plan.operations[index].findings.push(finding.kind);
            self.plan.findings.add(finding);
            self.plan.obfuscated(
                group,
                &text,
                ctx.conditional || tool.symbolic || values.iter().any(|v| v.symbolic),
            );
        }
        // A remote version string interpolated into a path is not proof
        // that the file at that path was downloaded. Consult file provenance.
        for word in std::iter::once(command.as_str()).chain(code_arg.map(|v| v.text.as_str())) {
            if self
                .downloads
                .get(&self.scope.path(word))
                .is_some_and(|v| v.possible && v.remote())
            {
                self.plan.warn(
                    "Possible downloaded-file execution: file origin depends on runtime conditions",
                );
            }
        }
        let from_download = |word: &str, source: Option<&str>| {
            self.downloads
                .get(&self.scope.path(word))
                .is_some_and(Value::remote)
                || (!word.contains('/') && source.is_some_and(detectors::remote))
        };
        if from_download(&command, tool.source.as_deref()) {
            self.plan.operations[index]
                .findings
                .push(analysis::FindingKind::DownloadExecution);
            self.plan
                .findings
                .add(detectors::download_execution(!command.contains('/')));
        }
        if code_arg.is_some_and(|v| from_download(&v.text, v.source.as_deref())) {
            self.plan.operations[index]
                .findings
                .push(analysis::FindingKind::DownloadExecution);
            self.plan
                .findings
                .add(detectors::download_execution(name != "exec"));
        }
        let rules = Policy::installer_rules();
        if let Some(producer) = producer
            && detectors::is_shell(&command)
            && (tool.symbolic
                || rules.tool_name(&command).is_none()
                || self.functions.contains_key(&command))
        {
            self.piped_shell(&text, producer, &input, ctx);
            return Output::default();
        }
        if tool.symbolic || rules.tool_name(&command).is_none() {
            self.plan.operations[index]
                .uncertainty
                .push(if tool.symbolic {
                    Reason::Runtime
                } else {
                    Reason::UnknownTool
                });
            self.plan
                .action(High, "execute", &text, ctx.conditional || tool.symbolic);
            return Output::default();
        }
        if let Some(body) = self.functions.get(&command).cloned() {
            let saved = self.scope.clone();
            self.scope.locals.clear();
            self.scope.args = values;
            let mut result = self.block(
                &body,
                Context {
                    depth: ctx.depth + 1,
                    ..ctx
                },
            );
            if !result.value.known() && result.value.source.is_none() {
                result.value.source = self.scope.args.iter().find_map(|v| v.source.clone());
            }
            // Shell functions share globals, but positional parameters and locals are scoped.
            for key in std::mem::replace(&mut self.scope.locals, saved.locals) {
                if let Some(value) = saved.vars.get(&key) {
                    self.scope.vars.insert(key, value.clone());
                } else {
                    self.scope.vars.remove(&key);
                }
            }
            self.scope.args = saved.args;
            result.returned = false;
            return self.emit(result, stdout_path, append);
        }
        let a: Vec<_> = args.iter().map(String::as_str).collect();
        let a = a.as_slice();
        let symbolic: Vec<_> = values.iter().map(|v| !v.known()).collect();
        let result = analysis::analyze(
            rules,
            Call {
                tool: name,
                args: a,
                symbolic: &symbolic,
            },
        );
        if !command.is_empty() {
            self.plan.operations[index].decode(&result, &|p| self.scope.path(p));
        }
        if let Some(finding) = detectors::transfer::inspect(
            &result,
            input.sensitive,
            &|file| {
                let path = self.scope.path(file);
                detectors::transfer::sensitive(&path)
                    || self
                        .downloads
                        .get(&path)
                        .is_some_and(|value| value.sensitive)
            },
            &|i| values.get(i).is_some_and(|arg| arg.sensitive),
        ) {
            let op = &mut self.plan.operations[index];
            if !op.findings.contains(&finding.kind) {
                op.findings.push(finding.kind);
            }
            self.plan.findings.add(finding);
        }
        self.plan.findings.merge(&result.findings);
        for effect in &result.effects {
            if matches!(
                effect.cap,
                Cap::ReadFile | Cap::ModifyMeta | Cap::DeleteFile
            ) && let analysis::Target::Path(file) = effect.target
                && let Some(value) = self.downloads.get(&self.scope.path(file))
            {
                self.plan.link_values(value.origin.as_slice());
            }
        }
        let interpreter_stdin = matches!(result.op, analysis::Op::Script(analysis::Script::Stdin));
        if ((result.pipe.shell && stdin_path.is_some()) || interpreter_stdin) && input.remote() {
            self.plan.operations[index]
                .findings
                .push(analysis::FindingKind::DownloadExecution);
            self.plan.findings.add(detectors::download_execution(true));
        }
        if let Some(producer) = producer {
            if result.pipe.shell {
                self.piped_shell(&text, producer, &input, ctx);
                return Output::default();
            }
            if result.pipe.passthrough && !has_input && !redirected {
                return Output::data(input);
            }
        }
        if let Some(output) = self.apply(&result, &input, &text, name, ctx) {
            return self.emit(output, stdout_path, append);
        }
        // Plain TOML groups need no second option parser. Only the rendering
        // and data-flow consequences of their capabilities are specific to Unpipe.
        self.invalidate_files(&result, false);
        let has = |cap| result.effects.iter().any(|effect| effect.cap == cap);
        let unsupported = result
            .uncertainty
            .iter()
            .any(|r| matches!(r, Reason::Unsupported | Reason::Ambiguous));
        if unsupported {
            self.plan
                .action(High, "options require review", &text, ctx.conditional);
        }
        if let Some(path) = filtered_outputs.pop() {
            stdout_path = Some(path);
        }
        if !result.effects.is_empty()
            && result.effects.iter().all(|effect| effect.cap.read_only())
            && !matches!(name, "cut" | "lsof" | "read" | "[" | "test")
        {
            let mut value = Value::unknown("runtime");
            let mut origins = Vec::new();
            for effect in &result.effects {
                if effect.cap == Cap::ReadFile
                    && let analysis::Target::Path(file) = effect.target
                {
                    let source = self.read_file(&self.scope.path(file));
                    value.inherit(&source);
                    origins.extend(source.origin);
                }
            }
            if origins.is_empty() {
                value.inherit(&input);
                origins.extend(input.origin);
            }
            self.plan
                .provenance
                .transform(&mut value, "filter", origins);
            return self.emit(Output::data(value), stdout_path, append);
        }
        if unsupported && result.effects.is_empty() {
            return Output::data(Value::unknown("runtime"));
        }
        let last = a.last().copied().unwrap_or("");
        let mut rendered = text.clone();
        let (risk, label) = match name {
            "set" if a.first() == Some(&"--") => {
                self.scope.args = values.into_iter().skip(1).collect();
                return Output::test(true);
            }
            "dirname" if matches!(a, [_] | ["--", _]) && !last.contains('⟦') => {
                let path = last.trim_end_matches('/');
                let dir = match path.rsplit_once('/') {
                    Some((parent, _)) => parent.trim_end_matches('/'),
                    None if last.starts_with('/') => "/",
                    None => ".",
                };
                return Output::data(Value::literal(if dir.is_empty() { "/" } else { dir }));
            }
            "getopts" if a.len() >= 2 => {
                for key in [a[1], "OPTARG", "OPTIND"] {
                    self.scope.vars.insert(key.into(), Value::unknown(key));
                }
                return Output::default();
            }
            "type" => return Output::data(Value::unknown("runtime")),
            "alias" if a == ["local=typeset"] => return Output::default(),
            "alias" | "unalias" => (High, "shell alias requires review"),
            "ldd" if has(Cap::RunCommand) => {
                (High, "inspect shared libraries (may execute target)")
            }
            "return" => {
                return Output {
                    returned: true,
                    success: a
                        .first()
                        .and_then(|s| s.parse::<i32>().ok())
                        .map(|n| n == 0),
                    ..Output::default()
                };
            }
            "read" => {
                for var in a.iter().filter(|v| !v.starts_with('-')) {
                    self.scope.vars.insert(var.to_string(), Value::unknown(var));
                }
                if !piped && (raw.contains("/dev/tty") || !has_input) {
                    self.plan
                        .warn("Script reads input. The response is unknown at analysis time");
                }
                return Output::default();
            }
            "lsof" => return self.inspect_open_files(&result, &text, ctx),
            "lockf" | "flock" if !unsupported => (Low, "lock file descriptor"),
            "exec" if a.is_empty() => return Output::default(),
            "trap" if matches!(a, [handler, "EXIT" | "0"] if self.functions.contains_key(*handler)) =>
            {
                self.exit_handlers.insert(a[0].to_owned());
                return Output::default();
            }
            "trap"
                if a.first().is_some_and(|s| {
                    matches!(*s, "-" | "")
                        || s.strip_prefix("exit ")
                            .is_some_and(|n| n.parse::<u8>().is_ok())
                }) =>
            {
                return Output::default();
            }
            "export" | "declare" | "typeset" => return Output::default(),
            "" | "local" | "readonly" | "exit" | "continue" | "break" | "sleep" | "set" | ":" => {
                return Output::default();
            }
            "true" => return Output::test(true),
            "false" => return Output::test(false),
            "[" | "test" => return self.test(&values, ctx),
            "pwd" => return Output::data(Value::literal(&self.scope.cwd)),
            "id" if a == ["-u"] => return Output::data(Value::unknown("runtime")),
            "stty" if a == ["sane"] => return Output::default(),
            "echo" | "printf" if !redirected || stdout_path.is_some() => {
                let (destination, mut value) = match (name, a) {
                    ("printf", ["-v", var, rest @ ..]) => (Some(*var), printf::render(rest)),
                    ("printf", _) => (None, printf::render(a)),
                    (_, ["-n", rest @ ..]) => (None, Value::literal(rest.join(" "))),
                    _ => (None, Value::literal(a.join(" "))),
                };
                if value.trace.numeric {
                    self.plan.decoded(
                        self.assignment.as_deref().unwrap_or(&raw),
                        &value.text,
                        ctx.conditional,
                    );
                }
                for arg in &values {
                    value.inherit(arg);
                }
                value.symbolic |= symbolic.contains(&true);
                self.plan.provenance.transform(
                    &mut value,
                    if name == "printf" { "printf" } else { "echo" },
                    values.iter().filter_map(|v| v.origin),
                );
                if let Some(var) = destination {
                    value.trace.assigned();
                    self.plan.provenance.step(&mut value, "assignment");
                    self.scope.vars.insert(var.to_owned(), value);
                    return Output::default();
                }
                if stdout_path.is_some() {
                    return self.emit(Output::data(value), stdout_path, append);
                }
                if !ctx.capture && !value.text.is_empty() && self.plan.messages.len() < 30 {
                    let msg = excerpt(value.text.trim_end_matches('\n'));
                    if !self.plan.messages.contains(&msg) {
                        self.plan.messages.push(msg);
                    }
                }
                if ctx.capture && name == "echo" && a.first() != Some(&"-n") {
                    value.text.push('\n');
                }
                return Output {
                    printed: true,
                    ..Output::data(value)
                };
            }
            "echo" | "printf" => return Output::default(),
            "cut" | "tr" if piped => {
                if name == "cut" && input.digest.is_some() && a.contains(&"-f1") {
                    return Output::data(input);
                }
                let mut value = Value::unknown("runtime");
                value.inherit(&input);
                self.plan
                    .provenance
                    .transform(&mut value, "filter", input.origin);
                if name == "tr" && a == ["[:upper:]", "[:lower:]"] {
                    value.symbolic = input.symbolic;
                    value.text = input.text.to_ascii_lowercase();
                }
                return self.emit(Output::data(value), stdout_path, append);
            }
            _ if has(Cap::DeleteFile) || has(Cap::DeleteDir) => {
                if self.scope.cwd != "$PWD" {
                    rendered = format!("{text} (in {})", self.scope.cwd);
                }
                (High, "remove files")
            }
            _ if has(Cap::CreateDir) => (Low, "create directory"),
            _ if has(Cap::AppendFile) => (Medium, "append file"),
            _ if has(Cap::WriteFile) => {
                if self.scope.cwd != "$PWD" {
                    rendered = format!("{text} (in {})", self.scope.cwd);
                }
                (Medium, "modify files")
            }
            _ if has(Cap::Network) => (High, "network request"),
            _ if has(Cap::RunScript) => (High, "execute code"),
            _ if has(Cap::RunCommand) => (High, "launch another command"),
            "doas" | "su" => (High, "privilege escalation"),
            "trap" => (High, "execute code"),
            "cut" | "tr" | "dirname" => (Low, "read or inspect"),
            _ if result.uncertainty.is_empty() => return Output::data(Value::unknown("runtime")),
            _ => (High, "execute or unknown command"),
        };
        self.plan.action(
            risk,
            label,
            &rendered,
            ctx.conditional || rendered.contains('⟦'),
        );
        Output::default()
    }
}
