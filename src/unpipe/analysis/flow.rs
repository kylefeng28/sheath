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

// Track how a value was built independently of its display text. Only use
// these signals for code or command positions, never to authorize execution.
#[derive(Default, Clone, Copy, PartialEq)]
struct Trace {
    layers: u8,
    joins: u8,
    numeric: bool,
    decoded: bool,
}

impl Trace {
    fn merge(&mut self, other: Self) {
        self.layers = self.layers.max(other.layers);
        self.joins = self.joins.max(other.joins);
        self.numeric |= other.numeric;
        self.decoded |= other.decoded;
    }

    fn assigned(&mut self) {
        self.layers = self.layers.saturating_add(1);
    }

    fn concealed(self, text: &str) -> bool {
        // Directory variables often have long chains of their own. Counting
        // those as executable aliases would flag ordinary installation paths.
        let path = text
            .split_whitespace()
            .next()
            .is_some_and(|s| s.contains('/'));
        self.numeric || self.decoded || self.joins >= 2 || (!path && self.layers >= 3)
    }
}

#[derive(Default, Clone, PartialEq)]
struct Value {
    symbolic: bool,
    trace: Trace,
    text: String,
    // Origin of a runtime value, or the file whose digest it represents.
    source: Option<String>,
    digest: Option<String>,
}

impl Value {
    fn literal(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ..Self::default()
        }
    }
    fn unknown(name: &str) -> Self {
        Self {
            symbolic: true,
            ..Self::literal(format!("⟦{name}⟧"))
        }
    }
    fn known(&self) -> bool {
        !self.symbolic
    }
    fn append(&mut self, other: Self) {
        if self.text.is_empty() {
            *self = other;
        } else if !other.text.is_empty() {
            // Count splits inside a name, not a path separator or a list of flags.
            let joins = if other.text.contains('/') || self.text.ends_with('/') {
                other.trace.joins
            } else if !self.text.contains(char::is_whitespace)
                && self.text.ends_with(|c: char| c.is_ascii_alphanumeric())
                && other.text.starts_with(|c: char| c.is_ascii_alphanumeric())
            {
                self.trace
                    .joins
                    .saturating_add(other.trace.joins)
                    .saturating_add(1)
            } else {
                self.trace.joins.max(other.trace.joins)
            };
            self.trace.merge(other.trace);
            self.trace.joins = joins;
            self.symbolic |= other.symbolic;
            self.text.push_str(&other.text);
            self.digest = None;
            self.source = self.source.take().or(other.source);
        }
        if self.text.len() > 4096 {
            self.text.truncate(self.text.floor_char_boundary(4064));
            self.text.push_str("⟦truncated⟧");
            self.symbolic = true;
            self.digest = None;
        }
    }
}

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

    fn join(&mut self, other: &Self) {
        self.locals.extend(other.locals.iter().cloned());
        if self.cwd != other.cwd {
            self.cwd = "⟦cwd⟧".into();
        }
        for (key, v) in self.vars.iter_mut() {
            if other.vars.get(key) != Some(v) {
                let source = other
                    .vars
                    .get(key)
                    .and_then(|x| x.source.clone())
                    .or_else(|| v.source.clone());
                let mut trace = v.trace;
                if let Some(alternate) = other.vars.get(key) {
                    trace.merge(alternate.trace);
                }
                *v = Value::unknown(key);
                v.trace = trace;
                v.source = source;
            }
        }
        for (key, v) in &other.vars {
            self.vars.entry(key.clone()).or_insert_with(|| Value {
                trace: v.trace,
                source: v.source.clone(),
                ..Value::unknown(key)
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
    downloads: BTreeMap<String, String>,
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
        downloads: BTreeMap::new(),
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
}

impl Walker<'_> {
    fn parse(&mut self, text: &str, ctx: Context) -> Output {
        if ctx.depth > 12 {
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
                let ctx = if uncertain { ctx.branch() } else { ctx };
                let mut input = Value::default();
                let previous = std::mem::take(&mut result);
                // Keep nested substitutions and separate pipelines independent,
                // even when their enclosing assignment has identical text.
                let mut group = PipelineFindings::default();
                let mut interrupted = false;
                for (stage, cmd) in pipeline.seq.iter().enumerate() {
                    if self.remaining == 0 || ctx.depth > 12 {
                        self.plan
                            .warn("Analysis limit reached. Review remaining commands manually");
                        interrupted = true;
                        break;
                    }
                    self.remaining -= 1;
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
                            if let Some(r) = r {
                                for redirect in &r.0 {
                                    self.redirect(redirect, ctx, false);
                                }
                            }
                            self.block(b, stage_ctx)
                        }
                    };
                    if let Some(scope) = before_pipeline {
                        self.scope = scope;
                    }
                    input = next.value.clone();
                    result = next;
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
                        joined.append(result.value);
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

    fn block(&mut self, block: &Block, ctx: Context) -> Output {
        match block {
            Block::IfClause(b) => {
                let mut paths = vec![];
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
                    let branch = if known.is_none() || !paths.is_empty() {
                        ctx.branch()
                    } else {
                        ctx
                    };
                    let next = self.list(body, branch);
                    if known == Some(true) && paths.is_empty() {
                        return next;
                    }
                    if !next.value.text.is_empty() {
                        result.value = next.value;
                    }
                    paths.push(std::mem::replace(&mut self.scope, before));
                    if known == Some(true) {
                        fallthrough = false;
                        break;
                    }
                }
                if !fallthrough && let Some(path) = paths.pop() {
                    self.scope = path;
                }
                for path in paths {
                    self.scope.join(&path);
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
                        let before = self.scope.clone();
                        self.list(body, ctx.branch());
                        self.scope.join(&before);
                    }
                }
            }
            Block::ForClause(b) => {
                for v in b.values.iter().flatten() {
                    self.word(&v.value, ctx);
                }
                self.list(&b.body.list, ctx.branch());
            }
            Block::WhileClause(b) | Block::UntilClause(b) => {
                let condition = self.list(&b.0, ctx);
                if condition.success != Some(matches!(block, Block::UntilClause(_))) {
                    self.list(&b.1.list, ctx.branch());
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
                self.list(&b.body.list, ctx.branch());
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
                                _ => Value::unknown(n),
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
                            Value::unknown(n)
                        }
                        _ if ctx.depth < 12 => self.word(
                            default_value.as_deref().unwrap_or_default(),
                            Context {
                                depth: ctx.depth + 1,
                                ..ctx
                            },
                        ),
                        _ => Value::unknown(n),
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
                        Value::unknown("runtime")
                    } else {
                        output.value
                    }
                }
                WordPiece::TildeExpansion(_) => Value::literal("$HOME"),
                _ => Value::unknown("runtime"),
            };
            result.append(value);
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
            prefix.append(value);
            value = prefix;
            key
        } else {
            name
        };
        if value.text == "⟦runtime⟧" {
            value.text = format!("⟦{name}⟧");
        }
        value.trace.assigned();
        self.scope.vars.insert(name.into(), value);
    }

    fn redirect(&mut self, r: &IoRedirect, ctx: Context, filtered: bool) -> Option<String> {
        let target = match r {
            IoRedirect::File(_, _, Target::Filename(w) | Target::Duplicate(w))
            | IoRedirect::OutputAndError(w, _)
            | IoRedirect::HereString(_, w) => {
                let v = self.word(&w.value, ctx);
                if v.text == "/dev/null" {
                    return None;
                }
                self.scope.path(&v.text)
            }
            IoRedirect::File(_, _, Target::ProcessSubstitution(_, sub)) => {
                self.list(&sub.list, ctx.branch());
                "process substitution".into()
            }
            _ => r.to_string(),
        };
        let (risk, label) = match r {
            IoRedirect::File(_, Kind::DuplicateOutput | Kind::DuplicateInput, _) => {
                return None;
            }
            IoRedirect::File(_, Kind::Read, _) => {
                self.plan.reads.insert(target.clone());
                (Low, "read file")
            }
            IoRedirect::File(_, Kind::ReadAndWrite, _) => {
                self.plan.reads.insert(target.clone());
                self.plan.writes.insert(target.clone());
                (Medium, "open for reading and writing")
            }
            IoRedirect::File(_, Kind::Append, _) => {
                self.downloads.remove(&target);
                self.plan.writes.insert(target.clone());
                (Medium, "append file")
            }
            IoRedirect::HereDocument(..) | IoRedirect::HereString(..) => {
                (High, "embedded input not evaluated")
            }
            _ => {
                self.plan.writes.insert(target.clone());
                self.downloads.remove(&target);
                if filtered {
                    return Some(target);
                }
                (High, "write or replace file")
            }
        };

        self.plan.action(risk, label, &target, ctx.conditional);
        None
    }

    fn piped_shell(&mut self, text: &str, producer: &Command, input: &Value, ctx: Context) {
        self.plan.shell_pipe = true;
        let mut details = vec![];
        if input.symbolic || input.text.is_empty() {
            details.push(format!("Producer · {}", excerpt(&producer.to_string())));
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
            let mut chars = input.text.chars().take(4096).peekable();
            while chars.peek().is_some() {
                let line = chars.by_ref().take(160).collect::<String>();
                details.push(format!("│ {}", excerpt(&line)));
            }
            if input.text.chars().nth(4096).is_some() {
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

    fn simple(
        &mut self,
        cmd: &SimpleCommand,
        ctx: Context,
        input: Value,
        producer: Option<&Command>,
        group: &mut PipelineFindings,
    ) -> Output {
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
        let mut values = vec![];
        let mut filtered_outputs = vec![];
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
                        values.extend(self.scope.args.iter().cloned());
                    } else if command.is_empty() || assigns && w.value.contains('=') {
                        self.assign(&w.value, ctx);
                    } else {
                        values.push(self.word(&w.value, ctx));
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
                    if let Some(path) = self.redirect(r, ctx, name == "head") {
                        filtered_outputs.push(path);
                    }
                }
            }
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
        let raw = cmd.to_string();
        // Printing a value is different from interpreting it as a command.
        let code_arg = match name {
            "eval" | "exec" | "source" | "." | "trap" => values.first(),
            shell if crate::unpipe::is_shell(shell) => values
                .windows(2)
                .find(|pair| pair[0].text.starts_with('-') && pair[0].text.contains('c'))
                .map(|pair| &pair[1]),
            _ => None,
        };
        let concealed =
            tool.trace.concealed(&command) || code_arg.is_some_and(|v| v.trace.concealed(&v.text));
        if concealed && !command.is_empty() {
            self.plan.obfuscated(
                group,
                &text,
                ctx.conditional || tool.symbolic || values.iter().any(|v| v.symbolic),
            );
        }
        if [
            "/.ssh",
            "/.aws",
            "/.gnupg",
            "/.bashrc",
            "/.zshrc",
            "/.profile",
            "/etc/",
            "/autostart/",
            "/systemd/",
            "/LaunchAgents/",
        ]
        .iter()
        .any(|s| text.contains(s) || raw.contains(s))
        {
            self.plan.action(
                High,
                "sensitive path or startup configuration",
                &raw,
                ctx.conditional,
            );
        }
        if let Some(producer) = producer
            && crate::unpipe::is_shell(&command)
        {
            self.piped_shell(&text, producer, &input, ctx);
            return Output::default();
        }
        let rules = Policy::installer_rules();
        if tool.symbolic || rules.tool_name(&command).is_none() {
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
            return result;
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
        if let Some(producer) = producer {
            // Prefer the decoded child over guessing from unrelated arguments.
            let mut child = &result;
            while let [next] = child.children.as_slice() {
                if crate::unpipe::is_shell(next.tool) {
                    self.piped_shell(&text, producer, &input, ctx);
                    return Output::default();
                }
                child = &next.result;
            }
            if result.children.is_empty()
                && crate::unpipe::shell_wrapper(name)
                && args.iter().any(|arg| crate::unpipe::is_shell(arg))
            {
                self.piped_shell(&text, producer, &input, ctx);
                return Output::default();
            }
            if name == "cat" && matches!(a, [] | ["-"]) && !has_input && !redirected {
                return Output::data(input);
            }
        }
        if let Some(output) = self.apply(&result, &input, &text, ctx) {
            return output;
        }
        // Plain TOML groups need no second option parser. Only the rendering
        // and data-flow consequences of their capabilities are specific to Unpipe.
        // These commands have dedicated metadata and link handling below.
        let special = matches!(name, "chmod" | "chown" | "chgrp" | "ln" | "install");
        if !special {
            self.inventory(&result, false);
        }
        let has = |cap| result.effects.iter().any(|(c, _)| *c == cap);
        let unsupported = result
            .uncertainty
            .iter()
            .any(|r| matches!(r, Reason::Unsupported | Reason::Ambiguous));
        if unsupported {
            self.plan
                .action(High, "options require review", &text, ctx.conditional);
        }
        if !filtered_outputs.is_empty() {
            return Output::default();
        }
        if !result.effects.is_empty()
            && result.effects.iter().all(|(cap, _)| cap.read_only())
            && name != "cut"
        {
            let mut value = Value {
                trace: input.trace,
                source: input.source,
                ..Value::unknown("runtime")
            };
            for &(_, target) in &result.effects {
                if let analysis::Target::Path(file) = target {
                    let path = self.scope.path(file);
                    value.source = Some(self.downloads.get(&path).cloned().unwrap_or(path));
                }
            }
            return Output::data(value);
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
            "ldd" => {
                for file in a.iter().filter(|word| !word.starts_with('-')) {
                    self.plan.reads.insert(self.scope.path(file));
                }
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
            "lsof" => return self.inspect_open_files(a, ctx),
            "lockf" | "flock"
                if a.len() == 1 && !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()) =>
            {
                (Low, "lock file descriptor")
            }
            "lockf" | "flock" => (High, "lock and run command"),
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
            "echo" | "printf" if !redirected => {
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
                    value.trace.merge(arg.trace);
                }
                value.symbolic |= symbolic.contains(&true);
                value.source = values.iter().find_map(|v| v.source.clone());
                if let Some(var) = destination {
                    value.trace.assigned();
                    self.scope.vars.insert(var.to_owned(), value);
                    return Output::default();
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
                let mut value = Value {
                    trace: input.trace,
                    source: input.source,
                    ..Value::unknown("runtime")
                };
                if name == "tr" && a == ["[:upper:]", "[:lower:]"] {
                    value.symbolic = input.symbolic;
                    value.text = input.text.to_ascii_lowercase();
                }
                return Output::data(value);
            }
            "zstd" if a.contains(&"-d") => {
                rendered = format!(
                    "{last} -> {}",
                    if ctx.capture { "<stream>" } else { "<output>" }
                );
                (Medium, "decompress (zstd)")
            }
            "exec" => {
                rendered = a.join(" ");
                (High, "execute")
            }
            _ if has(Cap::DeleteFile) || has(Cap::DeleteDir) => {
                if self.scope.cwd != "$PWD" {
                    rendered = format!("{text} (in {})", self.scope.cwd);
                }
                (High, "remove files")
            }
            _ if has(Cap::CreateDir) => (Low, "create directory"),
            _ if has(Cap::AppendFile) => (Medium, "append file"),
            _ if has(Cap::WriteFile) && !special => {
                if self.scope.cwd != "$PWD" {
                    rendered = format!("{text} (in {})", self.scope.cwd);
                }
                (Medium, "modify files")
            }
            _ if has(Cap::Network) => (High, "network request"),
            "ln" if self.link(a, ctx) => return Output::default(),
            "tar" => {
                if let ["-xzf" | "-xf" | "xzf" | "xf", file, "-C", dir] = a {
                    let archive = self.scope.path(file);
                    let dest = self.scope.path(dir);
                    self.plan.reads.insert(archive.clone());
                    self.plan.writes.insert(dest.clone());
                    rendered = format!("{archive} into {dest}");
                    (Medium, "extract archive")
                } else {
                    (High, "archive options require review")
                }
            }
            "chmod" | "chown" | "chgrp" => {
                let mut operands = a
                    .iter()
                    .copied()
                    .skip_while(|s| s.starts_with('-') && !s.contains('x'));
                let mode = operands.next().unwrap_or_default();
                let executable = mode.contains("+x")
                    || u32::from_str_radix(mode, 8).is_ok_and(|bits| bits & 0o111 != 0);
                for file in operands {
                    let path = self.scope.path(file);
                    self.plan.modifies.insert(path.clone());
                    if name == "chmod" && executable {
                        self.plan.executables.insert(path);
                    }
                }
                (Medium, "change permissions")
            }
            _ if has(Cap::RunScript) => (High, "execute code"),
            _ if has(Cap::RunCommand) => (High, "launch another command"),
            "doas" | "su" => (High, "privilege escalation"),
            "eval" | "source" | "." | "trap" | "sh" | "bash" | "python" | "python3" | "node" => {
                (High, "execute code")
            }
            "install" | "ln" => {
                if !last.is_empty() && !last.starts_with('-') {
                    let path = self.scope.path(last);
                    self.plan.writes.insert(path.clone());
                    self.downloads.remove(&path);
                    if self.scope.cwd != "$PWD" {
                        rendered = format!("{text} (in {})", self.scope.cwd);
                    }
                }
                (Medium, "modify files")
            }
            "unzip" | "zstd" | "gzip" => (Medium, "archive operation"),
            "openssl" | "gpg" => (Medium, "checksum or cryptographic operation"),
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
