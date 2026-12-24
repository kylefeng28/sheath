//! Bounded symbolic execution. Values are data, never source for another shell.
use super::{Plan, Risk::*, excerpt};
use crate::{
    analysis::{self, Call},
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

#[derive(Default, Clone, PartialEq)]
struct Value {
    symbolic: bool,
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
            self.symbolic |= other.symbolic;
            self.text.push_str(&other.text);
            self.digest = None;
            self.source = self.source.take().or(other.source);
        }
        if self.text.len() > 4096 {
            *self = Self::unknown("truncated");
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
                *v = Value::unknown(key);
                v.source = source;
            }
        }
        for (key, v) in &other.vars {
            self.vars.entry(key.clone()).or_insert_with(|| Value {
                source: v.source.clone(),
                ..Value::unknown(key)
            });
        }
    }
}

#[derive(Default)]
struct Output {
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
                for (stage, cmd) in pipeline.seq.iter().enumerate() {
                    if self.remaining == 0 || ctx.depth > 12 {
                        self.plan
                            .warn("Analysis limit reached. Review remaining commands manually");
                        return Output::default();
                    }
                    self.remaining -= 1;
                    let stage_ctx = Context {
                        capture: ctx.capture || stage + 1 < pipeline.seq.len(),
                        ..ctx
                    };
                    let before_pipeline = (pipeline.seq.len() > 1).then(|| self.scope.clone());
                    let mut next = match cmd {
                        Command::Simple(s) => self.simple(s, stage_ctx, input, stage > 0),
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
                    if ctx.capture && next.value.text.is_empty() && !result.value.text.is_empty() {
                        next.value = std::mem::take(&mut result.value);
                    }
                    result = next;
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
                WordPiece::Text(t)
                | WordPiece::SingleQuotedText(t)
                | WordPiece::EscapeSequence(t) => Value::literal(t),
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
        let mut value = self.word(rhs, ctx);
        if value.text == "⟦runtime⟧" {
            value.text = format!("⟦{name}⟧");
        }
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

    fn simple(&mut self, cmd: &SimpleCommand, ctx: Context, input: Value, piped: bool) -> Output {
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
        let mut dest = None;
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
                        dest = Some(path);
                    }
                }
            }
        }
        let args: Vec<_> = values.iter().map(|v| v.text.clone()).collect();
        let text = std::iter::once(command.as_str())
            .chain(args.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ");
        let raw = cmd.to_string();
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
        if tool.symbolic
            || (command.contains('/')
                && !["/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/"]
                    .iter()
                    .any(|p| command.strip_prefix(p) == Some(name)))
        {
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
            Policy::installer_rules(),
            Call {
                tool: name,
                args: a,
                symbolic: &symbolic,
            },
        );
        if let Some(output) = self.apply(&result, &text, ctx) {
            return output;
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
            "awk" | "gawk" | "mawk" => return self.awk(a, input, ctx),
            "fold" | "cat" | "head" | "tail" | "grep" | "wc" | "df" | "readlink" | "lsof"
                if dest.is_none() =>
            {
                return self.inspect_files(name, a, input, ctx);
            }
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
            "command" if matches!(a, ["-v" | "-V", _]) => {
                if !last.contains('/') && crate::plan::lookup(self.shell, last).is_some() {
                    return Output::test(true);
                }
                return Output::default();
            }
            "[" | "test" => return self.test(&values, ctx),
            "uname" => {
                let value = match a {
                    [] | ["-s"] => os(),
                    ["-m"] => arch(),
                    _ => "⟦runtime⟧",
                };
                return Output::data(Value::literal(value));
            }
            "pwd" => return Output::data(Value::literal(&self.scope.cwd)),
            "id" if a == ["-u"] => return Output::data(Value::unknown("runtime")),
            "stty" if a == ["sane"] => return Output::default(),
            "echo" | "printf" if !redirected => {
                let mut value = Value::literal(if name == "printf" {
                    utilities::printf(a)
                } else {
                    a.join(" ")
                });
                value.symbolic = symbolic.contains(&true)
                    || matches!(value.text.as_str(), "⟦runtime⟧" | "⟦truncated⟧");
                value.source = values.iter().find_map(|v| v.source.clone());
                if !ctx.capture && !value.text.is_empty() && self.plan.messages.len() < 30 {
                    let msg = excerpt(value.text.trim_end_matches('\n'));
                    if !self.plan.messages.contains(&msg) {
                        self.plan.messages.push(msg);
                    }
                }
                return Output::data(value);
            }
            "echo" | "printf" => return Output::default(),
            "curl" | "wget" => return self.download(name, a, ctx),
            "sha256sum" | "shasum"
                if matches!((name, a), ("sha256sum", [_]) | ("shasum", ["-a", "256", _]))
                    && !last.starts_with('-') =>
            {
                let file = self.scope.path(last);
                self.plan.reads.insert(file.clone());
                return Output::data(Value {
                    digest: Some(file),
                    ..Value::unknown("runtime")
                });
            }
            "sed" | "jq" => return self.filter(name, &args, input, ctx),
            "cut" | "tr" if piped => {
                if name == "cut" && input.digest.is_some() && a.contains(&"-f1") {
                    return Output::data(input);
                }
                let mut value = Value {
                    source: input.source,
                    ..Value::unknown("runtime")
                };
                if name == "tr" && a == ["[:upper:]", "[:lower:]"] {
                    value.text = input.text.to_ascii_lowercase();
                }
                return Output::data(value);
            }
            "head" if dest.is_some() => {
                rendered = format!("{text} -> {}", dest.unwrap());
                (Medium, "write filtered output")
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
            "rm" | "unlink" | "rmdir" => {
                if self.scope.cwd != "$PWD" {
                    rendered = std::iter::once(name.to_string())
                        .chain(a.iter().map(|s| {
                            if s.starts_with('-') {
                                s.to_string()
                            } else {
                                self.scope.path(s)
                            }
                        }))
                        .collect::<Vec<_>>()
                        .join(" ");
                }
                for f in a.iter().filter(|s| !s.starts_with('-')) {
                    self.plan.removes.insert(self.scope.path(f));
                }
                (High, "remove files")
            }
            "cp" | "mv" | "ln" if self.transfer(name, a, ctx) => return Output::default(),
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
            "mkdir" => {
                let mut words = a.iter().copied();
                while let Some(arg) = words.next() {
                    if arg == "-m" {
                        words.next();
                    } else if !arg.starts_with('-') {
                        self.plan.dirs.insert(self.scope.path(arg));
                    }
                }
                (Low, "create directory")
            }
            "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash" if piped => {
                (High, "execute piped script")
            }
            "sudo" | "doas" | "su" => (High, "privilege escalation"),
            "eval" | "source" | "." | "trap" | "sh" | "bash" | "python" | "python3" | "node" => {
                (High, "execute code")
            }
            "cp" | "mv" | "install" | "ln" | "touch" | "tee" => {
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
            "apt" | "apt-get" | "dnf" | "yum" | "brew" | "npm" | "pip" | "cargo" => {
                (High, "package manager")
            }
            "sha256sum" | "shasum" | "openssl" | "gpg" => {
                (Medium, "checksum or cryptographic operation")
            }
            "cat" | "head" | "tail" | "grep" | "wc" | "cut" | "tr" | "dirname" => {
                (Low, "read or inspect")
            }
            _ if command.contains('/') || command.contains('⟦') => (High, "execute"),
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
