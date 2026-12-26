//! Follow only execution positions from the shared command decoder. Never
//! open a named file or interpret a reconstructed value as shell syntax.
use super::{Context, Value, Walker};
use crate::analysis::{
    Analysis, Op, Script,
    detectors::{self, ExecutionObservation},
};

impl Walker<'_> {
    fn executed_path(&self, operand: &Value, visible: bool) -> ExecutionObservation {
        let name = &operand.text;
        let path = self.scope.path(name);
        let prior = self.files.get(&path);
        let visible = visible
            && !operand.sensitive
            && !name.is_empty()
            && name != "-"
            && path != "/dev/null"
            && !name.contains("{}")
            && (prior.is_some() || !name.starts_with('⟦') || name.contains('/'));
        ExecutionObservation::file(visible.then_some(path), operand, prior)
    }

    fn execution_input(
        &self,
        tool: &Value,
        args: &[Value],
        input: &Value,
        result: Option<&Analysis<'_>>,
        observations: &mut Vec<ExecutionObservation>,
    ) {
        // A bare command is searched in PATH, not necessarily in the cwd.
        if tool.text.contains('/') {
            observations.push(self.executed_path(tool, true));
        }
        let (kind, index) = detectors::code_input(&tool.text, args);
        if let Some(i) = index
            && let Some(code) = args.get(i)
        {
            match kind {
                Script::File | Script::Source => {
                    // A symbolic exec target has no decoded child to record it.
                    // Preserve explicit paths, but never guess a PATH lookup.
                    let visible = match result {
                        Some(r) if r.op == Op::Execute => {
                            r.children.is_empty() && code.text.contains('/')
                        }
                        _ => true,
                    };
                    observations.push(self.executed_path(code, visible));
                    observations.extend(ExecutionObservation::computed_name(code));
                }
                Script::Inline | Script::Eval => {
                    let end = if kind == Script::Eval {
                        args.len()
                    } else {
                        i + 1
                    };
                    observations.extend(
                        args[i..end]
                            .iter()
                            .map(|v| ExecutionObservation::stream(v, true)),
                    );
                }
                _ => {}
            }
        }
        if kind == Script::Stdin {
            // The pipeline detector handles unknown stdin independently.
            observations.push(ExecutionObservation::stream(input, false));
        }
        let Some(result) = result else { return };
        if let Op::MacInstall(crate::analysis::MacInstall::Launch(Some(index))) = result.op
            && let Some(app) = args.get(index)
        {
            observations.push(self.executed_path(app, true));
        }
        for (index, child) in result.children.iter().enumerate() {
            // The inline decoder creates a new literal argv. Wrapper children
            // instead retain the caller's original provenance by operand index.
            let literals;
            let values = if matches!(result.op, Op::Script(_)) {
                literals = child
                    .args
                    .iter()
                    .map(|s| Value::literal(*s))
                    .collect::<Vec<_>>();
                literals.as_slice()
            } else {
                args.get(child.args_start..child.args_start + child.args.len())
                    .unwrap_or_default()
            };
            let start = observations.len();
            self.execution_input(
                &Value::literal(child.tool),
                values,
                input,
                Some(&child.result),
                observations,
            );
            for nested in &mut observations[start..] {
                nested.children.push(index);
            }
        }
    }

    pub(super) fn check_execution(
        &mut self,
        tool: &Value,
        args: &[Value],
        input: &Value,
        result: Option<&Analysis<'_>>,
        text: &str,
        ctx: Context,
    ) -> bool {
        let mut observations = Vec::new();
        self.execution_input(tool, args, input, result, &mut observations);
        // Substitution in command position consumes its result as code.
        // Interpolating a version into an otherwise literal path does not.
        let runtime_code = (tool.substituted || tool.reference) && !tool.text.contains(['/', ' ']);
        if tool.file_input.is_some() || tool.from_write || runtime_code {
            observations.push(ExecutionObservation::stream(tool, runtime_code));
        }

        let Some(op) = self.plan.operations.last_mut() else {
            return false;
        };
        for observation in &mut observations {
            observation.conditional = ctx.conditional;
            observation.children.reverse();
        }
        op.extend_executions(observations);
        // Keep the existing single action per command. Retain every observation
        // for inventory, including ordinary invocations without a finding.
        let Some((observation, (finding, label))) = op
            .executions
            .iter()
            .find_map(|o| o.finding().map(|finding| (o, finding)))
        else {
            return false;
        };
        let provenance = observation.provenance;
        let conditional = observation.conditional || observation.possible;
        op.findings.push(finding.kind);
        let mut children = &mut op.children;
        for &index in &observation.children {
            let Some(child) = children.get_mut(index) else {
                break;
            };
            child.findings.push(finding.kind);
            child.provenance.extend(provenance);
            children = &mut child.children;
        }
        self.plan.link_values(provenance.as_slice());
        let severity = finding.severity;
        self.plan.findings.add(finding);
        let text = if result.is_some_and(|r| r.op == Op::Execute) {
            text.strip_prefix("exec ").unwrap_or(text)
        } else {
            text
        };
        self.plan.action(severity, label, text, conditional);
        true
    }
}

impl Walker<'_> {
    // Functions such as Pi-hole's setpriv helper forward "$@". Remember
    // which positional arguments were quoted verbatim at the call site.
    pub(super) fn remember_literal_args(&mut self, cmd: &super::SimpleCommand, args: &[Value]) {
        for (arg, word) in args.iter().zip(quoted_words(cmd)) {
            if let Some(id) = arg.origin
                && word == Some(arg.text.as_str())
                && arg.known()
                && !arg.sensitive
                && !arg.from_write
                && !arg.substituted
            {
                self.scope.quoted_args.insert(id, arg.text.clone());
            }
        }
    }

    // Only descend into a literal that was present verbatim in the original
    // shell source. Never parse expanded arguments or recovered bytes.
    pub(super) fn literal_shell(
        &mut self,
        cmd: &super::SimpleCommand,
        args: &[Value],
        index: usize,
        ctx: Context,
        wrapped: bool,
    ) {
        let Some(code) = args.get(index) else { return };
        let literal = quoted_words(cmd).nth(index).flatten() == Some(code.text.as_str());
        let forwarded = wrapped
            && code.origin.and_then(|id| self.scope.quoted_args.get(&id)) == Some(&code.text);
        if !code.known()
            || code.substituted
            || code.from_write
            || code.sensitive
            || !(literal || forwarded)
        {
            return;
        }

        // The inner interpreter gets fresh variables and functions. Share
        // the simulated files, provenance graph and traversal limits.
        let start = self.plan.operations.len();
        let mut inner = Walker {
            shell: self.shell,
            plan: self.plan,
            scope: super::Scope {
                cwd: self.scope.cwd.clone(),
                args: args.get(index + 2..).unwrap_or_default().to_vec(),
                ..Default::default()
            },
            functions: Default::default(),
            assignment: None,
            files: std::mem::take(&mut self.files),
            group_input: None,
            remaining: self.remaining,
            scratch: self.scratch,
            exit_handlers: Default::default(),
        };
        inner.parse(
            &code.text,
            Context {
                depth: ctx.depth + 1,
                ..ctx
            },
        );
        self.remaining = inner.remaining;
        self.scratch = inner.scratch;
        self.files = inner.files;
        let children = self.plan.operations.split_off(start);
        if let Some(parent) = self.plan.operations.last_mut() {
            for child in &children {
                if !child.findings.is_empty() {
                    for &id in &child.provenance {
                        if parent.provenance.len() < 32 && !parent.provenance.contains(&id) {
                            parent.provenance.push(id);
                        }
                    }
                }
                for kind in &child.findings {
                    if !parent.findings.contains(kind) {
                        parent.findings.push(*kind);
                    }
                }
            }
            if wrapped && let Some(shell) = parent.children.first_mut() {
                for child in &children {
                    for kind in &child.findings {
                        if !shell.findings.contains(kind) {
                            shell.findings.push(*kind);
                        }
                    }
                }
                shell.children.extend(children);
            } else {
                parent.children.extend(children);
            }
        }
    }
}

fn quoted_words(cmd: &super::SimpleCommand) -> impl Iterator<Item = Option<&str>> {
    cmd.suffix
        .iter()
        .flat_map(|s| &s.0)
        .filter_map(|item| match item {
            super::Item::Word(word) | super::Item::AssignmentWord(_, word) => Some(&word.value),
            _ => None,
        })
        .map(|word| {
            word.strip_prefix('\'')
                .and_then(|w| w.strip_suffix('\''))
                .or_else(|| word.strip_prefix('"').and_then(|w| w.strip_suffix('"')))
        })
}
