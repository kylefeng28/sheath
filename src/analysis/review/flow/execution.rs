//! Follow only execution positions from the shared command decoder. Never
//! open a named file or interpret a reconstructed value as shell syntax.
use super::{Context, Value, Walker};
use crate::analysis::{
    Analysis, Op, Script, Severity,
    detectors::{self, Execution},
};

struct Hit {
    kind: Execution,
    origin: Option<usize>,
    possible: bool,
    children: Vec<usize>,
}

impl Hit {
    fn new(kind: Execution, value: &Value) -> Self {
        Self {
            kind,
            origin: value.origin,
            possible: value.possible,
            children: Vec::new(),
        }
    }
}

impl Walker<'_> {
    fn written(&self, name: &str) -> Option<Hit> {
        self.files
            .get(&self.scope.path(name))
            .map(|v| Hit::new(Execution::Written, v))
    }

    fn execution_input(
        &self,
        tool: &str,
        args: &[Value],
        input: &Value,
        result: Option<&Analysis<'_>>,
    ) -> Option<Hit> {
        // A bare command is searched in PATH, not necessarily in the cwd.
        if tool.contains('/')
            && let Some(hit) = self.written(tool)
        {
            return Some(hit);
        }
        let (kind, index) = detectors::code_input(tool, args);
        if let Some(i) = index
            && let Some(code) = args.get(i)
        {
            match kind {
                Script::File | Script::Source => {
                    if let Some(hit) = self.written(&code.text) {
                        return Some(hit);
                    }
                    if (code.reference || code.substituted)
                        && !code.text.contains('/')
                        && let Some(kind) = Execution::code(code)
                    {
                        return Some(Hit::new(kind, code));
                    }
                }
                Script::Inline | Script::Eval => {
                    let end = if kind == Script::Eval {
                        args.len()
                    } else {
                        i + 1
                    };
                    for value in &args[i..end] {
                        if let Some(kind) = Execution::code(value) {
                            return Some(Hit::new(kind, value));
                        }
                    }
                }
                _ => {}
            }
        }
        if kind == Script::Stdin && input.from_write {
            return Some(Hit::new(Execution::Written, input));
        }
        let result = result?;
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
            if let Some(mut hit) =
                self.execution_input(child.tool, values, input, Some(&child.result))
            {
                hit.children.push(index);
                return Some(hit);
            }
        }
        None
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
        let hit = self
            .execution_input(&tool.text, args, input, result)
            .or_else(|| {
                // A substitution in command position consumes its result as code.
                // Interpolating a version into an otherwise literal path does not.
                if tool.from_write
                    || (tool.substituted || tool.reference) && !tool.text.contains(['/', ' '])
                {
                    Execution::code(tool).map(|kind| Hit::new(kind, tool))
                } else {
                    None
                }
            });
        let Some(hit) = hit else { return false };
        let finding = hit.kind.finding();
        if let Some(op) = self.plan.operations.last_mut() {
            op.findings.push(finding.kind);
            let mut parent = op;
            for index in hit.children.into_iter().rev() {
                let Some(child) = parent.children.get_mut(index) else {
                    break;
                };
                child.findings.push(finding.kind);
                child.provenance.extend(hit.origin);
                parent = child;
            }
        }
        self.plan.link_values(hit.origin.as_slice());
        self.plan.findings.add(finding);
        let text = if result.is_some_and(|r| r.op == Op::Execute) {
            text.strip_prefix("exec ").unwrap_or(text)
        } else {
            text
        };
        self.plan.action(
            Severity::Critical,
            hit.kind.label(),
            text,
            ctx.conditional || hit.possible,
        );
        true
    }
}

impl Walker<'_> {
    // Only descend into a literal that was present verbatim in the original
    // shell source. Never parse expanded arguments or recovered bytes.
    pub(super) fn literal_shell(
        &mut self,
        cmd: &super::SimpleCommand,
        args: &[Value],
        index: usize,
        ctx: Context,
    ) {
        let Some(code) = args.get(index) else { return };
        let Some(word) = cmd
            .suffix
            .iter()
            .flat_map(|s| &s.0)
            .filter_map(|item| match item {
                super::Item::Word(word) | super::Item::AssignmentWord(_, word) => Some(&word.value),
                _ => None,
            })
            .nth(index)
        else {
            return;
        };
        if !code.known()
            || code.substituted
            || code.from_write
            || code.sensitive
            || !(word.strip_prefix('\'').and_then(|w| w.strip_suffix('\'')) == Some(&code.text)
                || word.strip_prefix('"').and_then(|w| w.strip_suffix('"')) == Some(&code.text))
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
            parent.children.extend(children);
        }
    }
}
