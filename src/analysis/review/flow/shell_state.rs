//! Shell effects remain local to the symbolic review. No filesystem probes.
use super::super::Risk::*;
use super::{Context, Output, Scope, Value, Walker};
use crate::analysis::{Analysis, Reason, ShellState};

#[derive(Clone, Default, PartialEq)]
pub(super) struct Stack {
    entries: Vec<String>,
    uncertain: bool,
}

impl Stack {
    pub(super) fn join(&mut self, other: &Self) {
        if self != other {
            self.entries.clear();
            self.uncertain = true;
        }
    }
}

impl Scope {
    pub(super) fn restore_directory(&mut self, previous: (String, Stack)) {
        (self.cwd, self.stack) = previous;
    }
}

impl Walker<'_> {
    pub(super) fn shell_state(
        &mut self,
        state: &ShellState<'_>,
        result: &Analysis<'_>,
        input: &Value,
        text: &str,
        ctx: Context,
    ) -> Output {
        use ShellState::*;
        let uncertain = result.uncertainty.iter().any(|r| *r != Reason::Runtime);
        let mut value = Value::unknown("runtime");
        let mut details = vec![];
        let mut failed_directory = None;
        let mut summary = text;
        match state {
            Push(dir) => {
                let path = self.scope.path(dir);
                if path.len() > 4096 || self.scope.stack.entries.len() >= 64 {
                    self.plan.warn("Directory stack limit reached");
                    self.scope.stack.entries.clear();
                    self.scope.stack.uncertain = true;
                    self.scope.cwd = "⟦cwd⟧".into();
                } else {
                    failed_directory = Some((self.scope.cwd.clone(), self.scope.stack.clone()));
                    self.scope
                        .stack
                        .entries
                        .push(std::mem::replace(&mut self.scope.cwd, path));
                }
            }
            Pop => {
                if let Some(dir) = self.scope.stack.entries.last().cloned() {
                    failed_directory = Some((self.scope.cwd.clone(), self.scope.stack.clone()));
                    self.scope.stack.entries.pop();
                    self.scope.cwd = dir;
                } else if self.scope.stack.uncertain {
                    self.scope.cwd = "⟦cwd⟧".into();
                    self.plan.warn("Directory stack depends on a branch");
                } else {
                    self.plan
                        .action(Medium, "empty directory stack", text, ctx.conditional);
                    return Output::test(false);
                }
            }
            Unset {
                functions,
                fallback,
                names,
            } => {
                for &name in names {
                    // Without -f/-v, unset tries a variable first and
                    // falls back to a function only if no variable exists.
                    if *functions || (self.scope.vars.remove(name).is_none() && *fallback) {
                        self.functions.remove(name);
                    }
                }
            }
            Mapfile { name, fd, callback } => {
                details.push(format!("array {name}, input fd {fd}"));
                let mut array = Value::unknown(name);
                if *fd == 0 && !callback {
                    array.inherit(input);
                    self.plan
                        .provenance
                        .transform(&mut array, "read_array", input.origin);
                    self.plan.link_values(array.origin.as_slice());
                }
                if !uncertain {
                    self.scope.vars.insert(name.to_string(), array);
                }
            }
            Dialog {
                widget,
                fd,
                password,
            } => {
                summary = "dialog";
                value.sensitive = *password;
                details.push(format!(
                    "{widget}, output fd {fd}, response and cancellation unknown"
                ));
            }
            NativeArch => {
                if matches!(
                    self.plan.platform.os.as_str(),
                    "solaris" | "SunOS" | "illumos"
                ) {
                    match self.plan.platform.arch.as_str() {
                        "x86_64" | "amd64" => value = Value::literal("amd64"),
                        "sparc64" | "sparcv9" => value = Value::literal("sparcv9"),
                        _ => {}
                    }
                }
            }
            Probe(_) | KernelChange | Unsupported => {}
        }
        if uncertain && !matches!(state, Unsupported) {
            details.push("unsupported or ambiguous options require review".into());
        }
        self.plan.detailed(
            result.action().expect("shell action").0,
            state.label(),
            summary,
            ctx.conditional || !result.uncertainty.is_empty(),
            details,
        );
        Output {
            failed_directory,
            ..Output::data(value)
        }
    }
}

impl Walker<'_> {
    pub(super) fn digest(
        &mut self,
        spec: crate::analysis::Checksum,
        result: &Analysis<'_>,
        input: &Value,
        text: &str,
        ctx: Context,
    ) -> Output {
        use crate::analysis::Target;
        let mut value = Value::unknown("runtime");
        let mut origins = Vec::new();
        let mut inputs = Vec::new();
        for effect in &result.effects {
            match effect.target {
                Target::Path(path) => {
                    let path = self.scope.path(path);
                    let source = self.read_file(&path);
                    origins.extend(source.origin);
                    value.sensitive |= source.sensitive;
                    inputs.push(path);
                }
                Target::Stdin => {
                    origins.extend(input.origin);
                    value.sensitive |= input.sensitive;
                    inputs.push(input.file_input.clone().unwrap_or_else(|| "<stdin>".into()));
                }
                _ => {}
            }
        }
        let uncertain = result.uncertainty.iter().any(|r| *r != Reason::Runtime);
        if !uncertain
            && !spec.check
            && let [file] = inputs.as_slice()
        {
            value.digest = Some((spec.algorithm, file.clone()));
        }
        self.plan.provenance.transform(
            &mut value,
            if spec.check {
                "check_digest_list"
            } else {
                "compute_digest"
            },
            origins,
        );
        self.plan.link_values(value.origin.as_slice());
        self.plan.action(
            result.action().expect("digest action").0,
            spec.label(),
            text,
            ctx.conditional || !result.uncertainty.is_empty(),
        );
        Output::data(value)
    }
}
