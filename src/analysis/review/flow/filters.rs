use super::super::Risk::*;
use super::{Context, Output, Value, Walker};
use crate::analysis::{Analysis, Cap, Target, flow_policy::Labels};

impl Walker<'_> {
    pub(super) fn filter(&mut self, result: &Analysis<'_>, input: &Value) -> Output {
        let mut value = Value::derived("runtime");
        let mut origins = vec![];
        let mut has_files = false;
        for effect in &result.effects {
            match (effect.cap, effect.target) {
                (Cap::ReadFile, Target::Path(file)) => {
                    has_files = true;
                    let path = self.scope.path(file);
                    let source = self.read_file(&path);
                    origins.extend(source.origin);
                    value.inherit(&source);
                    if result.pipe.single_file {
                        value.file_input = source.file_input;
                    }
                }
                (Cap::WriteFile, Target::Path(file)) => {
                    let path = self.scope.path(file);
                    self.files.remove(&path);
                }
                _ => {}
            }
        }
        if !has_files {
            value = result.op.filter_output(input);
            value.labels = input.labels;
            if result.pipe.passthrough {
                value.file_input.clone_from(&input.file_input);
            }
            origins.extend(input.origin);
        }
        self.plan
            .provenance
            .transform(&mut value, "filter", origins);
        Output::data(value)
    }

    pub(super) fn download(&mut self, url: &str, output: Option<&str>, ctx: Context) -> Output {
        let file = output.map(|s| self.scope.path(s));
        let dest = file.as_deref().unwrap_or(if ctx.capture {
            "<captured>"
        } else {
            "<stdout>"
        });
        self.plan.action(
            Medium,
            "download",
            &format!("{url} -> {dest}"),
            ctx.conditional || ctx.capture,
        );
        let mut value = Value {
            source: Some(url.to_owned()),
            possible: ctx.conditional,
            labels: Labels::remote(),
            ..Value::derived("runtime")
        };
        let inputs = self
            .plan
            .operations
            .last()
            .into_iter()
            .flat_map(|op| op.provenance.iter().copied());
        self.plan
            .provenance
            .transform(&mut value, "download", inputs);
        self.plan.link_values(value.origin.as_slice());
        if let Some(path) = file {
            self.files.restore(&path, Some(value));
            return Output::default();
        }
        if ctx.capture {
            let warning = format!(
                "Runtime value from {} cannot be resolved statically",
                super::excerpt(url)
            );
            self.plan.warn(warning.clone());
            if let Some(resolution) = &mut self.plan.resolution {
                let index = self
                    .plan
                    .evidence
                    .excerpts
                    .warnings
                    .iter()
                    .position(|w| w == &warning);
                resolution.capture(&value, index);
            }
        }
        Output::data(value)
    }
}
