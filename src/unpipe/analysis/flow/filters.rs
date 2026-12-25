use super::super::Risk::*;
use super::{Context, Output, Value, Walker};
use crate::analysis::{Analysis, Cap, Op, Syntax, Target};

impl Walker<'_> {
    pub(super) fn filter(
        &mut self,
        result: &Analysis<'_>,
        text: &str,
        input: &Value,
        ctx: Context,
    ) -> Output {
        let Op::Filter {
            syntax,
            programs,
            inplace,
        } = &result.op
        else {
            unreachable!()
        };
        let mut value = Value {
            source: input.source.clone(),
            ..Value::unknown("runtime")
        };
        let mut origins = vec![];
        let mut has_files = false;
        let mut active = false;
        for effect in &result.effects {
            match (effect.cap, effect.target) {
                (Cap::ReadFile, Target::Path(file)) => {
                    has_files = true;
                    let path = self.scope.path(file);
                    let source = self.read_file(&path);
                    origins.extend(source.origin);
                    value.inherit(&source);
                }
                (Cap::WriteFile, Target::Path(file)) => {
                    let path = self.scope.path(file);
                    self.downloads.remove(&path);
                }
                (Cap::RunScript, _) => active = true,
                _ => {}
            }
        }
        if *inplace {
            self.plan
                .action(High, "edit in place", text, ctx.conditional);
        }
        if active {
            let label = match syntax {
                Syntax::Sed => "sed program requires review",
                Syntax::Awk if programs.is_empty() => "awk options require review",
                Syntax::Awk => "awk program may execute commands or access files",
                _ => "jq program requires review",
            };
            self.plan.action(High, label, text, ctx.conditional);
        } else if !has_files && !*inplace {
            match (syntax, programs.as_slice()) {
                (Syntax::Sed, _) if input.known() => {
                    if let Some(s) = substitutions(&input.text, programs) {
                        value.text = s;
                        value.symbolic = false;
                    }
                }
                (Syntax::Jq, [filter]) if input.known() && value.source.is_none() => {
                    if let Ok(data) = serde_json::from_str::<serde_json::Value>(&input.text)
                        && let Some(path) = filter.strip_prefix('.')
                    {
                        let mut field = &data;
                        for key in path.split('.') {
                            field = &field[key];
                        }
                        if let Some(s) = field.as_str() {
                            value = Value::literal(s);
                        }
                    }
                }
                (Syntax::Awk, [program])
                    if program.split_whitespace().collect::<String>() == "{print$1}" =>
                {
                    value.digest = input.digest.clone()
                }
                _ => {}
            }
        }
        if !has_files {
            value.inherit(input);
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
            ..Value::unknown("runtime")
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
            self.downloads.restore(&path, Some(value));
            return Output::default();
        }
        if ctx.capture {
            self.plan.warn(format!(
                "Runtime value from {} cannot be resolved statically",
                super::excerpt(url)
            ));
        }
        Output::data(value)
    }

    pub(super) fn test(&mut self, args: &[Value], ctx: Context) -> Output {
        let args = if args.last().is_some_and(|v| v.text == "]") {
            &args[..args.len() - 1]
        } else {
            args
        };
        match args {
            [flag, v]
                if (v.known() || v.text.starts_with(['/', '$']))
                    && matches!(flag.text.as_str(), "-z" | "-n") =>
            {
                Output::test(v.text.is_empty() == (flag.text == "-z"))
            }
            [a, op, b] if matches!(op.text.as_str(), "=" | "==" | "!=") => {
                let (actual, expected) = if b.digest.is_some() { (b, a) } else { (a, b) };
                if let Some(file) = &actual.digest {
                    let mut details = vec![format!(
                        "expected sha256: {}",
                        super::excerpt(&expected.text)
                    )];
                    if let Some(source) = &expected.source {
                        details.push(format!(
                            "expected value derived from {}",
                            super::excerpt(source)
                        ));
                    }
                    if let Some(url) = self
                        .downloads
                        .get(file)
                        .filter(|v| v.remote())
                        .and_then(|v| v.source.as_deref())
                    {
                        details.push(format!("file downloaded from {}", super::excerpt(url)));
                    }
                    self.plan.detailed(
                        Low,
                        "compare SHA-256",
                        file,
                        ctx.conditional || !expected.known(),
                        details,
                    );
                } else if a.known() && b.known() {
                    return Output::test((a.text == b.text) != (op.text == "!="));
                }
                Output::default()
            }
            [a, op, b] => {
                let (Ok(x), Ok(y)) = (a.text.parse::<i64>(), b.text.parse::<i64>()) else {
                    return Output::default();
                };
                Output::test(match op.text.as_str() {
                    "-eq" => x == y,
                    "-ne" => x != y,
                    "-gt" => x > y,
                    "-lt" => x < y,
                    "-ge" => x >= y,
                    "-le" => x <= y,
                    _ => return Output::default(),
                })
            }
            _ => Output::default(),
        }
    }
}

// Only fold literal s/from/to/ substitutions. Never run the script's sed.
fn substitutions(input: &str, args: &[&str]) -> Option<String> {
    let mut value = input.to_owned();
    for expression in args.iter().flat_map(|s| s.split(';')) {
        let parts: Vec<_> = expression.split('/').collect();
        let ["s", from, to, flags] = parts.as_slice() else {
            return None;
        };
        let literal = from.trim_start_matches('^');
        if literal.is_empty()
            || !literal
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
            || to.contains(['&', '\\'])
        {
            return None;
        }
        value = if from.starts_with('^') {
            value
                .strip_prefix(literal)
                .map(|tail| format!("{to}{tail}"))
                .unwrap_or(value)
        } else if *flags == "g" {
            value.replace(literal, to)
        } else if flags.is_empty() {
            value.replacen(literal, to, 1)
        } else {
            return None;
        };
        if value.len() > 4096 {
            return None;
        }
    }
    Some(value)
}
