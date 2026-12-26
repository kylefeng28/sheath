//! Apply decoded utility operands to the current shell scope.
use super::super::Risk::*;
use super::{Context, Output, Value, Walker};
use crate::analysis::Utility;

impl Walker<'_> {
    pub(super) fn utility(
        &mut self,
        utility: Utility<'_>,
        values: &[Value],
        text: &str,
        ctx: Context,
        input: &Value,
    ) -> Output {
        match utility {
            Utility::Test { start, end } => {
                let mut out = self.test(&values[start..end], ctx);
                if start != 0 {
                    out.success = out.success.map(|success| !success);
                }
                return out;
            }
            Utility::Dirname(last) if !last.contains('⟦') => {
                let path = last.trim_end_matches('/');
                let dir = match path.rsplit_once('/') {
                    Some((parent, _)) => parent.trim_end_matches('/'),
                    None if last.starts_with('/') => "/",
                    None => ".",
                };
                return Output::data(Value::literal(if dir.is_empty() { "/" } else { dir }));
            }
            Utility::ReadInput => {
                let mut names = values
                    .iter()
                    .map(|v| v.text.as_str())
                    .filter(|name| !name.starts_with('-'))
                    .peekable();
                let implicit = names.peek().is_none().then_some("REPLY");
                for name in names.chain(implicit) {
                    let mut value = Value::reference(name);
                    if input.origin.is_some() {
                        value.labels = input.labels;
                    } else {
                        value.labels.join(&input.labels);
                    }
                    value.sensitive = input.sensitive;
                    self.plan
                        .provenance
                        .transform(&mut value, "read", input.origin);
                    self.scope.vars.insert(name.to_owned(), value);
                }
                return Output::default();
            }
            Utility::Trap(None) => return Output::default(),
            Utility::Trap(Some(handler)) => {
                if values.len() == 2
                    && matches!(values[1].text.as_str(), "EXIT" | "0")
                    && self.functions.contains_key(handler)
                {
                    self.exit_handlers.insert(handler.to_owned());
                } else if !handler
                    .strip_prefix("exit ")
                    .is_some_and(|n| n.parse::<u8>().is_ok())
                {
                    self.plan
                        .action(High, utility.label().unwrap(), text, ctx.conditional);
                }
                return Output::default();
            }
            _ => {}
        }
        Output::data(Value::unknown("runtime"))
    }

    pub(super) fn test(&mut self, args: &[Value], ctx: Context) -> Output {
        let mut output = self.compare(args, ctx);
        for arg in args {
            output.value.labels.join(&arg.labels);
        }
        output
    }

    fn compare(&mut self, args: &[Value], ctx: Context) -> Output {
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
                        .files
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
