use super::{VALUE_LIMIT, Value};
use crate::analysis::{Op, Syntax};

impl Op<'_> {
    pub(crate) fn filter_output(&self, input: &Value) -> Value {
        let mut value = Value {
            source: input.source.clone(),
            ..Value::unknown("runtime")
        };
        if let Op::Filter {
            syntax,
            programs,
            inplace: false,
            review: None,
        } = self
        {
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
                (Syntax::Awk, [program]) => {
                    use crate::analysis::Algorithm;
                    let program = program.split_whitespace().collect::<String>();
                    value.digest = input
                        .digest
                        .clone()
                        .filter(|(algorithm, _)| match algorithm {
                            Algorithm::Sha3_256 | Algorithm::Sha3_512 => {
                                matches!(program.as_str(), "{print$NF}" | "{printf$NF}")
                            }
                            _ => matches!(program.as_str(), "{print$1}" | "{printf$1}"),
                        });
                }
                _ => {}
            }
        }
        value.inherit(input);
        value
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
            let growth = to.len().saturating_sub(literal.len());
            if value.len() + growth * value.matches(literal).count() > VALUE_LIMIT {
                return None;
            }
            value.replace(literal, to)
        } else if flags.is_empty() {
            value.replacen(literal, to, 1)
        } else {
            return None;
        };
        if value.len() > VALUE_LIMIT {
            return None;
        }
    }
    Some(value)
}
