use super::super::Risk::*;
use super::{Context, Output, Value, Walker};
use crate::{analysis::Syntax, policy::Cap};

impl Walker<'_> {
    pub(super) fn filter(
        &mut self,
        name: &str,
        args: &[String],
        input: Value,
        ctx: Context,
    ) -> Output {
        let mut result = Value {
            source: input.source.clone(),
            ..Value::unknown("runtime")
        };
        let text = format!("{name} {}", args.join(" "));
        if name == "sed" {
            let words = args.iter().map(String::as_str).collect::<Vec<_>>();
            match Syntax::Sed.parse(&words) {
                Ok((files, None))
                    if args[..args.len() - files.len()]
                        .iter()
                        .all(|a| !a.contains('⟦') && passive_sed(a)) =>
                {
                    for file in files {
                        self.plan.reads.insert(self.scope.path(file));
                    }
                    if let [file] = files {
                        result.source = Some(self.scope.path(file));
                    }
                    if files.is_empty()
                        && input.known()
                        && let Some(value) = substitutions(&input.text, args)
                    {
                        result.text = value;
                    }
                }
                Ok((files, Some(Cap::WriteFile))) => {
                    for file in files {
                        self.plan.modifies.insert(self.scope.path(file));
                    }
                    self.plan
                        .action(High, "edit in place", &text, ctx.conditional);
                }
                _ => self
                    .plan
                    .action(High, "sed program requires review", &text, ctx.conditional),
            }
        } else {
            let mut words = args.iter().skip_while(|a| {
                a.starts_with('-') && a.len() > 1 && a[1..].chars().all(|c| "rceMs".contains(c))
            });
            let filter = words.next().map(String::as_str).unwrap_or("");
            if filter.starts_with('-')
                || filter.contains("include ")
                || filter.contains("import ")
                || filter.contains("env")
            {
                self.plan
                    .action(High, "jq program requires review", &text, ctx.conditional);
            } else {
                for file in words.filter(|s| *s != "-") {
                    let path = self.scope.path(file);
                    self.plan.reads.insert(path.clone());
                    result.source = Some(self.downloads.get(&path).cloned().unwrap_or(path));
                }
                if result.source.is_none()
                    && let Ok(data) = serde_json::from_str::<serde_json::Value>(&input.text)
                    && let Some(path) = filter.strip_prefix('.')
                {
                    let mut field = &data;
                    for key in path.split('.') {
                        field = &field[key];
                    }
                    if let Some(s) = field.as_str() {
                        result.text = s.into();
                    }
                }
            }
        }
        Output::data(result)
    }

    pub(super) fn download(&mut self, name: &str, args: &[&str], ctx: Context) -> Output {
        let mut url = None;
        let mut output = None;
        let mut rest = args.iter().copied();
        let text = format!("{name} {}", args.join(" "));
        let mut unsupported = false;
        while let Some(arg) = rest.next() {
            match (name, arg) {
                ("curl", "--connect-timeout" | "--max-time" | "-m" | "--retry")
                | ("wget", "-t" | "-T" | "--timeout" | "--tries") => {
                    unsupported |= rest.next().is_none();
                }
                ("curl", "-o" | "--output") | ("wget", "-O" | "--output-document") => {
                    output = rest.next()
                }
                (_, s)
                    if s.starts_with("https://")
                        || s.starts_with("http://")
                        || (!s.starts_with('-') && s.contains('⟦')) =>
                {
                    unsupported |= url.replace(s).is_some();
                }
                ("curl", "-T" | "-d" | "-F" | "--data" | "--upload-file") => {
                    self.plan
                        .action(High, "possible upload", &text, ctx.conditional);
                    return Output::default();
                }
                (_, s) if s.starts_with('-') && s[1..].chars().all(|c| "fsSLq".contains(c)) => {}
                _ => unsupported = true,
            }
        }
        let Some(url) = url.filter(|_| !unsupported) else {
            self.plan.action(
                High,
                "network options require review",
                &text,
                ctx.conditional,
            );
            return Output::default();
        };
        let host = url
            .split_once("://")
            .and_then(|(_, tail)| tail.split('/').next())
            .unwrap_or("unknown host");
        *self.plan.requests.entry(host.into()).or_default() += 1;
        let file = output.filter(|s| *s != "-").map(|s| self.scope.path(s));
        let dest = file.as_deref().unwrap_or(if ctx.capture {
            "<captured>"
        } else {
            "<stdout>"
        });
        self.plan.action(
            Medium,
            "download",
            &format!("{url} -> {dest}"),
            ctx.conditional || ctx.capture || url.contains('⟦'),
        );
        if let Some(path) = file {
            self.plan.writes.insert(path.clone());
            self.downloads.insert(path, url.into());
            return Output::default();
        }
        if ctx.capture {
            self.plan.warn(format!(
                "Runtime value from {} cannot be resolved statically",
                super::excerpt(url)
            ));
        }
        Output::data(Value {
            source: Some(url.into()),
            ..Value::unknown("runtime")
        })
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
                    if let Some(url) = self.downloads.get(file) {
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
fn substitutions(input: &str, args: &[String]) -> Option<String> {
    let mut value = input.to_owned();
    for expression in args
        .iter()
        .filter(|s| *s != "-e")
        .flat_map(|s| s.split(';'))
    {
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

// Keep ambiguous programs visible. In particular, substitution flags may
// execute commands or write files even with a non-slash delimiter.
fn passive_sed(arg: &str) -> bool {
    if matches!(arg, "-e" | "-E" | "-n" | "-r") {
        return true;
    }
    arg.split(';').all(|cmd| {
        let cmd = cmd.trim();
        if let Some(expr) = cmd.strip_prefix('s') {
            let Some(delimiter) = expr.chars().next() else {
                return false;
            };
            let parts: Vec<_> = expr.split(delimiter).collect();
            return parts.len() == 4
                && parts[3].chars().all(|c| "gpIi0123456789".contains(c))
                && !expr.contains('\n');
        }
        matches!(
            cmd.trim_start_matches(|c: char| c.is_ascii_digit()),
            "d" | "p" | "q"
        )
    })
}
