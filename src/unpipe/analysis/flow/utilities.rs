//! Pure output and metadata models. No process or filesystem access.
use super::super::Risk::*;
use super::{Context, Output, Value, Walker};

// String-only printf. Unknown conversions must not turn into literal URLs.
pub(super) fn printf(args: &[&str]) -> String {
    let Some((format, values)) = args.split_first() else {
        return String::new();
    };
    let mut output = String::new();
    let mut index = 0;
    loop {
        let before = index;
        let mut chars = format.chars();
        while let Some(c) = chars.next() {
            match c {
                '%' => match chars.next() {
                    Some('s') => {
                        output.push_str(values.get(index).copied().unwrap_or(""));
                        index += 1;
                    }
                    Some('%') => output.push('%'),
                    _ => return "⟦runtime⟧".into(),
                },
                '\\' => match chars.next() {
                    Some('n') => output.push('\n'),
                    Some('t') => output.push('\t'),
                    Some('\\') => output.push('\\'),
                    _ => return "⟦runtime⟧".into(),
                },
                _ => output.push(c),
            }
            if output.len() > 4096 {
                return "⟦truncated⟧".into();
            }
        }
        if index == before || index >= values.len() {
            break;
        }
    }
    output
}

impl Walker<'_> {
    pub(super) fn inspect_files(
        &mut self,
        name: &str,
        args: &[&str],
        input: Value,
        ctx: Context,
    ) -> Output {
        let mut pattern = name == "grep";
        let mut flags = true;
        let mut words = args.iter().copied();
        let mut result = Value {
            source: input.source,
            ..Value::unknown("runtime")
        };
        while let Some(word) = words.next() {
            if flags && word == "--" {
                flags = false;
                continue;
            }
            if word == "-" {
                continue;
            }
            if flags && word.starts_with('-') {
                match (name, word) {
                    ("fold", "-w" | "--width") | ("head" | "tail", "-c" | "-n") => {
                        words.next();
                    }
                    ("grep", "-e" | "--regexp") => {
                        words.next();
                        pattern = false;
                    }
                    ("grep", "-f" | "--file") => {
                        if let Some(file) = words.next() {
                            self.plan.reads.insert(self.scope.path(file));
                        }
                        pattern = false;
                    }
                    _ => {}
                }
                continue;
            }
            if pattern {
                pattern = false;
                continue;
            }
            if name == "lsof" && !word.contains('/') && !word.starts_with(['$', '⟦']) {
                continue;
            }
            let path = self.scope.path(word);
            self.plan.reads.insert(path.clone());
            result.source = Some(self.downloads.get(&path).cloned().unwrap_or(path));
        }
        if name == "lsof" && args.iter().any(|a| a.starts_with("+D")) {
            self.plan
                .action(Low, "inspect open files", &args.join(" "), ctx.conditional);
        }
        Output::data(result)
    }

    pub(super) fn awk(&mut self, args: &[&str], input: Value, ctx: Context) -> Output {
        let mut rest = args.iter().copied();
        let mut result = Value {
            source: input.source,
            ..Value::unknown("runtime")
        };
        let program = loop {
            match rest.next() {
                Some("-F" | "-v") => {
                    rest.next();
                }
                Some(s) if s.starts_with("-F") || s.starts_with("-v") => {}
                Some(s) if !s.starts_with('-') => break s,
                _ => {
                    self.plan.action(
                        High,
                        "awk options require review",
                        &args.join(" "),
                        ctx.conditional,
                    );
                    return Output::data(result);
                }
            }
        };
        // Scan the full program, including regex literals containing quotes.
        // Over-report ambiguous constructs rather than miss an external command.
        let code = program.replace("\\\n", "");
        if code
            .split("system")
            .skip(1)
            .any(|tail| tail.trim_start().starts_with('('))
            || code.contains("getline")
            || code.contains("@load")
            || code.contains("@include")
            || code.contains('⟦')
            || code.replace("||", "").contains('|')
            || code.split(';').any(|line| {
                line.split_once("print")
                    .is_some_and(|(_, tail)| tail.contains('>'))
            })
        {
            self.plan.action(
                High,
                "awk program may execute commands or access files",
                program,
                ctx.conditional,
            );
        }
        for file in rest.filter(|s| *s != "-" && !s.contains('=')) {
            let path = self.scope.path(file);
            self.plan.reads.insert(path.clone());
            result.source = Some(self.downloads.get(&path).cloned().unwrap_or(path));
        }
        if program.split_whitespace().collect::<String>() == "{print$1}" {
            result.digest = input.digest;
        }
        Output::data(result)
    }
}

impl Walker<'_> {
    // Only combine forms with the same visible paths. Keep unfamiliar options verbatim.
    pub(super) fn transfer(&mut self, name: &str, args: &[&str], ctx: Context) -> bool {
        let [options @ .., from, to] = args else {
            return false;
        };
        if (from.starts_with('-') || to.starts_with('-')) && options.last() != Some(&"--") {
            return false;
        }
        let label = match name {
            "mv" if options
                .iter()
                .all(|o| matches!(*o, "-f" | "-Tf" | "-hf" | "--")) =>
            {
                "move"
            }
            "cp" if options.iter().all(|o| matches!(*o, "-f" | "--")) => "copy",
            "ln" if matches!(options, ["-s" | "-sf" | "-fs"] | ["-s", "--"]) => "symlink",
            "ln" if options.is_empty() => "hard link",
            _ => return false,
        };
        let dest = self.scope.path(to);
        let source = if label == "symlink" {
            // Relative symlink targets are relative to the link's parent.
            from.to_string()
        } else {
            let path = self.scope.path(from);
            self.plan.reads.insert(path.clone());
            if name == "mv" {
                self.plan.removes.insert(path.clone());
            }
            path
        };
        self.plan.writes.insert(dest.clone());
        self.downloads.remove(&dest);
        self.plan.action(
            Medium,
            label,
            &format!("{source} -> {dest}"),
            ctx.conditional,
        );
        true
    }
}
