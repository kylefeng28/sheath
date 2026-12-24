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
    // Only Unpipe models lsof's directory scan and relative symlink strings.
    pub(super) fn inspect_open_files(&mut self, args: &[&str], ctx: Context) -> Output {
        for word in args {
            if word.contains('/') || word.starts_with('$') {
                self.plan.reads.insert(self.scope.path(word));
            }
        }
        if args.iter().any(|a| a.starts_with("+D")) {
            self.plan
                .action(Low, "inspect open files", &args.join(" "), ctx.conditional);
        }
        Output::data(Value::unknown("runtime"))
    }

    pub(super) fn link(&mut self, args: &[&str], ctx: Context) -> bool {
        let (from, to, symbolic) = match args {
            ["-s" | "-sf" | "-fs", from, to] | ["-s", "--", from, to] => (*from, *to, true),
            [from, to] if !from.starts_with('-') => (*from, *to, false),
            _ => return false,
        };
        let dest = self.scope.path(to);
        let source = if symbolic {
            from.to_owned()
        } else {
            let path = self.scope.path(from);
            self.plan.reads.insert(path.clone());
            path
        };
        self.plan.writes.insert(dest.clone());
        self.downloads.remove(&dest);
        self.plan.action(
            Medium,
            if symbolic { "symlink" } else { "hard link" },
            &format!("{source} -> {dest}"),
            ctx.conditional,
        );
        true
    }
}
