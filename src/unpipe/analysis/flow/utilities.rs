//! Pure output and metadata models. No process or filesystem access.
use super::super::Risk::*;
use super::{Context, Output, Value, Walker};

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
