//! Pure output and metadata models. No process or filesystem access.
use super::super::Risk::*;
use super::{Context, Output, Value, Walker};

impl Walker<'_> {
    // Only Unpipe models lsof's directory scan.
    pub(super) fn inspect_open_files(&mut self, args: &[&str], ctx: Context) -> Output {
        for word in args {
            if (word.contains('/') || word.starts_with('$'))
                && let Some(op) = self.plan.operations.last_mut()
            {
                op.read(self.scope.path(word));
            }
        }
        if args.iter().any(|a| a.starts_with("+D")) {
            self.plan
                .action(Low, "inspect open files", &args.join(" "), ctx.conditional);
        }
        Output::data(Value::unknown("runtime"))
    }
}
