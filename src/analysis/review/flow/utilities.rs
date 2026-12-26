//! Utility-specific presentation of shared effects.
use super::super::Risk::*;
use super::{Context, Output, Value, Walker};
use crate::analysis::{Analysis, Cap};

impl Walker<'_> {
    pub(super) fn inspect_open_files(
        &mut self,
        result: &Analysis<'_>,
        text: &str,
        ctx: Context,
    ) -> Output {
        if result.effects.iter().any(|e| e.cap == Cap::ReadDir) {
            self.plan
                .action(Low, "inspect open files", text, ctx.conditional);
        }
        Output::data(Value::unknown("runtime"))
    }
}
