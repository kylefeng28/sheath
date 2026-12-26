//! Evidence about bytes reaching a code position, independent of whether
//! that code is obfuscated or came from the network.
use super::{Finding, FindingKind, Severity};
use crate::analysis::value::Value;

#[derive(Clone, Copy)]
pub(crate) enum Execution {
    Written,
    Runtime,
}

impl Execution {
    pub fn finding(self) -> Finding {
        let (kind, reason) = match self {
            Self::Written => (
                FindingKind::WrittenExecution,
                "DANGER · The script may execute content it wrote earlier.",
            ),
            Self::Runtime => (
                FindingKind::RuntimeExecution,
                "DANGER · Runtime input can determine which code runs.",
            ),
        };
        Finding::new(kind, Severity::Critical, reason)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Written => "write then execute",
            Self::Runtime => "execute runtime code",
        }
    }

    // Only call for an actual code operand. Ordinary arguments and
    // substitutions used as data do not establish execution.
    pub fn code(value: &Value) -> Option<Self> {
        if value.from_write {
            Some(Self::Written)
        } else if !value.known() {
            Some(Self::Runtime)
        } else {
            None
        }
    }
}
