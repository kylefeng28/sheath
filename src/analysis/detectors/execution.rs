//! Snapshot of a code operand at the point of use. Later file mutations
//! cannot change either the finding or the inventory for this execution.
use super::{Finding, FindingKind, Severity};
use crate::analysis::value::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExecutionOrigin {
    /// No observed write or dynamic code source. No filesystem check is made.
    Existing,
    PreviouslyWritten,
    Runtime,
}

#[derive(Clone, Debug)]
pub(crate) struct ExecutionObservation {
    pub path: Option<String>,
    pub origin: ExecutionOrigin,
    pub runtime_dependent: bool,
    pub conditional: bool,
    pub possible: bool,
    pub provenance: Option<usize>,
    pub children: Vec<usize>,
}

impl ExecutionObservation {
    fn new(path: Option<String>, origin: ExecutionOrigin, value: &Value) -> Self {
        Self {
            path,
            origin,
            runtime_dependent: !value.known(),
            conditional: false,
            possible: value.possible,
            provenance: value.origin,
            children: Vec::new(),
        }
    }

    pub fn file(path: Option<String>, operand: &Value, prior: Option<&Value>) -> Self {
        let mut observation = Self::new(path, ExecutionOrigin::Existing, prior.unwrap_or(operand));
        observation.runtime_dependent |= !operand.known();
        if prior.is_some() {
            observation.origin = ExecutionOrigin::PreviouslyWritten;
        }
        observation
    }

    // A write supplying a computed filename is separate from a write to
    // that file. Keep its evidence pathless so it cannot star the target.
    pub fn computed_name(operand: &Value) -> Option<Self> {
        if (operand.reference || operand.substituted) && !operand.text.contains('/') {
            let origin = ExecutionOrigin::classify(operand, true);
            if origin != ExecutionOrigin::Existing {
                return Some(Self::new(None, origin, operand));
            }
        }
        None
    }

    // Only an exact file stream can contribute a path. Never store inline
    // code, reconstructed payloads or transformed input as a filename.
    pub fn stream(value: &Value, runtime_code: bool) -> Self {
        let path = value
            .file_input
            .as_ref()
            .filter(|p| *p != "/dev/null")
            .cloned();
        Self::new(path, ExecutionOrigin::classify(value, runtime_code), value)
    }

    pub fn finding(&self) -> Option<(Finding, &'static str)> {
        let (kind, label, reason) = match self.origin {
            ExecutionOrigin::Existing => return None,
            ExecutionOrigin::PreviouslyWritten => (
                FindingKind::WrittenExecution,
                "write then execute",
                "DANGER · The script may execute content it wrote earlier.",
            ),
            ExecutionOrigin::Runtime => (
                FindingKind::RuntimeExecution,
                "execute runtime code",
                "DANGER · Runtime input can determine which code runs.",
            ),
        };
        Some((Finding::new(kind, Severity::Critical, reason), label))
    }
}

impl ExecutionOrigin {
    // A symbolic path component alone does not supply the code being run.
    fn classify(value: &Value, runtime_code: bool) -> Self {
        if value.from_write {
            Self::PreviouslyWritten
        } else if runtime_code && !value.known() {
            Self::Runtime
        } else {
            Self::Existing
        }
    }
}
