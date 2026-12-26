//! An outbound request is evidence of possible disclosure only when a
//! modeled upload operand consumes a sensitive file or derived data.
use super::{Analysis, Cap, Finding, FindingKind, Op, Severity, paths};
use crate::analysis::Target;

pub fn sensitive(path: &str) -> bool {
    paths::inspect(Cap::ReadFile, path.as_ref(), None)
        .is_some_and(|f| f.kind == FindingKind::SensitivePath)
}

pub fn inspect(
    result: &Analysis,
    stdin: bool,
    file: &impl Fn(&str) -> bool,
    argument: &impl Fn(usize) -> bool,
) -> Option<Finding> {
    let Op::Download { upload: true, .. } = result.op else {
        return None;
    };
    let direct = result.effects.iter().any(|e| {
        e.cap == Cap::ReadFile
            && match e.target {
                Target::Path(path) => file(path),
                Target::Stdin => stdin,
                _ => false,
            }
    });
    if !direct && !result.body_args.iter().copied().any(argument) {
        return None;
    }
    Some(Finding::new(
        FindingKind::SensitiveUpload,
        Severity::High,
        "possible outbound transfer of sensitive file contents",
    ))
}
