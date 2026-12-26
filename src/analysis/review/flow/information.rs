//! Wire typed reads, writes and network effects to the current file versions.
//! Inputs are captured before the command overwrites or removes a source.
use crate::analysis::{
    Analysis, Cap, Certainty, Op, Reason,
    flow_policy::{self, Labels},
    report::Operation,
    value::Files,
};
use std::path::Path;

pub(super) fn evaluate(
    op: &mut Operation,
    analysis: Option<&Analysis<'_>>,
    files: &Files,
    home: Option<&Path>,
    mut inputs: Labels,
    stdin: Labels,
) -> Labels {
    let typed = analysis.map(|a| &a.op);
    if matches!(typed, Some(Op::Tee)) {
        inputs.join(&stdin);
    }
    let moving = matches!(typed, Some(Op::Transfer { moving: true, .. }));
    let opaque = op.uncertainty.iter().any(|r| {
        if analysis.is_none() && matches!(r, Reason::Runtime) {
            return true;
        }
        matches!(
            r,
            Reason::Unsupported | Reason::UnknownTool | Reason::Ambiguous
        )
    });
    if opaque {
        inputs.join(&stdin);
        inputs.join(&Labels::unknown());
        inputs.mark_possible();
    }
    for effect in &op.effects {
        // A rename consumes the prior version even without a read syscall.
        let moved_source = moving && effect.cap == Cap::DeleteFile;
        if !effect.cap.read_only() && !moved_source {
            continue;
        }
        if effect.target_kind == "stdin" {
            inputs.join(&stdin);
        } else if let Some(path) = &effect.target {
            let mut source = Labels::from_path(path, home);
            if (effect.cap == Cap::ReadFile || moved_source)
                && let Some(value) = files.get(path)
            {
                source.join(&value.labels);
            }
            if effect.certainty == Certainty::Possible {
                source.mark_possible();
            }
            inputs.join(&source);
        }
    }
    // A request consumes its arguments and any upload source. The remote
    // response is a new input to subsequent outputs, never to that request.
    let mut output = inputs;
    for effect in &op.effects {
        if effect.cap == Cap::Network {
            let mut request = inputs;
            if effect.certainty == Certainty::Possible {
                request.mark_possible();
            }
            op.flow_findings
                .extend(flow_policy::network(&request, op.conditional, op.line));
            output.join(&Labels::remote());
        }
    }
    for (i, child) in op.children.iter_mut().enumerate() {
        let decoded = analysis.and_then(|a| a.children.get(i)).map(|c| &c.result);
        output.join(&evaluate(child, decoded, files, home, inputs, stdin));
    }
    for effect in &op.effects {
        if !effect.cap.changes_path() {
            continue;
        }
        let mut data = output;
        if effect.certainty == Certainty::Possible {
            data.mark_possible();
        }
        let path = effect.target.as_deref().unwrap_or_default();
        if effect.cap == Cap::AppendFile
            && let Some(prior) = files.get(path)
        {
            data.join(&prior.labels);
        }
        op.flow_findings.extend(flow_policy::write(
            &data,
            path,
            home,
            op.conditional,
            op.line,
        ));
    }
    output
}
