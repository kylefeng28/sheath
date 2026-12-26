//! Join review facts only. No effect added here is used by policy or execution.
use super::{Certainty, Operation, Provenance, Reason};
use std::collections::BTreeMap;

impl Operation {
    pub(crate) fn mark_untrusted(&mut self) {
        if !self.uncertainty.contains(&Reason::UnknownTool) {
            self.uncertainty.push(Reason::UnknownTool);
        }
        for effect in &mut self.effects {
            if !effect.redirect {
                effect.certainty = Certainty::Possible;
            }
        }
        for child in &mut self.children {
            child.mark_untrusted();
        }
    }

    fn merge_flow(&mut self, flow: Self) {
        self.provenance = flow.provenance;
        for kind in flow.findings {
            if !self.findings.contains(&kind) {
                self.findings.push(kind);
            }
        }
        if self.tool == "[redacted]" {
            return;
        }
        self.severity = self.severity.max(flow.severity);
        self.executable |= flow.executable;
        self.host = self.host.take().or(flow.host);
        self.label = self.label.take().or(flow.label);
        // Runtime placeholders and wildcards refer to the already expanded
        // operands. Keep the concrete argument list, including zero matches.
        for effect in flow.effects {
            let symbolic = effect
                .target
                .as_deref()
                .is_some_and(|p| p.contains(['⟦', '*']));
            if symbolic
                && !effect
                    .target
                    .as_deref()
                    .is_some_and(|p| p.starts_with("$UNPIPE_TMP/"))
            {
                continue;
            }
            if let Some(known) = self.effects.iter_mut().find(|known| {
                known.cap == effect.cap
                    && known.redirect == effect.redirect
                    && (known.target.as_deref() == effect.target.as_deref()
                        || effect
                            .target
                            .as_deref()
                            .is_some_and(|p| p.starts_with("$UNPIPE_TMP/"))
                        || known
                            .target
                            .as_deref()
                            .is_some_and(|p| equivalent(p, effect.target.as_deref())))
            }) {
                if effect
                    .target
                    .as_deref()
                    .is_some_and(|p| p.starts_with("$UNPIPE_TMP/"))
                {
                    *known = effect;
                }
            } else if !self
                .effects
                .iter()
                .any(|e| e.cap == effect.cap && e.redirect == effect.redirect)
                || !effect
                    .target
                    .as_deref()
                    .is_some_and(|p| p.starts_with(['$', '~']))
            {
                self.effects.push(effect);
            }
        }
        for child in flow.children {
            if let Some(known) = self.children.iter_mut().find(|op| op.tool == child.tool) {
                known.merge_flow(child);
            } else {
                self.children.push(child);
            }
        }
        if self
            .identity
            .as_ref()
            .is_some_and(|id| id.confidence == "untrusted")
        {
            self.mark_untrusted();
        }
    }
}

fn equivalent(concrete: &str, symbolic: Option<&str>) -> bool {
    let Some(symbolic) = symbolic else {
        return false;
    };
    symbolic
        .strip_prefix("$PWD/")
        .is_some_and(|p| p == concrete.strip_prefix("./").unwrap_or(concrete))
        || (concrete == "." && symbolic == "$PWD")
}

/// A concrete pipeline only contains simple commands. Nested substitutions
/// and compound programs are reviewed entirely by the symbolic walker.
pub fn reconcile(
    mut stages: Vec<Operation>,
    flow: Vec<Operation>,
    graph: &mut Provenance,
) -> Vec<Operation> {
    let mut positions = BTreeMap::new();
    for (index, op) in stages.iter().enumerate() {
        if let Some(key) = op.line.zip(op.column) {
            positions
                .entry(key)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(index));
        }
    }
    for op in flow {
        if let Some(index) = op
            .line
            .zip(op.column)
            .and_then(|key| positions.remove(&key).flatten())
        {
            stages[index].merge_flow(op);
        } else {
            graph.incomplete = true;
            stages.push(op);
        }
    }
    graph.incomplete |= !positions.is_empty();
    stages
}

#[cfg(test)]
mod tests {
    use super::*;
    fn at(n: usize) -> Operation {
        Operation {
            tool: "echo".into(),
            line: Some(1),
            column: Some(n),
            ..Default::default()
        }
    }
    #[test]
    fn missing_stage_never_shifts_provenance() {
        let mut graph = Provenance::default();
        let mut second = at(8);
        second.provenance.push(4);
        let ops = reconcile(vec![at(1), at(8)], vec![second, at(16)], &mut graph);
        assert!(graph.incomplete);
        assert!(ops[0].provenance.is_empty());
        assert_eq!(ops[1].provenance, [4]);
        assert_eq!(ops[2].column, Some(16));
    }
}
