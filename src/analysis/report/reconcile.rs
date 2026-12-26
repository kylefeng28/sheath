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

    // A concrete redacted command can have fewer child slots than the
    // symbolic walk. Retain only path-free evidence for unmatched children.
    fn absorb_flow_findings(&mut self, source: Self) {
        self.flow_findings.extend(source.flow_findings);
        for child in source.children {
            self.absorb_flow_findings(child);
        }
    }

    fn merge_flow(&mut self, flow: Self) {
        self.provenance = flow.provenance;
        self.flow_findings.extend(flow.flow_findings);
        for kind in flow.findings {
            if !self.findings.contains(&kind) {
                self.findings.push(kind);
            }
        }
        self.extend_executions(flow.executions);
        if self.tool == "[redacted]" {
            // Redaction hides names and targets, but the existing slots can
            // still carry finding kinds and graph IDs. Never add raw children.
            let aligned = self.children.len() == flow.children.len();
            for (index, child) in flow.children.into_iter().enumerate() {
                if aligned && self.children[index].tool == "[redacted]" {
                    self.children[index].merge_flow(child);
                } else {
                    self.absorb_flow_findings(child);
                }
            }
            return;
        }
        self.severity = self.severity.max(flow.severity);
        self.executable |= flow.executable;
        self.host = self.host.take().or(flow.host);
        self.label = self.label.take().or(flow.label);
        for effect in flow.effects {
            let path = effect.target.as_deref().unwrap_or_default();
            // The walker assigns a unique name to a temporary creation. Its
            // concrete counterpart only knows the parent or template.
            if flow.scratch_target
                && !effect.redirect
                && matches!(effect.cap, super::Cap::CreateDir | super::Cap::WriteFile)
            {
                self.effects.retain(|e| e.redirect || e.cap != effect.cap);
                self.effects.push(effect);
                continue;
            }
            // Preserve additional typed effects. Wildcards and symbolic
            // aliases for operands we already expanded are not extra files.
            let alias = path.contains(['⟦', '*']) || path.starts_with(['$', '~']);
            if !self.effects.iter().any(|known| {
                known.cap == effect.cap
                    && known.redirect == effect.redirect
                    && (known.target == effect.target || alias)
            }) {
                self.effects.push(effect);
            }
        }
        // Repeated tools (e.g. two find -exec clauses) have distinct
        // operands and provenance. Match the same decoded child slot.
        for (index, child) in flow.children.into_iter().enumerate() {
            if let Some(known) = self
                .children
                .get_mut(index)
                .filter(|op| op.tool == child.tool)
            {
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
    fn repeated_child_names_reconcile_by_slot() {
        let mut stage = at(1);
        stage.children = vec![at(1), at(1)];
        let mut flow = stage.clone();
        flow.children[0].provenance.push(2);
        flow.children[1].provenance.push(7);
        stage.merge_flow(flow);
        assert_eq!(stage.children[0].provenance, [2]);
        assert_eq!(stage.children[1].provenance, [7]);
    }

    #[test]
    fn reconciliation_keeps_execution_origin_when_the_path_is_private() {
        use crate::analysis::{
            detectors::{ExecutionObservation, ExecutionOrigin},
            value::Value,
        };
        let mut flow = at(1);
        let mut write = Value::literal("fixture");
        write.origin = Some(7);
        write.possible = true;
        flow.executions.push(ExecutionObservation::file(
            Some("private-path".into()),
            &Value::unknown("version"),
            Some(&write),
        ));
        let mut stage = at(1);
        stage.redact();
        stage.merge_flow(flow);
        let observation = &stage.executions[0];
        assert_eq!(observation.origin, ExecutionOrigin::PreviouslyWritten);
        assert!(observation.runtime_dependent && observation.possible);
        assert!(!observation.conditional);
        assert_eq!(observation.provenance, Some(7));
        assert!(observation.path.is_none());
        assert!(observation.finding().is_some());
        assert!(
            !serde_json::to_string(&stage)
                .unwrap()
                .contains("private-path")
        );
    }

    #[test]
    fn redacted_flow_findings_survive_unmatched_children_and_deduplicate() {
        use crate::analysis::{
            Severity,
            flow_policy::{Labels, network},
            report::Report,
        };
        let labels = Labels::from_path("$HOME/.ssh/private-canary", None);
        let findings = network(&labels, false, Some(1));
        assert!(!findings.is_empty());
        let mut flow = at(1);
        let mut private = at(1);
        private.tool = "private-canary".into();
        private.flow_findings = findings.clone();
        flow.children.push(private);
        let mut stage = at(1);
        stage.redact();
        stage.merge_flow(flow);
        assert!(stage.children.is_empty());
        assert_eq!(stage.flow_findings, findings);

        let report = Report::new(
            Default::default(),
            "concrete",
            vec![stage.clone(), stage],
            Default::default(),
            Default::default(),
            Default::default(),
        );
        assert_eq!(report.flow_findings, findings);
        assert_eq!(report.severity, Severity::Critical);
        assert_eq!(report.operations[0].severity, report.severity);
        assert!(
            !serde_json::to_string(&report)
                .unwrap()
                .contains("private-canary")
        );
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
